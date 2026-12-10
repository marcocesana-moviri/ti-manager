"""
Motore di sincronizzazione condiviso dai modular input `merge_ti_f5` e `merge_ti_paloalto`.

Pipeline di un ciclo (una stanza):
  1. download delle collection sorgente (manual_denylist, manual_allowlist, es_automatic_detection)
     in CSV locali sotto lookups/{blacklists,whitelists}, escludendo le voci scadute;
  2. Tier-1: confronto di mtime/size dei CSV con lo stato salvato -> nessuna modifica, fine ciclo;
  3. lettura dei CSV, fusione degli intervalli IP e sottrazione della whitelist (+ reti private);
  4. Tier-2: confronto dell'hash dei CIDR risultanti con lo stato salvato -> identico, fine ciclo;
  5. diff contro lo stato reale del KV Store remoto, push incrementale ed eventi di audit;
  6. salvataggio atomico dello stato (solo a sync riuscito, così un errore viene ritentato).
Ogni SELF_HEALING_INTERVAL_SECONDS i due livelli di cache vengono ignorati (riconciliazione forzata).

Il comportamento specifico di ogni firewall è descritto in modo dichiarativo da `TargetProfile`.
"""
from __future__ import annotations

import glob
import hashlib
import ipaddress
import itertools
import json
import logging
import os
import socket
import struct
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Generator, Iterable, Iterator, List, Optional, Set, Tuple, Union

import requests
from requests.adapters import HTTPAdapter
import urllib3

# Disabilita i warning InsecureRequestWarning dovuti a verify=False verso la Search Head.
# NB: scelta consapevole (certificati self-signed su porta 8089); vale per l'intero processo.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from solnlib import conf_manager, credentials, log
from splunklib import modularinput as smi

from configs import (
    ACCOUNT_CONF_FILE_NAME,
    ADDON_NAME,
    COLLECTION_ALLOWLIST,
    COLLECTION_MANUAL_ALLOWLIST,
    COLLECTION_MANUAL_DENYLIST,
    CONNECT_TIMEOUT_SECONDS,
    CSV_HEADERS,
    DEFAULT_APP_NAME,
    EVENTS_PER_SECOND_BUCKET,
    KVSTORE_ADDITION_CHUNK_SIZE,
    KVSTORE_DELETION_CHUNK_SIZE,
    KVSTORE_READ_PAGE_SIZE,
    LOG_DEBUG_TAG,
    LOG_ERROR_TAG,
    LOG_INFO_TAG,
    LOG_WARNING_TAG,
    MANUAL_DENYLIST_BOTH_CSV,
    MANUAL_DENYLIST_F5_CSV,
    MANUAL_TARGET_BOTH,
    MANUAL_TARGET_F5,
    MAX_KVSTORE_WORKERS,
    READ_TIMEOUT_SECONDS,
    REQUEST_RETRIES,
    RETRY_BACKOFF_SECONDS,
    SELF_HEALING_INTERVAL_SECONDS,
    SPL_EXPORT_READ_TIMEOUT_SECONDS,
    STATIC_PRIVATE_NETWORKS,
    USER_AGENT,
)
from ti_common import (
    atomic_write_if_changed,
    describe_http_error,
    is_retryable,
    normalize_input_name,
    render_ip_csv,
    retry_after_seconds,
    run_stanzas,
)

# Primitive C-level e type alias interni
_UNPACK_IPV4 = struct.Struct("!I").unpack
_INET_PTON = socket.inet_pton
_AF_INET = socket.AF_INET

IpRange = Tuple[int, int]
RemoteKeyIndex = Dict[str, List[str]]  # ip -> lista di _key presenti nel KV Store

# Mappa valore `target` della Manual Denylist -> CSV locale. Un target assente/vuoto vale "Both",
# coerentemente con quanto mostrato dalla UI.
_MANUAL_DENY_TARGET_FILES: Dict[str, str] = {
    MANUAL_TARGET_BOTH: MANUAL_DENYLIST_BOTH_CSV,
    MANUAL_TARGET_F5: MANUAL_DENYLIST_F5_CSV,
}
NetworkInput = Union[str, ipaddress.IPv4Network, ipaddress.IPv6Network]


# ==============================================================================
# MODELLI DI CONFIGURAZIONE E PROFILO TARGET
# ==============================================================================

@dataclass(frozen=True)
class TargetProfile:
    """
    Definisce dichiarativamente il comportamento di sincronizzazione per un firewall target.

    - target_name: etichetta usata in log e nome del file di stato
    - denylist_collection: collection KV Store di output (letta dal firewall)
    - manual_collections_to_fetch: collection sorgente scaricate in CSV a inizio ciclo
    - blacklist_patterns / whitelist_patterns: glob dei CSV (in lookups/blacklists|whitelists)
      che concorrono rispettivamente a denylist e whitelist del target
    - sync_allowlist: se True la whitelist effettiva viene pubblicata in `allowlist_collection`
    - export_csv_lookup: se True, a fine ciclo la denylist viene esportata in
      <collection>_managedlookup.csv tramite SPL (con campo time=now())
    """
    target_name: str
    denylist_collection: str
    manual_collections_to_fetch: Tuple[str, ...]
    blacklist_patterns: Tuple[str, ...]
    whitelist_patterns: Tuple[str, ...] = ("*.csv",)
    allowlist_collection: str = COLLECTION_ALLOWLIST
    sync_allowlist: bool = False
    export_csv_lookup: bool = False

    def state_filename(self, input_name: str) -> str:
        # Stato per singola stanza: più stanze dello stesso tipo (es. Search Head diverse)
        # non devono condividere il checkpoint, altrimenti la seconda salterebbe sempre il sync.
        return f"state_{self.target_name}_{input_name}.json"


@dataclass(frozen=True)
class InputConfig:
    """Parametri risolti per una stanza del modular input Splunk (vedi inputs.conf.spec)."""
    raw_name: str  # es. "merge_ti_f5://my_input", usato come `source` negli eventi
    normalized_name: str
    index: str
    sourcetype: str
    account_name: str
    search_head: str
    search_head_port: int
    app_name: str = DEFAULT_APP_NAME

    @classmethod
    def from_stanza(cls, raw_name: str, stanza: Dict[str, Any]) -> InputConfig:
        return cls(
            raw_name=raw_name,
            normalized_name=normalize_input_name(raw_name),
            index=stanza.get("index") or "default",
            sourcetype=stanza.get("sourcetype") or "stash",
            account_name=(stanza.get("account") or "").strip(),
            search_head=(stanza.get("search_head") or "").strip(),
            # int() può sollevare ValueError: gestito dal confine d'errore per-stanza di run_stanzas
            search_head_port=int(stanza.get("search_head_port") or 8089),
        )


@dataclass(frozen=True)
class LookupDirs:
    """
    Directory di lavoro sotto <addon>/lookups:
      blacklists/  CSV dei feed get_ti (list_type=blacklist) + manual_denylist_* + es_automatic_detection
      whitelists/  CSV dei feed get_ti (list_type=whitelist) + manual_allowlist
      master/      file di stato JSON dei merge input (state_<target>_<input>.json)
    """
    base: str
    blacklists: str
    whitelists: str
    master: str

    @classmethod
    def initialize(cls) -> LookupDirs:
        script_dir = os.path.dirname(os.path.abspath(__file__))
        base_dir = os.path.abspath(os.path.join(script_dir, "..", "lookups"))
        dirs = cls(
            base=base_dir,
            blacklists=os.path.join(base_dir, "blacklists"),
            whitelists=os.path.join(base_dir, "whitelists"),
            master=os.path.join(base_dir, "master"),
        )
        for path in (dirs.base, dirs.blacklists, dirs.whitelists, dirs.master):
            os.makedirs(path, exist_ok=True)
        return dirs

    def resolve_files(self, folder: str, patterns: Tuple[str, ...]) -> List[str]:
        """File di `folder` che corrispondono ad almeno un glob; ordinati per stabilità dello stato."""
        matched: Set[str] = set()
        for pattern in patterns:
            matched.update(glob.glob(os.path.join(folder, pattern)))
        return sorted(p for p in matched if os.path.isfile(p))


# ==============================================================================
# CREDENZIALI E UTILITY
# ==============================================================================

def get_account_settings(
    session_key: str, account_name: str, logger: logging.Logger
) -> Tuple[Optional[str], Optional[str]]:
    """
    Legge username (conf in chiaro) e password (storage/passwords cifrato da UCC) dell'account
    configurato nella pagina Configuration dell'add-on. In caso di errore restituisce (None, None):
    il chiamante interrompe la sola stanza corrente.
    """
    realm = f"__REST_CREDENTIAL__#{ADDON_NAME}#configs/conf-{ACCOUNT_CONF_FILE_NAME}"
    try:
        cfm = conf_manager.ConfManager(session_key, ADDON_NAME, realm=realm)
        account_data = cfm.get_conf(ACCOUNT_CONF_FILE_NAME).get(account_name)
        username = account_data.get("splunk_username") if account_data else None

        cm = credentials.CredentialManager(session_key, ADDON_NAME, realm=realm)
        raw_secret = cm.get_password(account_name)
        # UCC salva tutti i campi cifrati di uno stanza come un unico JSON
        password = json.loads(raw_secret).get("splunk_password") if raw_secret else None

        return username, password
    except Exception as exc:
        logger.error(
            f"{LOG_ERROR_TAG} [AUTH] Failed retrieving credentials account={account_name} error={exc!r}"
        )
        return None, None


def _chunked(iterable: Iterable[Any], chunk_size: int) -> Iterator[List[Any]]:
    """Suddivide un iterabile in liste di al più `chunk_size` elementi (senza materializzarlo)."""
    iterator = iter(iterable)
    while True:
        batch = list(itertools.islice(iterator, chunk_size))
        if not batch:
            break
        yield batch


def _md5_key(value: str) -> str:
    """_key deterministica dei record scritti dall'addon: rende batch_save un upsert idempotente."""
    return hashlib.md5(value.encode("utf-8")).hexdigest()


class UnparseableExpiry(ValueError):
    """`expirydate` presente ma non interpretabile (né epoch né ISO 8601)."""


def _parse_expiry_epoch(raw: Any) -> Optional[float]:
    """
    Converte `expirydate` in epoch (secondi). None = nessuna scadenza.
    Supporta ISO 8601 (Manual Allow/Deny UI, es. 2026-01-01T10:00:00.000Z) ed epoch numerico
    (es_automatic_detection). Valori vuoti o <= 0 significano "mai".
    """
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        return float(raw) if raw > 0 else None

    text = str(raw).strip()
    if not text:
        return None
    try:
        value = float(text)
        return value if value > 0 else None
    except ValueError:
        pass

    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise UnparseableExpiry(str(raw)) from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def _hash_cidr_set(cidrs: Set[str]) -> str:
    """Impronta SHA-256 indipendente dall'ordine di un set CIDR (confronto Tier-2)."""
    hasher = hashlib.sha256()
    for cidr in sorted(cidrs):
        hasher.update(cidr.encode("utf-8"))
        hasher.update(b"\n")
    return hasher.hexdigest()


# ==============================================================================
# GESTIONE STATO A DOPPIO LIVELLO (METADATA OS + HASH CIDR EFFETTIVI)
# ==============================================================================

def _collect_files_metadata(dirs: LookupDirs, filepaths: List[str]) -> Dict[str, List[int]]:
    """Raccoglie [mtime_ns, size] per ciascun file sorgente senza leggerne il contenuto."""
    metadata: Dict[str, List[int]] = {}
    for path in filepaths:
        try:
            st = os.stat(path)
            rel_path = os.path.relpath(path, dirs.base).replace("\\", "/")
            metadata[rel_path] = [st.st_mtime_ns, st.st_size]
        except OSError:
            continue
    return metadata


# Struttura del file di stato:
#   last_reconcile_ts   epoch dell'ultima riconciliazione forzata (self-healing)
#   files_meta          {path relativo: [mtime_ns, size]} dei CSV sorgente (Tier-1)
#   effective_bl_hash   hash dei CIDR effettivi di blacklist (Tier-2)
#   effective_wl_hash   hash dei CIDR effettivi di whitelist (Tier-2, usato se sync_allowlist)

def _load_state(state_path: str) -> Dict[str, Any]:
    """Stato precedente; file assente o corrotto = stato vuoto (=> riconciliazione completa)."""
    if not os.path.exists(state_path):
        return {}
    try:
        with open(state_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_state(state_path: str, state_data: Dict[str, Any]) -> None:
    serialized = json.dumps(state_data, indent=2, sort_keys=True) + "\n"
    atomic_write_if_changed(state_path, serialized)


# ==============================================================================
# MOTORE DI PARSING, MERGE E SOTTRAZIONE INTERVALLI IP/CIDR
# ==============================================================================

def parse_network_to_range(candidate: NetworkInput) -> Optional[Tuple[int, int, int]]:
    """
    Converte un IP o CIDR nella tupla (ip_version, start_int, end_int).
    Usa socket.inet_pton come fast-path C-level per singoli indirizzi IPv4.
    """
    if isinstance(candidate, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        return (
            candidate.version,
            int(candidate.network_address),
            int(candidate.broadcast_address),
        )

    if "/" not in candidate and ":" not in candidate:
        try:
            ip_int = _UNPACK_IPV4(_INET_PTON(_AF_INET, candidate))[0]
            return 4, ip_int, ip_int
        except OSError:
            pass

    try:
        net = ipaddress.ip_network(candidate, strict=False)
        return net.version, int(net.network_address), int(net.broadcast_address)
    except ValueError:
        return None


def _read_ranges_from_files(
    logger: logging.Logger, filepaths: List[str], list_label: str
) -> Tuple[List[IpRange], List[IpRange]]:
    """
    Legge la prima colonna di ogni CSV e la converte in intervalli interi [start, end] separati
    per famiglia IP. Header (ip/ip_address/cidr), righe vuote e valori non validi vengono ignorati;
    un file illeggibile produce un warning ma non interrompe il ciclo.
    """
    ipv4_ranges: List[IpRange] = []
    ipv6_ranges: List[IpRange] = []
    start_time = time.perf_counter()

    for filepath in filepaths:
        if not os.path.exists(filepath):
            continue
        try:
            # utf-8-sig rimuove l'eventuale BOM dei CSV salvati da Excel
            with open(filepath, mode="r", encoding="utf-8-sig") as f:
                for line in f:
                    candidate = line.split(",", 1)[0].strip()
                    if not candidate or candidate.lower() in CSV_HEADERS:
                        continue

                    parsed = parse_network_to_range(candidate)
                    if parsed is None:
                        continue

                    if parsed[0] == 4:
                        ipv4_ranges.append((parsed[1], parsed[2]))
                    else:
                        ipv6_ranges.append((parsed[1], parsed[2]))
        except Exception as exc:
            logger.warning(
                f"{LOG_WARNING_TAG} [NETWORK] Failed reading CSV file={filepath} error={exc!r}"
            )

    elapsed = time.perf_counter() - start_time
    logger.debug(
        f"{LOG_DEBUG_TAG} [NETWORK] Loaded CSV feeds type={list_label} files={len(filepaths)} "
        f"ipv4_entries={len(ipv4_ranges)} ipv6_entries={len(ipv6_ranges)} elapsed={elapsed:.2f}s"
    )
    return ipv4_ranges, ipv6_ranges


def _merge_ranges(ranges: List[IpRange]) -> List[IpRange]:
    """
    Ordina e fonde intervalli sovrapposti o adiacenti (start <= last_end + 1) in O(n log n).
    Nota: ordina la lista in input sul posto.
    """
    if not ranges:
        return []

    ranges.sort()
    merged: List[IpRange] = [ranges[0]]

    for start, end in ranges[1:]:
        last_start, last_end = merged[-1]
        if start <= last_end + 1:
            if end > last_end:
                merged[-1] = (last_start, end)
        else:
            merged.append((start, end))

    return merged


def _subtract_ranges(bl_ranges: List[IpRange], wl_ranges: List[IpRange]) -> List[IpRange]:
    """
    Sottrae la whitelist dalla blacklist ("whitelist wins") con una scansione lineare a due
    puntatori. Precondizione: entrambe le liste sono già ordinate e fuse (_merge_ranges).

    Per ogni intervallo di blacklist si scorrono le whitelist che lo intersecano: il tratto che
    precede ogni whitelist viene emesso, poi `current_start` salta oltre la whitelist. Il residuo
    finale (se esiste) viene emesso a fine scansione.
    """
    if not bl_ranges:
        return []
    if not wl_ranges:
        return list(bl_ranges)

    result: List[IpRange] = []
    wl_idx = 0
    wl_len = len(wl_ranges)

    for b_start, b_end in bl_ranges:
        current_start = b_start

        # Le whitelist che terminano prima di questo intervallo non servono più (bl è ordinata)
        while wl_idx < wl_len and wl_ranges[wl_idx][1] < current_start:
            wl_idx += 1

        scan_idx = wl_idx
        while scan_idx < wl_len and wl_ranges[scan_idx][0] <= b_end:
            w_start, w_end = wl_ranges[scan_idx]
            if current_start < w_start:
                result.append((current_start, w_start - 1))
            if w_end + 1 > current_start:
                current_start = w_end + 1
            if current_start > b_end:
                break
            scan_idx += 1

        if current_start <= b_end:
            result.append((current_start, b_end))

    return result


def _ranges_to_cidr_set(v4_ranges: List[IpRange], v6_ranges: List[IpRange]) -> Set[str]:
    """Converte ogni intervallo nel minimo insieme di blocchi CIDR che lo copre esattamente."""
    summarize = ipaddress.summarize_address_range
    ipv4 = ipaddress.IPv4Address
    ipv6 = ipaddress.IPv6Address

    return {
        *(str(net) for s, e in v4_ranges for net in summarize(ipv4(s), ipv4(e))),
        *(str(net) for s, e in v6_ranges for net in summarize(ipv6(s), ipv6(e))),
    }


def compute_effective_networks(
    logger: logging.Logger,
    bl_files: List[str],
    wl_files: List[str],
) -> Tuple[Set[str], Set[str]]:
    """Aggrega blacklist e whitelist, sottrae gli intervalli esclusi e ricostruisce i set CIDR."""
    wl_v4_raw, wl_v6_raw = _read_ranges_from_files(logger, wl_files, "whitelist")

    # Le reti private/riservate sono sempre in whitelist: non devono mai finire sui firewall
    for static_net in STATIC_PRIVATE_NETWORKS:
        parsed = parse_network_to_range(static_net)
        if parsed is not None:
            if parsed[0] == 4:
                wl_v4_raw.append((parsed[1], parsed[2]))
            else:
                wl_v6_raw.append((parsed[1], parsed[2]))

    bl_v4_raw, bl_v6_raw = _read_ranges_from_files(logger, bl_files, "blacklist")

    t_start = time.perf_counter()
    wl_v4_merged = _merge_ranges(wl_v4_raw)
    wl_v6_merged = _merge_ranges(wl_v6_raw)
    bl_v4_merged = _merge_ranges(bl_v4_raw)
    bl_v6_merged = _merge_ranges(bl_v6_raw)

    filtered_v4 = _subtract_ranges(bl_v4_merged, wl_v4_merged)
    filtered_v6 = _subtract_ranges(bl_v6_merged, wl_v6_merged)

    final_bl = _ranges_to_cidr_set(filtered_v4, filtered_v6)
    final_wl = _ranges_to_cidr_set(wl_v4_merged, wl_v6_merged)

    logger.info(
        f"{LOG_INFO_TAG} [NETWORK] CIDR optimization completed "
        f"blacklist_subnets={len(final_bl)} whitelist_subnets={len(final_wl)} "
        f"elapsed={time.perf_counter() - t_start:.2f}s"
    )
    return final_bl, final_wl


@dataclass(frozen=True)
class CollectionDiff:
    """Delta tra stato desiderato e stato remoto di una collection KV Store."""
    added_ips: Set[str]
    removed_ips: Set[str]
    removed_keys: List[str]  # _key reali da eliminare (anche record non scritti da questo addon)

    @property
    def is_empty(self) -> bool:
        return not self.added_ips and not self.removed_keys


def diff_ip_lists(
    logger: logging.Logger, collection_name: str, desired_ips: Set[str], remote: RemoteKeyIndex
) -> CollectionDiff:
    """Calcola cosa aggiungere (per IP) e cosa rimuovere (per _key reale) nella collection remota."""
    added_ips = desired_ips.difference(remote)
    removed_ips = {ip for ip in remote if ip not in desired_ips}
    removed_keys = [key for ip in removed_ips for key in remote[ip]]

    logger.info(
        f"{LOG_INFO_TAG} [DIFF] Computed KV Store delta collection={collection_name} "
        f"added={len(added_ips)} removed={len(removed_ips)} unchanged={len(desired_ips) - len(added_ips)}"
    )
    return CollectionDiff(added_ips, removed_ips, removed_keys)


# ==============================================================================
# CLIENT HTTP VERSO SPLUNK KV STORE E SEARCH JOBS
# ==============================================================================

class SplunkKVStoreClient:
    """
    Client REST verso KV Store e Search Jobs della Search Head (servicesNS/nobody/<app>).
    Usa una Session con Basic auth dell'account configurato e un pool di connessioni dimensionato
    sul numero di worker paralleli. Da usare come context manager per chiudere la sessione.
    """

    def __init__(
        self,
        logger: logging.Logger,
        search_head: str,
        search_head_port: int,
        app_name: str,
        username: str,
        password: str,
    ) -> None:
        self.logger = logger
        self.base_ns_url = f"https://{search_head}:{search_head_port}/servicesNS/nobody/{app_name}"
        self.session = self._create_session(username, password)

    @staticmethod
    def _create_session(username: str, password: str) -> requests.Session:
        session = requests.Session()
        session.auth = (username, password)
        session.verify = False
        session.headers["User-Agent"] = USER_AGENT
        pool_size = MAX_KVSTORE_WORKERS * 2
        adapter = HTTPAdapter(pool_connections=pool_size, pool_maxsize=pool_size)
        session.mount("https://", adapter)
        session.mount("http://", adapter)
        return session

    def close(self) -> None:
        self.session.close()

    def __enter__(self) -> SplunkKVStoreClient:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def _collection_url(self, collection_name: str) -> str:
        return f"{self.base_ns_url}/storage/collections/data/{collection_name}"

    def _request(
        self,
        method: str,
        url: str,
        operation: str,
        allow_404: bool = False,
        **kwargs: Any,
    ) -> requests.Response:
        """
        Esegue una richiesta con retry sui soli errori transitori (connessione, timeout,
        408/429/5xx). `allow_404` restituisce la risposta 404 senza errore (es. DELETE su
        collection già vuota). Dopo l'ultimo tentativo l'eccezione viene propagata.
        """
        kwargs.setdefault("timeout", (CONNECT_TIMEOUT_SECONDS, READ_TIMEOUT_SECONDS))
        for attempt in range(1, REQUEST_RETRIES + 1):
            try:
                response = self.session.request(method, url, **kwargs)
                if allow_404 and response.status_code == 404:
                    return response
                response.raise_for_status()
                return response
            except requests.exceptions.RequestException as exc:
                detail = describe_http_error(exc)
                retryable = is_retryable(exc)

                # 4xx (es. 401 credenziali errate) non vengono ritentati: evita login falliti
                # ripetuti che possono attivare il lockout dell'account di servizio.
                if attempt >= REQUEST_RETRIES or not retryable:
                    self.logger.error(
                        f"{LOG_ERROR_TAG} [KVSTORE] Request failed permanently operation={operation} "
                        f"attempts={attempt} retryable={retryable} error={exc!r}{detail}"
                    )
                    raise

                # ReadTimeout = Search Head sotto carico: backoff esponenziale (max 30s),
                # altrimenti lineare. Un Retry-After del server ha sempre la precedenza.
                if isinstance(exc, requests.exceptions.ReadTimeout):
                    default_backoff = min(RETRY_BACKOFF_SECONDS * (2 ** (attempt - 1)), 30)
                else:
                    default_backoff = RETRY_BACKOFF_SECONDS * attempt
                backoff = retry_after_seconds(exc) or default_backoff

                self.logger.warning(
                    f"{LOG_WARNING_TAG} [KVSTORE] Retryable error operation={operation} "
                    f"attempt={attempt}/{REQUEST_RETRIES} backoff={backoff}s error={exc!r}{detail}"
                )
                time.sleep(backoff)
        raise RuntimeError(f"Unexpected retry exit for operation={operation}")

    def _iter_pages(self, collection_name: str, fields: str) -> Generator[List[Dict[str, Any]], None, None]:
        """
        Paginazione con dimensione pagina controllata e proiezione esplicita dei campi.
        L'ordinamento esplicito su _key rende skip/limit deterministico: senza `sort` il KV Store
        non garantisce un ordine stabile tra pagine (record persi o duplicati).
        """
        url = self._collection_url(collection_name)

        def fetch_page(skip_offset: int) -> List[Dict[str, Any]]:
            resp = self._request(
                "GET",
                url,
                operation=f"fetch_page(collection={collection_name}, skip={skip_offset})",
                params={
                    "limit": KVSTORE_READ_PAGE_SIZE,
                    "skip": skip_offset,
                    "fields": fields,
                    "sort": "_key",
                },
            )
            return resp.json() or []

        # La prima pagina è letta da sola: per le collection piccole basta una richiesta
        first_page = fetch_page(0)
        if not first_page:
            return
        yield first_page
        if len(first_page) < KVSTORE_READ_PAGE_SIZE:
            return

        # Poi si leggono MAX_KVSTORE_WORKERS pagine in parallelo per round, restituite in ordine;
        # la prima pagina incompleta segna la fine della collection.
        next_skip = KVSTORE_READ_PAGE_SIZE
        with ThreadPoolExecutor(max_workers=MAX_KVSTORE_WORKERS) as executor:
            while True:
                skips = [next_skip + i * KVSTORE_READ_PAGE_SIZE for i in range(MAX_KVSTORE_WORKERS)]
                futures = [executor.submit(fetch_page, offset) for offset in skips]
                reached_end = False

                for idx, future in enumerate(futures):
                    page = future.result()
                    if page:
                        yield page
                    if len(page) < KVSTORE_READ_PAGE_SIZE:
                        for remaining in futures[idx + 1 :]:
                            remaining.cancel()
                        reached_end = True
                        break

                if reached_end:
                    break
                next_skip += MAX_KVSTORE_WORKERS * KVSTORE_READ_PAGE_SIZE

    def _batch_insert_ips(self, collection_name: str, ips: Set[str]) -> None:
        """Upsert via batch_save in chunk paralleli; _key = md5(ip) rende i retry idempotenti."""
        if not ips:
            return

        batch_url = f"{self._collection_url(collection_name)}/batch_save"
        headers = {"Content-Type": "application/json"}
        records = ({"_key": _md5_key(ip), "ip": ip} for ip in ips)
        chunks = list(_chunked(records, KVSTORE_ADDITION_CHUNK_SIZE))

        def push_chunk(chunk: List[Dict[str, str]]) -> None:
            self._request(
                "POST",
                batch_url,
                operation=f"batch_save(collection={collection_name}, count={len(chunk)})",
                headers=headers,
                json=chunk,
            )

        self._run_chunked(chunks, push_chunk)

    def download_manual_list(self, collection_name: str, dirs: LookupDirs, now_ts: float) -> None:
        """
        Scarica una collection sorgente (manuale/ES) dal KV Store in CSV locali, escludendo le
        voci scadute. I file vengono riscritti solo se il contenuto cambia, preservando l'mtime
        usato dal rilevamento modifiche Tier-1.
        """
        start_time = time.perf_counter()
        is_manual_denylist = collection_name == COLLECTION_MANUAL_DENYLIST
        fields = "ip,target,expirydate" if is_manual_denylist else "ip,expirydate"
        save_dir = dirs.whitelists if collection_name == COLLECTION_MANUAL_ALLOWLIST else dirs.blacklists

        if is_manual_denylist:
            ips_by_file: Dict[str, List[str]] = {name: [] for name in _MANUAL_DENY_TARGET_FILES.values()}
        else:
            ips_by_file = {f"{collection_name}.csv": []}
        default_file = next(iter(ips_by_file))

        total_records = expired = unknown_target = unparseable_expiry = 0

        for page in self._iter_pages(collection_name, fields):
            total_records += len(page)
            for item in page:
                ip = item.get("ip")
                if not ip:
                    continue

                try:
                    expiry_ts = _parse_expiry_epoch(item.get("expirydate"))
                except UnparseableExpiry:
                    expiry_ts = None  # nel dubbio si mantiene la voce (comportamento precedente)
                    unparseable_expiry += 1
                if expiry_ts is not None and expiry_ts <= now_ts:
                    expired += 1
                    continue

                # Manual Denylist: smistamento per target ("Both" -> F5 e PaloAlto, "F5" -> solo F5)
                if is_manual_denylist:
                    target = item.get("target") or MANUAL_TARGET_BOTH
                    filename = _MANUAL_DENY_TARGET_FILES.get(target)
                    if filename is None:
                        unknown_target += 1
                        continue
                    ips_by_file[filename].append(ip)
                else:
                    ips_by_file[default_file].append(ip)

        # Tutti i file del bucket vengono scritti (anche vuoti), così una lista svuotata
        # rimuove davvero le voci dal target al ciclo successivo.
        updated_files = sum(
            atomic_write_if_changed(os.path.join(save_dir, filename), render_ip_csv(ips))
            for filename, ips in ips_by_file.items()
        )

        if unknown_target or unparseable_expiry:
            self.logger.warning(
                f"{LOG_WARNING_TAG} [DOWNLOAD] Skipped or kept questionable records "
                f"collection={collection_name} unknown_target_skipped={unknown_target} "
                f"unparseable_expiry_kept={unparseable_expiry}"
            )

        elapsed = time.perf_counter() - start_time
        self.logger.info(
            f"{LOG_INFO_TAG} [DOWNLOAD] Collection synced collection={collection_name} "
            f"records={total_records} expired_skipped={expired} files_updated={updated_files} "
            f"elapsed={elapsed:.2f}s"
        )

    def fetch_collection_index(self, collection_name: str) -> RemoteKeyIndex:
        """Indice ip -> [_key] dello stato remoto, per eliminare i record tramite la loro _key reale."""
        start_time = time.perf_counter()
        index: RemoteKeyIndex = {}
        records = 0

        for page in self._iter_pages(collection_name, fields="_key,ip"):
            for item in page:
                ip, key = item.get("ip"), item.get("_key")
                if ip and key:
                    index.setdefault(ip, []).append(key)
                    records += 1

        elapsed = time.perf_counter() - start_time
        self.logger.info(
            f"{LOG_INFO_TAG} [KVSTORE] Remote state loaded collection={collection_name} "
            f"records={records} unique_ips={len(index)} elapsed={elapsed:.2f}s"
        )
        return index

    def _run_chunked(self, chunks: List[List[Any]], worker: Any) -> None:
        """Esegue `worker` su ogni chunk (in parallelo se più di uno); propaga il primo errore."""
        if len(chunks) == 1:
            worker(chunks[0])
            return
        with ThreadPoolExecutor(max_workers=MAX_KVSTORE_WORKERS) as executor:
            for future in [executor.submit(worker, c) for c in chunks]:
                future.result()

    def apply_diff(self, collection_name: str, diff: CollectionDiff) -> None:
        """Applica il delta: prima le rimozioni (per _key reale), poi gli inserimenti (upsert idempotente)."""
        start_time = time.perf_counter()
        base_url = self._collection_url(collection_name)

        if diff.removed_keys:
            def delete_chunk(keys: List[str]) -> None:
                encoded_query = urllib.parse.quote(json.dumps({"_key": {"$in": keys}}))
                self._request(
                    "DELETE",
                    f"{base_url}?query={encoded_query}",
                    operation=f"batch_delete(collection={collection_name}, count={len(keys)})",
                    allow_404=True,
                )

            self._run_chunked(list(_chunked(diff.removed_keys, KVSTORE_DELETION_CHUNK_SIZE)), delete_chunk)

        if diff.added_ips:
            self._batch_insert_ips(collection_name, diff.added_ips)

        elapsed = time.perf_counter() - start_time
        self.logger.info(
            f"{LOG_INFO_TAG} [KVSTORE] Diff applied collection={collection_name} "
            f"added={len(diff.added_ips)} removed={len(diff.removed_ips)} "
            f"removed_keys={len(diff.removed_keys)} elapsed={elapsed:.2f}s"
        )

    def export_collection_to_csv(self, collection_name: str) -> None:
        """
        Esporta la collection nel lookup CSV <collection>_managedlookup.csv sulla Search Head
        tramite una ricerca oneshot. Viene eseguita a ogni ciclo per aggiornare il campo time,
        anche quando gli IP non cambiano. Gli errori SPL restituiti nel payload sono fatali.
        """
        start_time = time.perf_counter()
        csv_name = f"{collection_name}_managedlookup.csv"
        spl_query = f"| inputlookup {collection_name} | eval time=now() | table ip time | outputlookup {csv_name}"

        self.logger.debug(
            f"{LOG_DEBUG_TAG} [SPL_EXPORT] Triggering remote CSV lookup export target={csv_name}"
        )
        response = self._request(
            "POST",
            f"{self.base_ns_url}/search/jobs",
            operation=f"spl_csv_export(target={csv_name})",
            data={"search": spl_query, "exec_mode": "oneshot", "output_mode": "json"},
            timeout=(CONNECT_TIMEOUT_SECONDS, SPL_EXPORT_READ_TIMEOUT_SECONDS),
        )

        try:
            payload = response.json()
            for msg in payload.get("messages", []):
                if msg.get("type", "").upper() in ("FATAL", "ERROR"):
                    err_text = msg.get("text", "Unknown SPL execution error")
                    self.logger.error(
                        f"{LOG_ERROR_TAG} [SPL_EXPORT] SPL search error target={csv_name} message={err_text!r}"
                    )
                    raise RuntimeError(f"SPL export failed for {csv_name}: {err_text}")
        except ValueError:
            pass  # corpo non JSON: la richiesta HTTP è comunque andata a buon fine

        elapsed = time.perf_counter() - start_time
        self.logger.info(
            f"{LOG_INFO_TAG} [SPL_EXPORT] Remote CSV lookup updated target={csv_name} elapsed={elapsed:.2f}s"
        )


# ==============================================================================
# EMISSIONE EVENTI DI AUDIT IN SPLUNK
# ==============================================================================

def _generate_audit_events(
    ips: Iterable[str], action: str, list_name: str
) -> Generator[str, None, None]:
    """
    Genera le righe di audit in formato `<ISO timestamp> action="...", ip="...", list_name="..."`.
    Il timestamp avanza di 1s ogni EVENTS_PER_SECOND_BUCKET eventi, così un diff molto grande
    non concentra tutti gli eventi nello stesso secondo (gli ultimi risultano nel futuro di
    len(ips) / EVENTS_PER_SECOND_BUCKET secondi).
    """
    base_time = datetime.now(timezone.utc)
    cached_bucket = -1
    cached_timestamp = ""

    for idx, ip in enumerate(ips):
        bucket = idx // EVENTS_PER_SECOND_BUCKET
        if bucket != cached_bucket:
            cached_bucket = bucket
            cached_timestamp = (base_time + timedelta(seconds=bucket)).isoformat()
        yield f'{cached_timestamp} action="{action}", ip="{ip}", list_name="{list_name}"'


def _write_events(
    index: str,
    sourcetype: str,
    logs: Iterable[str],
    input_name: str,
    event_writer: smi.EventWriter,
    logger: logging.Logger,
) -> int:
    """Scrive gli eventi su stdout via EventWriter; restituisce il numero di eventi scritti."""
    written = 0
    failed = 0
    for event_data in logs:
        try:
            event_writer.write_event(smi.Event(data=event_data, index=index, sourcetype=sourcetype))
            written += 1
        except Exception as exc:
            # Un solo log dettagliato: se stdout è chiuso (es. shutdown) fallirebbero tutti gli eventi
            if failed == 0:
                logger.error(
                    f"{LOG_ERROR_TAG} [AUDIT] Failed writing event input={input_name} error={exc!r}"
                )
            failed += 1
    if failed:
        logger.error(
            f"{LOG_ERROR_TAG} [AUDIT] Audit events not written input={input_name} "
            f"failed={failed} written={written}"
        )
    return written


# ==============================================================================
# ORCHESTRAZIONE PIPELINE DI SINCRONIZZAZIONE E ENTRYPOINT MODULAR INPUT
# ==============================================================================

def _emit_audit_events(
    logger: logging.Logger,
    config: InputConfig,
    profile: TargetProfile,
    event_writer: smi.EventWriter,
    diff: CollectionDiff,
) -> None:
    """Un evento per ogni IP aggiunto/rimosso dalla denylist del target (solo dopo il push riuscito)."""
    written_count = 0
    for action, ips in (("added", diff.added_ips), ("removed", diff.removed_ips)):
        if ips:
            written_count += _write_events(
                config.index,
                config.sourcetype,
                _generate_audit_events(ips, action, profile.denylist_collection),
                config.raw_name,
                event_writer,
                logger,
            )

    log.events_ingested(logger, config.raw_name, config.sourcetype, written_count, config.index)
    logger.info(
        f"{LOG_INFO_TAG} [AUDIT] Ingested audit events target={profile.target_name} "
        f"count={written_count} index={config.index}"
    )


def _sync_kvstore_if_needed(
    logger: logging.Logger,
    config: InputConfig,
    profile: TargetProfile,
    dirs: LookupDirs,
    state_path: str,
    prev_state: Dict[str, Any],
    kv_client: SplunkKVStoreClient,
    event_writer: smi.EventWriter,
    now_ts: float,
    force_reconcile: bool,
) -> None:
    """
    Esegue la sincronizzazione differenziale verso il KV Store solo in presenza di variazioni
    (vedi docstring del modulo). Qualsiasi eccezione lascia invariato lo stato salvato, quindi
    il ciclo successivo ripete il confronto e completa il lavoro rimasto.
    """
    last_reconcile_ts = float(prev_state.get("last_reconcile_ts", 0.0))

    # 1. Scarica autonomamente le collection manuali/ES richieste dal profilo target
    for collection in profile.manual_collections_to_fetch:
        kv_client.download_manual_list(collection, dirs, now_ts)

    # 2. LIVELLO 1: Verifica rapida su metadati OS (mtime_ns + size) senza aprire i CSV
    bl_files = dirs.resolve_files(dirs.blacklists, profile.blacklist_patterns)
    wl_files = dirs.resolve_files(dirs.whitelists, profile.whitelist_patterns)
    current_files_meta = _collect_files_metadata(dirs, bl_files + wl_files)

    if not force_reconcile and current_files_meta == prev_state.get("files_meta"):
        logger.info(
            f"{LOG_INFO_TAG} [SYNC] Tier-1 metadata unchanged; skipping CIDR rebuild "
            f"target={profile.target_name} tracked_files={len(current_files_meta)}"
        )
        return

    # 3. Estrazione, fusione intervalli e sottrazione whitelist
    new_blacklist, new_whitelist = compute_effective_networks(logger, bl_files, wl_files)
    bl_hash = _hash_cidr_set(new_blacklist)
    wl_hash = _hash_cidr_set(new_whitelist)

    bl_changed = force_reconcile or (bl_hash != prev_state.get("effective_bl_hash"))
    wl_changed = profile.sync_allowlist and (
        force_reconcile or (wl_hash != prev_state.get("effective_wl_hash"))
    )

    # 4. LIVELLO 2: Se i file sono cambiati ma i CIDR effettivi sono identici, evita query KV Store
    if not bl_changed and not wl_changed:
        _save_state(
            state_path,
            {
                "last_reconcile_ts": last_reconcile_ts,
                "files_meta": current_files_meta,
                "effective_bl_hash": bl_hash,
                "effective_wl_hash": wl_hash,
            },
        )
        logger.info(
            f"{LOG_INFO_TAG} [SYNC] Tier-2 effective CIDR set unchanged; skipping KV Store push "
            f"target={profile.target_name} bl_hash={bl_hash[:12]}"
        )
        return

    # 5. Sincronizzazione Allowlist (se prevista dal profilo), differenziale: nessuna finestra vuota
    if wl_changed:
        remote_allowlist = kv_client.fetch_collection_index(profile.allowlist_collection)
        wl_diff = diff_ip_lists(logger, profile.allowlist_collection, new_whitelist, remote_allowlist)
        if not wl_diff.is_empty:
            kv_client.apply_diff(profile.allowlist_collection, wl_diff)

    # 6. Calcolo delta contro lo stato reale KV Store e push incrementale
    if bl_changed:
        remote_blacklist = kv_client.fetch_collection_index(profile.denylist_collection)
        bl_diff = diff_ip_lists(logger, profile.denylist_collection, new_blacklist, remote_blacklist)

        if not bl_diff.is_empty:
            kv_client.apply_diff(profile.denylist_collection, bl_diff)
            _emit_audit_events(logger, config, profile, event_writer, bl_diff)

    # 7. Salvataggio atomico del nuovo stato solo a sincronizzazione KV Store completata
    _save_state(
        state_path,
        {
            "last_reconcile_ts": now_ts if force_reconcile else last_reconcile_ts,
            "files_meta": current_files_meta,
            "effective_bl_hash": bl_hash,
            "effective_wl_hash": wl_hash,
        },
    )


def _synchronize_target(
    logger: logging.Logger,
    config: InputConfig,
    profile: TargetProfile,
    username: str,
    password: str,
    event_writer: smi.EventWriter,
) -> None:
    """Un ciclo completo per una stanza: carica lo stato, decide il self-healing, sincronizza."""
    cycle_start = time.perf_counter()
    now_ts = time.time()
    dirs = LookupDirs.initialize()
    state_path = os.path.join(dirs.master, profile.state_filename(config.normalized_name))
    prev_state = _load_state(state_path)

    last_reconcile_ts = float(prev_state.get("last_reconcile_ts", 0.0))
    force_reconcile = (now_ts - last_reconcile_ts) >= SELF_HEALING_INTERVAL_SECONDS

    logger.info(
        f"{LOG_INFO_TAG} [SYNC] Starting cycle target={profile.target_name} "
        f"input={config.normalized_name} self_healing_reconcile={force_reconcile}"
    )

    with SplunkKVStoreClient(
        logger=logger,
        search_head=config.search_head,
        search_head_port=config.search_head_port,
        app_name=config.app_name,
        username=username,
        password=password,
    ) as kv_client:
        _sync_kvstore_if_needed(
            logger=logger,
            config=config,
            profile=profile,
            dirs=dirs,
            state_path=state_path,
            prev_state=prev_state,
            kv_client=kv_client,
            event_writer=event_writer,
            now_ts=now_ts,
            force_reconcile=force_reconcile,
        )

        # Eseguito ad ogni ciclo per i profili che richiedono l'aggiornamento continuo di time=now()
        if profile.export_csv_lookup:
            kv_client.export_collection_to_csv(profile.denylist_collection)

    total_elapsed = time.perf_counter() - cycle_start
    logger.info(
        f"{LOG_INFO_TAG} [SYNC] Cycle completed successfully target={profile.target_name} "
        f"total_elapsed={total_elapsed:.2f}s"
    )


def _run_merge_input(
    logger: logging.Logger,
    config: InputConfig,
    profile: TargetProfile,
    session_key: str,
    event_writer: smi.EventWriter,
) -> None:
    """Valida la configurazione minima e le credenziali della stanza, poi avvia il ciclo."""
    if not config.search_head or not config.account_name:
        logger.error(
            f"{LOG_ERROR_TAG} [CONFIG] Missing required settings input={config.normalized_name} "
            f"search_head={config.search_head!r} account={config.account_name!r}"
        )
        return

    username, password = get_account_settings(session_key, config.account_name, logger)
    if not username or not password:
        logger.error(
            f"{LOG_ERROR_TAG} [AUTH] Missing or invalid credentials input={config.normalized_name} "
            f"account={config.account_name}"
        )
        return

    _synchronize_target(logger, config, profile, username, password, event_writer)


def execute_modular_input(
    inputs: smi.InputDefinition,
    event_writer: smi.EventWriter,
    profile: TargetProfile,
) -> None:
    """Entrypoint comune per l'esecuzione delle stanze di un modular input di merge."""
    run_stanzas(
        inputs,
        f"SYNC target={profile.target_name}",
        InputConfig.from_stanza,
        lambda logger, config, session_key: _run_merge_input(
            logger, config, profile, session_key, event_writer
        ),
    )
