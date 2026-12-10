"""
Modular input `get_ti`: scarica un feed di Threat Intelligence via HTTP(S) e lo salva come
lookup CSV locale (lookups/blacklists/<input>.csv o lookups/whitelists/<input>.csv), che i merge
input consumeranno al ciclo successivo.

- Download in streaming con richieste condizionali (ETag / Last-Modified -> HTTP 304)
- Estrazione IP tramite la regex configurata sull'input, normalizzazione in CIDR canonico
- Scrittura atomica e solo se il contenuto è cambiato (mtime preservato per il Tier-1)
- Se un feed non vuoto non produce IP validi, il CSV precedente viene mantenuto
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import socket
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set, Tuple

import requests
from splunklib import modularinput as smi

from configs import (
    LOG_ERROR_TAG,
    LOG_INFO_TAG,
    LOG_WARNING_TAG,
    REQUEST_RETRIES,
    REQUEST_TIMEOUT,
    RESERVED_FEED_NAMES,
    RETRY_BACKOFF_SECONDS,
    USER_AGENT,
)
from ti_common import (
    atomic_write_if_changed,
    atomic_write_text,
    describe_http_error,
    is_retryable,
    normalize_input_name,
    render_ip_csv,
    retry_after_seconds,
    run_stanzas,
)

_INET_PTON = socket.inet_pton
_AF_INET = socket.AF_INET

# Esiti di _download_and_parse_feed
STATUS_UPDATED = "updated"
STATUS_NOT_MODIFIED = "not_modified"
STATUS_FAILED = "failed"


@dataclass(frozen=True)
class FeedInputConfig:
    """Parametri risolti per una singola stanza di acquisizione feed TI."""
    raw_name: str
    normalized_name: str
    list_type: str
    ti_url: str
    ti_matching_regex: str

    @classmethod
    def from_stanza(cls, raw_name: str, stanza: Dict[str, Any]) -> FeedInputConfig:
        raw_type = str(stanza.get("list_type") or "blacklist").strip().lower()
        safe_type = "whitelists" if raw_type == "whitelist" else "blacklists"
        return cls(
            raw_name=raw_name,
            normalized_name=normalize_input_name(raw_name),
            list_type=safe_type,
            ti_url=(stanza.get("ti_url") or "").strip(),
            ti_matching_regex=(stanza.get("ti_matching_regex") or "").strip(),
        )


@dataclass(frozen=True)
class FeedResult:
    """Esito del download; `response` serve solo a salvare ETag/Last-Modified."""
    status: str
    ips: Optional[List[str]] = None
    response: Optional[requests.Response] = None


def _get_target_paths(list_folder: str, input_name: str) -> Tuple[str, str]:
    """(CSV del feed, sidecar con i metadati cache HTTP) nella cartella blacklists/whitelists."""
    script_dir = os.path.dirname(os.path.abspath(__file__))
    target_dir = os.path.abspath(os.path.join(script_dir, "..", "lookups", list_folder))
    os.makedirs(target_dir, exist_ok=True)
    csv_path = os.path.join(target_dir, f"{input_name}.csv")
    meta_path = os.path.join(target_dir, f".{input_name}.meta.json")
    return csv_path, meta_path


def _load_http_cache_meta(meta_path: str, csv_path: str) -> Dict[str, str]:
    """Carica ETag e Last-Modified solo se il CSV locale esiste ancora su disco."""
    if not os.path.exists(csv_path) or not os.path.exists(meta_path):
        return {}
    try:
        with open(meta_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_http_cache_meta(meta_path: str, response: requests.Response) -> None:
    """Salva ETag/Last-Modified; se il server non li fornisce rimuove il sidecar obsoleto."""
    etag = response.headers.get("ETag")
    last_modified = response.headers.get("Last-Modified")
    if not etag and not last_modified:
        try:
            os.remove(meta_path)
        except OSError:
            pass
        return

    meta_payload = json.dumps(
        {"etag": etag or "", "last_modified": last_modified or ""},
        indent=2,
        sort_keys=True,
    ) + "\n"
    atomic_write_text(meta_path, meta_payload)


def _normalize_ip_or_cidr(raw_value: str) -> Optional[str]:
    """
    Normalizza un IP o CIDR in formato canonico (/32 per IPv4 singoli, /128 per IPv6 singoli).
    Usa socket.inet_pton come fast-path per singoli IPv4.
    """
    if "/" not in raw_value and ":" not in raw_value:
        try:
            _INET_PTON(_AF_INET, raw_value)
            return f"{raw_value}/32"
        except OSError:
            pass

    try:
        return str(ipaddress.ip_network(raw_value, strict=False))
    except ValueError:
        return None


def _extract_candidate_from_match(match: re.Match) -> str:
    """Gruppo 1 = IP, gruppo 2 opzionale = prefisso CIDR; senza gruppi si usa l'intero match."""
    groups = match.groups()
    if groups:
        ip = groups[0] or ""
        cidr = groups[1] if len(groups) >= 2 else None
        return f"{ip}/{cidr}" if cidr else ip
    return match.group(0)


def _parse_feed_lines(
    logger: logging.Logger,
    response: requests.Response,
    compiled_regex: re.Pattern,
    ti_url: str,
    attempt: int,
    start_time: float,
) -> FeedResult:
    """Applica la regex a ogni riga non vuota e non commentata; restituisce gli IP ordinati e unici."""
    valid_ips: Set[str] = set()
    total_lines = 0
    regex_fails = 0
    invalid_ips = 0

    for raw_line in response.iter_lines():
        if not raw_line:
            continue

        line = raw_line.decode("utf-8", errors="ignore") if isinstance(raw_line, bytes) else raw_line
        candidate = line.strip()
        if not candidate or candidate.startswith("#"):
            continue

        total_lines += 1
        match = compiled_regex.search(candidate)
        if not match:
            regex_fails += 1
            continue

        normalized = _normalize_ip_or_cidr(_extract_candidate_from_match(match).strip())
        if normalized is not None:
            valid_ips.add(normalized)
        else:
            invalid_ips += 1

    elapsed = time.perf_counter() - start_time
    logger.info(
        f"{LOG_INFO_TAG} [FEED] Parsed feed url={ti_url} attempt={attempt} "
        f"unique_ips={len(valid_ips)} total_lines={total_lines} "
        f"regex_fails={regex_fails} invalid_ips={invalid_ips} elapsed={elapsed:.2f}s"
    )

    # Righe dati presenti ma nessun IP valido: quasi certamente una pagina d'errore servita con
    # HTTP 200 o un cambio di formato del feed. Sovrascrivere il CSV con una lista vuota farebbe
    # rimuovere l'intero feed dalla denylist, quindi si mantiene il CSV precedente.
    if total_lines > 0 and not valid_ips:
        logger.warning(
            f"{LOG_WARNING_TAG} [FEED] No valid IPs extracted from non-empty feed; keeping previous "
            f"local lookup url={ti_url} total_lines={total_lines} regex_fails={regex_fails} "
            f"invalid_ips={invalid_ips}"
        )
        return FeedResult(STATUS_FAILED)

    return FeedResult(STATUS_UPDATED, sorted(valid_ips), response)


def _download_and_parse_feed(
    logger: logging.Logger,
    ti_url: str,
    compiled_regex: re.Pattern,
    cache_meta: Dict[str, str],
) -> FeedResult:
    """
    Scarica e analizza il feed TI in streaming con supporto a HTTP 304 Not Modified.
    - STATUS_NOT_MODIFIED: il feed remoto non è cambiato (HTTP 304)
    - STATUS_UPDATED: download completato (ips può essere vuoto se il feed non ha righe dati)
    - STATUS_FAILED: errore non recuperabile, tentativi esauriti o feed non interpretabile
    """
    headers: Dict[str, str] = {"User-Agent": USER_AGENT}
    if cache_meta.get("etag"):
        headers["If-None-Match"] = cache_meta["etag"]
    if cache_meta.get("last_modified"):
        headers["If-Modified-Since"] = cache_meta["last_modified"]

    logger.info(f"{LOG_INFO_TAG} [FEED] Starting fetch url={ti_url}")
    start_time = time.perf_counter()

    for attempt in range(1, REQUEST_RETRIES + 1):
        try:
            with requests.get(ti_url, headers=headers, timeout=REQUEST_TIMEOUT, stream=True) as response:
                if response.status_code == 304:
                    elapsed = time.perf_counter() - start_time
                    logger.info(
                        f"{LOG_INFO_TAG} [FEED] Remote feed unchanged (HTTP 304) "
                        f"url={ti_url} elapsed={elapsed:.2f}s"
                    )
                    return FeedResult(STATUS_NOT_MODIFIED)

                response.raise_for_status()
                return _parse_feed_lines(logger, response, compiled_regex, ti_url, attempt, start_time)

        except requests.RequestException as exc:
            detail = describe_http_error(exc)
            if attempt >= REQUEST_RETRIES or not is_retryable(exc):
                logger.error(
                    f"{LOG_ERROR_TAG} [FEED] Download failed permanently url={ti_url} "
                    f"attempts={attempt} retryable={is_retryable(exc)} error={exc!r}{detail}"
                )
                break

            delay = retry_after_seconds(exc) or RETRY_BACKOFF_SECONDS * attempt
            logger.warning(
                f"{LOG_WARNING_TAG} [FEED] Retryable download error url={ti_url} "
                f"attempt={attempt}/{REQUEST_RETRIES} backoff={delay}s error={exc!r}{detail}"
            )
            time.sleep(delay)

    return FeedResult(STATUS_FAILED)


def _process_ti_feed(logger: logging.Logger, config: FeedInputConfig) -> None:
    """Scarica il feed e aggiorna CSV e metadati cache; la regex viene compilata qui (re.error)."""
    csv_path, meta_path = _get_target_paths(config.list_type, config.normalized_name)
    result = _download_and_parse_feed(
        logger=logger,
        ti_url=config.ti_url,
        compiled_regex=re.compile(config.ti_matching_regex),
        cache_meta=_load_http_cache_meta(meta_path, csv_path),
    )
    if result.status != STATUS_UPDATED or result.ips is None:
        return

    # atomic_write_if_changed preserva l'mtime del CSV se i record estratti sono identici
    if atomic_write_if_changed(csv_path, render_ip_csv(result.ips)):
        logger.info(
            f"{LOG_INFO_TAG} [FILE] Updated local lookup file={csv_path} records={len(result.ips)}"
        )
    else:
        logger.info(
            f"{LOG_INFO_TAG} [FILE] Extracted records identical to local CSV; preserving mtime "
            f"file={csv_path} records={len(result.ips)}"
        )

    # I metadati cache si salvano solo dopo il CSV: se la scrittura fallisce si riscarica tutto
    if result.response is not None:
        _save_http_cache_meta(meta_path, result.response)


def _run_feed_input(logger: logging.Logger, config: FeedInputConfig, session_key: str) -> None:
    if not config.ti_url or not config.ti_matching_regex:
        logger.error(
            f"{LOG_ERROR_TAG} [CONFIG] Missing required parameters input={config.normalized_name} "
            f"ti_url={config.ti_url!r} has_regex={bool(config.ti_matching_regex)}"
        )
        return

    try:
        _process_ti_feed(logger, config)
    except re.error as regex_err:
        logger.error(
            f"{LOG_ERROR_TAG} [CONFIG] Invalid regex pattern input={config.normalized_name} "
            f"regex={config.ti_matching_regex!r} error={regex_err!r}"
        )


def validate_input(definition: smi.ValidationDefinition) -> None:
    """
    Validazione esterna (scheme.use_external_validation): un ValueError rifiuta la configurazione.
    Blocca regex non compilabili e nomi che sovrascriverebbero i CSV delle collection manuali/ES.
    """
    input_name = normalize_input_name(str(definition.metadata.get("name") or ""))
    if input_name.lower() in RESERVED_FEED_NAMES:
        raise ValueError(
            f"Input name '{input_name}' is reserved: it would overwrite a manual/ES lookup file."
        )

    regex = (definition.parameters.get("ti_matching_regex") or "").strip()
    if regex:
        try:
            re.compile(regex)
        except re.error as exc:
            raise ValueError(f"Invalid IP matching regex: {exc}")


def stream_events(inputs: smi.InputDefinition, event_writer: smi.EventWriter) -> None:
    run_stanzas(inputs, "FEED", FeedInputConfig.from_stanza, _run_feed_input)
