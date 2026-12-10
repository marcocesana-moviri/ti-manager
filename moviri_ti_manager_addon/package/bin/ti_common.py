"""
Building blocks shared by the TI Manager modular inputs (get_ti, merge_ti_f5, merge_ti_paloalto):
per-stanza lifecycle, logging, atomic file I/O, CSV rendering and HTTP retry policy.
"""
from __future__ import annotations

import logging
import os
import tempfile
from typing import Any, Callable, Dict, Iterable, Optional, TypeVar

import requests
from solnlib import conf_manager, log
from splunklib import modularinput as smi

from configs import ADDON_NAME, CONF_FILE_NAME, LOG_ERROR_TAG

ConfigT = TypeVar("ConfigT")

# Solo errori transitori meritano un retry: 4xx (auth, URL errato, query invalida) falliscono subito,
# evitando ad esempio tentativi di login ripetuti che possono attivare il lockout dell'account Splunk.
RETRYABLE_STATUS_CODES = frozenset({408, 429, 500, 502, 503, 504})
_RETRYABLE_EXCEPTIONS = (
    requests.exceptions.ConnectionError,
    requests.exceptions.Timeout,
    requests.exceptions.ChunkedEncodingError,
    requests.exceptions.ContentDecodingError,
)
MAX_RETRY_AFTER_SECONDS = 60
MAX_LOGGED_BODY_CHARS = 500


# ==============================================================================
# LOGGING E CICLO DI VITA DELLE STANZE
# ==============================================================================

def normalize_input_name(raw_name: str) -> str:
    """'merge_ti_f5://my_input' -> 'my_input'."""
    return raw_name.split("/")[-1]


def logger_for_input(input_name: str) -> logging.Logger:
    return log.Logs().get_logger(f"{ADDON_NAME.lower()}_{input_name}")


def run_stanzas(
    inputs: smi.InputDefinition,
    log_category: str,
    parse_config: Callable[[str, Dict[str, Any]], ConfigT],
    process: Callable[[logging.Logger, ConfigT, str], None],
) -> None:
    """
    Esegue ogni stanza con un proprio logger e un confine d'errore dedicato:
    il fallimento (anche di parsing della configurazione) di una stanza non blocca le altre.
    """
    session_key = inputs.metadata["session_key"]

    for raw_name, stanza in inputs.inputs.items():
        input_name = normalize_input_name(raw_name)
        logger = logger_for_input(input_name)
        try:
            logger.setLevel(
                conf_manager.get_log_level(
                    logger=logger,
                    session_key=session_key,
                    app_name=ADDON_NAME,
                    conf_name=CONF_FILE_NAME,
                )
            )
            log.modular_input_start(logger, input_name)
            process(logger, parse_config(raw_name, stanza), session_key)
        except Exception as exc:
            log.log_exception(
                logger,
                exc,
                LOG_ERROR_TAG,
                msg_before=f"[{log_category}] Unhandled exception input={input_name}: {exc}",
            )
        finally:
            log.modular_input_end(logger, input_name)


# ==============================================================================
# I/O ATOMICO SU DISCO E RENDERING CSV
# ==============================================================================

def atomic_write_text(target_path: str, content: str) -> None:
    """Scrive in modo atomico (mkstemp + fsync + os.replace): i lettori non vedono mai file parziali."""
    target_dir = os.path.dirname(target_path)
    prefix = f".{os.path.basename(target_path)}_"
    fd, tmp_path = tempfile.mkstemp(dir=target_dir, prefix=prefix, suffix=".tmp")
    try:
        with os.fdopen(fd, mode="w", newline="", encoding="utf-8") as tmp_file:
            tmp_file.write(content)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, target_path)
    except Exception:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise


def atomic_write_if_changed(target_path: str, content: str) -> bool:
    """
    Scrive `content` solo se differisce da quanto già su disco, preservando l'mtime
    (usato dal rilevamento modifiche Tier-1) quando non ci sono variazioni reali.
    Restituisce True se il file è stato riscritto.
    """
    try:
        with open(target_path, "r", encoding="utf-8") as existing:
            if existing.read() == content:
                return False
    except OSError:
        pass

    atomic_write_text(target_path, content)
    return True


def render_ip_csv(ips: Iterable[str]) -> str:
    """Formato lookup a singola colonna `ip` usato da tutti i CSV gestiti dall'addon."""
    body = "\n".join(ips)
    return "ip\n" + (body + "\n" if body else "")


# ==============================================================================
# POLITICA DI RETRY HTTP
# ==============================================================================

def is_retryable(exc: requests.RequestException) -> bool:
    if isinstance(exc, requests.exceptions.HTTPError):
        response = exc.response
        return response is None or response.status_code in RETRYABLE_STATUS_CODES
    return isinstance(exc, _RETRYABLE_EXCEPTIONS)


def retry_after_seconds(exc: requests.RequestException) -> Optional[float]:
    """Valore numerico dell'header Retry-After (429/503), limitato a MAX_RETRY_AFTER_SECONDS."""
    response = getattr(exc, "response", None)
    if response is None:
        return None
    raw = response.headers.get("Retry-After")
    if not raw:
        return None
    try:
        return max(0.0, min(float(raw), MAX_RETRY_AFTER_SECONDS))
    except ValueError:
        return None


def describe_http_error(exc: requests.RequestException) -> str:
    """Suffisso di log con status e corpo della risposta, troncato per non inondare _internal."""
    response = getattr(exc, "response", None)
    if response is None:
        return ""
    try:
        body = response.text or ""
    except Exception:
        body = ""
    if len(body) > MAX_LOGGED_BODY_CHARS:
        body = body[:MAX_LOGGED_BODY_CHARS] + "...[truncated]"
    return f" status={response.status_code} response_body={body!r}"
