"""Stub of solnlib: logger factory, log helpers, conf/credential managers used by the add-on."""
import logging
import types


class _Logs:
    def get_logger(self, name):
        return logging.getLogger(name)


def _log_exception(logger, exc, tag, msg_before=""):
    logger.error("%s %s %r", tag, msg_before, exc)


log = types.SimpleNamespace(
    Logs=_Logs,
    modular_input_start=lambda logger, name: None,
    modular_input_end=lambda logger, name: None,
    events_ingested=lambda *args, **kwargs: None,
    log_exception=_log_exception,
)

# Tests replace ConfManager / CredentialManager when they need them
conf_manager = types.SimpleNamespace(
    get_log_level=lambda **kwargs: logging.DEBUG,
    ConfManager=None,
)
credentials = types.SimpleNamespace(CredentialManager=None)
