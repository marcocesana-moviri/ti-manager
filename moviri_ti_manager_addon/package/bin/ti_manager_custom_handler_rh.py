import os

from splunktaucclib.rest_handler.admin_external import AdminExternalHandler

_LOOKUPS_DIR = os.path.abspath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lookups")
)
# get_ti scrive in lookups/{blacklists,whitelists}; la root è mantenuta per installazioni legacy
_FEED_DIRS = ("", "blacklists", "whitelists")


class TiManagerCustomHandler(AdminExternalHandler):
    """REST handler degli input get_ti: alla rimozione elimina anche i file locali del feed."""

    def handleRemove(self, confInfo):
        # Prima si rimuove la stanza: se fallisce, il CSV del feed resta intatto
        AdminExternalHandler.handleRemove(self, confInfo)
        _remove_feed_files(self.callerArgs.id)


def _remove_feed_files(raw_input_name):
    # basename impedisce path traversal tramite un id manipolato
    input_name = os.path.basename(str(raw_input_name or ""))
    if not input_name:
        return

    for sub_dir in _FEED_DIRS:
        for filename in (f"{input_name}.csv", f".{input_name}.meta.json"):
            try:
                os.remove(os.path.join(_LOOKUPS_DIR, sub_dir, filename))
            except FileNotFoundError:
                pass
