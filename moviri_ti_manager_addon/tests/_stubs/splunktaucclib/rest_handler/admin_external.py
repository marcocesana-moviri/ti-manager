"""Stub of the UCC admin handler: records removals and can simulate a failing removal."""


class AdminExternalHandler:
    removed = []
    fail_remove = False

    def __init__(self, *args, **kwargs):
        pass

    def handleRemove(self, confInfo):
        if AdminExternalHandler.fail_remove:
            raise RuntimeError("stanza removal failed")
        AdminExternalHandler.removed.append(self.callerArgs.id)
