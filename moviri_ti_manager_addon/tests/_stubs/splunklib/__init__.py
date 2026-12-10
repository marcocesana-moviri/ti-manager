"""Stub of splunklib.modularinput: only Event is instantiated by the add-on."""
import types


class Event:
    def __init__(self, data=None, index=None, sourcetype=None, **kwargs):
        self.data = data
        self.index = index
        self.sourcetype = sourcetype


modularinput = types.SimpleNamespace(
    Event=Event,
    EventWriter=object,
    InputDefinition=object,
    ValidationDefinition=object,
)
