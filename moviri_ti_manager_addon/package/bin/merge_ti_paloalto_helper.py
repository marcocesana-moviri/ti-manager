"""
Modular input `merge_ti_paloalto`: sincronizza la denylist Palo Alto sul KV Store della Search Head.
Tutta la logica è in ti_sync_core; qui si definisce solo il profilo del target.
"""
from __future__ import annotations

from splunklib import modularinput as smi

from configs import (
    COLLECTION_DENYLIST_PALOALTO,
    COLLECTION_ES_AUTOMATIC_DETECTION,
    COLLECTION_MANUAL_ALLOWLIST,
    COLLECTION_MANUAL_DENYLIST,
    MANUAL_DENYLIST_BOTH_CSV,
)
from ti_sync_core import TargetProfile, execute_modular_input

# PaloAlto riceve solo le voci manuali "Both" e le detection ES (non i feed TI né le voci solo-F5)
PALOALTO_TARGET_PROFILE = TargetProfile(
    target_name="paloalto",
    denylist_collection=COLLECTION_DENYLIST_PALOALTO,
    manual_collections_to_fetch=(
        COLLECTION_MANUAL_DENYLIST,
        COLLECTION_MANUAL_ALLOWLIST,
        COLLECTION_ES_AUTOMATIC_DETECTION,
    ),
    blacklist_patterns=(
        MANUAL_DENYLIST_BOTH_CSV,
        f"{COLLECTION_ES_AUTOMATIC_DETECTION}.csv",
    ),
    whitelist_patterns=("*.csv",),
    sync_allowlist=False,
    export_csv_lookup=False,
)


def validate_input(definition: smi.ValidationDefinition) -> None:
    # Campi già validati dal REST handler UCC (globalConfig.json); nessun controllo aggiuntivo
    return


def stream_events(inputs: smi.InputDefinition, event_writer: smi.EventWriter) -> None:
    execute_modular_input(inputs, event_writer, PALOALTO_TARGET_PROFILE)
