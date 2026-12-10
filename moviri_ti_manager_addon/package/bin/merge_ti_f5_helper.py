"""
Modular input `merge_ti_f5`: sincronizza la denylist F5 sul KV Store della Search Head.
Tutta la logica è in ti_sync_core; qui si definisce solo il profilo del target.
"""
from __future__ import annotations

from splunklib import modularinput as smi

from configs import (
    COLLECTION_ALLOWLIST,
    COLLECTION_DENYLIST_F5,
    COLLECTION_MANUAL_ALLOWLIST,
    COLLECTION_MANUAL_DENYLIST,
)
from ti_sync_core import TargetProfile, execute_modular_input

# F5 riceve tutti i CSV di blacklists/ (feed get_ti + manual_denylist_f5* + qualsiasi altro CSV
# presente, incluso es_automatic_detection.csv se un input PaloAlto gira sullo stesso host),
# e pubblica anche la whitelist effettiva in `allowlist` e il lookup denylist_f5_managedlookup.csv.
F5_TARGET_PROFILE = TargetProfile(
    target_name="f5",
    denylist_collection=COLLECTION_DENYLIST_F5,
    allowlist_collection=COLLECTION_ALLOWLIST,
    manual_collections_to_fetch=(
        COLLECTION_MANUAL_DENYLIST,
        COLLECTION_MANUAL_ALLOWLIST,
    ),
    blacklist_patterns=("*.csv",),
    whitelist_patterns=("*.csv",),
    sync_allowlist=True,
    export_csv_lookup=True,
)


def validate_input(definition: smi.ValidationDefinition) -> None:
    # Campi già validati dal REST handler UCC (globalConfig.json); nessun controllo aggiuntivo
    return


def stream_events(inputs: smi.InputDefinition, event_writer: smi.EventWriter) -> None:
    execute_modular_input(inputs, event_writer, F5_TARGET_PROFILE)
