"""
Costanti globali del Technical Add-on moviri_ti_manager_addon.
ADDON_VERSION viene riscritto da project_manager.sh in fase di build.
"""
import ipaddress

### GLOBAL ADDON CONFIGS ###
ADDON_NAME = "moviri_ti_manager_addon"
ADDON_VERSION = "2.0.0"
CONF_FILE_NAME = "moviri_ti_manager_addon_settings"
CONF_FILE_BASE_NAME = ADDON_NAME.lower()
ACCOUNT_CONF_FILE_NAME = f"{CONF_FILE_BASE_NAME}_account"
USER_AGENT = f"{ADDON_NAME}/{ADDON_VERSION} (Splunk Modular Input)"

### GLOBAL APP & KV STORE COLLECTIONS ###
# Collection definite nella Data App (collections.conf di moviri_ti_manager_app)
DEFAULT_APP_NAME = "moviri_ti_manager_app"
COLLECTION_DENYLIST_F5 = "denylist_f5"
COLLECTION_DENYLIST_PALOALTO = "denylist_paloalto"
COLLECTION_ALLOWLIST = "allowlist"
COLLECTION_MANUAL_DENYLIST = "manual_denylist"
COLLECTION_MANUAL_ALLOWLIST = "manual_allowlist"
COLLECTION_ES_AUTOMATIC_DETECTION = "es_automatic_detection"

### MANUAL DENYLIST TARGETS (valori del campo `target` scritti dalla UI Manual Denylist) ###
MANUAL_TARGET_BOTH = "Both (F5+PaloAlto)"
MANUAL_TARGET_F5 = "F5"
MANUAL_DENYLIST_BOTH_CSV = f"{COLLECTION_MANUAL_DENYLIST}_f5_paloalto.csv"
MANUAL_DENYLIST_F5_CSV = f"{COLLECTION_MANUAL_DENYLIST}_f5.csv"

# Nomi di input get_ti vietati: collidono con i CSV generati dalle collection manuali/ES
RESERVED_FEED_NAMES = frozenset({
    COLLECTION_MANUAL_DENYLIST,
    COLLECTION_MANUAL_ALLOWLIST,
    COLLECTION_ES_AUTOMATIC_DETECTION,
    MANUAL_DENYLIST_BOTH_CSV[:-4],
    MANUAL_DENYLIST_F5_CSV[:-4],
})

### PARSING & AUDIT SETTINGS ###
# Valori di prima colonna trattati come header nei CSV locali (non come IP)
CSV_HEADERS = frozenset({"ip", "ip_address", "cidr"})
# Eventi di audit con lo stesso timestamp prima di avanzare di un secondo
EVENTS_PER_SECOND_BUCKET = 50000

### LOGGER CONFIGS ###
# Prefissi dei messaggi di log: usati da dashboard e ricerche su _internal, non modificarli
LOG_DEBUG_TAG = "[TI MANAGER DEBUG]"
LOG_INFO_TAG = "[TI MANAGER INFO]"
LOG_ERROR_TAG = "[TI MANAGER ERROR]"
LOG_WARNING_TAG = "[TI MANAGER WARNING]"

### REQUEST CONFIGS ###
# REQUEST_TIMEOUT: download feed get_ti; CONNECT/READ_TIMEOUT: chiamate REST alla Search Head.
# I retry si applicano solo a errori transitori (vedi ti_common.is_retryable).
REQUEST_TIMEOUT = 30
REQUEST_RETRIES = 5
RETRY_BACKOFF_SECONDS = 2
CONNECT_TIMEOUT_SECONDS = 10
READ_TIMEOUT_SECONDS = max(REQUEST_TIMEOUT * 3, 90)
SPL_EXPORT_READ_TIMEOUT_SECONDS = max(REQUEST_TIMEOUT * 4, 120)

### KV STORE & SYNC SETTINGS ###
# KVSTORE_LIMIT rispecchia max_rows_per_query di default di limits.conf [kvstore]
KVSTORE_LIMIT = 50000
KVSTORE_READ_PAGE_SIZE = min(KVSTORE_LIMIT, 10000)
KVSTORE_ADDITION_CHUNK_SIZE = 1000
KVSTORE_DELETION_CHUNK_SIZE = 100
MAX_KVSTORE_WORKERS = 4
SELF_HEALING_INTERVAL_SECONDS = 21600  # 6 ore: riconciliazione forzata contro il KV Store

### WHITELIST PRIVATE IPs ###
# Reti sempre aggiunte alla whitelist effettiva: non possono mai essere bloccate sui firewall
STATIC_PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
]
