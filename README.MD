# Moviri Threat Intelligence (TI) Manager

Soluzione Splunk per la gestione centralizzata delle liste di blocco/sblocco IP verso firewall **F5** e **Palo Alto Networks**. È composta da due pacchetti Splunk distinti che comunicano tramite il **KV Store** della Search Head:

| Pacchetto                     | Tipo                                  | Versione | Ruolo                                                                                                                                                 |
| :---------------------------- | :------------------------------------ | :------- | :---------------------------------------------------------------------------------------------------------------------------------------------------- |
| **`moviri_ti_manager_app`**   | Data App (React / Splunk UI)          | 2.0.0    | Collection KV Store, interfacce di blocco/sblocco manuale, dashboard di monitoraggio, saved search (pulizia scadenze, blocco automatico da Splunk ES). |
| **`moviri_ti_manager_addon`** | Technical Add-on (UCC, modular input) | 2.0.0    | Acquisizione dei feed TI esterni, calcolo delle liste effettive (merge CIDR + sottrazione whitelist) e sincronizzazione differenziale verso il KV Store. |

---

## Indice

1. [Architettura](#1-architettura)
2. [Struttura del repository](#2-struttura-del-repository)
3. [Requisiti e topologia di deploy](#3-requisiti-e-topologia-di-deploy)
4. [Installazione e configurazione](#4-installazione-e-configurazione)
5. [Modello dati](#5-modello-dati)
6. [Manuale operativo: blocco e sblocco manuale](#6-manuale-operativo-blocco-e-sblocco-manuale)
7. [Ciclo di vita end-to-end di un IP](#7-ciclo-di-vita-end-to-end-di-un-ip)
8. [Precedenze, matematica CIDR e profili target](#8-precedenze-matematica-cidr-e-profili-target)
9. [Motore di sincronizzazione e resilienza](#9-motore-di-sincronizzazione-e-resilienza)
10. [Audit, monitoraggio e troubleshooting](#10-audit-monitoraggio-e-troubleshooting)
11. [Sviluppo, build e packaging](#11-sviluppo-build-e-packaging)
12. [Limitazioni note](#12-limitazioni-note)

---

## 1. Architettura

```mermaid
flowchart TD
    subgraph UI["Data App: moviri_ti_manager_app"]
        MD["Manual Denylist<br/>(ManualDeny.tsx)"]
        MA["Manual Allowlist<br/>(ManualAllow.tsx)"]
        MON["Dashboard<br/>TI Manager - Monitor"]
        SS_ES["Saved search<br/>Block IPs from ES detections"]
        SS_PURGE["Saved search<br/>Purge expired manual entries"]
    end

    subgraph EXT["Sorgenti esterne"]
        FEEDS["Feed TI<br/>(HTTP / HTTPS)"]
        RISK["Splunk ES<br/>(index=risk)"]
    end

    subgraph KVS_IN["KV Store — collection sorgente"]
        K_MD[("manual_denylist")]
        K_MA[("manual_allowlist")]
        K_ES[("es_automatic_detection")]
    end

    subgraph TA["Technical Add-on: moviri_ti_manager_addon"]
        GET_TI["get_ti<br/>(download feed)"]
        CSV_BL["lookups/blacklists/*.csv"]
        CSV_WL["lookups/whitelists/*.csv"]
        CORE["ti_sync_core<br/>(merge CIDR, diff, audit)"]
        F5_IN["merge_ti_f5"]
        PA_IN["merge_ti_paloalto"]
    end

    subgraph KVS_OUT["KV Store / lookup — output verso i firewall"]
        K_F5[("denylist_f5")]
        L_F5["denylist_f5_managedlookup.csv"]
        K_PA[("denylist_paloalto")]
        K_AL[("allowlist")]
        IDX[("Indice di audit<br/>ti_manager:diff:*")]
    end

    MD -->|"POST / batch_save / DELETE"| K_MD
    MA -->|"POST / batch_save / DELETE"| K_MA
    RISK --> SS_ES --> K_ES
    SS_PURGE -.->|"rimuove voci scadute"| K_MD & K_MA

    FEEDS --> GET_TI
    GET_TI -->|"list_type = blacklist"| CSV_BL
    GET_TI -->|"list_type = whitelist"| CSV_WL

    K_MD & K_MA & K_ES -->|"download (voci non scadute)"| CORE
    CSV_BL --> CORE
    CSV_WL --> CORE
    F5_IN --> CORE
    PA_IN --> CORE

    CORE -->|"diff incrementale"| K_F5
    CORE -->|"SPL outputlookup (time=now)"| L_F5
    CORE -->|"diff incrementale"| K_PA
    CORE -->|"diff incrementale"| K_AL
    CORE -->|"eventi added / removed"| IDX
```

**Flusso in sintesi:** gli analisti (o Splunk ES) scrivono nelle collection sorgente; l'add-on scarica a intervalli regolari collection e feed esterni in CSV locali, calcola le reti effettivamente da bloccare per ciascun firewall (la whitelist vince sempre) e applica al KV Store **solo le differenze**, registrando un evento di audit per ogni IP aggiunto o rimosso. I firewall leggono le collection/lookup di output.

---

## 2. Struttura del repository

```text
ti-manager/
├── README.MD                         # Questa documentazione
├── project_manager.sh                # Build/packaging di entrambi i pacchetti (vedi §11)
├── requirements-dev.txt              # Dipendenze Python di sviluppo (UCC + librerie dell'add-on)
├── moviri_ti_manager_addon/          # Technical Add-on (sorgente UCC)
│   ├── globalConfig.json             # Definizione UCC: account, logging, modular input, REST handler
│   ├── tests/                        # Unit test pytest dell'add-on (non inclusi nel pacchetto)
│   └── package/
│       ├── bin/
│       │   ├── configs.py                       # Costanti globali (collection, timeout, chunk, reti private)
│       │   ├── ti_common.py                     # Ciclo di vita stanze, logging, I/O atomico, politica di retry
│       │   ├── get_ti_helper.py                 # Modular input get_ti (download feed)
│       │   ├── ti_sync_core.py                  # Motore di merge/diff condiviso dai merge input
│       │   ├── merge_ti_f5_helper.py            # Profilo target F5
│       │   ├── merge_ti_paloalto_helper.py      # Profilo target Palo Alto
│       │   └── ti_manager_custom_handler_rh.py  # REST handler: pulizia file alla rimozione di un get_ti
│       ├── lib/requirements.txt      # Librerie impacchettate (splunktaucclib, splunk-sdk, solnlib)
│       └── lookups/                  # Directory di lavoro a runtime (blacklists/, whitelists/, master/)
├── moviri_ti_manager_app/            # Data App (monorepo Yarn workspaces)
│   └── packages/
│       ├── manual-deny/              # Componente React "Manual Denylist" (@splunk/manual-deny)
│       ├── manual-allow/             # Componente React "Manual Allowlist" (@splunk/manual-allow)
│       └── moviri-ti-manager-app/    # App Splunk: pagine, collections.conf, transforms.conf,
│                                     # savedsearches.conf, dashboard, nav
├── output/                           # (generato) build UCC dell'add-on
└── deliverables/                     # (generato) pacchetti .tar.gz pronti per il deploy
```

> I file `<input>.py` dei modular input (`get_ti.py`, `merge_ti_f5.py`, …) e i REST handler `*_rh_*.py` vengono **generati da UCC** in `output/` a partire da `globalConfig.json`: la logica va modificata solo nei file `*_helper.py`, `ti_sync_core.py` e `ti_common.py`.

---

## 3. Requisiti e topologia di deploy

### Requisiti

- Splunk Enterprise con **KV Store** attivo sulla Search Head che ospita la Data App.
- Runtime Python 3 per i modular input (`python.version = python3`); l'ambiente di sviluppo usa Python **3.9.20**.
- Raggiungibilità di rete:
  - dal nodo che esegue l'add-on verso gli URL dei feed TI (HTTP/HTTPS, eventuale proxy tramite le variabili d'ambiente standard `HTTPS_PROXY`/`HTTP_PROXY` di `requests`);
  - dal nodo che esegue l'add-on verso la **porta di management** (default `8089`) della Search Head.
- Un **utente Splunk di servizio** con permessi di lettura/scrittura sulle collection dell'app `moviri_ti_manager_app` e di esecuzione di ricerche (per l'export `outputlookup` del profilo F5).

### Dove installare

| Pacchetto                 | Dove                                                                    | Note                                                                                                                                                                       |
| :------------------------ | :---------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `moviri_ti_manager_app`   | Search Head (o cluster di Search Head)                                  | Contiene le collection KV Store e le interfacce per gli analisti.                                                                                                           |
| `moviri_ti_manager_addon` | **Un solo nodo** che esegue i modular input (Search Head o Heavy Forwarder) | Gli input parlano con la Search Head via REST (`search_head`/`search_head_port`), quindi l'add-on non deve necessariamente risiedere sulla Search Head. Evitare di abilitare gli stessi input su più nodi (es. su tutti i membri di un cluster): ogni nodo calcolerebbe e applicherebbe gli stessi diff. |

Gli eventi di audit vengono scritti dal nodo che esegue l'add-on nell'indice configurato sull'input: l'indice deve esistere su indexer/nodo di destinazione.

---

## 4. Installazione e configurazione

### 4.1 Data App `moviri_ti_manager_app`

1. Installare il pacchetto `moviri_ti_manager_app-<versione>.tar.gz` (da `deliverables/`) sulla Search Head.
2. Verificare che le collection elencate in §5 siano presenti (*Settings → Lookups* / `| inputlookup <collection>`).
3. Valutare l'abilitazione delle saved search, **disabilitate per default** (vedi §4.3).
4. Navigazione dell'app: **Manual Denylist** (vista di default), **Manual Allowlist**, **TI Manager - Monitor**.

### 4.2 Technical Add-on `moviri_ti_manager_addon`

Dopo l'installazione, aprire l'add-on in Splunk Web.

#### Configuration → Account

Credenziali usate dai merge input per autenticarsi alla Search Head (Basic auth sulla porta di management).

| Campo             | Descrizione                                                                     |
| :---------------- | :------------------------------------------------------------------------------ |
| `Account name`    | Nome univoco dell'account (referenziato dai merge input).                       |
| `Splunk Username` | Utente di servizio (vedi requisiti).                                            |
| `Splunk Password` | Password; salvata cifrata in `storage/passwords` da UCC e mai scritta nei log. |

> Una password errata produce un errore `401` che **non viene ritentato**, per evitare tentativi di login ripetuti che potrebbero bloccare l'account (lockout).

#### Configuration → Logging

Livello di log dei modular input (`DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`). I log sono scritti in `$SPLUNK_HOME/var/log/splunk/moviri_ti_manager_addon_<nome_input>.log` e indicizzati in `_internal`.

#### Input `get_ti` — Get Threat Intelligence

Scarica un feed esterno e lo salva in `lookups/blacklists/<nome>.csv` o `lookups/whitelists/<nome>.csv`.

| Campo                         | Obbligatorio | Descrizione                                                                                                       |
| :---------------------------- | :----------- | :---------------------------------------------------------------------------------------------------------------- |
| `Threat Intelligence Name`    | Sì           | Inizia con una lettera, solo caratteri alfanumerici e `_` (max 100). È anche il nome del CSV locale.             |
| `Description`                 | Sì           | Descrizione libera.                                                                                               |
| `Interval`                    | Sì           | Intervallo di polling in secondi (default `300`).                                                                 |
| `Threat Intelligence URL`     | Sì           | URL `http://` o `https://` del feed.                                                                              |
| `List Type`                   | Sì           | `Blacklist` (IP da bloccare) o `Whitelist` (IP da non bloccare mai). Default `Blacklist`.                         |
| `IP matching regex`           | Sì           | Regex applicata a ogni riga del feed per estrarre l'IP (vedi sotto).                                              |

**Regole della regex** (`re.search` su ogni riga non vuota e non commentata con `#`):

- **nessun gruppo** → viene usato l'intero match come IP/CIDR;
- **gruppo 1** → indirizzo IP; **gruppo 2 opzionale** → lunghezza del prefisso CIDR (il risultato è `gruppo1/gruppo2`).

| Formato del feed                     | Regex suggerita                                         |
| :----------------------------------- | :------------------------------------------------------ |
| `203.0.113.7` (un IP per riga)       | `^(\d{1,3}(?:\.\d{1,3}){3})`                            |
| `198.51.100.0/24 ; SBL12345`         | `^(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?`              |
| `"203.0.113.7","malware","2026-…"`   | `"(\d{1,3}(?:\.\d{1,3}){3})"`                           |

Gli IP estratti vengono normalizzati in CIDR canonico (`/32` per IPv4 singoli, `/128` per IPv6) e deduplicati. Valori che non corrispondono alla regex o non sono IP validi vengono scartati e conteggiati nei log (`regex_fails`, `invalid_ips`).

Validazioni lato add-on: la regex deve essere compilabile e il nome non può coincidere con i file riservati alle collection (`manual_denylist`, `manual_denylist_f5`, `manual_denylist_f5_paloalto`, `manual_allowlist`, `es_automatic_detection`).

**Rimozione:** eliminando un input `get_ti`, il REST handler personalizzato cancella anche il CSV del feed e il relativo file di cache: al ciclo di merge successivo i suoi IP spariscono dai firewall.

#### Input `merge_ti_f5` e `merge_ti_paloalto`

Calcolano e sincronizzano le liste di un firewall (le differenze tra i due profili sono in §8).

| Campo                           | Obbligatorio | Descrizione                                                                                              |
| :------------------------------ | :----------- | :------------------------------------------------------------------------------------------------------- |
| `Name`                          | Sì           | Nome univoco dell'input (determina anche il file di stato `state_<target>_<nome>.json`).                 |
| `Interval`                      | Sì           | Intervallo di esecuzione in secondi (default `300`).                                                     |
| `Account to use`                | Sì           | Account configurato in *Configuration → Account*.                                                         |
| `Index`                         | No           | Indice per gli eventi di audit (default `default`).                                                      |
| `Sourcetype`                    | No           | Default `ti_manager:diff:f5` / `ti_manager:diff:paloalto`.                                               |
| `Search Head IP/Hostname`       | Sì           | Host della Search Head con la Data App (senza `http://`).                                                 |
| `Search Head Management Port`   | Sì           | Porta di management (tipicamente `8089`).                                                                |

> **Best practice:** sfalsare l'esecuzione dei due merge input e dei `get_ti` (stesso intervallo ma avvio in momenti diversi) per evitare picchi di richieste REST sulla Search Head.

### 4.3 Saved search della Data App

| Saved search                                      | Schedulazione   | Default         | Funzione                                                                                                                                                                                                                       |
| :------------------------------------------------ | :-------------- | :-------------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `[TI Manager] - Purge expired manual entries`     | ogni 5 min      | **disabilitata** | Rimuove dalle collection `manual_denylist`/`manual_allowlist` le voci con `expirydate` passata. È solo pulizia: l'add-on ignora comunque le voci scadute (§6.5).                                                                |
| `[TI Manager] - Block IPs from ES detections`     | ogni 2 min      | **disabilitata** | Somma il `risk_score` degli oggetti di tipo `system` in `index=risk` e inserisce in `es_automatic_detection` gli IP oltre soglia (≥150 se esteri, ≥300 sempre), con scadenza di 3 giorni (7 per "VPN Bruteforce"). Rimuove le voci scadute. Registra le operazioni in `index=IPblockingV2_record`. |

Prima di abilitare la ricerca ES, verificare soglie, esclusioni (reti interne, ricerche `*Antifraud*`/`*[AF]*`), l'indice di record e l'azione webhook configurata (URL di esempio da sostituire).

### 4.4 Dashboard *TI Manager - Monitor*

Dashboard Studio con: stato di salute dei feed `get_ti`, durata dei cicli di merge per target, variazioni nel tempo (added/removed), errori e warning recenti dell'add-on e ricerca di un IP/CIDR in tutte le collection (manuali, denylist F5/Palo Alto, allowlist).

---

## 5. Modello dati

Tutte le collection risiedono in `servicesNS/nobody/moviri_ti_manager_app/storage/collections/data/<collection>` e sono esposte come lookup omonimi (`transforms.conf`).

### Collection sorgente

#### `manual_denylist`

| Campo        | Tipo     | Esempio                    | Descrizione                                                                                             |
| :----------- | :------- | :------------------------- | :------------------------------------------------------------------------------------------------------ |
| `_key`       | `string` | `203.0.113.45_32`          | Generata dalla UI sostituendo `/` con `_` nel CIDR.                                                     |
| `ip`         | `string` | `203.0.113.45/32`          | IPv4 o IPv6 in notazione CIDR (IPv6 in forma canonica compressa, es. `2001:db8::1/128`).               |
| `target`     | `string` | `Both (F5+PaloAlto)`       | `"Both (F5+PaloAlto)"` oppure `"F5"`. **Se assente o vuoto vale `Both`**; altri valori vengono ignorati (warning nei log). |
| `user`       | `string` | `admin`                    | Utente Splunk che ha inserito la voce.                                                                  |
| `reason`     | `string` | `INC-4921 Brute force`     | Motivazione (default `"No reason provided"` o `"Bulk upload"`).                                         |
| `timestamp`  | `string` | `2026-11-18T14:00:00.000Z` | Inserimento, ISO-8601 UTC.                                                                              |
| `expirydate` | `string` | `2026-11-19T14:00:00.000Z` | Scadenza ISO-8601 UTC; stringa vuota = permanente (`Never`).                                            |
| `source`     | `string` | `ioc_campaign.csv`         | Solo per voci caricate via *Bulk Upload* (nome del file).                                               |

#### `manual_allowlist`

Stesso schema di `manual_denylist` **senza** `target`: ogni voce vale per tutti i firewall.

#### `es_automatic_detection`

| Campo        | Tipo        | Descrizione                                              |
| :----------- | :---------- | :------------------------------------------------------- |
| `ip`         | `string`    | IP in formato CIDR (`x.x.x.x/32`).                       |
| `expirydate` | `timestamp` | Scadenza in epoch; `0` o vuoto = nessuna scadenza.        |
| `insertdate` | `timestamp` | Inserimento in epoch.                                    |

### Collection e lookup di output (scritti dall'add-on)

| Risorsa                         | Tipo       | Schema                      | Consumatore                    |
| :------------------------------ | :--------- | :-------------------------- | :----------------------------- |
| `denylist_f5`                   | KV Store   | `_key` (`md5(ip)`), `ip`    | F5 BIG-IP                      |
| `denylist_f5_managedlookup.csv` | CSV lookup | `ip`, `time` (epoch)        | F5 / consumer esterni          |
| `denylist_paloalto`             | KV Store   | `_key` (`md5(ip)`), `ip`    | Palo Alto Networks (EDL)       |
| `allowlist`                     | KV Store   | `_key` (`md5(ip)`), `ip`    | Firewall / consumer esterni    |

Queste collection sono gestite **solo** dall'add-on: modifiche manuali vengono riallineate alla riconciliazione successiva (§9). Le rimozioni avvengono tramite la `_key` reale del record, quindi anche record inseriti con chiavi diverse vengono rimossi correttamente.

### File locali dell'add-on (`<addon>/lookups/`)

| Percorso                                          | Scritto da               | Contenuto                                                      |
| :------------------------------------------------ | :----------------------- | :------------------------------------------------------------- |
| `blacklists/<input_get_ti>.csv`                   | `get_ti`                 | IP del feed (blacklist).                                       |
| `whitelists/<input_get_ti>.csv`                   | `get_ti`                 | IP del feed (whitelist).                                       |
| `{blacklists,whitelists}/.<input>.meta.json`      | `get_ti`                 | `ETag` / `Last-Modified` per le richieste condizionali.        |
| `blacklists/manual_denylist_f5_paloalto.csv`      | merge input              | Voci manuali attive con target `Both`.                         |
| `blacklists/manual_denylist_f5.csv`               | merge input              | Voci manuali attive con target `F5`.                           |
| `blacklists/es_automatic_detection.csv`           | `merge_ti_paloalto`      | Detection ES attive.                                           |
| `whitelists/manual_allowlist.csv`                 | merge input              | Voci di allowlist manuale attive.                              |
| `master/state_<target>_<input>.json`              | merge input              | Stato di sincronizzazione (§9).                                |

Tutti i CSV hanno una sola colonna `ip` e vengono scritti in modo atomico solo se il contenuto cambia.

---

## 6. Manuale operativo: blocco e sblocco manuale

### 6.1 Blocco manuale (Manual Denylist)

Aprire la vista **Threat Intelligence IP Denylist**.

1. **IPs:** uno o più indirizzi o reti IPv4/IPv6 separati da virgola, punto e virgola o spazio (es. `198.51.100.12, 203.0.113.0/24, 2001:db8::/32`). Senza prefisso un IPv4 diventa `/32` e un IPv6 `/128`; gli IPv6 vengono riscritti in forma canonica (minuscolo, compressione `::`), la stessa usata dall'add-on, così i duplicati vengono riconosciuti in ogni forma. Il form blocca l'invio con **più di 20 IP**, formati non validi o IP **già presenti**.
2. **Reason (Optional):** riferimento al ticket o motivazione.
3. **Target:** `Both (F5+PaloAlto)` *(default)* oppure `F5` (solo F5).
4. **Expiration:** durata in `Minutes`, `Hours`, `Days`, oppure `Never`.
5. **Add IP(s):** la voce è salvata subito in `manual_denylist` e raggiunge i firewall al successivo ciclo dei merge input (entro un `interval`).

### 6.2 Sblocco manuale / whitelisting (Manual Allowlist)

Prima di sbloccare, individuare l'origine del blocco (query 4 in §10):

| Origine del blocco                                                              | Azione corretta                                                                                                                            |
| :------------------------------------------------------------------------------ | :----------------------------------------------------------------------------------------------------------------------------------------- |
| Voce inserita per errore in **Manual Denylist**                                 | Eliminarla dalla tabella *All Denied IPs*.                                                                                                 |
| IP proveniente da un **feed TI** o da **Splunk ES**                             | Inserirlo in **Manual Allowlist**: eliminarlo dalla denylist non basterebbe, perché il feed lo riproporrebbe.                              |
| Singolo host legittimo dentro una **subnet ampia** bloccata (es. una `/24`)     | Inserire l'IP (`/32`) o la sotto-rete in **Manual Allowlist**: il backend scorpora automaticamente quell'intervallo dalla blacklist (§8).  |

Procedura: vista **Threat Intelligence IP Allowlist** → *Add to Allowlist* → fino a 20 IP/CIDR IPv4 o IPv6, *Reason*, *Duration* → **Add IP(s)**. Non esiste un selettore *Target*: ogni voce vale per tutti i firewall.

### 6.3 Caricamento massivo (Bulk Upload)

Disponibile in entrambe le viste (file `.txt` o `.csv`). Formato per riga: `IP[,User[,Reason]]`.

```csv
ip,user,reason
# righe di commento ignorate
198.51.100.10,m.rossi,Campagna phishing Q4
203.0.113.0/24,m.rossi,Infrastruttura C2 confermata
192.0.2.55
```

- Una **riga di intestazione** (`ip`, `ip_address` o `cidr` come primo campo), le righe che iniziano con `#`, le righe vuote e il **BOM** dei CSV salvati da Excel vengono ignorati.
- **Fallback:** senza `User` si usa l'utente loggato; senza `Reason` il valore del campo *Reason* del form, altrimenti `"Bulk upload"`. Le virgole aggiuntive fanno parte della *Reason*.
- **Target e scadenza** sono quelli selezionati nel form al momento del caricamento.
- **Validazione tutto-o-niente:** se anche una sola riga contiene un IP/CIDR (IPv4 o IPv6) non valido, il caricamento è annullato e viene indicato il primo valore errato.
- **Deduplica:** IP già presenti nella collection o ripetuti nel file vengono ignorati. Il salvataggio avviene in batch da **1.000** voci.
- **Tracciamento:** ogni voce riceve in `source` il nome del file, per poter revocare l'intera lista.

### 6.4 Ricerca, revoca e rimozione di liste

1. **Ricerca e ordinamento:** la ricerca (debounce 300 ms) filtra su IP, Target, Source, User e Reason. Le colonne si ordinano cliccando l'intestazione (crescente → decrescente → nessun ordinamento); gli IP sono ordinati numericamente (prima IPv4, poi IPv6), le date cronologicamente.
2. **Delete Selected (N):** selezione di righe (o dell'intera pagina) ed eliminazione previa conferma, in blocchi da 100 chiavi con al massimo 4 richieste contemporanee verso splunkd.
3. **Uploaded Lists Management:** un riepilogo per ogni caricamento (*File Name*, *Subnets Count*, *Uploaded By*, *Date*) con **Remove Entire List**. Caricamenti successivi di un file con lo stesso nome compaiono come liste distinte e possono essere rimossi separatamente.

### 6.5 Scadenze (Expiration)

Codifica nella colonna **Expiry Date**:

- **Verde (`Never`)** — permanente;
- **testo normale** — scade tra più di 24 ore;
- **rosso** — scade entro 24 ore;
- **grigio barrato (`Expired (...)`)** — scaduta.

Le voci scadute **non vengono più applicate ai firewall**: a ogni ciclo i merge input scartano i record con `expirydate` passata (ISO-8601 per le collection manuali, epoch per `es_automatic_detection`) e l'IP viene rimosso dalle denylist (o, per l'allowlist, torna bloccabile) entro un `interval`. I record restano però visibili nella collection finché non vengono cancellati: per la pulizia automatica abilitare la saved search `[TI Manager] - Purge expired manual entries` (§4.3). Le KPI in alto nelle viste contano solo le voci attive.

---

## 7. Ciclo di vita end-to-end di un IP

```mermaid
sequenceDiagram
    autonumber
    actor Analista
    participant UI as Splunk UI (Manual Deny / Allow)
    participant KVS as KV Store (Search Head)
    participant CORE as Merge input (F5 / Palo Alto)
    participant FS as Filesystem add-on (lookups/)
    participant SPL as Search Head (ricerca oneshot)
    participant FW as Firewall

    Analista->>UI: IP/CIDR + Target + Scadenza
    UI->>UI: Normalizza (/32) e valida CIDR
    UI->>KVS: POST / batch_save su manual_denylist o manual_allowlist

    Note over CORE: Scatta l'interval (default 300s)
    CORE->>KVS: GET paginato (sort=_key) delle collection sorgente
    CORE->>FS: Scrive i CSV delle voci non scadute (solo se cambiati)

    CORE->>FS: Tier-1: confronto mtime_ns + size dei CSV
    alt Nessun file cambiato e ultima riconciliazione < 6h
        CORE-->>CORE: Fine ciclo
    else File cambiati o riconciliazione forzata
        CORE->>FS: Legge blacklists/ e whitelists/
        CORE->>CORE: Merge intervalli + sottrazione whitelist
        CORE->>CORE: Tier-2: hash SHA-256 dei CIDR effettivi
        alt CIDR effettivi invariati
            CORE->>FS: Aggiorna lo stato e termina
        else CIDR effettivi cambiati
            CORE->>KVS: Diff + push incrementale su allowlist (solo F5)
            CORE->>KVS: GET stato denylist_<target> (_key, ip)
            CORE->>KVS: DELETE per _key ($in) + POST batch_save
            CORE->>CORE: Eventi di audit added / removed
            CORE->>FS: Salva state_<target>_<input>.json
        end
    end

    opt Solo profilo F5
        CORE->>SPL: outputlookup denylist_f5_managedlookup.csv (time=now)
    end

    FW->>KVS: Polling periodico delle liste
```

1. **Acquisizione:** la voce è salvata subito nella collection sorgente (dalla UI, oppure da Splunk ES tramite saved search).
2. **Download e smistamento** (al ciclo del merge input): `manual_denylist` viene divisa in `manual_denylist_f5_paloalto.csv` (target `Both`) e `manual_denylist_f5.csv` (target `F5`); `manual_allowlist` finisce in `whitelists/`. Le voci scadute vengono escluse. Un CSV con contenuto invariato non viene riscritto (mtime preservato).
3. **Calcolo delle reti effettive:** whitelist (feed, manuali e reti private) e blacklist applicabili al target vengono fuse in intervalli continui; la whitelist viene sottratta dalla blacklist.
4. **Propagazione differenziale e audit:** il risultato viene confrontato con lo stato reale della collection di output; si applicano solo le differenze e si scrive un evento per ogni IP aggiunto/rimosso.
5. **Lookup F5:** a ogni ciclo il profilo F5 rigenera `denylist_f5_managedlookup.csv` con `time=now()`, anche se gli IP non sono cambiati.

---

## 8. Precedenze, matematica CIDR e profili target

### "Whitelist wins"

La whitelist ha **sempre precedenza** su qualunque blacklist (manuale, feed, Splunk ES). Se un IP o una sotto-rete in whitelist ricade in un blocco più ampio, il blocco viene **frammentato** nelle sotto-reti CIDR minime complementari.

Esempio:

- blacklist (feed): `198.51.100.0/24`
- allowlist manuale: `198.51.100.10/32`
- risultato inviato ai firewall: `198.51.100.0/29`, `198.51.100.8/31`, `198.51.100.11/32`, `198.51.100.12/30`, `198.51.100.16/28`, `198.51.100.32/27`, `198.51.100.64/26`, `198.51.100.128/25` (tutti gli IP tranne `.10`).

### Reti private sempre in whitelist (`STATIC_PRIVATE_NETWORKS`)

`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` (RFC 1918), `127.0.0.0/8` (loopback), `169.254.0.0/16` (link-local), `100.64.0.0/10` (CGNAT, RFC 6598). Non possono mai essere bloccate e, per il profilo F5, compaiono anche nella collection `allowlist`.

### Profili target

| Caratteristica                    | `merge_ti_f5`                                                                                       | `merge_ti_paloalto`                                                          |
| :-------------------------------- | :-------------------------------------------------------------------------------------------------- | :--------------------------------------------------------------------------- |
| **File di stato**                 | `lookups/master/state_f5_<input>.json`                                                              | `lookups/master/state_paloalto_<input>.json`                                 |
| **Collection denylist**           | `denylist_f5`                                                                                       | `denylist_paloalto`                                                          |
| **Collection sorgente scaricate** | `manual_denylist`, `manual_allowlist`                                                               | `manual_denylist`, `manual_allowlist`, `es_automatic_detection`              |
| **Sorgenti blacklist**            | **Tutti** i CSV in `blacklists/` (feed `get_ti`, `manual_denylist_f5_paloalto.csv`, `manual_denylist_f5.csv`, …) | **Solo** `manual_denylist_f5_paloalto.csv` e `es_automatic_detection.csv`     |
| **Sorgenti whitelist**            | Tutti i CSV in `whitelists/` + reti private                                                         | Tutti i CSV in `whitelists/` + reti private                                  |
| **Sincronizza `allowlist`**       | Sì                                                                                                  | No                                                                           |
| **Export `*_managedlookup.csv`**  | Sì, a ogni ciclo                                                                                    | No                                                                           |
| **Sourcetype di audit**           | `ti_manager:diff:f5`                                                                                | `ti_manager:diff:paloalto`                                                   |

> **Attenzione:** il profilo F5 legge *tutti* i CSV di `blacklists/`. Se sullo stesso nodo è attivo anche `merge_ti_paloalto`, il file `es_automatic_detection.csv` da esso scaricato viene incluso anche nella denylist F5 (e rimane, non più aggiornato, se l'input Palo Alto viene disabilitato).

---

## 9. Motore di sincronizzazione e resilienza

### Rilevamento delle modifiche a due livelli

Lo stato di ogni merge input è in `lookups/master/state_<target>_<input>.json`:

| Chiave              | Uso                                                                  |
| :------------------ | :------------------------------------------------------------------- |
| `files_meta`        | `[mtime_ns, size]` di ogni CSV sorgente (Tier-1).                    |
| `effective_bl_hash` | SHA-256 dei CIDR effettivi di blacklist (Tier-2).                    |
| `effective_wl_hash` | SHA-256 dei CIDR effettivi di whitelist (Tier-2, profilo F5).        |
| `last_reconcile_ts` | Ultima riconciliazione forzata.                                      |

1. **Tier-1 — metadati dei file:** se mtime e dimensione dei CSV coincidono con lo stato salvato, il ciclo termina senza aprire alcun file.
2. **Tier-2 — hash dei CIDR effettivi:** se i file sono cambiati ma il risultato finale è identico (es. un IP aggiunto già coperto da una subnet), si aggiorna solo lo stato, senza chiamate al KV Store di output.
3. **Self-healing ogni 6 ore** (`SELF_HEALING_INTERVAL_SECONDS`): entrambi i livelli vengono ignorati e le collection di output sono confrontate con lo stato desiderato, riallineando eventuali modifiche esterne.

Lo stato è salvato **solo dopo** che il KV Store è stato aggiornato: se un ciclo fallisce a metà, il successivo ricalcola il diff e completa il lavoro (le scritture sono upsert idempotenti con `_key = md5(ip)`). Per forzare una sincronizzazione completa è sufficiente cancellare il file di stato dell'input.

### Rete e KV Store

- **Paginazione deterministica:** letture da `10.000` record per pagina ordinate per `_key` (fino a 4 pagine in parallelo), con proiezione dei soli campi necessari.
- **Scritture a blocchi:** inserimenti `batch_save` da 1.000 record e cancellazioni da 100 chiavi, fino a 4 richieste in parallelo.
- **Timeout:** connessione 10 s, lettura 90 s (120 s per l'export SPL); download feed 30 s.
- **Retry solo per errori transitori:** errori di connessione, timeout, HTTP `408`, `429` e `5xx`, fino a 5 tentativi con backoff (rispettando `Retry-After`). Gli errori `4xx` (credenziali errate, URL inesistente, richiesta non valida) falliscono subito.

### Feed esterni (`get_ti`)

- **Richieste condizionali:** `If-None-Match` / `If-Modified-Since` → `304 Not Modified` senza scaricare il feed.
- **Parsing in streaming**, riga per riga, con fast-path C per gli IPv4.
- **Protezione da feed anomali:** se un feed contiene righe ma nessun IP valido (pagina di errore servita con `200`, cambio di formato, regex errata), il CSV precedente viene **mantenuto** e viene emesso un warning. Un feed effettivamente vuoto svuota invece il CSV.

### Robustezza dell'esecuzione

- **Scritture atomiche** (file temporaneo + `fsync` + `os.replace`) per CSV e stato: un'interruzione non lascia mai file parziali.
- **Isolamento delle stanze:** un errore (anche di configurazione) in un input non impedisce l'esecuzione degli altri.

---

## 10. Audit, monitoraggio e troubleshooting

### Eventi di audit

Ogni aggiunta/rimozione effettiva su `denylist_f5` e `denylist_paloalto` produce un evento nell'indice dell'input:

```text
2026-11-18T14:30:05.120411+00:00 action="added", ip="203.0.113.45/32", list_name="denylist_f5"
2026-11-18T14:35:05.881204+00:00 action="removed", ip="198.51.100.10/32", list_name="denylist_paloalto"
```

Per diff molto grandi il timestamp avanza di un secondo ogni 50.000 eventi. Le variazioni della collection `allowlist` non generano eventi.

### Log dell'add-on

Ogni messaggio ha un prefisso di livello e una categoria, usati anche dalla dashboard (non modificarli):

- livelli: `[TI MANAGER DEBUG]`, `[TI MANAGER INFO]`, `[TI MANAGER WARNING]`, `[TI MANAGER ERROR]`;
- categorie: `[FEED]`, `[FILE]`, `[CONFIG]`, `[AUTH]`, `[DOWNLOAD]`, `[NETWORK]`, `[DIFF]`, `[KVSTORE]`, `[SPL_EXPORT]`, `[AUDIT]`, `[SYNC]`.

### Query SPL utili

**1. Storico dei blocchi/sblocchi applicati ai firewall**

```spl
index=* sourcetype IN ("ti_manager:diff:f5", "ti_manager:diff:paloalto")
| table _time sourcetype list_name action ip
| sort - _time
```

**2. Durata dei cicli di sincronizzazione**

```spl
index=_internal "[TI MANAGER INFO]" "[SYNC] Cycle completed successfully"
| rex field=_raw "target=(?<target>\w+).*?total_elapsed=(?<elapsed_sec>[\d\.]+)s"
| timechart max(elapsed_sec) by target
```

**3. Errori e warning dell'add-on**

```spl
index=_internal ("[TI MANAGER WARNING]" OR "[TI MANAGER ERROR]")
| table _time source _raw
| sort - _time
```

**4. Dove si trova un IP (sorgenti e output)**

```spl
| inputlookup manual_denylist | search ip="203.0.113.45*" | eval collection="manual_denylist"
| append [| inputlookup manual_allowlist | search ip="203.0.113.45*" | eval collection="manual_allowlist"]
| append [| inputlookup es_automatic_detection | search ip="203.0.113.45*" | eval collection="es_automatic_detection"]
| append [| inputlookup denylist_f5 | search ip="203.0.113.45*" | eval collection="denylist_f5"]
| append [| inputlookup denylist_paloalto | search ip="203.0.113.45*" | eval collection="denylist_paloalto"]
| table collection ip target user reason timestamp expirydate
```

Per verificare se un IP appartiene a una subnet bloccata usare la ricerca IP/CIDR della dashboard *TI Manager - Monitor*, che effettua anche il match per subnet.

### Troubleshooting

| Sintomo / messaggio di log                                                         | Causa probabile e soluzione                                                                                                                                                     |
| :--------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `[AUTH] Missing or invalid credentials`                                            | Account inesistente o incompleto: verificare *Configuration → Account* e il campo *Account to use* dell'input.                                                                 |
| `[KVSTORE] Request failed permanently ... retryable=False status=401`              | Password errata o utente disabilitato/bloccato. Correggere l'account (non ci sono retry automatici).                                                                           |
| `[KVSTORE] ... status=403` / `404`                                                 | Permessi insufficienti sull'app/collection, oppure Data App non installata sulla Search Head indicata.                                                                          |
| `[KVSTORE] Retryable error ... ReadTimeout`                                        | Search Head sotto carico: il ciclo ritenta da solo. Se persistente, aumentare l'`interval` o sfalsare gli input.                                                                 |
| `[FEED] No valid IPs extracted from non-empty feed`                                | Il feed ha cambiato formato, restituisce una pagina di errore o la regex non corrisponde. Il CSV precedente è mantenuto: correggere URL o regex.                                 |
| `[FEED] Download failed permanently ... status=404`                                | URL del feed errato o non più disponibile.                                                                                                                                      |
| `[CONFIG] Invalid regex pattern`                                                   | Regex non valida (input creati prima della validazione o modificati a mano in `inputs.conf`).                                                                                   |
| `[DOWNLOAD] ... unknown_target_skipped=N`                                          | Voci di `manual_denylist` con `target` diverso da `Both (F5+PaloAlto)`/`F5` (es. inserite via SPL): correggere il campo.                                                        |
| `[DOWNLOAD] ... unparseable_expiry_kept=N`                                         | `expirydate` in formato non riconosciuto: la voce viene mantenuta attiva. Usare ISO-8601 (`2026-01-01T00:00:00.000Z`) o epoch.                                                   |
| IP rimosso dalla Manual Denylist ma ancora bloccato                                | È presente anche in un feed o in `es_automatic_detection` (query 4): aggiungerlo alla Manual Allowlist. Oppure il merge input non ha ancora eseguito il ciclo successivo.        |
| Voce scaduta ancora visibile nella UI                                              | Comportamento atteso: non è più applicata ai firewall. Abilitare la saved search di purge per eliminarla dalla collection.                                                       |
| Collection di output modificata a mano                                             | Viene riallineata alla riconciliazione successiva (max 6 h). Per forzarla subito, cancellare `lookups/master/state_<target>_<input>.json`.                                       |
| Upload bulk rifiutato con `Found N invalid CIDR formats`                           | Almeno una riga non contiene un indirizzo/CIDR IPv4 o IPv6 valido: correggere il file a partire dal primo valore errato indicato.                                                 |

---

## 11. Sviluppo, build e packaging

### Script `project_manager.sh`

```bash
./project_manager.sh help               # elenco comandi e configurazione corrente

./project_manager.sh venv-all           # venv Python 3.9.20 (pyenv) + dipendenze di sviluppo
./project_manager.sh ta-test            # unit test dell'add-on (pytest)
./project_manager.sh ta-all             # unit test + build UCC (ucc-gen build) + packaging dell'add-on
./project_manager.sh da-all             # yarn install/build + packaging della Data App

./project_manager.sh clean-output       # pulizia output/
./project_manager.sh clean-deliverables # pulizia deliverables/
./project_manager.sh clean-venv         # rimozione del virtualenv
```

I pacchetti pronti per il deploy vengono generati in `deliverables/`. La versione dei pacchetti è definita in `project_manager.sh` (`TA_VERSION`, `DA_VERSION`) e iniettata in `configs.py` / `app.conf`.

### Data App (Yarn workspaces)

Requisiti: Node.js ≥ 22 e Yarn 1.x.

```bash
cd moviri_ti_manager_app
yarn run setup          # installa le dipendenze e compila tutti i pacchetti
yarn test               # unit test (Jest) di tutti i pacchetti
yarn lint               # ESLint + Stylelint
yarn run format         # Prettier

# su un singolo pacchetto
cd packages/manual-deny
yarn test
yarn tsc --noEmit -p .  # type-check
```

I componenti `manual-deny` e `manual-allow` condividono le funzioni pure in `src/ipListUtils.ts` (validazione e normalizzazione IPv4/IPv6, ordinamento IP, parsing del bulk upload, raggruppamento dei caricamenti, calcolo KPI, scadenze, esecuzione con concorrenza limitata), coperte da test in `src/tests/`. **Le due copie del file (e dei relativi test) devono restare identiche.**

### Technical Add-on

- La logica è nei moduli Python di `package/bin` (vedi §2); input e pagine di configurazione sono dichiarati in `globalConfig.json` e generati da UCC (`ta-build`).
- **Unit test** in `moviri_ti_manager_addon/tests/` (pytest), eseguiti da `ta-test` e automaticamente da `ta-all` (un test fallito interrompe la build):

  ```bash
  source .venv/bin/activate
  python -m pytest moviri_ti_manager_addon/tests -q
  ```

  La suite non richiede Splunk: `conftest.py` copia `package/bin` in una directory temporanea (i test non toccano mai `package/lookups`), sostituisce `solnlib`/`splunklib`/`splunktaucclib` con gli stub di `tests/_stubs/` e fornisce un KV Store in memoria (`fake_kv`). Coprono politica di retry, I/O atomico, matematica degli intervalli, scadenze, smistamento per target, ciclo completo di sincronizzazione (Tier-1/Tier-2, stato per input, audit), modular input `get_ti` e REST handler.
- Convenzioni:
  - ogni modular input usa `ti_common.run_stanzas` (logger per stanza, livello di log da conf, gestione errori per stanza);
  - tutte le scritture su disco passano da `atomic_write_text` / `atomic_write_if_changed`;
  - le chiamate HTTP usano la politica di retry di `ti_common` (`is_retryable`, `retry_after_seconds`, `describe_http_error`);
  - i prefissi di log (`LOG_*_TAG`) e i formati dei messaggi `[SYNC] Cycle completed successfully` e `[FEED] Parsed feed` sono letti dalla dashboard: modificarli richiede di aggiornare anche `ti_manager_-_monitor.xml`.
- Un nuovo firewall target si aggiunge creando un `TargetProfile` in un nuovo `merge_ti_<target>_helper.py` e il relativo servizio in `globalConfig.json`.

---

## 12. Limitazioni note

- **Verifica TLS disabilitata** verso la porta di management della Search Head (`verify=False`), per compatibilità con certificati self-signed.
- **Directory `lookups/` condivisa:** tutti gli input sullo stesso nodo condividono i CSV locali; più merge input dello stesso tipo puntati verso Search Head **diverse**, con collection manuali diverse, si sovrascriverebbero a vicenda i CSV manuali. Usare un nodo per Search Head.
- **Audit su fallimenti parziali:** se un push verso il KV Store fallisce a metà, gli IP già scritti in quel ciclo non generano l'evento `added` (il ciclo successivo vede solo il lavoro residuo).
- **Saved search di purge:** riscrive le collection manuali con `outputlookup` senza il campo `_key`, quindi le voci rimaste ricevono nuove chiavi.
- **Lookup `denylist_f5_managedlookup.csv`:** viene rigenerato via SPL a ogni ciclo (anche senza variazioni) per aggiornare il campo `time`.
