# OGS Web Integrity Sentinel (v2.0.1)

Sistema istituzionale di monitoraggio **anti-defacement**, analisi differenziale multi-lingua e verifica semantica contestuale tramite LLM per i portali web e le piattaforme operative dell'**OGS (Istituto Nazionale di Oceanografia e di Geofisica Sperimentale)**.

---

## Novità delle Versioni 2.0.0 / 2.0.1 (Schema DB v3)

1. **Versioning Schema Database e Migrazioni Incrementali (`app/core/migrations.py` — `TARGET_SCHEMA_VERSION = 3`)**
   - Tracciamento deterministico nella tabella `schema_versions` compatibile con **MySQL 8 / MariaDB 13 (`mysql+pymysql`)** e **SQLite**.
   - Gestione automatica all'avvio (`init_db()` -> `run_migrations()`) per installazioni nuove, database legacy `v1.0.0`, database `v2.0.0` (upgrade `v2 -> v3` con verifica idempotente colonne, normalizzazione valori `NULL` su `context_description` e `evaluate_random_languages_with_llm`, e riallineamento definizioni colonne su MySQL/MariaDB).
   - CLI integrata per ispezione e rollback controllati:
     ```bash
     python -m app.core.migrations status
     python -m app.core.migrations upgrade
     python -m app.core.migrations downgrade --target-version 2
     ```
   - Endpoint `GET /health` arricchito con `"version": "2.0.1"` e `"db_schema_version": 3`.

2. **Descrizione del Contesto Operativo del Sito (`context_description`)**
   - Ogni sito monitorato dispone di una descrizione operativa (fino a 2000 caratteri) inviata a **Qwen LLM** per distinguere aggiornamenti legittimi specifici del portale (es. flussi di scambio dati con Protezione Civile, bollettini sismologici/oceanografici, mappe e serie temporali di sensori) da compromissioni o defacement.

3. **Policy Configurabile per Lingue Extra Senza Baseline (`evaluate_random_languages_with_llm`)**
   - Per le 2 lingue estratte casualmente (diverse da `it-IT` ed `en-US`) alla prima rilevazione:
     - Se `evaluate_random_languages_with_llm=True` (default): salva la baseline iniziale e invoca Qwen LLM per verificare l'assenza di *language-based cloaking*.
     - Se `evaluate_random_languages_with_llm=False`: acquisisce la pagina normalizzata dal DOM direttamente come baseline iniziale valida senza invocare l'LLM; le scansioni successive useranno il normale diff euristico.

4. **Coerenza Lettura/Scrittura API & Sincronizzazione Modale UI (`v2.0.1`)**
   - Nuovo endpoint `GET /api/v1/sites/{site_id}` per recuperare lo stato aggiornato del singolo sito dal database.
   - Modale di modifica sito sincronizzata via `Object.assign(this.siteForm, ...)` con riallineamento live da `GET /api/v1/sites/{site_id}` e payload booleano esplicito.
   - Middleware HTTP anti-cache (`/static/*` con `Cache-Control: no-cache, must-revalidate`, `Pragma: no-cache`) e script versionato `/static/app.js?v=2.0.1`.

5. **Timeout Chiamata LLM Configurabile fino a 1 Ora (`QWEN_TIMEOUT_SECONDS=3600`)**
   - Supporto nativo per modelli Qwen ad alto tempo di ragionamento tramite `httpx.Timeout` configurabile via `.env` (default `3600` secondi).

---

## 1. Avvio Locale su Windows 11 (Python 3.12 + MariaDB 13.0)

### Creazione Database MariaDB Locale
```sql
CREATE DATABASE IF NOT EXISTS ogs_web_sentinel
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

CREATE USER IF NOT EXISTS 'ogs_sentinel'@'127.0.0.1' IDENTIFIED BY 'ogs_dev_password';
GRANT ALL PRIVILEGES ON ogs_web_sentinel.* TO 'ogs_sentinel'@'127.0.0.1';
FLUSH PRIVILEGES;
```

### Installazione Dipendenze e Avvio
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install -r requirements.txt
playwright install chromium
Copy-Item .env.example .env

# Verifica stato migrazioni DB
python -m app.core.migrations status

# Avvio server di sviluppo
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

### Esecuzione dei Test (`pytest`)
```powershell
pytest -v
```

---

## 2. Utilizzo Programmatico REST API (`X-API-Key`)

### Registrare o leggere un portale con contesto operativo e policy lingue extra
```bash
curl -X POST "https://sentinel.ogs.it/api/v1/sites" \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $MASTER_API_KEY" \
  -d '{
    "name": "Portale Scambio Dati Protezione Civile OGS",
    "root_url": "https://dpc.ogs.it",
    "context_description": "Portale di scambio dati con Protezione Civile ed enti esterni: sono attesi aggiornamenti automatici di mappe, bollettini e tabelle dati.",
    "evaluate_random_languages_with_llm": false,
    "is_active": true,
    "scan_interval_minutes": 60,
    "max_pages": 15,
    "crawl_depth": 2,
    "diff_threshold": 2.0
  }'

curl -X GET "https://sentinel.ogs.it/api/v1/sites/1" \
  -H "X-API-Key: $MASTER_API_KEY"
```

---

## 3. Aggiornamento in Produzione (Linux CloudPanel + `mysql02.core02.ogs.it`)

1. Estrarre `ogs-web-sentinel-v2.0.1-delta.zip` nella root del progetto (`/home/ogs-sentinel/htdocs/sentinel.ogs.it/`).
2. Verificare la migrazione schema:
   ```bash
   cd /home/ogs-sentinel/htdocs/sentinel.ogs.it
   source .venv/bin/activate
   python -m app.core.migrations status
   ```
3. Riavviare il servizio `systemd` (eseguirà automaticamente `run_migrations()` fino a `v3` allo startup):
   ```bash
   sudo systemctl restart ogs-sentinel.service
   curl -s http://127.0.0.1:8000/health
   ```
