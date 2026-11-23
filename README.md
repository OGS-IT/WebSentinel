# OGS Web Integrity Sentinel

Sistema istituzionale di monitoraggio **anti-defacement**, analisi differenziale multi-lingua e verifica semantica tramite LLM per i portali web dell'**OGS (Istituto Nazionale di Oceanografia e di Geofisica Sperimentale)**.

---

## Architettura del Sistema

1. **Crawling Multi-Lingua (`app/services/crawler.py`)**
   - Utilizza **Playwright (Chromium headless)** per scoprire le pagine interne (via `<a href>` prioritizzando i menu di navigazione e `/sitemap.xml`) fino a `crawl_depth` e `max_pages`.
   - Per ogni scansione analizza sempre **`it-IT`** e **`en-US`**, più **2 lingue estratte casualmente** dal pool `["fr-FR", "de-DE", "es-ES", "pt-PT", "ja-JP", "zh-CN", "ru-RU", "ar-SA"]` per rilevare eventuali attacchi di *language-based cloaking*.
   - Normalizza il DOM rimuovendo `<script>`, `<style>`, commenti HTML, `<input type="hidden">`, token CSRF/nonce e stringhe temporali volatili, aggiungendo una sezione deterministica `[EXTERNAL_LINKS]` e salvando `raw.html`, `normalized.txt` e `screenshot.png`.

2. **Pipeline di Rilevamento a 2 Livelli (`app/services/detector.py` + `app/services/llm_analyzer.py`)**
   - **Livello 1 (Diff Euristico):** confronta hash SHA-256, rapporto di variazione `difflib.SequenceMatcher`, `unified_diff` (`diff.patch`), nuovi domini esterni iniettati e distanza percettiva `imagehash.phash` degli screenshot.
   - **Livello 2 (Analisi Semantica Qwen LLM):** se viene superata la soglia `diff_threshold`, se compaiono nuovi domini esterni oppure alla prima rilevazione di una lingua randomica, invia i dati al modello **Qwen** (endpoint OpenAI-compatibile) con prompt istituzionale OGS per classificare il contenuto in `COHERENT`, `SUSPICIOUS` o `DEFACED` con `risk_score` (0–100) e anomalie dettagliate.

3. **Autenticazione Doppia & RBAC (`app/core/security.py`)**
   - **Microsoft Entra ID (OIDC Authorization Code Flow)** con verifica obbligatoria del dominio `@ogs.it` e mappatura degli App Roles (`Admin`, `Operator`, `Viewer`).
   - **Bypass Sviluppo Locale (`DEV_AUTH_BYPASS=true`):** attivo *esclusivamente* quando `ENVIRONMENT=development`.
   - **Accesso Programmatico (`X-API-Key`):** validato in tempo costante (`hmac.compare_digest`) contro `MASTER_API_KEY`.

---

## 1. Avvio Locale su Windows 11 (Python 3.12 + MariaDB 13.0)

### Prerequisiti
- **Python 3.12** (64-bit)
- **MariaDB 13.0** in esecuzione su `127.0.0.1:3306`

### Creazione Database MariaDB Locale
Collegarsi a MariaDB come `root` ed eseguire:
```sql
CREATE DATABASE IF NOT EXISTS ogs_web_sentinel
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

CREATE USER IF NOT EXISTS 'ogs_sentinel'@'127.0.0.1' IDENTIFIED BY 'ogs_dev_password';
GRANT ALL PRIVILEGES ON ogs_web_sentinel.* TO 'ogs_sentinel'@'127.0.0.1';
FLUSH PRIVILEGES;
```

### Installazione Dipendenze e Playwright
Aprire PowerShell nella directory del progetto (`ogs-web-sentinel/`):
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install -r requirements.txt
playwright install chromium
```

### Configurazione `.env` e Avvio
```powershell
Copy-Item .env.example .env
# Verificare nel file .env:
# ENVIRONMENT=development
# DEV_AUTH_BYPASS=true
# DATABASE_URL=mysql+pymysql://ogs_sentinel:ogs_dev_password@127.0.0.1:3306/ogs_web_sentinel

uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```
> **Nota Windows 11:** `app/main.py` imposta automaticamente `asyncio.WindowsProactorEventLoopPolicy()` all'avvio affinché Playwright possa avviare i sottoprocessi Chromium headless su Windows 11 anche con `--reload` attivo.

Aprire il browser su `http://127.0.0.1:8000`.

### Esecuzione dei Test (`pytest`)
```powershell
pytest -v
```

---

## 2. Configurazione Microsoft Entra ID (OIDC + App Roles)

1. Nel portale **Microsoft Entra ID** (`entra.microsoft.com`), registrare una nuova applicazione (*App registrations* -> *New registration*):
   - **Name:** `OGS Web Integrity Sentinel`
   - **Supported account types:** *Accounts in this organizational directory only (OGS - Single tenant)*
   - **Redirect URI (Web):** `https://sentinel.ogs.it/api/v1/auth/callback` (e `http://127.0.0.1:8000/api/v1/auth/callback` per test locali).
2. In **Certificates & secrets**, generare un nuovo *Client secret* e copiarne il valore in `ENTRA_CLIENT_SECRET`.
3. In **App roles**, creare i seguenti tre ruoli applicativi (assegnabili a utenti/gruppi OGS):
   - `Admin` — Amministrazione completa siti, scansioni, baseline ed eliminazioni.
   - `Operator` — Creazione/modifica siti, avvio scansioni manuali e approvazione baseline.
   - `Viewer` — Accesso in sola lettura a dashboard, storico scansioni e artefatti.
4. Impostare nel `.env` di produzione:
   ```env
   ENVIRONMENT=production
   DEV_AUTH_BYPASS=false
   ALLOWED_INSTITUTIONAL_DOMAIN=ogs.it
   ENTRA_TENANT_ID=<Tenant-ID-OGS>
   ENTRA_CLIENT_ID=<Application-Client-ID>
   ENTRA_CLIENT_SECRET=<Client-Secret>
   ENTRA_REDIRECT_URI=https://sentinel.ogs.it/api/v1/auth/callback
   ```

---

## 3. Utilizzo Programmatico REST API (`X-API-Key`)

Tutte le funzionalità sono invocabili senza interfaccia web autenticandosi con l'header `X-API-Key`:

### Registrare un nuovo sito da monitorare
```bash
curl -X POST "https://sentinel.ogs.it/api/v1/sites" \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $MASTER_API_KEY" \
  -d '{
    "name": "Portale Istituzionale OGS",
    "root_url": "https://www.ogs.it",
    "is_active": true,
    "scan_interval_minutes": 60,
    "max_pages": 15,
    "crawl_depth": 2,
    "diff_threshold": 2.0
  }'
```

### Avviare una scansione immediata in background
```bash
curl -X POST "https://sentinel.ogs.it/api/v1/sites/1/scan" \
  -H "X-API-Key: $MASTER_API_KEY"
```

### Consultare il dettaglio della scansione e il verdetto Qwen LLM
```bash
curl -X GET "https://sentinel.ogs.it/api/v1/scans/1" \
  -H "X-API-Key: $MASTER_API_KEY"
```

### Approvare una pagina come nuova baseline
```bash
curl -X POST "https://sentinel.ogs.it/api/v1/scans/pages/1/approve-baseline" \
  -H "X-API-Key: $MASTER_API_KEY"
```

---

## 4. Deploy in Produzione (Linux CloudPanel + `mysql02.core02.ogs.it`)

1. **Creare il sito Python/Reverse Proxy su CloudPanel** (es. utente `ogs-sentinel`, dominio `sentinel.ogs.it`) e caricare i file del progetto in `/home/ogs-sentinel/htdocs/sentinel.ogs.it/`.
2. **Creare il database su `mysql02.core02.ogs.it`:**
   ```sql
   CREATE DATABASE IF NOT EXISTS ogs_web_sentinel
     CHARACTER SET utf8mb4
     COLLATE utf8mb4_unicode_ci;
   ```
3. **Configurare Virtualenv e Chromium + dipendenze di sistema Linux:**
   ```bash
   cd /home/ogs-sentinel/htdocs/sentinel.ogs.it
   python3.12 -m venv .venv
   source .venv/bin/activate
   pip install --upgrade pip
   pip install -r requirements.txt
   playwright install chromium
   sudo .venv/bin/playwright install-deps chromium
   ```
4. **Configurare `.env` di produzione:**
   ```bash
   cp .env.example .env
   chmod 600 .env
   # Impostare DATABASE_URL=mysql+pymysql://USER:PASS@mysql02.core02.ogs.it:3306/ogs_web_sentinel
   ```
5. **Attivare il servizio `systemd` (`deploy/ogs-sentinel.service`):**
   ```bash
   sudo cp deploy/ogs-sentinel.service /etc/systemd/system/ogs-sentinel.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now ogs-sentinel.service
   sudo systemctl status ogs-sentinel.service
   ```
6. **Configurare Nginx in CloudPanel:** adattare `deploy/nginx-vhost.conf` nella sezione *Vhost* del sito su CloudPanel e ricaricare Nginx (`sudo nginx -t && sudo systemctl reload nginx`).
