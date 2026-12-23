# OGS Web Integrity Sentinel (v3.1.5)

Sistema istituzionale di monitoraggio **anti-defacement**, analisi differenziale multi-lingua e verifica semantica contestuale tramite LLM per i portali web e le piattaforme operative dell'**OGS (Istituto Nazionale di Oceanografia e di Geofisica Sperimentale)**.

---

## Novità della Versione 3.1.5 (Schema DB v19)

- Separati gli errori pre-commit del cleanup: un path relativo legacy non
  risolvibile produce `409 Conflict` senza commit o staging; un errore di
  sicurezza dello staging produce `500` e tenta il restore dei move parziali.
  Se il restore non è completo, lo staging resta per la recovery. Questi casi
  pre-commit non registrano `cleanup_pending`.
- Il fix 3.1.4 per i path artifact relativi resta invariato. La purga fallita
  dopo un commit riuscito continua a restituire `200`/`204`, registra
  `cleanup_pending` nei log e conserva lo staging per la recovery.
- `cleanup_pending` resta esclusivamente nei log post-commit e non è un campo
  delle risposte API.
- App **3.1.5**, schema **v19** invariato, nessuna migrazione e nessun campo API
  nuovo; nessuna modifica UI né a `tailwind.css`. Asset cache-buster CSS/JS
  aggiornati a `?v=3.1.5`.
- Rollback app-only 3.1.5 → 3.1.4: procedere solo dopo aver verificato che non
  ci siano staging pendenti o interventi manuali da completare. Non eseguire
  downgrade dello schema.

### Separazione release

| Versione | File e hunk/intervallo consegnato | Contenuto |
|---|---|---|
| 3.1.2 preesistente | `security_check.py:19,58,127-129`; `scanner_service.py:351-379,440-450`; `scans.py:418-419`; `schemas/site.py:61,129`; test `severe_only_llm`. | Baseline già presente nel working tree; non riscritta né inclusa nei patch 3.1.3–3.1.5. |
| 3.1.3 | `artifact_cleanup.py:423-620` (`ArtifactCleanup` lifecycle e `recover_artifact_cleanups()`); `sites.py:223-357,563-660` (stage/commit/purge di `cleanup_site_history()` e `delete_site()`); `main.py:38-63` (`lifespan()` recovery); `app.js:1-3`, `index.html:7,1456` (riferimenti versione/cache); `tests/test_artifact_cleanup_transaction.py:466-654,681-715` (purge, recovery, manifest, lock e rollback); `README.md:68-111` (sezione, matrice e tracciabilità). | Transazione artifact stage → commit → purge e recovery. |
| 3.1.4 | `config.py:140-144` (`artifacts_base_path`); `crawler.py:456-469` (`capture_page_for_language`); `artifact_cleanup.py:132-266` (resolver e raccolta path), `451-528` (`_target_paths()`, `_externally_referenced_paths()` e preflight di `stage()`); `sites.py:301-313,608-620` (preflight 409); `main.py:74`, `app.js:2`, `index.html:7,1456`; test relativi in `tests/test_artifact_cleanup_transaction.py:76-153,416-465` e `test_detector_and_api.py:1224-1259,1260-1502,1644`; `README.md:35-65,92-101`. | Root assoluta, path nuovi assoluti e compatibilità sicura con path relativi legacy. |
| 3.1.5 | `artifact_cleanup.py:48-50,522-528,565-573` (`ArtifactCleanupPreflightError`, errore preflight e restore incompleto); `sites.py:301-337,608-647` (catch 409/500 nei due endpoint); `tests/test_artifact_cleanup_transaction.py:116-153,154-300,655-680`; `main.py:74`, `app.js:2`, `index.html:7,1456`, `test_detector_and_api.py:192,3626-3632`; `README.md:7-34,92-101`. | Distinzione tra 409 preflight e 500 staging/sicurezza. Nessuna modifica funzionale al resolver 3.1.4. |

---

## Novità della Versione 3.1.4 (Schema DB v19)

- Corretto il no-op silenzioso del cleanup quando i path artifact legacy nel DB
  sono relativi. I path relativi sono risolti solo tramite candidati confinati
  in `ARTIFACTS_DIR`; se almeno un path relativo non è risolvibile in sicurezza,
  il preflight interrompe l'operazione prima del commit e risponde `409`.
- Il crawler risolve la root artifact prima di costruire i path: le nuove scansioni
  salvano in DB path assoluti e normalizzati, anche con `ARTIFACTS_DIR` relativa.
- Path assoluti inesistenti sono registrati e ignorati; i path relativi legacy
  irrisolti sono invece bloccanti. Il preflight registra conteggi e un campione
  dei path con il relativo motivo. Path condivisi e protetti mantengono le policy
  esistenti.
- App **3.1.4**, schema **v19** invariato, nessuna migrazione e nessuna tabella,
  colonna o campo API nuovo. Una purga fallita dopo il commit mantiene la normale
  risposta `200`/`204`, registra `cleanup_pending` nei log e lascia lo staging
  alla recovery; non esiste un campo API `cleanup_pending`.
- Asset CSS/JS aggiornati a `?v=3.1.4`; nessuna modifica UI e `tailwind.css` non
  viene rigenerato.
- Rollback app-only 3.1.4 → 3.1.3: prima completare la recovery o l'intervento
  manuale sugli staging. La v3.1.3 non esegue il preflight dei path relativi e
  può tornare al no-op silenzioso; non rimuovere staging/manifest e non eseguire
  downgrade dello schema.

### Tracciabilità requisiti 3.1.4

| Requisito | File e impatto API/UI | Impatto DB / migrazione | Test e criterio di accettazione | Rollback |
|---|---|---|---|---|
| WS-314-PATH-ARTIFACTS | `config.py`, `crawler.py`, `artifact_cleanup.py`; nessun cambio UI o risposta API. | Nessuno; schema v19 e manifest invariati, nessuna migrazione. | Root assoluta; nuovi path DB assoluti; path relativi legacy risolti solo dentro `ARTIFACTS_DIR`. | Ripristino app-only dopo recovery; mantenere staging. |
| WS-314-PREFLIGHT | `artifact_cleanup.py`, `sites.py`; `409` pre-commit senza nuovi campi API. | Nessuno; nessuna migrazione. | Relativo irrisolto: righe e file intatti, nessuno staging; relativo valido: cleanup eseguito. | Ripristinare codice solo dopo verifica degli artifact legacy. |
| WS-314-README | `README.md`; documentazione, nessun impatto API/UI. | Nessuno; nessuna migrazione. | Versione, matrice transazione, rollback e compatibilità path coerenti. | Ripristino del solo README. |

---

## Novità della Versione 3.1.3 (Schema DB v19)

- Corretta la documentazione e la transazione di pulizia degli artifact:
  l'applicazione crea uno staging `.cleanup-*` con manifest, sposta i file
  rimovibili, committa il database e solo dopo purga lo staging.
- Se il commit DB fallisce, il rollback ripristina i file ai path originali e
  rimuove lo staging quando il ripristino è completo. Nessun artifact viene
  eliminato per un fallimento del commit.
- Se il commit riesce ma la purga fallisce, il DB resta committato, gli artifact
  residui rimangono in staging e viene registrato `cleanup_pending`. La recovery
  all'avvio riprende la purga; se fallisce una recovery pre-commit, ripristina
  invece i file. Non viene aggiunto un campo API `cleanup_pending`.
- Il manifest atomico contiene operazione, sito, scansioni e path relativi.
  Directory `.cleanup-*` senza manifest valido non vengono cancellate
  automaticamente: sono registrate per verifica manuale. Un crash dopo una purga
  parziale non recupera i file già eliminati, ma i file ancora in staging sono
  recuperati al riavvio.
- App **3.1.3**, schema **v19** invariato, nessuna migrazione; asset cache-buster
  CSS/JS aggiornati a `?v=3.1.3`.
- Rollback app-only 3.1.3 → 3.1.2: prima completare la recovery con la v3.1.3 o
  un intervento manuale documentato. Non eliminare directory `.cleanup-*` o
  manifest: il codice v3.1.2 non li riconosce. Anche le directory legacy senza
  manifest vanno lasciate per verifica manuale, non purgate automaticamente.

### Matrice transazione artifact (aggiornata in 3.1.4)

| Transazione / esito | DB | Artifact | API |
|---|---|---|---|
| Errore stage/sicurezza staging (3.1.5) | Invariato | Move parziali ripristinati; staging rimosso se completo, altrimenti resta per recovery | 500 |
| Path relativo non risolto (3.1.4) | Nessuna cancellazione; commit non eseguito | File intatti; nessuno staging | 409 Conflict |
| Errore commit | Rollback; invariato | Ripristinati ai path originali; staging rimosso se completo | 500 |
| Commit OK + purge OK | Cancellazione committata | Staging e file rimossi; file condivisi preservati | 200 cleanup / 204 sito |
| Commit OK + purge error | Cancellazione committata | Residui restano nello staging; recovery al riavvio | 200 cleanup / 204 sito |
| Crash prima del commit | Righe target presenti | Recovery ripristina lo staging | Nessuna risposta; recovery al riavvio |
| Crash dopo il commit | Righe target assenti | Recovery purga lo staging | Nessuna risposta; recovery al riavvio |
| Purga parziale | Cancellazione committata | File già purgati non recuperabili; residui in staging e recovery ripetibile | 200 cleanup / 204 sito |

### Tracciabilità requisiti 3.1.3

| Requisito | File e impatto API/UI | Impatto DB / migrazione | Test e criterio di accettazione | Rollback |
|---|---|---|---|---|
| WS-313-README | `README.md`; documentazione, nessun impatto API/UI. | Nessuno; nessuna migrazione. | Controllo versione, matrice e coerenza delle frasi restore/purge. | Ripristino del solo README. |
| WS-313-ARTIFACT-TRANSACTION | `artifact_cleanup.py`, `sites.py`; cleanup resta 200 e delete sito 204 anche con purge pendente; nessuna UI. | Nessuno; nessuna migrazione. | Commit fallito ripristina file; purge fallita conserva staging e registra `cleanup_pending`. | Recovery v3.1.3 prima del rollback codice. |
| WS-313-RECOVERY | `artifact_cleanup.py`, `main.py`; recovery all'avvio, nessun endpoint o UI nuovo. | Legge solo tabelle esistenti; schema v19, nessuna migrazione. | Crash prima/dopo commit, staging ignoto, manifest invalido e idempotenza. | Non rimuovere `.cleanup-*`; recovery v3.1.3 o intervento manuale. |

---

## Novità della Versione 3.1.2 (Schema DB v19)

- Per `autonomous_evidence_only`, un'evidenza security grave produce sempre il
  verdetto pagina SUSPICIOUS, anche senza invocare il modello semantico. Un
  risultato DEFACED resta prioritario; l'override, il motivo, l'esito semantico
  originale e l'esito del fallback sono tracciati nel JSON `security_check`.
  L'override impedisce la promozione automatica della baseline e viene neutralizzato
  dopo un'approvazione manuale.
- La nuova policy `severe_only_llm` (**Solo evidenze gravi con LLM**) invoca il
  fallback solo in presenza di evidenze gravi. Il suo verdetto determina l'esito
  security (CLEAN è mappato a COHERENT); un errore è fail-closed SUSPICIOUS.
  DEFACED semantico non viene degradato. Informativi, rimozioni e analisi
  incomplete non avviano il fallback né impongono da soli SUSPICIOUS. Una risposta
  CLEAN del fallback può consentire la promozione automatica alle condizioni
  configurate per il sito.
- Cleanup dello storico e cancellazione sito rimuovono artifact solo se non
  referenziati da altre scansioni o baseline. I path sono confinati in
  `ARTIFACTS_DIR`; path non sicuri e symlink sono ignorati, le scansioni in corso
  e quelle protette da baseline sono preservate. Il nuovo flusso stage → commit
  DB → purge ripristina gli artifact su rollback e conserva in staging quelli
  non purgati dopo un commit riuscito.
- Lo schema resta **v19**: nessuna migrazione o modifica alle colonne. La policy
  è un nuovo valore stringa compatibile con la colonna esistente. Per rollback
  del codice alla v3.1.1, prima convertire i siti che usano `severe_only_llm` a
  una policy supportata (per esempio `autonomous_evidence_only`); non eseguire
  downgrade dello schema. Aggiornare in deploy asset cache-buster a v3.1.2.

### Tracciabilità requisiti 3.1.2

| Requisito | Implementazione e impatto | DB / rollback | Verifica e criterio di accettazione |
|---|---|---|---|
| WS-312-R1 | `security_check.py`, `scanner_service.py`, `scans.py`; verdict, audit JSON e approvazione baseline. | Nessuna modifica DB; JSON esistente. | Test semantic COHERENT/DEFACED e fallback CLEAN/SUSPICIOUS/errore; nessuna promozione su override. |
| WS-312-R2 | `security_check.py`, `scanner_service.py`, `schemas/site.py`, `index.html`, `app.js`; nuova opzione API/UI. | Schema v19 invariato; prima di rollback convertire il valore nuovo. | Roundtrip POST/PATCH, valore invalido 422, fallback solo sui severi e fail-closed. |
| WS-312-R3 | `artifact_cleanup.py`, `sites.py`; cleanup storico e delete sito. | Nessuna modifica DB; rollback DB → restore, commit OK → purge post-commit, purge fallita → staging recuperabile. | Test file condivisi/protetti e transazione WS-313; nessuna perdita per rollback. |
| WS-312-R4 | `main.py`, template asset, test e README. | `TARGET_SCHEMA_VERSION = 19`; nessuna migrazione. | `/health` v3.1.2, asset CSS/JS con `?v=3.1.2`, suite test. |

---

## Novità della Versione 3.1.0 (Schema DB v19)

- Il nuovo default `autonomous_evidence_only` (**Autonomo - solo evidenze gravi**)
  viene assegnato a tutti i siti, anche esistenti. Solo i segnali gravi nuovi o
  variati attivano il fallback LLM per pagina e forzano SUSPICIOUS, anche se il
  fallback risponde CLEAN; errore o timeout richiedono revisione. Informativi,
  rimozioni e analisi incomplete non attivano il fallback né forzano da soli.
- Sono selezionabili anche `disabled`, `evidence_only` (**Tutte le evidenze**) e
  `autonomous`. Le ultime due usano il fallback per pagina su segnali informativi
  o incompleti; una sola rimozione non lo attiva. Le rimozioni accompagnano le
  altre evidenze e restano visibili nel dettaglio. In `evidence_only` il fallback
  è solo evidenza per il semantico; in `autonomous` il suo errore è fail-closed.
  La severità è fissa e distinta da `consider_suspicious_with_anomalies`.
- La migrazione v18 → v19 sovrascrive le policy precedenti: esportare la
  configurazione prima del rollout se occorre ripristinarla. Dopo backup e arresto
  usare `python -m app.core.migrations upgrade`. Per il rollback fermare l'app ed
  eseguire `python -m app.core.migrations downgrade --target-version 18` prima di
  ripristinare il codice v3.0.0: i valori `autonomous_evidence_only` diventano
  `autonomous`, mentre gli altri valori correnti restano invariati. Il downgrade
  non ricostruisce le assegnazioni precedenti all'upgrade; ripristinarle dal backup
  se necessario. Validare migrazione, configurazioni, traffico Qwen, notifiche e
  rollback in staging prima del rollout in produzione, poi monitorare gli esiti.
  Su SQLite, indici o trigger personalizzati sulla colonna policy possono bloccare
  la migrazione: verificare lo schema e rimuoverli solo dopo backup e valutazione.
  Una precedente inizializzazione v19 con colonna troppo corta viene corretta senza
  sovrascrivere le policy correnti.
- Nel dettaglio scansione le etichette sopra gli input della riga di filtro pagina sono rimosse, mantenendo placeholder e attributi `aria-label`.
- Nel form sito il campo Security-check usa lo stesso stile del campo lingua statica e sta nella riga immediatamente sopra Pianificazione Scansione (Cron).

## Novità della Versione 3.1.1 (Schema DB v19)

- Corretto il falso positivo di analisi incompleta: i link `<a>` oltre il limite non determinano incompletezza.
- `MAX_ELEMENTS` è 60 per tipo; per gli altri elementi security-relevant e per gli eventi oltre il limite l'analisi resta incompleta.
- Lo schema DB resta v19: non è necessaria alcuna migrazione per database già in v19. I database precedenti seguono la catena esistente; il rollback alla v3.1.0 richiede solo il ripristino del codice.

## Novità della Versione 3.0.0 (Schema DB v18)

- `security_check_policy` è configurabile per sito: `disabled` non esegue il controllo;
  `evidence_only` invia le evidenze all'analisi semantica senza forzare l'esito;
  `autonomous` può imporre SUSPICIOUS per indicatori severi nuovi o variati e per il
  risultato del fallback. È distinta da `consider_suspicious_with_anomalies`.
- Il controllo confronta staticamente HTML corrente e baseline, senza eseguire il
  contenuto né visitare URL presenti in esso. Il crawler Playwright continua invece
  a renderizzare le pagine. I dati e gli estratti forniti ai modelli sono non fidati;
  il rilevamento è euristico e gli input limitati possono richiedere revisione.
- Per segnali incerti è effettuata una chiamata Qwen **per pagina**, prima della
  decisione sulla promozione, usando la configurazione del provider esistente.
  In modalità autonoma un errore o timeout del fallback richiede revisione
  (fail-closed). Le promozioni automatiche rimangono soggette alla configurazione
  del sito e non avvengono su risultati forzati SUSPICIOUS. La creazione immediata
  della prima baseline resta invariata, anche se il controllo la segnala sospetta.
- La migrazione v17 → v18 imposta `autonomous` per i siti esistenti; la v18 → v19
  successiva passa tutti i siti al nuovo default `autonomous_evidence_only`. Dopo
  backup e arresto dell'applicazione usare `python -m app.core.migrations upgrade`.
  Per il rollback all'ultima versione precedente fermare l'app e usare
  `python -m app.core.migrations downgrade --target-version 17` prima di ripristinare
  il codice precedente: policy e report security vengono eliminati. Per tornare solo
  a v18 la nuova policy viene convertita in `autonomous`, senza alterare gli altri valori.
  Conservare un backup verificato. Provare migrazione, configurazioni, traffico Qwen,
  notifiche e rollback in staging; dopo approvazione ripetere il rollout in produzione
  monitorando revisioni e promozioni delle baseline.

## Novità della Versione 2.9.14 (Schema DB v17)

- Nel dettaglio scansione i filtri delle pagine sono nella riga sotto le intestazioni della tabella, come nella dashboard; il contatore rimane sotto la tabella.

## Novità della Versione 2.9.13 (Schema DB v17)

- Nel form sito le soglie euristica e visuale e la policy LLM sono affiancate su tre colonne desktop.
- Nel dettaglio scansione i filtri client-side su URL, lingua/ruolo/agent/referer, HTTP, diff/pHash, verdetto e rischio si combinano con AND; contatore e pulsante di azzeramento restano disponibili durante il refresh. I filtri numerici accettano un minimo o un intervallo inclusivo: per diff/pHash basta che uno dei due valori corrisponda.

## Novità della Versione 2.9.12 (Schema DB v17)

- Ogni sito può configurare `consider_suspicious_with_anomalies`, attivo per default: una risposta LLM COHERENT con motivi di revisione diventa SUSPICIOUS. Disattivandolo resta il verdetto originale, anche per HTML non disponibile o contenuto opaco/troncato; ciò può consentire la promozione automatica a baseline se abilitata. Errori dell'API continuano a produrre SUSPICIOUS.
- La migrazione v16 → v17 aggiunge il parametro con default attivo per i siti esistenti. Dopo backup e arresto dell'applicazione, usare `python -m app.core.migrations upgrade` per avanzare; per il rollback eseguire `python -m app.core.migrations downgrade --target-version 16` prima di ripristinare il codice precedente. Il downgrade elimina le impostazioni del parametro.

## Novità della Versione 2.9.11 (Schema DB v16)

- Quando è prevista l'analisi LLM, il sistema estrae staticamente indicatori limitati dall'HTML acquisito e dal diff, inclusi script, eventi, collegamenti e incorporamenti: gli estratti sono dati non fidati, mai codice eseguito dall'estrattore o istruzioni per il modello. La precedente acquisizione con Playwright continua a renderizzare la pagina ed eseguirne gli script.
- Con il parametro di revisione attivo, i casi con istruzioni sospette, script opachi, contenuto troncato o HTML non disponibile richiedono revisione manuale e non possono essere automaticamente classificati COHERENT. Il rilevamento è euristico: non garantisce l'immunità dalla prompt injection e non cambia le soglie che decidono se invocare l'LLM; script invisibili da soli potrebbero quindi non attivare l'analisi.

## Novità della Versione 2.9.10 (Schema DB v16)

- Durante una scansione RUNNING la dashboard nasconde Elimina baseline, Pulizia storico ed Elimina; alla conclusione riappaiono per gli amministratori. Le azioni mantengono `x-show`, come gli altri pulsanti.
- Anche nella vista storico la pulizia è nascosta durante una scansione RUNNING. Lo stato usa l'ultima scansione del sito e le scansioni RUNNING già note nello storico, aggiornate dal polling.

## Novità della Versione 2.9.9 (Schema DB v16)

- Tailwind CSS 3.4.17 viene compilato in `app/static/tailwind.css` a partire da `app/static/src/tailwind.css`; il CSS generato è incluso nel repository e servito come file statico. Per rigenerarlo servono Node.js 18+ e npm: eseguire `npm ci` e `npm run build:css`; durante lo sviluppo è disponibile `npm run watch:css`.
- La scansione delle classi comprende `app/templates/**/*.html` e `app/static/**/*.js`, incluse le classi letterali usate nei binding Alpine. Le classi Tailwind costruite dinamicamente non sono usate; le classi delle funzioni dinamiche sono stringhe complete nel JavaScript.
- Il template non usa più il Play CDN Tailwind. Alpine.js 3.14.3 resta caricato dal CDN. Node/npm sono necessari solo per build e sviluppo, non nel container/server runtime; il deployment deve includere il CSS generato.
- La suite verifica presenza, contenuto e serving HTTP del CSS generato. Lo schema database resta v16.

## Novità della Versione 2.9.8 (Schema DB v16)

- Nella dashboard, **Scansiona Ora/Elimina baseline**, **Storico/Pulizia storico** e **Modifica/Elimina** sono disposti in tre colonne verticali con larghezza uniforme all'interno di ciascuna colonna.
- La protezione dalla pulizia dello storico si basa solo sulle righe `ScanPageResult` i cui percorsi degli artefatti coincidono con quelli di una `PageBaseline` attuale dello stesso sito e URL. I flag `is_baseline_created`, `baseline_promoted` e il testo di approvazione manuale, da soli, non proteggono più scansioni storiche non collegate alle baseline correnti.
- Se le baseline vengono eliminate, tutte le scansioni non `RUNNING` diventano selezionabili. Quando una nuova scansione crea o promuove una baseline, resta protetta solo se i suoi artefatti sono quelli ancora referenziati dalla baseline corrente; i risultati storici non vengono modificati. La selezione e `cleanup-history` condividono lo stesso criterio.
- Nessuna modifica allo schema DB v16.

## Novità della Versione 2.9.7 (Schema DB v16)

- La dashboard aggiunge **Elimina baseline**, riservato ad Admin, con conferma esplicita e riepilogo del numero di baseline e URL interessati. L'azione elimina solo le righe `PageBaseline` del sito: scansioni, risultati, distribuzioni e file degli artefatti restano invariati. L'operazione è irreversibile; scansioni future possono ricreare le baseline.
- La cancellazione è disponibile tramite `POST /api/v1/sites/{site_id}/delete-baselines`; restituisce conteggi di righe eliminate, URL distinti, scansioni invariate e baseline residue. La richiesta è idempotente e non richiede una migrazione.
- I dettagli storici continuano a usare gli snapshot `baseline_*` salvati nei risultati, anche dopo la rimozione delle baseline correnti. Se un sito non ha più righe `PageBaseline`, la pulizia dello storico considera selezionabili tutte le scansioni non `RUNNING`; quando esistono baseline correnti continua a proteggerne le scansioni sorgente.
- Il pulsante **Pulizia storico** in dashboard e storico condivide font, dimensione e padding.

## Novità della Versione 2.9.6 (Schema DB v16)

- Nello Storico Scansioni, **Pulizia storico** mantiene stile e larghezza del pulsante dashboard ed è attivo solo per Admin quando è selezionata almeno una scansione eliminabile. Selezioni assenti o non più valide non generano richieste.
- La colonna **PARAMETRI SCANSIONE** riporta i valori distinti registrati in `scan_page_results` per la scansione: lingue (inclusa quella statica), agent e referer. Agent vuoti e `N/D` sono esclusi; un referer vuoto/null conta come una variante **Diretto**, mentre i valori referer non vuoti sono conteggiati distintamente. I valori vengono confrontati dopo trim, mantenendo distinte le differenze di maiuscole/minuscole. Se i risultati o i valori non sono disponibili viene mostrato `N/D`.
- Nel dettaglio, **Agent random utilizzati** e **Referer random utilizzati** usano gli stessi criteri e conteggiano tutte le pagine e lingue della scansione, non i valori configurati.
- I riepiloghi vengono aggregati lato server sulla sola pagina di scansioni richiesta; non sono aggiunte colonne o migrazioni e lo schema resta v16.

## Novità della Versione 2.9.5 (Schema DB v16)

- Nella dashboard i pulsanti **Storico/Pulizia storico** e **Modifica/Elimina** hanno larghezza uniforme per colonna. **Pulizia storico** mantiene lo sfondo di **Storico** e il colore del testo di **Elimina**; resta visibile solo ad Admin.
- La selezione dello storico non dipende dall'esito: sono selezionabili le scansioni `COMPLETED`, `WARNING`, `FAILED` e `CANCELLED` che non sono `RUNNING` e non contengono una riga di risultato sorgente baseline. Sono protette le righe con `is_baseline_created`, `baseline_promoted`, approvazione manuale storica, oppure i path che corrispondono alla baseline corrente per coprire i record legacy.
- La protezione non si estende a tutte le scansioni che hanno la stessa URL: si conserva la scansione che ha creato/promosso la baseline, senza bloccare le osservazioni successive sulla stessa pagina. La pulizia Admin completa usa lo stesso criterio e comunica scansioni eliminate, mantenute per protezione e saltate perché in corso. I dati e gli artefatti della baseline restano intatti.
- Il caricamento della selezione è associato al sito e alla richiesta history attiva; risposte obsolete o fallite non lasciano checkbox selezionabili su dati vecchi. Non è richiesta una migrazione: lo schema resta v16.

## Novità della Versione 2.9.4 (Schema DB v16)

- Nei moduli di creazione e modifica sito, `never_monitor_pages` salva URL assolute o percorsi relativi alla root, normalizzati e deduplicati come le pagine fisse. URL esterne o non valide e liste oltre 100 elementi restituiscono errore HTTP 422. L'elenco è opzionale e per default vuoto.
- Le pagine escluse vengono rimosse dal campionamento casuale prima di applicare `max_pages`. Le pagine fisse mantengono priorità anche se presenti in `never_monitor_pages`; se non rimangono pagine casuali né fisse, la scansione termina senza catture e senza fallback alla root.
- La pulizia Admin dello storico è disponibile dalla dashboard (tutto lo storico) e dalla vista storico (solo righe selezionate, anche attraverso pagine diverse). Le scansioni `RUNNING` vengono saltate; una scansione che contiene almeno una pagina baseline è saltata per intero. Sono protette le URL presenti in `PageBaseline` o promosse in passato da `ScanPageResult.baseline_promoted`, indipendentemente dalla lingua. I record baseline e gli artefatti su disco non vengono eliminati.
- `POST /api/v1/sites/{site_id}/cleanup-history` accetta `{"mode":"all"}` oppure `{"mode":"selected","scan_ids":[...]}` ed è riservato ad Admin. La risposta riporta `requested`, `deleted`, `skipped_protected`, `skipped_running` e `protected_pages`. `GET /api/v1/sites/{site_id}/scans/cleanup-selection` fornisce l'idoneità di tutte le scansioni per il selettore multipagina.
- La migrazione incrementale `v15 → v16` aggiunge `monitored_sites.never_monitor_pages` come JSON non nullo con backfill `[]`; il downgrade `v16 → v15` rimuove la colonna. Le migrazioni usano gli adattamenti esistenti per SQLite, MySQL 8+ e MariaDB 13+.

## Novità della Versione 2.9.3 (Schema DB v15)

- Le notifiche sono previste solo per esiti diversi da `CLEAN`, con lista di distribuzione esistente e almeno un destinatario non vuoto. `FAILED` viene notificato come `ALERT`; `CANCELLED` viene notificato solo se aveva già un esito non-CLEAN. Le scansioni `CLEAN`, le liste assenti e le liste senza destinatari non generano messaggi.
- In `development` non viene contattato SMTP: viene salvata la preview HTML e testuale prodotta dallo stesso builder e dallo stesso filtro pagine usati per l'invio in staging/produzione. La preview è disponibile via API solo quando i relativi criteri di notifica sono soddisfatti.
- Ogni `scan_page_results` conserva i path, hash, data e autore della baseline usata nel confronto. `source=baseline` sugli endpoint artefatti usa questi snapshot, anche dopo una promozione successiva; i record precedenti senza snapshot ripiegano sulla baseline corrente.
- La migrazione incrementale `v14 → v15` aggiunge colonne nullable per snapshot e preview testuale; il downgrade `v15 → v14` le rimuove. Lo schema v15 è compatibile con le migrazioni SQLite, MySQL 8+ e MariaDB 13+.

## Novità della Versione 2.9.2 (Schema DB v14)

- Solo il ruolo **Admin** può creare siti, anche tramite `POST /api/v1/sites`; Operator mantiene i permessi esistenti di modifica e scansione, mentre l'eliminazione resta riservata ad Admin. Il pulsante **+ Aggiungi Sito** resta visibile ma disabilitato per Operator.
- I campi cron sono interpretati nel fuso IANA `Europe/Rome` per default, sia dalla validazione sia dallo scheduler. Per cambiarlo impostare `SCHEDULER_TIMEZONE` in `.env` o nell'ambiente, ad esempio `America/New_York`; i valori cron restano invariati e gli orari locali seguono le regole DST gestite da APScheduler. Riavviare l'app dopo aver cambiato il fuso.
- Il pannello ispettivo di diff si apre in un popup con scroll interno e chiusura tramite pulsante, click sullo sfondo o `Esc`. Mantiene diff/artefatti, analisi LLM, approvazione baseline e confronto screenshot. Le immagini attuale e baseline hanno le stesse classi di ridimensionamento proporzionale e contenitori scorrevoli.
- Il pulsante **? Help**, accessibile a tutti gli utenti autenticati, carica la versione installata del README da `GET /api/v1/help/readme`; il contenuto è mostrato in un popup scorrevole. Se il file non è incluso nell'installazione, l'interfaccia espone un messaggio di indisponibilità.
- Nessuna modifica allo schema database v14.

## Novità della Versione 2.9.1 (Schema DB v14)

- Lo storico calcola `Lingua: N` dalle lingue randomiche effettivamente presenti nei risultati; se una scansione non ha ancora risultati, usa il conteggio configurato nello snapshot della scansione. La lingua statica resta esclusa e le scansioni senza dati né configurazione mostrano `N/D`.
- Nel dettaglio, **Lingue random usate** mostra fino a cinque lingue uniche nell'ordine di comparsa, escludendo la lingua statica; eventuali ulteriori lingue sono indicate con `+M altre`.
- Il pulsante **+ Aggiungi Sito** resta visibile ma disabilitato per Operator, con spiegazione accessibile; è attivo per Admin. La protezione è intenzionalmente solo UI in questa revisione: l'API di creazione sito mantiene la policy esistente e continua ad accettare Admin e Operator.
- Nessuna modifica allo schema database v14.

## Novità della Versione 2.9.0 (Schema DB v14)

- Lingue randomiche, agent e referer vengono estratti nuovamente per ogni pagina; la lingua statica resta sempre inclusa. Una singola selezione di agent/referer è condivisa dalle varianti linguistiche della stessa pagina. Le selezioni sono distinte e limitate al conteggio configurato e alla dimensione dei cataloghi; con conteggio agent 0 si usa lo User-Agent Sentinel, con referer 0 la navigazione è diretta.
- Ogni cattura continua a salvare lingua, agent e referer effettivi in `scan_page_results`. Il dettaglio mostra per ciascuna pagina il riepilogo delle varianti effettivamente usate e mantiene i valori sulla singola riga di cattura. `languages_used` registra l'unione delle lingue effettivamente acquisite; scansioni senza risultati o non completate mostrano `N/D` per il totale lingue.
- Lo Storico Scansioni usa la colonna **N. PARAMETRI CASUALI** con `Lingua: N`, `Agent: N` e `Referer: N`. Il conteggio lingua esclude la lingua statica e deriva dalle lingue realmente registrate; agent e referer riflettono i conteggi configurati al momento dell'avvio.
- La migrazione idempotente `v13 -> v14` aggiunge a `scan_executions` la lingua statica e i conteggi configurati, così il riepilogo resta coerente con la configurazione storica. I vecchi record vengono backfillati dai dati selezionati salvati e, dove assenti, dalla configurazione del sito disponibile al momento della migrazione. Il rollback `v14 -> v13` rimuove i quattro campi.
- La selezione avviene durante l'elaborazione sequenziale di ogni pagina; la cancellazione cooperativa viene verificata prima di iniziare ciascuna cattura.

## Novità della Versione 2.8.6 (Schema DB v13)

- La dashboard mostra la versione applicativa letta da `/health`; i siti sono ordinati per criticità (ALERT, WARNING, RUNNING, FAILED, CANCELLED, CLEAN, N/D), poi per nome e ID.
- La tabella dashboard filtra client-side per stato, testo del sito (nome, URL o contesto) e data dell'ultima scansione: tutte, 24 ore, 7 giorni, oltre 7 giorni o mai scansionati. I filtri si combinano; **Azzera filtri** ripristina la vista completa.
- Il checkbox **Salva pagine COHERENT come baseline** è accanto al campo Referer; la tabella dettaglio evidenzia con **Nuova baseline** le righe promosse manualmente o automaticamente, distinguendole dalla baseline iniziale.
- La migrazione v12 → v13 aggiunge `scan_page_results.baseline_promoted`, un flag persistente per identificare la riga promossa senza interpretare testo libero; default falso e rollback v13 → v12.

## Novità della Versione 2.8.5 (Schema DB v12)

- Il flag sito `save_coherent_as_baseline` è disattivato per default. Se attivo, una pagina già valutata dall'LLM come `COHERENT`, purché non sia la baseline iniziale, aggiorna subito la baseline prima della pagina successiva; il flag non attiva l'LLM.
- Approvazione manuale e salvataggio automatico sostituiscono sempre il record della lingua statica con gli artefatti della pagina valutata, anche se acquisita in una lingua randomica. L'autore automatico è `auto-coherent`; la baseline iniziale non viene riscritta per la stessa valutazione. Una successiva variante COHERENT può sostituirla. Questa scelta può far variare lingua e contenuti della baseline condivisa.
- Le soglie diff/pHash continuano ad attivare l'LLM anche quando `evaluate_random_languages_with_llm` è disattivo; il toggle controlla anche l'attivazione per nuovi domini e assenza di baseline statica.
- La migrazione v11 → v12 aggiunge il flag non nullo con default falso; il rollback lo rimuove.

## Novità della Versione 2.8.4 (Schema DB v11)

- Nel dettaglio e nello storico, agent e referer lunghi vanno a capo; la colonna Ispeziona resta accessibile anche con scorrimento orizzontale su schermi ridotti.
- La form di scansione descrive agent e referer, i valori 0 e 1 e la selezione casuale condivisa tra pagine e lingue.
- In **Impostazioni generali**, Admin e Operator possono usare **Test invio** per verificare la lista senza modificarla. `POST /api/v1/distribution-lists/{list_id}/test-send` restituisce destinatari, ambiente, messaggio, `success` e `mode`: `disabled` in development (nessun invio o anteprima), `sent` in staging/production. Errori SMTP restituiscono 502; una lista vuota 422 e una lista inesistente 404. Vengono usati gli override SMTP dell'ambiente attivo con fallback ai valori `SMTP_*`.
- Nessuna modifica allo schema database v11.

## Novità della Versione 2.8.3 (Schema DB v11)

- Ogni sito configura da 0 a 20 agent e referer: all'avvio della scansione sono estratti senza duplicati dai cataloghi in `app/core/agents.py` e `app/core/referers.py`, conservati nello storico e applicati a tutte le combinazioni pagina/lingua. Le acquisizioni possono essere numerose: non è imposto un limite al loro prodotto.
- Zero agent usa lo User-Agent Sentinel; zero referer, come la navigazione diretta, non invia l'header e viene salvato come stringa vuota. Storico e dettaglio mostrano le varianti; i risultati storici privi di dati mostrano N/D.
- La baseline statica esistente resta condivisa: la prima variante statica la crea se assente, tutte le altre sono confrontate con essa. Differenze legittime tra agent o referer possono quindi generare segnalazioni.
- La migrazione `v10 -> v11` aggiunge i conteggi al sito, le selezioni alla scansione e i valori effettivi ai risultati; il rollback elimina questi dati.

## Novità della Versione 2.8.2 (Schema DB v9)

- Tier 1 invoca l'LLM quando `diff_ratio >= diff_threshold` oppure la distanza visiva pHash è `> 8`; il confronto inclusivo della soglia testuale e il trigger pHash si applicano anche alle lingue randomiche, indipendentemente da `evaluate_random_languages_with_llm`.
- Un pHash oltre soglia attiva la revisione anche con testo normalizzato identico. I nuovi domini esterni continuano a seguire i trigger esistenti; nessuna modifica allo schema DB.

## Novità della Versione 2.8.2 (Schema DB v9)

- Nuovo parametro sito  (default 8): attiva l'analisi LLM quando la distanza visiva pHash raggiunge o supera la soglia configurabile.
- La soglia diff rimane inclusiva (); la soglia pHash è anch'essa inclusiva (), quindi un valore uguale alla soglia attiva l'analisi.
- Sia le lingue statiche che quelle randomiche rispettano le due soglie numeriche; il toggle  non neutralizza i trigger espliciti  o .
- Le lingue randomiche non creano righe ; il confronto avviene sempre rispetto alla baseline statica di riferimento.
- I nuovi domini esterni continuano a comportarsi secondo il comportamento esistente, attivando la revisione indipendentemente dalle soglie numeriche.

## Novità della Versione 2.8.2 (Schema DB v9)

- Nuovo parametro sito `phash_threshold` (default 8): attiva l'analisi LLM quando la distanza visiva pHash raggiunge o supera la soglia configurabile.
- La soglia diff rimane inclusiva (`>=`); la soglia pHash è anch'essa inclusiva (`>=`), quindi un valore uguale alla soglia attiva l'analisi.
- Sia le lingue statiche che quelle randomiche rispettano le due soglie numeriche; il toggle `evaluate_random_languages_with_llm` non neutralizza i trigger espliciti `diff_ratio >= site.diff_threshold` o `visual_diff_distance >= site.phash_threshold`.
- Le lingue randomiche non creano righe `PageBaseline`; il confronto avviene sempre rispetto alla baseline statica di riferimento.
- I nuovi domini esterni continuano a comportarsi secondo il comportamento esistente, attivando la revisione indipendentemente dalle soglie numeriche.

## Novità della Versione 2.8.1 (Schema DB v9)

- Sostituito `datetime.UTC` con `datetime.timezone.utc` per la compatibilità con Python 3.10+; lo schema database rimane invariato alla versione v9.

## Novità della Versione 2.8.0 (Schema DB v9)

- La pianificazione usa i cinque campi `cron_minute`, `cron_hour`, `cron_day`, `cron_month` e `cron_day_of_week`, con valori, liste, intervalli e periodicità `*/N`. Il default è `0 * * * *`; i job usano UTC. I giorni numerici vanno da 0 (lunedì) a 6 (domenica) e giorno del mese e giorno della settimana devono essere entrambi soddisfatti, come in APScheduler.
- La migrazione `v8 -> v9` converte gli intervalli rappresentabili; gli altri usano `0 * * * *` e generano un avviso nei log. I nuovi cron sono allineati all'orologio e non all'istante di avvio del vecchio intervallo. Il rollback `v9 -> v8` rimuove i campi cron mantenendo `scan_interval_minutes`; eventuali modifiche cron non vengono convertite in intervalli.
- Il flag `is_active` continua ad abilitare o disabilitare il job senza cancellare la configurazione cron. `scan_interval_minutes` rimane per compatibilità dati e API ma non determina più la pianificazione.

## Novità della Versione 2.7.2 (Schema DB v8)

- Le modali di aggiunta e modifica sito sono organizzate nei tab **Sito** e **Scansione**, con allineamento e scorrimento adattati ai viewport ridotti.
- Il campo **Notifica a** si trova alla fine del tab **Sito**.

## Novità della Versione 2.7.1 (Schema DB v8)

- In `ENVIRONMENT=development` l'iframe sandbox dell'anteprima viene montato dinamicamente con il `srcdoc` valorizzato; le anteprime HTML vuote non vengono mostrate.
- Le notifiche contengono due tabelle: la riga completa dello **Storico Scansioni**, inclusi durata e link diretto `/?site_id=...&scan_id=...`, e le sole righe con difformità del **Dettaglio Scansione**. Anche il testo alternativo include durata, link e ruolo delle lingue.

## Novità della Versione 2.7.0 (Schema DB v8)

- In `ENVIRONMENT=development` le notifiche non sono inviate via SMTP: l'anteprima HTML è salvata con la scansione e mostrata automaticamente nella console, una volta per scheda del browser. L'anteprima è isolata in un iframe sandbox e si chiude con **Chiudi**.
- In `staging` e `production` l'invio SMTP rimane attivo se configurato. In `.env` o `.env.example` usare i parametri base `SMTP_*`, oppure gli override `DEVELOPMENT_SMTP_*`, `STAGING_SMTP_*`, `PRODUCTION_SMTP_*` per l'ambiente attivo: un override impostato prevale sul valore base, anche se vuoto o `false`. Lasciare commentati quelli non utilizzati; le password devono rimanere fuori dal repository. `APP_PUBLIC_BASE_URL` deve indicare l'URL pubblico della console.
- La migrazione `v7 -> v8` aggiunge i campi nullable dell'anteprima a `scan_executions`; il rollback `v8 -> v7` elimina le anteprime salvate.

## Novità della Versione 2.6.0 (Schema DB v7)

- In **Settings → Impostazioni generali**, Admin e Operator gestiscono liste di distribuzione email; una lista associata a un portale non può essere eliminata. Viewer può consultarle.
- Il campo **Notifica a** associa facoltativamente una lista a ciascun sito. Una scansione completata con esito `WARNING` o `ALERT` genera un'email con riepilogo, sole pagine difformi e link diretto; le scansioni `CLEAN`, interrotte o fallite non generano notifiche.
- La migrazione `v6 -> v7` introduce le liste e l'associazione ai siti; il rollback `v7 -> v6` elimina queste configurazioni.
- Configurare tramite variabili d'ambiente `SMTP_HOST` (vuoto disabilita l'invio), `SMTP_PORT` (25), `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_USE_TLS` (STARTTLS, default `false`), `SMTP_USE_SSL` (default `false`), `SMTP_TIMEOUT_SECONDS` (20), `SMTP_FROM_EMAIL` (`ogs-web-sentinel@ogs.it`), `SMTP_FROM_NAME` (`OGS Web Integrity Sentinel`) e `APP_PUBLIC_BASE_URL` (default `http://127.0.0.1:8000`). Usare l'URL pubblico effettivo e scegliere TLS oppure SSL secondo il server SMTP. Gli errori SMTP sono registrati nei log e non cambiano l'esito della scansione.

## Novità della Versione 2.5.0 (Schema DB v6)

- `analyze_with_qwen` invia `POST /chat/completions` a `QWEN_API_BASE_URL` anche con `QWEN_API_KEY` vuota, omettendo l'header `Authorization`: sono così supportati gateway LLM interni/on-premise senza autenticazione Bearer.
- Se `QWEN_API_BASE_URL` non è configurata, il risultato richiede una revisione manuale. Lo schema database rimane alla revisione **v6**, senza nuove migrazioni.

## Novità della Versione 2.4.0 (Schema DB v6)

- Ogni sito può configurare fino a 100 pagine fisse, espresse come URL interne o percorsi relativi: vengono normalizzate, deduplicate e controllate a ogni scansione.
- `max_pages` indica il numero di pagine aggiuntive campionate casualmente tramite crawling, escluse le pagine fisse. Con valore `0` vengono verificate solo le pagine fisse; se non sono configurate, viene verificata l'URL radice.
- La migrazione incrementale `v5 -> v6` aggiunge `fixed_pages` con backfill a lista vuota; è disponibile il rollback `v6 -> v5`.

### Funzionalità delle versioni precedenti

- Gli errori Entra ID `access_denied` e `AADSTS50105` per l'assegnazione applicativa reindirizzano alla pagina di login con il messaggio di accesso negato.
- Una riga già approvata manualmente non può essere approvata una seconda volta; il controllo è applicato sia nella console che nell'API.
- Il dettaglio di una scansione `RUNNING` consente di interrompere esattamente quella scansione tramite `POST /api/v1/scans/{scan_id}/stop`, riservato ad Admin e Operator.
- Lo schema database rimane alla revisione **v5**, senza nuove migrazioni.

### Funzionalità delle versioni precedenti

1. **Catalogo Completo Coppie Lingua-Stato BCP-47 (`app/core/locales.py`)**
   - Oltre 160 coppie lingua-stato internazionali standard CLDR (`ll-CC`, es. `en-US`, `it-IT`, `fr-FR`, `de-DE`, `es-ES`, `ja-JP`, `zh-CN`, `ar-SA`, ecc.) riconosciute nativamente da Chromium/Playwright.
   - Nuovo endpoint REST autenticato `GET /api/v1/sites/languages` per popolare dinamicamente i selettori della console web.

2. **Modello a Lingua Statica di Riferimento + Lingue Randomiche (`static_language` e `random_languages_count`)**
   - Ogni sito monitorato definisce:
     - **`static_language`** (default `en-US`): unica lingua-stato per cui viene acquisita, mantenuta e approvata la `PageBaseline` di riferimento del portale.
     - **`random_languages_count`** (default `2`, range `0..50`): numero di lingue-stato aggiuntive estratte casualmente a ogni scansione dall'intero catalogo BCP-47 (escludendo la lingua statica).
   - Le catture randomiche vengono confrontate con la baseline statica; l'approvazione manuale o il salvataggio automatico COHERENT possono sostituirne il contenuto, senza creare un record per la lingua randomica.
   - L'**LLM esterno** analizza i confronti in modalità `RANDOM_LANGUAGE_VS_STATIC_BASELINE` secondo le soglie e il flag descritti sopra.

3. **Migrazione Incrementale Database (`v3 -> v4`)**
   - Revisione schema `TARGET_SCHEMA_VERSION = 4` in `app/core/migrations.py` con aggiunta idempotente di `static_language` (`VARCHAR(16) NOT NULL DEFAULT 'en-US'`) e `random_languages_count` (`INT NOT NULL DEFAULT 2`) su `monitored_sites`, backfill difensivo delle righe esistenti e supporto completo al rollback `v4 -> v3`.

4. **Console Web Aggiornata (`v2.1.0`)**
   - Modale sito con filtro rapido e menu a tendina per la **Lingua-Stato Statica di Riferimento** (default `en-US`) e selettore numerico per il **Numero di Lingue Randomiche** (default `2`).
   - Vista dettaglio scansione con badge distintivi per lingua di riferimento e lingue randomiche, confronto visivo side-by-side e approvazione delle variazioni sulla baseline statica.

5. **Ruoli Applicativi Microsoft Entra ID Obbligatori**
   - Solo gli account istituzionali con almeno un ruolo applicativo esplicito tra `Admin`, `Operator` e `Viewer` possono accedere alla console e alle API. Ruoli assenti o non validi vengono rifiutati senza assegnazioni automatiche; restano invariati l'accesso `X-API-Key` e il bypass locale di sviluppo.
   - Il callback OIDC reindirizza gli account senza ruolo a `/?auth_error=unauthorized_role` e la console mostra il motivo del rifiuto.

6. **Approvazione Baseline Vincolata alle Variazioni**
   - La baseline iniziale non può essere riapprovata dalla schermata di dettaglio e l'approvazione è consentita per risultati con differenze testuali, euristiche o visive effettive.
   - La regola è applicata sia nell'interfaccia sia nell'endpoint REST di approvazione.

7. **Interruzione Cooperativa delle Scansioni (`v4 -> v5`)**
   - La revisione `TARGET_SCHEMA_VERSION = 5` aggiunge `scan_executions.cancel_requested` con migrazione incrementale e rollback.
   - Gli operatori possono interrompere una scansione `RUNNING` dalla dashboard o dallo storico; l'avvio duplicato sullo stesso sito viene rifiutato. Crawler e analisi rispettano la richiesta in modo cooperativo e registrano lo stato `CANCELLED`.
   - All'avvio, le scansioni rimaste `RUNNING` da un precedente processo vengono marcate `FAILED`.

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