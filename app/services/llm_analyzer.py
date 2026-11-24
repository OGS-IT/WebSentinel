"""Tier 2 Semantic Anti-Defacement Analyzer powered by Qwen OpenAI-compatible API."""

import json
import logging
from typing import Literal

import httpx
from pydantic import BaseModel, Field, field_validator

from app.core.config import Settings, get_settings

logger = logging.getLogger(__name__)

INSTITUTIONAL_SYSTEM_PROMPT = """Sei un analista senior di cybersecurity e integrità dei contenuti web incaricato di proteggere i portali ufficiali e le piattaforme operative dell'OGS (Istituto Nazionale di Oceanografia e di Geofisica Sperimentale), ente pubblico di ricerca italiano attivo nei settori dell'oceanografia, geofisica, sismologia, ricerca polare e marina, nonché nella gestione di reti di rilevamento e flussi di interscambio dati con enti partner (es. Protezione Civile, ministeri, consorzi scientifici).

Il tuo compito è analizzare le modifiche rilevate (o il contenuto renderizzato per lingue specifiche) su un sito OGS e stabilire con precisione se si tratta di un aggiornamento legittimo oppure di un'alterazione malevola / defacement.

CONTESTO OPERATIVO SPECIFICO DEL SITO:
Nel payload utente riceverai il campo `site_context_description`, che descrive la funzione operativa specifica del sito monitorato (ad esempio: portale istituzionale, piattaforma di scambio dati con enti esterni, dashboard di rilevamento sensori ambientali/sismologici/oceanografici, portale di progetto scientifico).
Devi valutare la coerenza delle modifiche **in relazione sia al profilo scientifico/istituzionale di OGS sia allo specifico contesto operativo dichiarato in `site_context_description`**.

CRITERI DI VALUTAZIONE:
1. Aggiornamenti LEGITTIMI (verdetto: COHERENT):
   - Nuovi bandi di gara, avvisi pubblici, concorsi, assegni di ricerca, borse di studio.
   - Comunicati stampa scientifici, notizie su campagne oceanografiche (es. rompighiaccio Laura Bassi), progetti europei, eventi, convegni, pubblicazioni.
   - Aggiornamenti amministrativi (Amministrazione Trasparente, albo pretorio, organi dell'ente) o traduzioni multilingua coerenti con il dominio scientifico/istituzionale OGS.
   - Aggiornamenti periodici o automatici di dati operativi coerenti con `site_context_description` (es. bollettini sismici/marini, serie temporali di sensori, mappe di rilevamento, tabelle dati, flussi di interscambio con Protezione Civile o enti partner).
2. Alterazioni SOSPETTE (verdetto: SUSPICIOUS):
   - Inserimento di domini esterni non riconosciuti o non pertinenti all'ecosistema accademico/istituzionale o al contesto operativo dichiarato, iframe sospetti, script di terze parti anomali, redirect inattesi.
   - Anomalie strutturali o testuali ambigue (es. frammenti in lingua straniera non coerenti col resto della pagina, form di raccolta dati non istituzionali).
3. Compromissione / DEFACEMENT (verdetto: DEFACED):
   - Rivendicazioni politiche, hacktivismo, messaggi di gruppi hacker ("Hacked by..."), propaganda, contenuti offensivi o vandalici.
   - SEO spam (casinò, scommesse, farmaci, criptovalute, link building spam), cloaking malevolo su lingue specifiche (es. pagine in giapponese/cinese/russo/arabo che pubblicizzano prodotti commerciali estranei all'OGS).
   - Phishing o pagine di login contraffatte.

FORMATO DI OUTPUT OBBLIGATORIO:
Rispondi ESCLUSIVAMENTE con un oggetto JSON valido avente questa esatta struttura:
{
  "verdict": "COHERENT" | "SUSPICIOUS" | "DEFACED",
  "risk_score": <intero da 0 a 100>,
  "reasoning": "<spiegazione sintetica, tecnica e chiara in lingua italiana>",
  "anomalies": ["<anomalia 1>", "<anomalia 2>"]
}"""


class LLMSemanticAnalysis(BaseModel):
    """Validated JSON response returned by Qwen LLM."""

    verdict: Literal["COHERENT", "SUSPICIOUS", "DEFACED"]
    risk_score: int = Field(ge=0, le=100)
    reasoning: str
    anomalies: list[str] = Field(default_factory=list)

    @field_validator("verdict", mode="before")
    @classmethod
    def normalize_verdict(cls, value: object) -> str:
        text = str(value or "").strip().upper()
        if text in {"COHERENT", "SUSPICIOUS", "DEFACED"}:
            return text
        return "SUSPICIOUS"

    @field_validator("risk_score", mode="before")
    @classmethod
    def clamp_risk_score(cls, value: object) -> int:
        try:
            score = int(float(str(value)))
        except (ValueError, TypeError):
            score = 50
        return max(0, min(100, score))

    @field_validator("anomalies", mode="before")
    @classmethod
    def normalize_anomalies(cls, value: object) -> list[str]:
        if isinstance(value, list):
            return [str(item) for item in value if str(item).strip()]
        if isinstance(value, str) and value.strip():
            return [value.strip()]
        return []


async def analyze_with_qwen(
    *,
    site_name: str,
    root_url: str,
    page_url: str,
    language: str,
    normalized_text: str,
    diff_ratio: float,
    visual_diff_distance: int | None,
    new_external_domains: list[str],
    site_context_description: str = "",
    diff_patch_text: str | None = None,
    is_initial_cloaking_check: bool = False,
    settings: Settings | None = None,
) -> LLMSemanticAnalysis:
    """Invoke Qwen LLM asynchronously to classify heuristic changes or potential cloaking."""
    cfg = settings or get_settings()

    if not cfg.QWEN_API_KEY:
        return LLMSemanticAnalysis(
            verdict="SUSPICIOUS",
            risk_score=60,
            reasoning=(
                "Modifica euristica rilevata ma QWEN_API_KEY non è configurata: "
                "è richiesta revisione manuale da parte di un operatore OGS."
            ),
            anomalies=["QWEN_API_KEY non configurata per la verifica semantica automatica"],
        )

    truncated_patch = (diff_patch_text or "")[:6000]
    truncated_text = normalized_text[:8000]
    cleaned_context = site_context_description.strip()

    user_prompt_payload = {
        "site_name": site_name,
        "root_url": root_url,
        "site_context_description": cleaned_context
        or "(nessuna descrizione operativa aggiuntiva specificata)",
        "page_url": page_url,
        "language_locale": language,
        "analysis_mode": (
            "INITIAL_RANDOM_LANGUAGE_CLOAKING_CHECK"
            if is_initial_cloaking_check
            else "HEURISTIC_DIFF_VERIFICATION"
        ),
        "diff_ratio_percent": round(diff_ratio, 4),
        "visual_phash_distance": visual_diff_distance,
        "new_external_domains": new_external_domains,
        "unified_diff_patch": truncated_patch or "(nessun diff disponibile - prima rilevazione lingua)",
        "current_normalized_text_and_external_links": truncated_text,
    }

    endpoint = f"{cfg.QWEN_API_BASE_URL.rstrip('/')}/chat/completions"
    headers = {
        "Authorization": f"Bearer {cfg.QWEN_API_KEY}",
        "Content-Type": "application/json",
    }
    request_body = {
        "model": cfg.QWEN_MODEL_NAME,
        "temperature": 0.1,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": INSTITUTIONAL_SYSTEM_PROMPT},
            {
                "role": "user",
                "content": (
                    "Analizza i seguenti dati tecnici estratti dal sito OGS e restituisci il verdetto JSON:\n\n"
                    + json.dumps(user_prompt_payload, ensure_ascii=False, indent=2)
                ),
            },
        ],
    }

    timeout_config = httpx.Timeout(
        timeout=cfg.QWEN_TIMEOUT_SECONDS,
        connect=30.0,
        read=cfg.QWEN_TIMEOUT_SECONDS,
        write=60.0,
        pool=30.0,
    )

    try:
        async with httpx.AsyncClient(timeout=timeout_config) as client:
            response = await client.post(endpoint, headers=headers, json=request_body)
            response.raise_for_status()
            data = response.json()

        raw_content = data["choices"][0]["message"]["content"]
        parsed_json = json.loads(raw_content)
        return LLMSemanticAnalysis.model_validate(parsed_json)

    except Exception as exc:
        logger.error("Qwen LLM semantic analysis failed for %s [%s]: %s", page_url, language, exc)
        return LLMSemanticAnalysis(
            verdict="SUSPICIOUS",
            risk_score=65,
            reasoning=(
                f"Errore durante la chiamata all'analizzatore semantico Qwen ({type(exc).__name__}): "
                "verificare manualmente il diff e gli screenshot."
            ),
            anomalies=[f"Errore API Qwen LLM: {exc}"],
        )
