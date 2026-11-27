"""Email notifications for completed scans with discrepancies."""

import asyncio
import logging
import smtplib
from email.message import EmailMessage
from email.utils import formataddr
from html import escape

from app.core.config import Settings, get_settings
from app.models.domain import MonitoredSite, ScanExecution, ScanPageResult

logger = logging.getLogger(__name__)


def filter_discrepant_page_results(page_results: list[ScanPageResult]) -> list[ScanPageResult]:
    return [
        res for res in page_results
        if res.llm_verdict in {"SUSPICIOUS", "DEFACED"}
        or (res.heuristic_changed and res.llm_verdict != "COHERENT")
    ]


def build_scan_notification_email(
    site: MonitoredSite,
    scan: ScanExecution,
    discrepant_results: list[ScanPageResult],
    settings: Settings | None = None,
) -> tuple[str, str, str]:
    cfg = settings or get_settings()
    subject = f"Esito scansione {scan.overall_verdict} - {site.name} - {len(discrepant_results)} pagine con difformità"
    detail_url = f"{cfg.APP_PUBLIC_BASE_URL.rstrip('/')}/?site_id={site.id}&scan_id={scan.id}"
    summary = [
        ("ID Scansione", f"#{scan.id}"),
        ("Portale", f"{site.name} — {site.root_url}"),
        ("Data/Ora Avvio", str(scan.started_at)),
        ("Data/Ora Fine", str(scan.finished_at) if scan.finished_at else "—"),
        ("Origine/Trigger", scan.triggered_by),
        ("Lingue Analizzate", ", ".join(scan.languages_used or [])),
        ("Pagine Scansionate", str(scan.pages_scanned)),
        ("Stato", scan.status),
        ("Esito Complessivo", scan.overall_verdict),
        ("Link dettaglio scansione", detail_url),
    ]
    pages = []
    for res in discrepant_results:
        language_type = "statica di riferimento" if res.language == site.static_language else "randomica"
        pages.append([
            ("URL Pagina", res.page_url),
            ("Lingua", f"{res.language} ({language_type})"),
            ("HTTP Status", str(res.http_status) if res.http_status is not None else "—"),
            ("Diff Testuale", f"{res.diff_ratio}%"),
            ("Distanza Visiva pHash", str(res.visual_diff_distance) if res.visual_diff_distance is not None else "—"),
            ("Verdetto LLM", res.llm_verdict or "—"),
            ("Risk Score", str(res.llm_risk_score) if res.llm_risk_score is not None else "—"),
            ("Motivazione LLM", res.llm_reasoning or "—"),
            ("Anomalie", ", ".join(str(item) for item in (res.llm_anomalies or [])) or "—"),
        ])
    text_body = "Riepilogo Scansione\n" + "\n".join(f"{key}: {value}" for key, value in summary)
    text_body += "\n\nElenco Pagine con Difformità"
    for page in pages:
        text_body += "\n\n" + "\n".join(f"{key}: {value}" for key, value in page)
    summary_html = "".join(
        f"<li><strong>{escape(key)}:</strong> "
        + (f'<a href="{escape(detail_url, quote=True)}">{escape(detail_url)}</a>'
           if key == "Link dettaglio scansione" else escape(str(value)))
        + "</li>"
        for key, value in summary
    )
    pages_html = "".join(
        "<ul>" + "".join(f"<li><strong>{escape(key)}:</strong> {escape(str(value))}</li>" for key, value in page) + "</ul>"
        for page in pages
    )
    html_body = f"<html><body><h2>Riepilogo Scansione</h2><ul>{summary_html}</ul><h2>Elenco Pagine con Difformità</h2>{pages_html}</body></html>"
    return subject, text_body, html_body


async def send_scan_alert_email(
    site: MonitoredSite,
    scan: ScanExecution,
    page_results: list[ScanPageResult],
    recipients: list[str],
    settings: Settings | None = None,
) -> bool:
    cfg = settings or get_settings()
    if not recipients or scan.overall_verdict == "CLEAN":
        return False
    try:
        subject, text_body, html_body = build_scan_notification_email(
            site, scan, filter_discrepant_page_results(page_results), cfg
        )
        if cfg.ENVIRONMENT == "development":
            scan.notification_preview_subject = subject
            scan.notification_preview_recipients = list(recipients)
            scan.notification_preview_html = html_body
            logger.info(
                "Modalità development attiva: generata anteprima HTML notifica per scansione %s senza invio SMTP.",
                scan.id,
            )
            return True
        host = (cfg.SMTP_HOST or "").strip()
        if not host:
            logger.warning("SMTP_HOST non configurato: notifica scansione %s non inviata.", scan.id)
            return False
        if cfg.SMTP_USE_SSL and cfg.SMTP_USE_TLS:
            raise ValueError("SMTP_USE_SSL e SMTP_USE_TLS non possono essere entrambi attivi.")
        message = EmailMessage()
        message["Subject"] = subject
        message["From"] = formataddr((cfg.SMTP_FROM_NAME, cfg.SMTP_FROM_EMAIL))
        message["To"] = ", ".join(recipients)
        message.set_content(text_body)
        message.add_alternative(html_body, subtype="html")

        def send() -> None:
            smtp_class = smtplib.SMTP_SSL if cfg.SMTP_USE_SSL else smtplib.SMTP
            with smtp_class(host, cfg.SMTP_PORT, timeout=cfg.SMTP_TIMEOUT_SECONDS) as smtp:
                if cfg.SMTP_USE_TLS:
                    smtp.starttls()
                if cfg.SMTP_USERNAME:
                    smtp.login(cfg.SMTP_USERNAME, cfg.SMTP_PASSWORD)
                refused = smtp.send_message(message)
                if refused:
                    raise smtplib.SMTPRecipientsRefused(refused)

        await asyncio.to_thread(send)
        return True
    except Exception:
        logger.exception("Invio notifica email fallito per scansione %s.", scan.id)
        return False
