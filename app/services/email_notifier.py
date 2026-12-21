"""Email notifications for completed scans with discrepancies."""

import asyncio
import logging
import smtplib
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import formataddr
from html import escape

from app.core.config import Settings, get_settings
from app.models.domain import MonitoredSite, ScanExecution, ScanPageResult

logger = logging.getLogger(__name__)


def filter_discrepant_page_results(page_results: list[ScanPageResult]) -> list[ScanPageResult]:
    return [
        res for res in page_results
        if res.final_verdict in {"SUSPICIOUS", "DEFACED"}
        or (res.heuristic_changed and res.final_verdict != "COHERENT")
    ]


def should_send_scan_notification(
    site: MonitoredSite,
    scan: ScanExecution,
    recipients: list[str],
) -> bool:
    """Return whether a non-CLEAN scan has a configured, non-empty recipient list."""
    return (
        scan.overall_verdict != "CLEAN"
        and site.notification_list_id is not None
        and any(recipient.strip() for recipient in recipients)
    )


def _normalize_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _format_utc_timestamp(value: datetime | None) -> str:
    return _normalize_utc(value).strftime("%d/%m/%Y %H:%M:%S UTC") if value is not None else "—"


def _format_scan_duration(started_at: datetime | None, finished_at: datetime | None) -> str:
    if started_at is None or finished_at is None:
        return "—"
    seconds = max(0, int(round((_normalize_utc(finished_at) - _normalize_utc(started_at)).total_seconds())))
    if seconds < 60:
        return f"{seconds}s"
    mins, secs = divmod(seconds, 60)
    if seconds < 3600:
        return f"{mins}m {secs}s"
    hours, mins = divmod(mins, 60)
    return f"{hours}h {mins:02d}m {secs:02d}s"


def _verdict_badge_style(verdict: str) -> str:
    colors = {
        "ALERT": ("#fef2f2", "#991b1b", "#fecaca"),
        "DEFACED": ("#fef2f2", "#991b1b", "#fecaca"),
        "WARNING": ("#fffbeb", "#92400e", "#fde68a"),
        "SUSPICIOUS": ("#fffbeb", "#92400e", "#fde68a"),
        "CLEAN": ("#f0fdf4", "#166534", "#bbf7d0"),
        "COHERENT": ("#f0fdf4", "#166534", "#bbf7d0"),
    }
    background, color, border = colors.get(verdict, ("#f8fafc", "#334155", "#cbd5e1"))
    return f"background-color:{background};color:{color};border:1px solid {border};padding:2px 6px;border-radius:4px;"


def build_scan_notification_email(
    site: MonitoredSite,
    scan: ScanExecution,
    discrepant_results: list[ScanPageResult],
    settings: Settings | None = None,
) -> tuple[str, str, str]:
    cfg = settings or get_settings()
    subject = f"Esito scansione {scan.overall_verdict} - {site.name} - {len(discrepant_results)} pagine con difformità"
    detail_url = f"{cfg.APP_PUBLIC_BASE_URL.rstrip('/')}/?site_id={site.id}&scan_id={scan.id}"
    languages = ", ".join(
        f"{language} (Riferimento)" if language == site.static_language else language
        for language in (scan.languages_used or [])
    )
    summary = [
        ("ID", f"#{scan.id}"),
        ("Portale", f"{site.name} — {site.root_url}"),
        ("Esito", scan.overall_verdict),
        ("Stato", scan.status),
        ("Trigger", scan.triggered_by),
        ("Lingue Estratte", languages or "—"),
        ("Pagine", str(scan.pages_scanned)),
        ("Avvio", _format_utc_timestamp(scan.started_at)),
        ("Fine", _format_utc_timestamp(scan.finished_at)),
        ("Durata", _format_scan_duration(scan.started_at, scan.finished_at)),
    ]
    text_body = "Riepilogo Scansione\n" + "\n".join(f"{key}: {value}" for key, value in summary)
    text_body += f"\nLink dettaglio scansione: {detail_url}\n\nElenco Pagine con Difformità"

    cell_style = "border:1px solid #cbd5e1;padding:8px;vertical-align:top;text-align:left;"
    summary_headers = [key for key, _ in summary] + ["Dettaglio"]
    page_headers = [
        "URL Pagina", "Lingua / Ruolo", "HTTP", "Diff % / pHash",
        "Verdetto finale", "Risk Score", "Motivazione LLM & Anomalie",
    ]

    def header_row(headers: list[str]) -> str:
        return "<tr>" + "".join(
            f'<th style="{cell_style}background-color:#f1f5f9;">{escape(header)}</th>'
            for header in headers
        ) + "</tr>"

    summary_cells = [escape(str(value)) for _, value in summary]
    summary_cells[2] = (
        f'<span style="{_verdict_badge_style(scan.overall_verdict)}">'
        f"{escape(str(scan.overall_verdict))}</span>"
    )
    summary_cells[5] = ", ".join(
        f"<strong>{escape(language)} (Riferimento)</strong>" if language == site.static_language else escape(language)
        for language in (scan.languages_used or [])
    ) or "—"
    summary_cells.append(
        f'<a href="{escape(detail_url, quote=True)}" target="_blank" rel="noopener noreferrer">'
        f"Apri Dettaglio Scansione #{escape(str(scan.id))}</a><br>{escape(detail_url)}"
    )
    summary_row = "<tr>" + "".join(f'<td style="{cell_style}">{cell}</td>' for cell in summary_cells) + "</tr>"
    page_rows = []
    for res in discrepant_results:
        language_type = (
            "Riferimento" if res.language == site.static_language
            else f"Random vs {getattr(res, 'compared_baseline_language', None) or site.static_language}"
        )
        diff = f"{float(res.diff_ratio or 0.0):.2f}%"
        if res.visual_diff_distance is not None:
            diff += f" (pHash: {res.visual_diff_distance})"
        anomalies = [str(item) for item in (res.llm_anomalies or [])]
        reasoning = res.llm_reasoning or ""
        if res.security_check and res.security_check.get("force_suspicious"):
            security_reasons = res.security_check.get("fallback_reasons") or []
            reasoning = "; ".join(filter(None, [reasoning, "Security: revisione richiesta", *security_reasons]))
        fields = [
            ("URL Pagina", res.page_url),
            ("Lingua / Ruolo", f"{res.language} ({language_type})"),
            ("HTTP", str(res.http_status) if res.http_status is not None else "—"),
            ("Diff % / pHash", diff),
            ("Verdetto finale", res.final_verdict or "Non invocato (invariato)"),
            ("Risk Score", f"{res.llm_risk_score} / 100" if res.llm_risk_score is not None else "—"),
            ("Motivazione LLM & Anomalie", "; ".join([reasoning] + anomalies).strip("; ") or "—"),
        ]
        text_body += "\n\n" + "\n".join(f"{key}: {value}" for key, value in fields)
        cells = [escape(str(value)) for _, value in fields[:-1]]
        details = f"<div>{escape(reasoning)}</div>" if reasoning else ""
        if anomalies:
            details += "<ul>" + "".join(f"<li>{escape(item)}</li>" for item in anomalies) + "</ul>"
        cells.append(details or "—")
        page_rows.append("<tr>" + "".join(f'<td style="{cell_style}">{cell}</td>' for cell in cells) + "</tr>")
    if not page_rows:
        page_rows.append(f'<tr><td colspan="7" style="{cell_style}">Nessuna pagina con difformità rilevata.</td></tr>')
        text_body += "\nNessuna pagina con difformità rilevata."
    table_style = "border-collapse:collapse;width:100%;font-size:12px;"
    html_body = (
        '<!DOCTYPE html><html lang="it"><head><meta charset="utf-8"></head>'
        '<body style="font-family:Arial,sans-serif;color:#1e293b;">'
        '<h2>Riepilogo Scansione</h2><div style="overflow-x:auto;">'
        f'<table data-section="scan-summary" style="{table_style}"><thead>{header_row(summary_headers)}</thead>'
        f"<tbody>{summary_row}</tbody></table></div>"
        '<h2>Elenco Pagine con Difformità</h2><div style="overflow-x:auto;">'
        f'<table data-section="discrepant-pages" style="{table_style}"><thead>{header_row(page_headers)}</thead>'
        f"<tbody>{''.join(page_rows)}</tbody></table></div></body></html>"
    )
    return subject, text_body, html_body


def build_test_email(
    recipients: list[str], settings: Settings | None = None,
) -> tuple[str, str, str]:
    cfg = settings or get_settings()
    subject = "TEST invio OGS Web Integrity Sentinel - verifica parametri SMTP"
    fields = [
        ("Data", _format_utc_timestamp(datetime.now(timezone.utc))),
        ("Ambiente", cfg.ENVIRONMENT),
        ("Destinatari", ", ".join(recipients)),
    ]
    warning = "Questa è un'email di test; non segnala anomalie."
    text_body = warning + "\n" + "\n".join(f"{key}: {value}" for key, value in fields)
    html_body = (
        '<!DOCTYPE html><html lang="it"><head><meta charset="utf-8"></head>'
        '<body style="font-family:Arial,sans-serif;color:#1e293b;">'
        f"<h2>{escape(subject)}</h2><p>{escape(warning)}</p>"
        + "".join(f"<p><strong>{escape(key)}:</strong> {escape(value)}</p>" for key, value in fields)
        + "</body></html>"
    )
    return subject, text_body, html_body


async def _send_smtp_email(
    recipients: list[str], subject: str, text_body: str, html_body: str, cfg: Settings,
) -> None:
    host = (cfg.SMTP_HOST or "").strip()
    if not host:
        raise ValueError("SMTP_HOST non configurato.")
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


async def send_test_email(recipients: list[str], settings: Settings | None = None) -> bool:
    cfg = settings or get_settings()
    if cfg.ENVIRONMENT == "development":
        logger.info("Invio email di test disabilitato in development.")
        return False
    if not recipients:
        raise ValueError("La lista non contiene destinatari.")
    subject, text_body, html_body = build_test_email(recipients, cfg)
    await _send_smtp_email(recipients, subject, text_body, html_body, cfg)
    return True


async def send_scan_alert_email(
    site: MonitoredSite,
    scan: ScanExecution,
    page_results: list[ScanPageResult],
    recipients: list[str],
    settings: Settings | None = None,
) -> bool:
    cfg = settings or get_settings()
    if not should_send_scan_notification(site, scan, recipients):
        return False
    try:
        subject, text_body, html_body = build_scan_notification_email(
            site, scan, filter_discrepant_page_results(page_results), cfg
        )
        if cfg.ENVIRONMENT == "development":
            scan.notification_preview_subject = subject
            scan.notification_preview_recipients = list(recipients)
            scan.notification_preview_html = html_body
            scan.notification_preview_text = text_body
            logger.info(
                "Modalità development attiva: generata anteprima HTML notifica per scansione %s senza invio SMTP.",
                scan.id,
            )
            return True
        host = (cfg.SMTP_HOST or "").strip()
        if not host:
            logger.warning("SMTP_HOST non configurato: notifica scansione %s non inviata.", scan.id)
            return False
        await _send_smtp_email(recipients, subject, text_body, html_body, cfg)
        return True
    except Exception:
        logger.exception("Invio notifica email fallito per scansione %s.", scan.id)
        return False
