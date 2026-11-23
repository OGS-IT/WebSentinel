"""Unit and integration tests for Tier 1 heuristic detector and REST API v1."""

from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.domain import MonitoredSite, ScanExecution, ScanPageResult, utcnow
from app.services.crawler import (
    CrawledPageArtifact,
    normalize_html_content,
    select_scan_languages,
)
from app.services.detector import evaluate_page_against_baseline


def _write_dummy_png(path: Path, color: tuple[int, int, int]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    img = Image.new("RGB", (120, 120), color=color)
    for x in range(10, 60):
        for y in range(10, 60):
            img.putpixel((x, y), (255 - color[0], 255 - color[1], 255 - color[2]))
    img.save(path, format="PNG")


def _make_artifact(
    base_dir: Path,
    site_id: int,
    scan_id: int,
    page_url: str,
    language: str,
    raw_html: str,
    png_color: tuple[int, int, int] = (20, 60, 120),
) -> CrawledPageArtifact:
    folder = base_dir / f"site_{site_id}" / f"scan_{scan_id}" / f"page_{language}"
    folder.mkdir(parents=True, exist_ok=True)
    raw_file = folder / "raw.html"
    norm_file = folder / "normalized.txt"
    png_file = folder / "screenshot.png"

    normalized_text, ext_links = normalize_html_content(raw_html, page_url)
    raw_file.write_text(raw_html, encoding="utf-8")
    norm_file.write_text(normalized_text, encoding="utf-8")
    _write_dummy_png(png_file, png_color)

    return CrawledPageArtifact(
        page_url=page_url,
        language=language,
        http_status=200,
        raw_html_path=raw_file.as_posix(),
        normalized_text_path=norm_file.as_posix(),
        screenshot_path=png_file.as_posix(),
        normalized_text=normalized_text,
        external_links=ext_links,
    )


def test_select_scan_languages_always_includes_it_en_plus_two_random() -> None:
    langs = select_scan_languages()
    assert len(langs) == 4
    assert langs[0] == "it-IT"
    assert langs[1] == "en-US"
    assert len(set(langs)) == 4


def test_normalize_html_strips_scripts_csrf_and_extracts_external_links() -> None:
    html = """
    <html>
      <head>
        <script>console.log("volatile_inline_code");</script>
        <script src="https://cdn.example.org/tracker.js"></script>
      </head>
      <body>
        <!-- secret comment -->
        <input type="hidden" name="csrf_token" value="abcdef123456" />
        <h1>Istituto Nazionale di Oceanografia e di Geofisica Sperimentale</h1>
        <a href="/ricerca">Ricerca</a>
        <a href="https://www.mur.gov.it/it">MUR</a>
      </body>
    </html>
    """
    normalized, ext_links = normalize_html_content(html, "https://www.ogs.it")
    assert "volatile_inline_code" not in normalized
    assert "secret comment" not in normalized
    assert "Istituto Nazionale di Oceanografia" in normalized
    assert "[EXTERNAL_LINKS]" in normalized
    assert "https://cdn.example.org/tracker.js" in ext_links
    assert "https://www.mur.gov.it/it" in ext_links


def test_detector_baseline_creation_diff_and_external_domain_trigger(
    db_session: Session,
    tmp_path: Path,
) -> None:
    site = MonitoredSite(
        name="OGS Portale Principale",
        root_url="https://www.ogs.it",
        is_active=True,
        scan_interval_minutes=60,
        max_pages=10,
        crawl_depth=2,
        diff_threshold=2.0,
    )
    db_session.add(site)
    db_session.commit()
    db_session.refresh(site)

    clean_html = """
    <html><body>
      <h1>Benvenuti in OGS</h1>
      <p>Ricerca scientifica in oceanografia, geofisica e sismologia.</p>
      <a href="https://www.mur.gov.it">MUR</a>
    </body></html>
    """

    # 1. First scan for mandatory language it-IT -> creates baseline, does NOT invoke LLM
    art_it_1 = _make_artifact(tmp_path, site.id, 1, "https://www.ogs.it", "it-IT", clean_html)
    eval_1 = evaluate_page_against_baseline(db_session, site, art_it_1)
    assert eval_1.is_baseline_created is True
    assert eval_1.heuristic_changed is False
    assert eval_1.should_invoke_llm is False

    # 2. First scan for random language ja-JP -> creates baseline AND triggers LLM cloaking check
    art_ja_1 = _make_artifact(tmp_path, site.id, 1, "https://www.ogs.it", "ja-JP", clean_html)
    eval_ja = evaluate_page_against_baseline(db_session, site, art_ja_1)
    assert eval_ja.is_baseline_created is True
    assert eval_ja.should_invoke_llm is True
    assert eval_ja.llm_trigger_reason == "initial_random_language_cloaking_check"

    # 3. Second scan with identical content -> diff_ratio == 0.0, no LLM
    art_it_2 = _make_artifact(tmp_path, site.id, 2, "https://www.ogs.it", "it-IT", clean_html)
    eval_2 = evaluate_page_against_baseline(db_session, site, art_it_2)
    assert eval_2.is_baseline_created is False
    assert eval_2.heuristic_changed is False
    assert eval_2.diff_ratio == 0.0
    assert eval_2.should_invoke_llm is False

    # 4. Third scan with defaced content + malicious external domain -> triggers heuristic & patch
    defaced_html = """
    <html><body>
      <h1>HACKED BY CYBER DEFACER</h1>
      <p>Online Casino & Betting Portal injected into OGS.</p>
      <a href="https://evil-casino-spam.example.net/promo">Click here</a>
    </body></html>
    """
    art_it_3 = _make_artifact(
        tmp_path,
        site.id,
        3,
        "https://www.ogs.it",
        "it-IT",
        defaced_html,
        png_color=(220, 20, 20),
    )
    eval_3 = evaluate_page_against_baseline(db_session, site, art_it_3)
    assert eval_3.is_baseline_created is False
    assert eval_3.heuristic_changed is True
    assert eval_3.diff_ratio > 2.0
    assert "evil-casino-spam.example.net" in eval_3.new_external_domains
    assert eval_3.diff_patch_path is not None
    assert Path(eval_3.diff_patch_path).exists()
    assert eval_3.should_invoke_llm is True


def test_api_v1_sites_scans_baseline_approval_and_artifacts(
    client: TestClient,
    db_session: Session,
    test_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Verify dev bypass authentication profile
    me_resp = client.get("/api/v1/auth/me")
    assert me_resp.status_code == 200
    me_data = me_resp.json()
    assert me_data["email"] == "dev.admin@ogs.it"
    assert "Admin" in me_data["roles"]
    assert me_data["is_dev_bypass"] is True

    # Create a monitored site
    create_resp = client.post(
        "/api/v1/sites",
        json={
            "name": "OGS Sismologia",
            "root_url": "https://rts.ogs.it/",
            "scan_interval_minutes": 30,
            "max_pages": 10,
            "crawl_depth": 2,
            "diff_threshold": 1.5,
        },
    )
    assert create_resp.status_code == 201
    site_data = create_resp.json()
    site_id = site_data["id"]
    assert site_data["root_url"] == "https://rts.ogs.it"

    # Update site via PATCH
    patch_resp = client.patch(
        f"/api/v1/sites/{site_id}",
        json={"scan_interval_minutes": 45},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["scan_interval_minutes"] == 45

    # Trigger scan endpoint (mocking background Playwright execution)
    mock_bg = AsyncMock()
    monkeypatch.setattr("app.api.v1.sites.execute_scan_background", mock_bg)
    scan_trigger = client.post(
        f"/api/v1/sites/{site_id}/scan",
        headers={"X-API-Key": test_settings.MASTER_API_KEY},
    )
    assert scan_trigger.status_code == 202
    trigger_payload = scan_trigger.json()
    assert trigger_payload["triggered_by"] == "api"
    scan_id = trigger_payload["scan_id"]

    # Populate a completed ScanPageResult on disk to test detail, artifact serving & baseline approval
    artifact_dir = Path(test_settings.ARTIFACTS_DIR) / f"site_{site_id}" / f"scan_{scan_id}"
    artifact_dir.mkdir(parents=True, exist_ok=True)
    raw_file = artifact_dir / "raw.html"
    norm_file = artifact_dir / "normalized.txt"
    png_file = artifact_dir / "screenshot.png"
    diff_file = artifact_dir / "diff.patch"

    raw_file.write_text("<html><body><h1>Nuovo Bando OGS</h1></body></html>", encoding="utf-8")
    norm_file.write_text("Nuovo Bando OGS\n\n[EXTERNAL_LINKS]\n(none)\n", encoding="utf-8")
    diff_file.write_text("--- baseline\n+++ current\n@@ -1 +1 @@\n-Vecchio\n+Nuovo Bando OGS\n", encoding="utf-8")
    _write_dummy_png(png_file, (10, 90, 140))

    scan_obj = db_session.get(ScanExecution, scan_id)
    assert scan_obj is not None
    scan_obj.status = "COMPLETED"
    scan_obj.overall_verdict = "WARNING"
    scan_obj.pages_scanned = 1
    scan_obj.finished_at = utcnow()

    page_res = ScanPageResult(
        scan_id=scan_id,
        page_url="https://rts.ogs.it",
        language="it-IT",
        http_status=200,
        is_baseline_created=False,
        heuristic_changed=True,
        diff_ratio=12.5,
        visual_diff_distance=4,
        llm_invoked=True,
        llm_verdict="SUSPICIOUS",
        llm_risk_score=45,
        llm_reasoning="Nuovo bando pubblicato in homepage.",
        llm_anomalies=["Variazione testuale del 12.5%"],
        raw_html_path=raw_file.as_posix(),
        normalized_text_path=norm_file.as_posix(),
        screenshot_path=png_file.as_posix(),
        diff_patch_path=diff_file.as_posix(),
    )
    db_session.add(page_res)
    db_session.commit()
    db_session.refresh(page_res)

    # Fetch scan history & scan detail
    history_resp = client.get(f"/api/v1/sites/{site_id}/scans")
    assert history_resp.status_code == 200
    assert history_resp.json()["total"] == 1

    detail_resp = client.get(f"/api/v1/scans/{scan_id}")
    assert detail_resp.status_code == 200
    detail_json = detail_resp.json()
    assert detail_json["overall_verdict"] == "WARNING"
    assert len(detail_json["page_results"]) == 1

    # Fetch artifacts (screenshot & diff)
    diff_resp = client.get(f"/api/v1/artifacts/{page_res.id}/diff")
    assert diff_resp.status_code == 200
    assert "+Nuovo Bando OGS" in diff_resp.text

    png_resp = client.get(f"/api/v1/artifacts/{page_res.id}/screenshot")
    assert png_resp.status_code == 200
    assert png_resp.headers["content-type"] == "image/png"

    # Approve page result as new baseline
    approve_resp = client.post(f"/api/v1/scans/pages/{page_res.id}/approve-baseline")
    assert approve_resp.status_code == 200
    assert approve_resp.json()["approved_by"] == "dev.admin@ogs.it"

    # Verify parent scan overall_verdict updated to CLEAN
    detail_after = client.get(f"/api/v1/scans/{scan_id}").json()
    assert detail_after["overall_verdict"] == "CLEAN"

    # Delete site
    del_resp = client.delete(f"/api/v1/sites/{site_id}")
    assert del_resp.status_code == 204
