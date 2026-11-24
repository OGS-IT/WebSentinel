"""Unit and integration tests for v2.0.1 migrations, Tier 1/Tier 2 detection, and REST API v1."""

import asyncio
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy import inspect, text
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.database import build_engine
from app.core.migrations import (
    TARGET_SCHEMA_VERSION,
    downgrade_migrations,
    get_current_schema_version,
    run_migrations,
)
from app.models.domain import MonitoredSite, ScanExecution, ScanPageResult, utcnow
from app.services.crawler import (
    CrawledPageArtifact,
    normalize_html_content,
    select_scan_languages,
)
from app.services.detector import evaluate_page_against_baseline
from app.services.llm_analyzer import analyze_with_qwen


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


def test_schema_migrations_fresh_v1_v2_v3_and_downgrade(tmp_path: Path) -> None:
    assert TARGET_SCHEMA_VERSION == 3

    # 1. Scenario A: Fresh empty database -> creates all tables and stamps TARGET_SCHEMA_VERSION (3)
    fresh_db_url = f"sqlite:///{(tmp_path / 'fresh.db').as_posix()}"
    fresh_engine = build_engine(fresh_db_url)
    final_ver = run_migrations(fresh_engine)
    assert final_ver == TARGET_SCHEMA_VERSION
    assert get_current_schema_version(fresh_engine) == 3
    with fresh_engine.connect() as conn:
        cols = {c["name"] for c in inspect(conn).get_columns("monitored_sites")}
        assert "context_description" in cols
        assert "evaluate_random_languages_with_llm" in cols
    fresh_engine.dispose()

    # 2. Scenario B: Pre-existing v1.0.0 database without schema_versions and without v2/v3 columns
    legacy_db_url = f"sqlite:///{(tmp_path / 'legacy_v1.db').as_posix()}"
    legacy_engine = build_engine(legacy_db_url)
    with legacy_engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TABLE monitored_sites (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name VARCHAR(150) NOT NULL,
                    root_url VARCHAR(500) NOT NULL UNIQUE,
                    is_active BOOLEAN NOT NULL DEFAULT 1,
                    scan_interval_minutes INTEGER NOT NULL DEFAULT 60,
                    max_pages INTEGER NOT NULL DEFAULT 15,
                    crawl_depth INTEGER NOT NULL DEFAULT 2,
                    diff_threshold FLOAT NOT NULL DEFAULT 2.0,
                    last_scan_at DATETIME,
                    created_at DATETIME NOT NULL
                )
                """
            )
        )
        conn.execute(
            text(
                "INSERT INTO monitored_sites (name, root_url, created_at) "
                "VALUES ('OGS Legacy', 'https://www.ogs.it', '2026-01-01 00:00:00')"
            )
        )

    assert get_current_schema_version(legacy_engine) is None

    upgraded_ver = run_migrations(legacy_engine)
    assert upgraded_ver == 3
    assert get_current_schema_version(legacy_engine) == 3

    with legacy_engine.connect() as conn:
        insp = inspect(conn)
        assert "schema_versions" in insp.get_table_names()
        cols = {c["name"] for c in inspect(conn).get_columns("monitored_sites")}
        assert "context_description" in cols
        assert "evaluate_random_languages_with_llm" in cols
        row = conn.execute(
            text(
                "SELECT context_description, evaluate_random_languages_with_llm "
                "FROM monitored_sites WHERE root_url = 'https://www.ogs.it'"
            )
        ).fetchone()
        assert row is not None
        assert row[0] == ""
        assert bool(row[1]) is True

    # 3. Scenario C: Database at v2 with dirty NULL values upgrades to v3 and normalizes NULLs
    v2_db_url = f"sqlite:///{(tmp_path / 'v2_dirty.db').as_posix()}"
    v2_engine = build_engine(v2_db_url)
    with v2_engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TABLE schema_versions (
                    version INTEGER PRIMARY KEY,
                    description VARCHAR(255) NOT NULL,
                    applied_at DATETIME NOT NULL
                )
                """
            )
        )
        conn.execute(
            text(
                "INSERT INTO schema_versions (version, description, applied_at) "
                "VALUES (2, 'v2 schema', '2026-02-01 00:00:00')"
            )
        )
        conn.execute(
            text(
                """
                CREATE TABLE monitored_sites (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name VARCHAR(150) NOT NULL,
                    root_url VARCHAR(500) NOT NULL UNIQUE,
                    context_description VARCHAR(2000),
                    evaluate_random_languages_with_llm BOOLEAN,
                    is_active BOOLEAN NOT NULL DEFAULT 1,
                    scan_interval_minutes INTEGER NOT NULL DEFAULT 60,
                    max_pages INTEGER NOT NULL DEFAULT 15,
                    crawl_depth INTEGER NOT NULL DEFAULT 2,
                    diff_threshold FLOAT NOT NULL DEFAULT 2.0,
                    last_scan_at DATETIME,
                    created_at DATETIME NOT NULL
                )
                """
            )
        )
        conn.execute(
            text(
                "INSERT INTO monitored_sites "
                "(name, root_url, context_description, evaluate_random_languages_with_llm, created_at) "
                "VALUES ('OGS Dirty v2', 'https://dirty.ogs.it', NULL, NULL, '2026-02-01 00:00:00')"
            )
        )

    assert run_migrations(v2_engine) == 3
    with v2_engine.connect() as conn:
        norm_row = conn.execute(
            text(
                "SELECT context_description, evaluate_random_languages_with_llm "
                "FROM monitored_sites WHERE root_url = 'https://dirty.ogs.it'"
            )
        ).fetchone()
        assert norm_row is not None
        assert norm_row[0] == ""
        assert bool(norm_row[1]) is True

    # 4. Controlled downgrade v3 -> v2 removes version 3 marker, and v2 -> v1 drops the columns
    assert downgrade_migrations(legacy_engine, target_version=2) == 2
    assert get_current_schema_version(legacy_engine) == 2

    downgraded_ver = downgrade_migrations(legacy_engine, target_version=1)
    assert downgraded_ver == 1
    assert get_current_schema_version(legacy_engine) == 1

    with legacy_engine.connect() as conn:
        cols_after_drop = {c["name"] for c in inspect(conn).get_columns("monitored_sites")}
        assert "context_description" not in cols_after_drop
        assert "evaluate_random_languages_with_llm" not in cols_after_drop
        versions = [
            r[0]
            for r in conn.execute(text("SELECT version FROM schema_versions")).fetchall()
        ]
        assert versions == [1]

    legacy_engine.dispose()
    v2_engine.dispose()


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


def test_detector_random_language_policy_and_diff_threshold(
    db_session: Session,
    tmp_path: Path,
) -> None:
    clean_html = """
    <html><body>
      <h1>Bollettino Sismico OGS</h1>
      <p>Rete sismometrica dell'Italia Nord-Orientale.</p>
      <a href="https://www.protezionecivile.gov.it">DPC</a>
    </body></html>
    """

    site_llm_on = MonitoredSite(
        name="OGS Rete Sismica (LLM Random ON)",
        root_url="https://rts.ogs.it",
        context_description="Rete sismometrica e scambio dati con Protezione Civile.",
        evaluate_random_languages_with_llm=True,
        is_active=True,
        scan_interval_minutes=60,
        max_pages=10,
        crawl_depth=2,
        diff_threshold=2.0,
    )
    site_llm_off = MonitoredSite(
        name="OGS Portale Dati (LLM Random OFF)",
        root_url="https://nodc.ogs.it",
        context_description="National Oceanographic Data Centre.",
        evaluate_random_languages_with_llm=False,
        is_active=True,
        scan_interval_minutes=60,
        max_pages=10,
        crawl_depth=2,
        diff_threshold=2.0,
    )
    db_session.add_all([site_llm_on, site_llm_off])
    db_session.commit()
    db_session.refresh(site_llm_on)
    db_session.refresh(site_llm_off)

    art_it = _make_artifact(tmp_path, site_llm_on.id, 1, "https://rts.ogs.it", "it-IT", clean_html)
    eval_it = evaluate_page_against_baseline(db_session, site_llm_on, art_it)
    assert eval_it.is_baseline_created is True
    assert eval_it.should_invoke_llm is False

    art_ja_on = _make_artifact(
        tmp_path, site_llm_on.id, 1, "https://rts.ogs.it", "ja-JP", clean_html
    )
    eval_ja_on = evaluate_page_against_baseline(db_session, site_llm_on, art_ja_on)
    assert eval_ja_on.is_baseline_created is True
    assert eval_ja_on.should_invoke_llm is True
    assert eval_ja_on.llm_trigger_reason == "initial_random_language_cloaking_check"

    art_ja_off_1 = _make_artifact(
        tmp_path, site_llm_off.id, 1, "https://nodc.ogs.it", "ja-JP", clean_html
    )
    eval_ja_off_1 = evaluate_page_against_baseline(db_session, site_llm_off, art_ja_off_1)
    assert eval_ja_off_1.is_baseline_created is True
    assert eval_ja_off_1.should_invoke_llm is False
    assert eval_ja_off_1.llm_trigger_reason is None

    art_ja_off_2 = _make_artifact(
        tmp_path, site_llm_off.id, 2, "https://nodc.ogs.it", "ja-JP", clean_html
    )
    eval_ja_off_2 = evaluate_page_against_baseline(db_session, site_llm_off, art_ja_off_2)
    assert eval_ja_off_2.is_baseline_created is False
    assert eval_ja_off_2.heuristic_changed is False
    assert eval_ja_off_2.diff_ratio == 0.0

    defaced_html = """
    <html><body>
      <h1>HACKED BY CYBER DEFACER</h1>
      <p>Online Casino & Betting Portal injected into OGS.</p>
      <a href="https://evil-casino-spam.example.net/promo">Click here</a>
    </body></html>
    """
    art_it_defaced = _make_artifact(
        tmp_path,
        site_llm_on.id,
        3,
        "https://rts.ogs.it",
        "it-IT",
        defaced_html,
        png_color=(220, 20, 20),
    )
    eval_defaced = evaluate_page_against_baseline(db_session, site_llm_on, art_it_defaced)
    assert eval_defaced.is_baseline_created is False
    assert eval_defaced.heuristic_changed is True
    assert eval_defaced.diff_ratio > 2.0
    assert "evil-casino-spam.example.net" in eval_defaced.new_external_domains
    assert eval_defaced.diff_patch_path is not None
    assert Path(eval_defaced.diff_patch_path).exists()
    assert eval_defaced.should_invoke_llm is True


def test_qwen_analyzer_passes_context_description_and_3600s_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured_timeouts: list[httpx.Timeout] = []
    captured_bodies: list[dict[str, object]] = []

    class DummyAsyncClient:
        def __init__(self, *args, **kwargs) -> None:
            timeout_arg = kwargs.get("timeout")
            if isinstance(timeout_arg, httpx.Timeout):
                captured_timeouts.append(timeout_arg)

        async def __aenter__(self) -> "DummyAsyncClient":
            return self

        async def __aexit__(self, exc_type, exc, tb) -> None:
            return None

        async def post(self, url: str, headers: dict[str, str], json: dict[str, object]) -> httpx.Response:
            captured_bodies.append(json)
            payload = {
                "choices": [
                    {
                        "message": {
                            "content": '{"verdict": "COHERENT", "risk_score": 5, "reasoning": "Aggiornamento bollettino sismico coerente con il contesto Protezione Civile.", "anomalies": []}'
                        }
                    }
                ]
            }
            return httpx.Response(
                status_code=200,
                json=payload,
                request=httpx.Request("POST", url),
            )

    monkeypatch.setattr("app.services.llm_analyzer.httpx.AsyncClient", DummyAsyncClient)

    custom_settings = Settings(
        QWEN_API_BASE_URL="https://qwen.example.internal/v1",
        QWEN_API_KEY="sk-test-qwen-key",
        QWEN_MODEL_NAME="qwen-plus",
    )
    assert custom_settings.QWEN_TIMEOUT_SECONDS == 3600.0

    context_text = (
        "Portale di scambio dati con Protezione Civile: attesi aggiornamenti automatici "
        "di mappe sismiche, bollettini e tabelle dati."
    )

    result = asyncio.run(
        analyze_with_qwen(
            site_name="Portale Protezione Civile OGS",
            root_url="https://dpc.ogs.it",
            page_url="https://dpc.ogs.it/bollettini",
            language="it-IT",
            normalized_text="Evento sismico M 2.4 rilevato alle 10:15 UTC.",
            diff_ratio=14.2,
            visual_diff_distance=2,
            new_external_domains=[],
            site_context_description=context_text,
            diff_patch_text="-Evento M 2.1\n+Evento M 2.4\n",
            settings=custom_settings,
        )
    )

    assert result.verdict == "COHERENT"
    assert result.risk_score == 5
    assert len(captured_timeouts) == 1
    assert captured_timeouts[0].read == 3600.0

    assert len(captured_bodies) == 1
    messages = captured_bodies[0]["messages"]
    assert isinstance(messages, list)
    user_msg = messages[1]["content"]
    assert context_text in str(user_msg)
    assert "site_context_description" in str(messages[0]["content"])


def test_api_v1_sites_single_get_cache_headers_and_baseline_approval(
    client: TestClient,
    db_session: Session,
    test_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Health check includes version 2.0.1 and db_schema_version
    health_resp = client.get("/health")
    assert health_resp.status_code == 200
    health_json = health_resp.json()
    assert health_json["status"] == "healthy"
    assert health_json["version"] == "2.0.1"
    assert "db_schema_version" in health_json

    # Static assets set no-cache headers and index.html includes cache-busted app.js?v=2.0.1
    js_resp = client.get("/static/app.js?v=2.0.1")
    assert js_resp.status_code == 200
    assert js_resp.headers.get("cache-control") == "no-cache, must-revalidate"
    assert js_resp.headers.get("pragma") == "no-cache"

    index_resp = client.get("/")
    assert index_resp.status_code == 200
    assert '/static/app.js?v=2.0.1' in index_resp.text

    # Non-existent site returns 404 on GET /api/v1/sites/{site_id}
    missing_resp = client.get("/api/v1/sites/999999")
    assert missing_resp.status_code == 404

    # Create a monitored site with v2/v3 fields
    context_desc = (
        "Portale di scambio dati con Protezione Civile e rete sensori marini: "
        "aggiornamenti automatici di bollettini e mappe."
    )
    create_resp = client.post(
        "/api/v1/sites",
        json={
            "name": "OGS Scambio Dati DPC",
            "root_url": "https://dpc-data.ogs.it/",
            "context_description": context_desc,
            "evaluate_random_languages_with_llm": False,
            "scan_interval_minutes": 30,
            "max_pages": 10,
            "crawl_depth": 2,
            "diff_threshold": 1.5,
        },
    )
    assert create_resp.status_code == 201
    site_data = create_resp.json()
    site_id = site_data["id"]
    assert site_data["root_url"] == "https://dpc-data.ogs.it"
    assert site_data["context_description"] == context_desc
    assert site_data["evaluate_random_languages_with_llm"] is False

    # Read back single site via GET /api/v1/sites/{site_id}
    get_single_resp = client.get(f"/api/v1/sites/{site_id}")
    assert get_single_resp.status_code == 200
    single_data = get_single_resp.json()
    assert single_data["id"] == site_id
    assert single_data["context_description"] == context_desc
    assert single_data["evaluate_random_languages_with_llm"] is False

    # Update fields via PATCH and verify via GET /api/v1/sites/{site_id}
    patch_resp = client.patch(
        f"/api/v1/sites/{site_id}",
        json={
            "context_description": "  Contesto operativo aggiornato OGS  ",
            "evaluate_random_languages_with_llm": True,
            "scan_interval_minutes": 45,
        },
    )
    assert patch_resp.status_code == 200
    patched = patch_resp.json()
    assert patched["context_description"] == "Contesto operativo aggiornato OGS"
    assert patched["evaluate_random_languages_with_llm"] is True
    assert patched["scan_interval_minutes"] == 45

    reloaded_single = client.get(f"/api/v1/sites/{site_id}").json()
    assert reloaded_single["context_description"] == "Contesto operativo aggiornato OGS"
    assert reloaded_single["evaluate_random_languages_with_llm"] is True

    # Trigger scan endpoint (mocking background Playwright execution)
    mock_bg = AsyncMock()
    monkeypatch.setattr("app.api.v1.sites.execute_scan_background", mock_bg)
    scan_trigger = client.post(
        f"/api/v1/sites/{site_id}/scan",
        headers={"X-API-Key": test_settings.MASTER_API_KEY},
    )
    assert scan_trigger.status_code == 202
    scan_id = scan_trigger.json()["scan_id"]

    # Populate a completed ScanPageResult on disk to test baseline approval & artifacts
    artifact_dir = Path(test_settings.ARTIFACTS_DIR) / f"site_{site_id}" / f"scan_{scan_id}"
    artifact_dir.mkdir(parents=True, exist_ok=True)
    raw_file = artifact_dir / "raw.html"
    norm_file = artifact_dir / "normalized.txt"
    png_file = artifact_dir / "screenshot.png"
    diff_file = artifact_dir / "diff.patch"

    raw_file.write_text("<html><body><h1>Bollettino Marino OGS</h1></body></html>", encoding="utf-8")
    norm_file.write_text("Bollettino Marino OGS\n\n[EXTERNAL_LINKS]\n(none)\n", encoding="utf-8")
    diff_file.write_text(
        "--- baseline\n+++ current\n@@ -1 +1 @@\n-Vecchio\n+Bollettino Marino OGS\n",
        encoding="utf-8",
    )
    _write_dummy_png(png_file, (10, 90, 140))

    scan_obj = db_session.get(ScanExecution, scan_id)
    assert scan_obj is not None
    scan_obj.status = "COMPLETED"
    scan_obj.overall_verdict = "WARNING"
    scan_obj.pages_scanned = 1
    scan_obj.finished_at = utcnow()

    page_res = ScanPageResult(
        scan_id=scan_id,
        page_url="https://dpc-data.ogs.it",
        language="it-IT",
        http_status=200,
        is_baseline_created=False,
        heuristic_changed=True,
        diff_ratio=12.5,
        visual_diff_distance=4,
        llm_invoked=True,
        llm_verdict="SUSPICIOUS",
        llm_risk_score=45,
        llm_reasoning="Nuovo bollettino pubblicato.",
        llm_anomalies=["Variazione testuale del 12.5%"],
        raw_html_path=raw_file.as_posix(),
        normalized_text_path=norm_file.as_posix(),
        screenshot_path=png_file.as_posix(),
        diff_patch_path=diff_file.as_posix(),
    )
    db_session.add(page_res)
    db_session.commit()
    db_session.refresh(page_res)

    approve_resp = client.post(f"/api/v1/scans/pages/{page_res.id}/approve-baseline")
    assert approve_resp.status_code == 200
    assert approve_resp.json()["approved_by"] == "dev.admin@ogs.it"

    detail_after = client.get(f"/api/v1/scans/{scan_id}").json()
    assert detail_after["overall_verdict"] == "CLEAN"

    del_resp = client.delete(f"/api/v1/sites/{site_id}")
    assert del_resp.status_code == 204
