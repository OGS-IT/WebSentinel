"""Unit and integration tests for v2.1.0 migrations (v4), static baseline vs random locales, and API."""

import asyncio
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy import func, inspect, select, text
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.database import build_engine
from app.core.locales import (
    DEFAULT_RANDOM_LANGUAGES_COUNT,
    DEFAULT_STATIC_LANGUAGE,
    SUPPORTED_LOCALE_CODES,
    SUPPORTED_LOCALES,
    is_supported_locale,
)
from app.core.migrations import (
    TARGET_SCHEMA_VERSION,
    downgrade_migrations,
    get_current_schema_version,
    run_migrations,
)
from app.models.domain import (
    MonitoredSite,
    PageBaseline,
    ScanExecution,
    ScanPageResult,
    utcnow,
)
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


def test_locales_catalog_completeness_and_helpers() -> None:
    assert DEFAULT_STATIC_LANGUAGE == "en-US"
    assert DEFAULT_RANDOM_LANGUAGES_COUNT == 2
    assert len(SUPPORTED_LOCALES) >= 140
    assert len(SUPPORTED_LOCALE_CODES) == len(SUPPORTED_LOCALES)
    for required in ("it-IT", "en-US", "en-GB", "fr-FR", "de-DE", "es-ES", "ja-JP", "zh-CN", "ar-SA"):
        assert is_supported_locale(required) is True
    assert is_supported_locale("xx-INVALID") is False
    assert is_supported_locale("") is False


def test_schema_migrations_fresh_v1_v2_v3_v4_and_downgrade(tmp_path: Path) -> None:
    assert TARGET_SCHEMA_VERSION == 4

    # 1. Scenario A: Fresh empty database -> creates all tables and stamps TARGET_SCHEMA_VERSION (4)
    fresh_db_url = f"sqlite:///{(tmp_path / 'fresh.db').as_posix()}"
    fresh_engine = build_engine(fresh_db_url)
    final_ver = run_migrations(fresh_engine)
    assert final_ver == TARGET_SCHEMA_VERSION
    assert get_current_schema_version(fresh_engine) == 4
    with fresh_engine.connect() as conn:
        cols = {c["name"] for c in inspect(conn).get_columns("monitored_sites")}
        assert "context_description" in cols
        assert "evaluate_random_languages_with_llm" in cols
        assert "static_language" in cols
        assert "random_languages_count" in cols
    fresh_engine.dispose()

    # 2. Scenario B: Pre-existing v3 database upgrades cleanly to v4 with backfill defaults
    v3_db_url = f"sqlite:///{(tmp_path / 'existing_v3.db').as_posix()}"
    v3_engine = build_engine(v3_db_url)
    with v3_engine.begin() as conn:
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
                "VALUES (3, 'v3 schema', '2026-03-01 00:00:00')"
            )
        )
        conn.execute(
            text(
                """
                CREATE TABLE monitored_sites (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name VARCHAR(150) NOT NULL,
                    root_url VARCHAR(500) NOT NULL UNIQUE,
                    context_description VARCHAR(2000) NOT NULL DEFAULT '',
                    evaluate_random_languages_with_llm BOOLEAN NOT NULL DEFAULT 1,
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
                "VALUES ('OGS v3 Portal', 'https://v3.ogs.it', '2026-03-01 00:00:00')"
            )
        )

    assert run_migrations(v3_engine) == 4
    assert get_current_schema_version(v3_engine) == 4

    with v3_engine.connect() as conn:
        cols_v4 = {c["name"] for c in inspect(conn).get_columns("monitored_sites")}
        assert "static_language" in cols_v4
        assert "random_languages_count" in cols_v4
        row = conn.execute(
            text(
                "SELECT static_language, random_languages_count "
                "FROM monitored_sites WHERE root_url = 'https://v3.ogs.it'"
            )
        ).fetchone()
        assert row is not None
        assert row[0] == "en-US"
        assert int(row[1]) == 2

    # 3. Controlled downgrade v4 -> v3 drops static_language and random_languages_count
    downgraded_ver = downgrade_migrations(v3_engine, target_version=3)
    assert downgraded_ver == 3
    assert get_current_schema_version(v3_engine) == 3

    with v3_engine.connect() as conn:
        cols_after_drop = {c["name"] for c in inspect(conn).get_columns("monitored_sites")}
        assert "static_language" not in cols_after_drop
        assert "random_languages_count" not in cols_after_drop
        versions = [
            r[0]
            for r in conn.execute(text("SELECT version FROM schema_versions")).fetchall()
        ]
        assert versions == [3]

    v3_engine.dispose()


def test_select_scan_languages_static_plus_n_random_from_full_catalog() -> None:
    langs = select_scan_languages(static_language="it-IT", random_languages_count=3)
    assert len(langs) == 4
    assert langs[0] == "it-IT"
    assert len(set(langs)) == 4
    for extra_lang in langs[1:]:
        assert extra_lang != "it-IT"
        assert extra_lang in SUPPORTED_LOCALE_CODES

    only_static = select_scan_languages(static_language="it-IT", random_languages_count=0)
    assert only_static == ["it-IT"]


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


def test_detector_static_baseline_and_random_language_no_baseline_creation(
    db_session: Session,
    tmp_path: Path,
) -> None:
    static_html = """
    <html><body>
      <h1>OGS Seismic Bulletin</h1>
      <p>Seismometric network of North-Eastern Italy.</p>
      <a href="https://www.protezionecivile.gov.it">DPC</a>
    </body></html>
    """
    translated_or_spam_html = """
    <html><body>
      <h1>HACKED CLOAKING CASINO</h1>
      <p>Japanese cloaked spam content injected only for ja-JP.</p>
      <a href="https://evil-cloaking-casino.example.jp/bet">Bet Now</a>
    </body></html>
    """

    site_llm_on = MonitoredSite(
        name="OGS Seismic Network (LLM ON)",
        root_url="https://rts.ogs.it",
        context_description="Seismometric network and data exchange with Civil Protection.",
        static_language="en-US",
        random_languages_count=2,
        evaluate_random_languages_with_llm=True,
        is_active=True,
        scan_interval_minutes=60,
        max_pages=10,
        crawl_depth=2,
        diff_threshold=2.0,
    )
    site_llm_off = MonitoredSite(
        name="OGS Data Portal (LLM OFF)",
        root_url="https://nodc.ogs.it",
        context_description="National Oceanographic Data Centre.",
        static_language="en-US",
        random_languages_count=2,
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

    # 1. First scan on static reference language (en-US) creates exactly 1 baseline row
    art_en = _make_artifact(tmp_path, site_llm_on.id, 1, "https://rts.ogs.it", "en-US", static_html)
    eval_en = evaluate_page_against_baseline(db_session, site_llm_on, art_en)
    assert eval_en.is_baseline_created is True
    assert eval_en.should_invoke_llm is False

    baseline_count = (
        db_session.execute(
            select(func.count(PageBaseline.id)).where(PageBaseline.site_id == site_llm_on.id)
        ).scalar()
        or 0
    )
    assert baseline_count == 1

    # 2. Random language (ja-JP) with differences vs static baseline (en-US):
    #    - MUST NOT create a new PageBaseline row (count stays 1)
    #    - Computes diff_ratio, diff.patch, new_external_domains against en-US baseline
    #    - Invokes LLM when evaluate_random_languages_with_llm=True
    art_ja_on = _make_artifact(
        tmp_path,
        site_llm_on.id,
        1,
        "https://rts.ogs.it",
        "ja-JP",
        translated_or_spam_html,
        png_color=(210, 30, 30),
    )
    eval_ja_on = evaluate_page_against_baseline(db_session, site_llm_on, art_ja_on)
    assert eval_ja_on.is_baseline_created is False
    assert eval_ja_on.heuristic_changed is True
    assert eval_ja_on.diff_ratio > 2.0
    assert "evil-cloaking-casino.example.jp" in eval_ja_on.new_external_domains
    assert eval_ja_on.diff_patch_path is not None
    assert Path(eval_ja_on.diff_patch_path).exists()
    assert eval_ja_on.should_invoke_llm is True
    assert eval_ja_on.llm_trigger_reason is not None
    assert "ja-JP" in eval_ja_on.llm_trigger_reason
    assert "en-US" in eval_ja_on.llm_trigger_reason

    baseline_count_after_ja = (
        db_session.execute(
            select(func.count(PageBaseline.id)).where(PageBaseline.site_id == site_llm_on.id)
        ).scalar()
        or 0
    )
    assert baseline_count_after_ja == 1

    # 3. When evaluate_random_languages_with_llm=False, random language diff still compares
    #    against static baseline without creating a baseline and does NOT invoke LLM
    art_off_en = _make_artifact(
        tmp_path, site_llm_off.id, 1, "https://nodc.ogs.it", "en-US", static_html
    )
    assert evaluate_page_against_baseline(db_session, site_llm_off, art_off_en).is_baseline_created is True

    art_off_ja = _make_artifact(
        tmp_path,
        site_llm_off.id,
        1,
        "https://nodc.ogs.it",
        "ja-JP",
        translated_or_spam_html,
        png_color=(210, 30, 30),
    )
    eval_ja_off = evaluate_page_against_baseline(db_session, site_llm_off, art_off_ja)
    assert eval_ja_off.is_baseline_created is False
    assert eval_ja_off.heuristic_changed is True
    assert eval_ja_off.should_invoke_llm is False
    assert (
        db_session.execute(
            select(func.count(PageBaseline.id)).where(PageBaseline.site_id == site_llm_off.id)
        ).scalar()
        == 1
    )


def test_qwen_analyzer_passes_random_language_vs_static_baseline_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured_bodies: list[dict[str, object]] = []

    class DummyAsyncClient:
        def __init__(self, *args, **kwargs) -> None:
            pass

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
                            "content": '{"verdict": "COHERENT", "risk_score": 8, "reasoning": "Traduzione francese coerente con la baseline statica en-US.", "anomalies": []}'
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

    result = asyncio.run(
        analyze_with_qwen(
            site_name="OGS Research Portal",
            root_url="https://www.ogs.it",
            page_url="https://www.ogs.it",
            language="fr-FR",
            reference_language="en-US",
            normalized_text="Institut National d'Océanographie et de Géophysique Expérimentale",
            diff_ratio=35.0,
            visual_diff_distance=1,
            new_external_domains=[],
            site_context_description="Official OGS research portal.",
            diff_patch_text="-National Institute\n+Institut National\n",
            is_random_language_comparison=True,
            settings=custom_settings,
        )
    )

    assert result.verdict == "COHERENT"
    assert len(captured_bodies) == 1
    messages = captured_bodies[0]["messages"]
    assert isinstance(messages, list)
    user_msg = str(messages[1]["content"])
    assert "RANDOM_LANGUAGE_VS_STATIC_BASELINE" in user_msg
    assert '"reference_language": "en-US"' in user_msg
    assert '"language_locale": "fr-FR"' in user_msg


def test_api_v1_languages_site_crud_static_baseline_artifacts_and_random_approval_block(
    client: TestClient,
    db_session: Session,
    test_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Health check includes version 2.1.0
    health_resp = client.get("/health")
    assert health_resp.status_code == 200
    assert health_resp.json()["version"] == "2.1.0"

    index_resp = client.get("/")
    assert index_resp.status_code == 200
    assert "/static/app.js?v=2.1.0" in index_resp.text

    # GET /api/v1/sites/languages returns full catalog (must not collide with /{site_id})
    langs_resp = client.get("/api/v1/sites/languages")
    assert langs_resp.status_code == 200
    langs_list = langs_resp.json()
    assert len(langs_list) >= 140
    assert any(item["code"] == "it-IT" for item in langs_list)
    assert any(item["code"] == "en-US" for item in langs_list)

    # Reject invalid BCP-47 locale with 422
    invalid_locale_resp = client.post(
        "/api/v1/sites",
        json={
            "name": "Invalid Locale Site",
            "root_url": "https://invalid-loc.ogs.it",
            "static_language": "xx-ZZ",
        },
    )
    assert invalid_locale_resp.status_code == 422

    # Create site without specifying static_language / random_languages_count -> defaults en-US & 2
    create_resp = client.post(
        "/api/v1/sites",
        json={
            "name": "OGS Scambio Dati DPC",
            "root_url": "https://dpc-data.ogs.it/",
            "context_description": "Portale scambio dati DPC.",
            "evaluate_random_languages_with_llm": True,
            "scan_interval_minutes": 30,
            "max_pages": 10,
            "crawl_depth": 2,
            "diff_threshold": 1.5,
        },
    )
    assert create_resp.status_code == 201
    site_data = create_resp.json()
    site_id = site_data["id"]
    assert site_data["static_language"] == "en-US"
    assert site_data["random_languages_count"] == 2

    # Update static_language and random_languages_count via PATCH and reload via GET
    patch_resp = client.patch(
        f"/api/v1/sites/{site_id}",
        json={
            "static_language": "it-IT",
            "random_languages_count": 3,
        },
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["static_language"] == "it-IT"
    assert patch_resp.json()["random_languages_count"] == 3

    reloaded_single = client.get(f"/api/v1/sites/{site_id}").json()
    assert reloaded_single["static_language"] == "it-IT"
    assert reloaded_single["random_languages_count"] == 3

    # Trigger scan
    mock_bg = AsyncMock()
    monkeypatch.setattr("app.api.v1.sites.execute_scan_background", mock_bg)
    scan_trigger = client.post(
        f"/api/v1/sites/{site_id}/scan",
        headers={"X-API-Key": test_settings.MASTER_API_KEY},
    )
    assert scan_trigger.status_code == 202
    trigger_json = scan_trigger.json()
    scan_id = trigger_json["scan_id"]
    assert trigger_json["languages_used"][0] == "it-IT"
    assert len(trigger_json["languages_used"]) == 4

    # Create static baseline (it-IT) and two ScanPageResult rows (it-IT and ja-JP)
    artifact_dir = Path(test_settings.ARTIFACTS_DIR) / f"site_{site_id}" / f"scan_{scan_id}"
    artifact_dir.mkdir(parents=True, exist_ok=True)
    raw_it = artifact_dir / "raw_it.html"
    norm_it = artifact_dir / "norm_it.txt"
    png_it = artifact_dir / "shot_it.png"
    raw_ja = artifact_dir / "raw_ja.html"
    norm_ja = artifact_dir / "norm_ja.txt"
    png_ja = artifact_dir / "shot_ja.png"
    diff_ja = artifact_dir / "diff_ja.patch"

    raw_it.write_text("<html><body><h1>Bollettino Marino OGS</h1></body></html>", encoding="utf-8")
    norm_it.write_text("Bollettino Marino OGS\n\n[EXTERNAL_LINKS]\n(none)\n", encoding="utf-8")
    _write_dummy_png(png_it, (10, 90, 140))

    raw_ja.write_text("<html><body><h1>Marine Bulletin OGS</h1></body></html>", encoding="utf-8")
    norm_ja.write_text("Marine Bulletin OGS\n\n[EXTERNAL_LINKS]\n(none)\n", encoding="utf-8")
    _write_dummy_png(png_ja, (40, 110, 160))
    diff_ja.write_text("--- baseline (it-IT)\n+++ current (ja-JP)\n", encoding="utf-8")

    baseline_obj = PageBaseline(
        site_id=site_id,
        page_url="https://dpc-data.ogs.it",
        language="it-IT",
        content_hash="dummyhash123",
        normalized_text_path=norm_it.as_posix(),
        raw_html_path=raw_it.as_posix(),
        screenshot_path=png_it.as_posix(),
        approved_by="system-auto",
        updated_at=utcnow(),
    )
    db_session.add(baseline_obj)

    scan_obj = db_session.get(ScanExecution, scan_id)
    assert scan_obj is not None
    scan_obj.status = "COMPLETED"
    scan_obj.overall_verdict = "WARNING"
    scan_obj.pages_scanned = 2
    scan_obj.finished_at = utcnow()

    res_static = ScanPageResult(
        scan_id=scan_id,
        page_url="https://dpc-data.ogs.it",
        language="it-IT",
        http_status=200,
        is_baseline_created=True,
        heuristic_changed=False,
        diff_ratio=0.0,
        visual_diff_distance=0,
        llm_invoked=False,
        raw_html_path=raw_it.as_posix(),
        normalized_text_path=norm_it.as_posix(),
        screenshot_path=png_it.as_posix(),
    )
    res_random = ScanPageResult(
        scan_id=scan_id,
        page_url="https://dpc-data.ogs.it",
        language="ja-JP",
        http_status=200,
        is_baseline_created=False,
        heuristic_changed=True,
        diff_ratio=25.0,
        visual_diff_distance=3,
        llm_invoked=True,
        llm_verdict="SUSPICIOUS",
        llm_risk_score=40,
        llm_reasoning="Differenza rilevata rispetto alla baseline statica it-IT.",
        llm_anomalies=["Variazione testuale del 25.0%"],
        raw_html_path=raw_ja.as_posix(),
        normalized_text_path=norm_ja.as_posix(),
        screenshot_path=png_ja.as_posix(),
        diff_patch_path=diff_ja.as_posix(),
    )
    db_session.add_all([res_static, res_random])
    db_session.commit()
    db_session.refresh(res_static)
    db_session.refresh(res_random)

    # Scan detail exposes site_static_language and maps random page result to static baseline
    detail_resp = client.get(f"/api/v1/scans/{scan_id}")
    assert detail_resp.status_code == 200
    detail_json = detail_resp.json()
    assert detail_json["site_static_language"] == "it-IT"
    random_row_json = next(r for r in detail_json["page_results"] if r["language"] == "ja-JP")
    assert random_row_json["is_static_language"] is False
    assert random_row_json["has_baseline"] is True
    assert random_row_json["compared_baseline_language"] == "it-IT"

    # Baseline screenshot for random page result returns the static baseline screenshot
    base_shot_resp = client.get(
        f"/api/v1/artifacts/{res_random.id}/screenshot?source=baseline"
    )
    assert base_shot_resp.status_code == 200
    assert base_shot_resp.content == png_it.read_bytes()

    # Approving baseline from random language page result is rejected with 400 Bad Request
    approve_random_resp = client.post(
        f"/api/v1/scans/pages/{res_random.id}/approve-baseline"
    )
    assert approve_random_resp.status_code == 400
    assert "it-IT" in approve_random_resp.json()["detail"]

    # Approving baseline from static reference language succeeds with 200
    approve_static_resp = client.post(
        f"/api/v1/scans/pages/{res_static.id}/approve-baseline"
    )
    assert approve_static_resp.status_code == 200
    assert approve_static_resp.json()["language"] == "it-IT"
    assert approve_static_resp.json()["approved_by"] == "dev.admin@ogs.it"

    del_resp = client.delete(f"/api/v1/sites/{site_id}")
    assert del_resp.status_code == 204