"""Unit and integration tests for v2.5.0 migrations (v6), crawling, and APIs."""

import asyncio
import base64
import json
from collections.abc import Callable
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy import func, inspect, select, text
from sqlalchemy.orm import Session
from itsdangerous import TimestampSigner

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
from app.core.security import AuthenticatedUser, extract_entra_roles
from app.models.domain import (
    MonitoredSite,
    PageBaseline,
    ScanExecution,
    ScanPageResult,
    utcnow,
)
from app.services import crawler, scanner_service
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


def _set_signed_session_cookie(
    client: TestClient,
    session_data: dict[str, object],
    secret_key: str,
) -> None:
    encoded_session = base64.b64encode(json.dumps(session_data).encode("utf-8"))
    signed_session = TimestampSigner(secret_key).sign(encoded_session)
    client.cookies.set("ogs_sentinel_session", signed_session.decode("utf-8"))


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


def test_entra_auth_requires_explicit_valid_application_roles(
    client: TestClient,
    test_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert extract_entra_roles({}) == []
    assert extract_entra_roles({"roles": "Admin"}) == []
    assert extract_entra_roles({"roles": ["other", "viewer", "OPERATOR"]}) == [
        "Viewer",
        "Operator",
    ]
    assert AuthenticatedUser.from_session_dict(
        {"email": "person@ogs.it", "roles": ["unknown"]}
    ).roles == []

    _set_signed_session_cookie(
        client,
        {"user": {"email": "person@ogs.it", "roles": []}},
        test_settings.SECRET_KEY,
    )
    unauthorized_api = client.get("/api/v1/auth/me")
    assert unauthorized_api.status_code == 403
    assert unauthorized_api.json()["detail"] == (
        "Accesso negato: nessun ruolo applicativo assegnato all'utente."
    )

    claims: dict[str, object] = {
        "preferred_username": "person@ogs.it",
        "name": "OGS Person",
    }
    mock_msal_app = type(
        "MockMsalApp",
        (),
        {
            "acquire_token_by_authorization_code": lambda self, **kwargs: {
                "id_token_claims": claims
            }
        },
    )()
    monkeypatch.setattr("app.api.v1.auth.build_msal_app", lambda settings: mock_msal_app)

    _set_signed_session_cookie(
        client,
        {"oauth_state": "callback-state", "user": {"email": "stale@ogs.it"}},
        test_settings.SECRET_KEY,
    )
    rejected_callback = client.get(
        "/api/v1/auth/callback?code=auth-code&state=callback-state",
        follow_redirects=False,
    )
    assert rejected_callback.status_code == 302
    assert rejected_callback.headers["location"] == "/?auth_error=unauthorized_role"
    assert "ogs_sentinel_session" in rejected_callback.headers.get("set-cookie", "")

    claims["roles"] = ["operator"]
    _set_signed_session_cookie(
        client,
        {"oauth_state": "authorized-state"},
        test_settings.SECRET_KEY,
    )
    authorized_callback = client.get(
        "/api/v1/auth/callback?code=auth-code&state=authorized-state",
        follow_redirects=False,
    )
    assert authorized_callback.status_code == 302
    assert authorized_callback.headers["location"] == "/"
    authorized_profile = client.get("/api/v1/auth/me")
    assert authorized_profile.status_code == 200
    assert authorized_profile.json()["roles"] == ["Operator"]


@pytest.mark.parametrize(
    ("error", "description"),
    [
        ("access_denied", "User not assigned"),
        ("unauthorized_client", "AADSTS50105: User not assigned"),
    ],
)
def test_entra_assignment_error_clears_session_and_redirects(
    client: TestClient, test_settings: Settings, error: str, description: str
) -> None:
    _set_signed_session_cookie(
        client,
        {"oauth_state": "state", "user": {"email": "stale@ogs.it", "roles": ["Admin"]}},
        test_settings.SECRET_KEY,
    )
    response = client.get(
        "/api/v1/auth/callback",
        params={"error": error, "error_description": description, "state": "state"},
        follow_redirects=False,
    )
    assert response.status_code == 302
    assert response.headers["location"] == "/?auth_error=unauthorized_role"
    assert "ogs_sentinel_session=null" in response.headers["set-cookie"]


def test_unrelated_entra_error_keeps_existing_error_response(client: TestClient) -> None:
    response = client.get(
        "/api/v1/auth/callback",
        params={"error": "server_error", "error_description": "Service unavailable"},
    )
    assert response.status_code == 401
    assert "server_error" in response.json()["detail"]


def test_locales_catalog_completeness_and_helpers() -> None:
    assert DEFAULT_STATIC_LANGUAGE == "en-US"
    assert DEFAULT_RANDOM_LANGUAGES_COUNT == 2
    assert len(SUPPORTED_LOCALES) >= 140
    assert len(SUPPORTED_LOCALE_CODES) == len(SUPPORTED_LOCALES)
    for required in ("it-IT", "en-US", "en-GB", "fr-FR", "de-DE", "es-ES", "ja-JP", "zh-CN", "ar-SA"):
        assert is_supported_locale(required) is True
    assert is_supported_locale("xx-INVALID") is False
    assert is_supported_locale("") is False


def test_schema_migrations_v1_to_v6_and_downgrade(tmp_path: Path) -> None:
    assert TARGET_SCHEMA_VERSION == 6

    # 1. Fresh empty database creates and stamps the latest schema.
    fresh_db_url = f"sqlite:///{(tmp_path / 'fresh.db').as_posix()}"
    fresh_engine = build_engine(fresh_db_url)
    final_ver = run_migrations(fresh_engine)
    assert final_ver == TARGET_SCHEMA_VERSION
    assert get_current_schema_version(fresh_engine) == 6
    with fresh_engine.connect() as conn:
        cols = {c["name"] for c in inspect(conn).get_columns("monitored_sites")}
        assert "context_description" in cols
        assert "evaluate_random_languages_with_llm" in cols
        assert "static_language" in cols
        assert "random_languages_count" in cols
        assert "fixed_pages" in cols
        scan_cols = {c["name"] for c in inspect(conn).get_columns("scan_executions")}
        assert "cancel_requested" in scan_cols
    fresh_engine.dispose()

    # 2. A legacy v1 database upgrades incrementally through v5 and v6.
    v1_db_url = f"sqlite:///{(tmp_path / 'existing_v1.db').as_posix()}"
    v1_engine = build_engine(v1_db_url)
    with v1_engine.begin() as conn:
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
                "VALUES ('OGS v1 Portal', 'https://v1.ogs.it', '2026-03-01 00:00:00')"
            )
        )
        conn.execute(
            text(
                """
                CREATE TABLE scan_executions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    site_id INTEGER NOT NULL,
                    status VARCHAR(32) NOT NULL DEFAULT 'RUNNING'
                )
                """
            )
        )
        conn.execute(
            text("INSERT INTO scan_executions (site_id, status) VALUES (1, 'COMPLETED')")
        )

    assert run_migrations(v1_engine, target_version=5) == 5
    assert run_migrations(v1_engine) == 6
    assert get_current_schema_version(v1_engine) == 6
    assert run_migrations(v1_engine) == 6

    with v1_engine.connect() as conn:
        cols_v5 = {c["name"] for c in inspect(conn).get_columns("monitored_sites")}
        assert "context_description" in cols_v5
        assert "evaluate_random_languages_with_llm" in cols_v5
        assert "static_language" in cols_v5
        assert "random_languages_count" in cols_v5
        assert "fixed_pages" in cols_v5
        assert "cancel_requested" in {
            c["name"] for c in inspect(conn).get_columns("scan_executions")
        }
        row = conn.execute(
            text(
                "SELECT static_language, random_languages_count "
                "FROM monitored_sites WHERE root_url = 'https://v1.ogs.it'"
            )
        ).fetchone()
        assert row is not None
        assert row[0] == "en-US"
        assert int(row[1]) == 2
        assert json.loads(conn.execute(
            text("SELECT fixed_pages FROM monitored_sites WHERE id = 1")
        ).scalar_one()) == []
        assert conn.execute(
            text("SELECT cancel_requested FROM scan_executions WHERE id = 1")
        ).scalar_one() == 0

    # 3. Downgrade v6 -> v5 preserves the cancellation flag and site data.
    assert downgrade_migrations(v1_engine, target_version=5) == 5
    with v1_engine.connect() as conn:
        assert "fixed_pages" not in {
            c["name"] for c in inspect(conn).get_columns("monitored_sites")
        }
        assert "cancel_requested" in {
            c["name"] for c in inspect(conn).get_columns("scan_executions")
        }
        assert conn.execute(text("SELECT name FROM monitored_sites WHERE id = 1")).scalar_one() == "OGS v1 Portal"
    assert run_migrations(v1_engine) == 6

    # Roll back through v4 and then all the way to v1.
    assert downgrade_migrations(v1_engine, target_version=4) == 4
    assert get_current_schema_version(v1_engine) == 4
    with v1_engine.connect() as conn:
        assert "cancel_requested" not in {
            c["name"] for c in inspect(conn).get_columns("scan_executions")
        }

    assert run_migrations(v1_engine) == 6
    assert downgrade_migrations(v1_engine, target_version=1) == 1
    assert get_current_schema_version(v1_engine) == 1
    with v1_engine.connect() as conn:
        cols_after_drop = {c["name"] for c in inspect(conn).get_columns("monitored_sites")}
        assert "context_description" not in cols_after_drop
        assert "evaluate_random_languages_with_llm" not in cols_after_drop
        assert "static_language" not in cols_after_drop
        assert "random_languages_count" not in cols_after_drop
        assert "fixed_pages" not in cols_after_drop
        assert "cancel_requested" not in {
            c["name"] for c in inspect(conn).get_columns("scan_executions")
        }
        versions = [
            r[0]
            for r in conn.execute(text("SELECT version FROM schema_versions")).fetchall()
        ]
        assert versions == [1]

    v1_engine.dispose()


def test_fixed_pages_crud_validation_and_root_change(client: TestClient) -> None:
    created = client.post(
        "/api/v1/sites",
        json={
            "name": "Fixed pages",
            "root_url": "https://portal.ogs.it/base",
            "max_pages": 0,
            "fixed_pages": [
                "/it/bandi",
                "news",
                "https://portal.ogs.it/it/bandi/",
                "  ",
                "https://portal.ogs.it/path?b=2&a=1#fragment",
            ],
        },
    )
    assert created.status_code == 201
    result = created.json()
    site_id = result["id"]
    assert result["max_pages"] == 0
    assert result["fixed_pages"] == [
        "https://portal.ogs.it/it/bandi",
        "https://portal.ogs.it/base/news",
        "https://portal.ogs.it/path?a=1&b=2",
    ]
    assert client.get(f"/api/v1/sites/{site_id}").json()["fixed_pages"] == result["fixed_pages"]

    updated = client.patch(
        f"/api/v1/sites/{site_id}",
        json={"fixed_pages": ["/it/notizie", "/it/notizie/", "details"]},
    )
    assert updated.status_code == 200
    assert updated.json()["fixed_pages"] == [
        "https://portal.ogs.it/it/notizie",
        "https://portal.ogs.it/base/details",
    ]
    for bad_url in ("https://external.example/page", "//external.example/page", "/file.pdf", "ftp://portal.ogs.it/path"):
        assert client.patch(
            f"/api/v1/sites/{site_id}", json={"fixed_pages": [bad_url]}
        ).status_code == 422
        assert client.post(
            "/api/v1/sites",
            json={"name": "Invalid site", "root_url": "https://other.ogs.it", "fixed_pages": [bad_url]},
        ).status_code == 422
    assert client.patch(
        f"/api/v1/sites/{site_id}", json={"root_url": "https://new.ogs.it"}
    ).status_code == 422
    unchanged = client.get(f"/api/v1/sites/{site_id}").json()
    assert unchanged["root_url"] == "https://portal.ogs.it/base"
    assert unchanged["fixed_pages"] == updated.json()["fixed_pages"]
    changed = client.patch(
        f"/api/v1/sites/{site_id}",
        json={"root_url": "https://new.ogs.it", "fixed_pages": ["/valid"]},
    )
    assert changed.status_code == 200
    assert changed.json()["fixed_pages"] == ["https://new.ogs.it/valid"]
    assert client.patch(
        f"/api/v1/sites/{site_id}", json={"fixed_pages": [f"/page-{i}" for i in range(101)]}
    ).status_code == 422


def test_discovery_fixed_pages_and_random_sample(monkeypatch: pytest.MonkeyPatch) -> None:
    page = MagicMock()
    page.goto = AsyncMock()
    page.close = AsyncMock()
    page.evaluate = AsyncMock(return_value=[])
    context = MagicMock()
    context.new_page = AsyncMock(return_value=page)
    context.close = AsyncMock()
    browser = MagicMock()
    browser.new_context = AsyncMock(return_value=context)
    monkeypatch.setattr(
        crawler,
        "fetch_sitemap_urls",
        AsyncMock(return_value=[
            "https://portal.ogs.it/fixed",
            "https://portal.ogs.it/one",
            "https://portal.ogs.it/two",
            "https://portal.ogs.it/three",
        ]),
    )
    sample = MagicMock(side_effect=lambda pool, count: pool[-count:])
    monkeypatch.setattr(crawler.random, "sample", sample)

    fixed = ["/fixed", "/required"]
    result = asyncio.run(
        crawler.discover_site_pages(
            browser, "https://portal.ogs.it", 2, 1, fixed_pages=fixed
        )
    )
    assert result == [
        "https://portal.ogs.it/fixed",
        "https://portal.ogs.it/required",
        "https://portal.ogs.it/two",
        "https://portal.ogs.it/three",
    ]
    pool, count = sample.call_args.args
    assert count == 2
    assert len(pool) > count
    assert not set(pool).intersection(result[:2])
    assert len(set(result)) == len(result)
    assert page.close.await_count == 1
    assert context.close.await_count == 1

    only_fixed = asyncio.run(
        crawler.discover_site_pages(
            browser, "https://portal.ogs.it", 0, 1, fixed_pages=fixed
        )
    )
    assert only_fixed == result[:2]
    assert asyncio.run(
        crawler.discover_site_pages(browser, "https://portal.ogs.it", 0, 1)
    ) == ["https://portal.ogs.it/"]
    assert browser.new_context.await_count == 1
    stopped = asyncio.run(
        crawler.discover_site_pages(
            browser, "https://portal.ogs.it", 2, 1,
            should_stop=lambda: True, fixed_pages=fixed,
        )
    )
    assert stopped == result[:2]
    assert page.close.await_count == 2
    assert context.close.await_count == 2


def test_crawl_captures_fixed_pages_for_each_language(monkeypatch: pytest.MonkeyPatch) -> None:
    browser = MagicMock()
    browser.close = AsyncMock()
    playwright = MagicMock()
    playwright.chromium.launch = AsyncMock(return_value=browser)
    manager = MagicMock()
    manager.__aenter__ = AsyncMock(return_value=playwright)
    manager.__aexit__ = AsyncMock(return_value=False)
    monkeypatch.setattr(crawler, "async_playwright", lambda: manager)
    captured: list[tuple[str, str]] = []

    async def capture(**kwargs: object) -> CrawledPageArtifact:
        page_url = str(kwargs["page_url"])
        language = str(kwargs["language"])
        captured.append((page_url, language))
        return CrawledPageArtifact(
            page_url=page_url,
            language=language,
            http_status=200,
            raw_html_path="raw",
            normalized_text_path="text",
            screenshot_path="image",
            normalized_text="",
            external_links=[],
        )

    monkeypatch.setattr(crawler, "capture_page_for_language", capture)
    monkeypatch.setattr(crawler.asyncio, "sleep", AsyncMock())
    artifacts = asyncio.run(
        crawler.crawl_site(
            1, 2, "https://portal.ogs.it", 0, 1, ["en-US", "it-IT"],
            fixed_pages=["/first", "/second"],
        )
    )
    assert captured == [
        ("https://portal.ogs.it/first", "en-US"),
        ("https://portal.ogs.it/first", "it-IT"),
        ("https://portal.ogs.it/second", "en-US"),
        ("https://portal.ogs.it/second", "it-IT"),
    ]
    assert len(artifacts) == 4
    browser.close.assert_awaited_once()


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
    captured_headers: list[dict[str, str]] = []

    class DummyAsyncClient:
        def __init__(self, *args, **kwargs) -> None:
            pass

        async def __aenter__(self) -> "DummyAsyncClient":
            return self

        async def __aexit__(self, exc_type, exc, tb) -> None:
            return None

        async def post(self, url: str, headers: dict[str, str], json: dict[str, object]) -> httpx.Response:
            captured_bodies.append(json)
            captured_headers.append(headers)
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
    assert captured_headers[0]["Authorization"] == "Bearer sk-test-qwen-key"
    assert captured_headers[0]["Content-Type"] == "application/json"
    messages = captured_bodies[0]["messages"]
    assert isinstance(messages, list)
    user_msg = str(messages[1]["content"])
    assert "RANDOM_LANGUAGE_VS_STATIC_BASELINE" in user_msg
    assert '"reference_language": "en-US"' in user_msg
    assert '"language_locale": "fr-FR"' in user_msg


@pytest.mark.parametrize("api_key", ["", "   "])
def test_qwen_analyzer_calls_endpoint_without_auth_header_when_api_key_empty(
    monkeypatch: pytest.MonkeyPatch, api_key: str
) -> None:
    captured: list[tuple[str, dict[str, str]]] = []

    class DummyAsyncClient:
        def __init__(self, *args: object, **kwargs: object) -> None:
            pass

        async def __aenter__(self) -> "DummyAsyncClient":
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

        async def post(
            self, url: str, headers: dict[str, str], json: dict[str, object]
        ) -> httpx.Response:
            captured.append((url, headers))
            return httpx.Response(
                status_code=200,
                json={
                    "choices": [{
                        "message": {
                            "content": '{"verdict":"COHERENT","risk_score":8,"reasoning":"OK","anomalies":[]}'
                        }
                    }]
                },
                request=httpx.Request("POST", url),
            )

    monkeypatch.setattr("app.services.llm_analyzer.httpx.AsyncClient", DummyAsyncClient)
    result = asyncio.run(
        analyze_with_qwen(
            site_name="OGS",
            root_url="https://www.ogs.it",
            page_url="https://www.ogs.it",
            language="it-IT",
            normalized_text="test",
            diff_ratio=2.0,
            visual_diff_distance=None,
            new_external_domains=[],
            settings=Settings(
                QWEN_API_BASE_URL="  https://qwen.example.internal/v1/  ",
                QWEN_API_KEY=api_key,
            ),
        )
    )
    assert captured == [(
        "https://qwen.example.internal/v1/chat/completions",
        {"Content-Type": "application/json"},
    )]
    assert result.verdict == "COHERENT"
    assert result.risk_score == 8
    assert result.reasoning == "OK"
    assert result.anomalies == []


@pytest.mark.parametrize("base_url", ["", "   "])
def test_qwen_analyzer_returns_manual_review_when_base_url_is_missing(
    monkeypatch: pytest.MonkeyPatch, base_url: str
) -> None:
    client = MagicMock()
    monkeypatch.setattr("app.services.llm_analyzer.httpx.AsyncClient", client)
    result = asyncio.run(
        analyze_with_qwen(
            site_name="OGS",
            root_url="https://www.ogs.it",
            page_url="https://www.ogs.it",
            language="it-IT",
            normalized_text="test",
            diff_ratio=2.0,
            visual_diff_distance=None,
            new_external_domains=[],
            settings=Settings(QWEN_API_BASE_URL=base_url, QWEN_API_KEY="key"),
        )
    )
    client.assert_not_called()
    assert result.verdict == "SUSPICIOUS"
    assert result.risk_score == 60
    assert result.reasoning == (
        "Modifica euristica rilevata ma QWEN_API_BASE_URL non è configurata: "
        "è richiesta revisione manuale da parte di un operatore OGS."
    )
    assert result.anomalies == ["QWEN_API_BASE_URL non configurata per la verifica semantica automatica"]


def test_api_v1_languages_site_crud_static_baseline_artifacts_and_random_approval_block(
    client: TestClient,
    db_session: Session,
    test_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Health check includes version 2.5.0
    health_resp = client.get("/health")
    assert health_resp.status_code == 200
    assert health_resp.json()["version"] == "2.5.0"

    index_resp = client.get("/")
    assert index_resp.status_code == 200
    assert "/static/app.js?v=2.4.0" in index_resp.text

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
    duplicate_trigger = client.post(
        f"/api/v1/sites/{site_id}/scan",
        headers={"X-API-Key": test_settings.MASTER_API_KEY},
    )
    assert duplicate_trigger.status_code == 409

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
        is_baseline_created=False,
        heuristic_changed=True,
        diff_ratio=4.0,
        visual_diff_distance=2,
        llm_invoked=False,
        raw_html_path=raw_it.as_posix(),
        normalized_text_path=norm_it.as_posix(),
        screenshot_path=png_it.as_posix(),
    )
    res_initial = ScanPageResult(
        scan_id=scan_id,
        page_url="https://dpc-data.ogs.it/initial",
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
    res_unchanged = ScanPageResult(
        scan_id=scan_id,
        page_url="https://dpc-data.ogs.it/unchanged",
        language="it-IT",
        http_status=200,
        is_baseline_created=False,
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
    db_session.add_all([res_static, res_random, res_initial, res_unchanged])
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

    initial_approve_resp = client.post(
        f"/api/v1/scans/pages/{res_initial.id}/approve-baseline"
    )
    assert initial_approve_resp.status_code == 400
    unchanged_approve_resp = client.post(
        f"/api/v1/scans/pages/{res_unchanged.id}/approve-baseline"
    )
    assert unchanged_approve_resp.status_code == 400

    # Approving baseline from static reference language succeeds with 200
    approve_static_resp = client.post(
        f"/api/v1/scans/pages/{res_static.id}/approve-baseline"
    )
    assert approve_static_resp.status_code == 200
    assert approve_static_resp.json()["language"] == "it-IT"
    assert approve_static_resp.json()["approved_by"] == "dev.admin@ogs.it"
    assert client.post(
        f"/api/v1/scans/pages/{res_static.id}/approve-baseline"
    ).status_code == 400

    del_resp = client.delete(f"/api/v1/sites/{site_id}")
    assert del_resp.status_code == 204


def test_site_scan_can_be_stopped_and_duplicate_start_is_rejected(
    client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    site_response = client.post(
        "/api/v1/sites",
        json={
            "name": "Site cancellazione",
            "root_url": "https://cancel.ogs.it",
        },
    )
    assert site_response.status_code == 201
    site_id = site_response.json()["id"]
    monkeypatch.setattr("app.api.v1.sites.execute_scan_background", AsyncMock())

    started = client.post(f"/api/v1/sites/{site_id}/scan")
    assert started.status_code == 202
    scan_id = started.json()["scan_id"]
    duplicate = client.post(f"/api/v1/sites/{site_id}/scan")
    assert duplicate.status_code == 409

    stopped = client.post(f"/api/v1/sites/{site_id}/scan/stop")
    assert stopped.status_code == 200
    assert stopped.json()["scan_id"] == scan_id
    assert stopped.json()["status"] == "CANCELLED"
    scan = db_session.get(ScanExecution, scan_id)
    assert scan is not None
    assert scan.cancel_requested is True
    assert scan.finished_at is not None

    no_running_scan = client.post(f"/api/v1/sites/{site_id}/scan/stop")
    assert no_running_scan.status_code == 409


def test_stop_specific_scan_checks_identity_status_and_permissions(
    client: TestClient, db_session: Session, test_settings: Settings
) -> None:
    site = MonitoredSite(name="Scan stop", root_url="https://scan-stop.ogs.it")
    db_session.add(site)
    db_session.commit()
    running = scanner_service.create_scan_execution(db_session, site)
    completed = ScanExecution(
        site_id=site.id, status="COMPLETED", languages_used=["en-US"], finished_at=utcnow()
    )
    db_session.add(completed)
    db_session.commit()
    running_id, completed_id, site_id = running.id, completed.id, site.id

    assert client.post("/api/v1/scans/999999/stop").status_code == 404
    assert client.post(f"/api/v1/scans/{completed_id}/stop").status_code == 409
    db_session.refresh(running)
    assert running.status == "RUNNING"
    assert not running.cancel_requested

    _set_signed_session_cookie(
        client,
        {"user": {"email": "viewer@ogs.it", "roles": ["Viewer"]}},
        test_settings.SECRET_KEY,
    )
    assert client.post(f"/api/v1/scans/{running_id}/stop").status_code == 403
    client.cookies.clear()
    _set_signed_session_cookie(
        client,
        {"user": {"email": "operator@ogs.it", "roles": ["Operator"]}},
        test_settings.SECRET_KEY,
    )

    event = asyncio.Event()
    scanner_service.ACTIVE_SCAN_CANCEL_EVENTS[running_id] = event
    try:
        response = client.post(f"/api/v1/scans/{running_id}/stop")
        assert response.status_code == 200
        assert response.json()["scan_id"] == running_id
        assert response.json()["site_id"] == site_id
        assert response.json()["status"] == "RUNNING"
        assert event.is_set()
        db_session.refresh(running)
        assert running.cancel_requested
    finally:
        scanner_service.ACTIVE_SCAN_CANCEL_EVENTS.pop(running_id, None)

    response = client.post(f"/api/v1/scans/{running_id}/stop")
    assert response.status_code == 200
    assert response.json()["status"] == "CANCELLED"
    db_session.refresh(running)
    assert running.finished_at is not None
    assert running.error_message == scanner_service.CANCELLED_SCAN_MESSAGE
    assert client.post(f"/api/v1/scans/{running_id}/stop").status_code == 409


def test_background_scan_honors_cancellation_and_cleans_stale_runs(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    site = MonitoredSite(
        name="Cancellation worker",
        root_url="https://worker.ogs.it",
        fixed_pages=["https://worker.ogs.it/fixed"],
    )
    db_session.add(site)
    db_session.commit()
    db_session.refresh(site)
    site_id = site.id
    scan = scanner_service.create_scan_execution(db_session, site)
    scan_id = scan.id

    monkeypatch.setattr("app.services.scanner_service.SessionLocal", lambda: db_session)

    async def cancel_during_crawl(
        *,
        should_stop: Callable[[], bool] | None = None,
        fixed_pages: list[str] | None = None,
        **_: object,
    ) -> list[CrawledPageArtifact]:
        assert fixed_pages == ["https://worker.ogs.it/fixed"]
        event = scanner_service.ACTIVE_SCAN_CANCEL_EVENTS[scan_id]
        event.set()
        assert should_stop is not None and should_stop()
        return []

    monkeypatch.setattr("app.services.scanner_service.crawl_site", cancel_during_crawl)
    asyncio.run(scanner_service.execute_scan_background(scan_id))

    db_session.expire_all()
    cancelled_scan = db_session.get(ScanExecution, scan_id)
    assert cancelled_scan is not None
    assert cancelled_scan.status == "CANCELLED"
    assert cancelled_scan.error_message == "Scansione interrotta manualmente dall'operatore."
    assert cancelled_scan.finished_at is not None
    persisted_site = db_session.get(MonitoredSite, site_id)
    assert persisted_site is not None
    assert persisted_site.last_scan_at is None

    stale_scan = scanner_service.create_scan_execution(db_session, persisted_site)
    assert scanner_service.cleanup_stale_running_scans(db_session) == 1
    db_session.refresh(stale_scan)
    assert stale_scan.status == "FAILED"