import asyncio
import json
import logging
from pathlib import Path, PurePosixPath
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.domain import MonitoredSite, ScanExecution, ScanPageResult, utcnow
from app.services import artifact_cleanup, crawler


def _site_and_scan(
    db: Session,
    root: Path,
    *,
    name: str,
) -> tuple[MonitoredSite, ScanExecution, list[Path]]:
    site = MonitoredSite(name=name, root_url=f"https://{name.lower().replace(' ', '-')}.test")
    db.add(site)
    db.flush()
    scan = ScanExecution(site_id=site.id, status="COMPLETED", finished_at=utcnow())
    db.add(scan)
    db.flush()

    page_dir = root / f"site_{site.id}" / f"scan_{scan.id}" / "page_en-US"
    paths = [
        page_dir / "raw.html",
        page_dir / "normalized.txt",
        page_dir / "screenshot.png",
    ]
    for path in paths:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("artifact", encoding="utf-8")
    db.add(
        ScanPageResult(
            scan_id=scan.id,
            page_url=site.root_url,
            language="en-US",
            raw_html_path=paths[0].as_posix(),
            normalized_text_path=paths[1].as_posix(),
            screenshot_path=paths[2].as_posix(),
        )
    )
    db.commit()
    return site, scan, paths


def _store_relative_paths(
    db: Session,
    root: Path,
    scan_id: int,
    paths: list[Path],
    *,
    prefix: Path = Path(),
) -> None:
    result = db.scalar(
        select(ScanPageResult).where(ScanPageResult.scan_id == scan_id)
    )
    assert result is not None
    relative_paths = [
        (prefix / path.relative_to(root)).as_posix()
        for path in paths
    ]
    result.raw_html_path = relative_paths[0]
    result.normalized_text_path = relative_paths[1]
    result.screenshot_path = relative_paths[2]
    db.commit()


def test_cleanup_resolves_relative_paths_and_purges_artifacts(
    client: TestClient,
    db_session: Session,
    test_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    tmp_path: Path,
) -> None:
    working_dir = tmp_path / "runtime"
    working_dir.mkdir()
    monkeypatch.chdir(working_dir)
    test_settings.ARTIFACTS_DIR = "./data/artifacts"
    root = test_settings.artifacts_base_path
    assert root.is_absolute()

    site, scan, paths = _site_and_scan(db_session, root, name="Relative cleanup")
    scan_id = scan.id
    _store_relative_paths(
        db_session,
        root,
        scan_id,
        paths,
        prefix=Path("data/artifacts"),
    )
    caplog.set_level(logging.INFO)

    response = client.post(
        f"/api/v1/sites/{site.id}/cleanup-history", json={"mode": "all"}
    )

    assert response.status_code == 200
    assert db_session.get(ScanExecution, scan_id) is None
    assert all(not path.exists() for path in paths)
    assert not list(root.glob(".cleanup-*"))
    assert "candidates=3" in caplog.text
    assert "removable=3" in caplog.text
    assert "unresolved_relative=0" in caplog.text
    assert "Ignoring non-absolute" not in caplog.text


def test_cleanup_rejects_unresolved_relative_path_before_commit(
    client: TestClient,
    db_session: Session,
    test_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    root = test_settings.artifacts_base_path
    site, scan, paths = _site_and_scan(db_session, root, name="Unresolved cleanup")
    scan_id = scan.id
    result = db_session.scalar(
        select(ScanPageResult).where(ScanPageResult.scan_id == scan_id)
    )
    assert result is not None
    result.raw_html_path = (
        f"site_{site.id}/scan_{scan_id}/missing-page/raw.html"
    )
    db_session.commit()
    monkeypatch.setattr(
        db_session,
        "commit",
        lambda: pytest.fail("cleanup committed despite unresolved relative artifact"),
    )

    response = client.post(
        f"/api/v1/sites/{site.id}/cleanup-history", json={"mode": "all"}
    )

    assert response.status_code == 409
    assert db_session.get(ScanExecution, scan_id) is not None
    assert all(path.is_file() for path in paths)
    assert not list(root.glob(".cleanup-*"))
    assert "relative paths are unresolved" in caplog.text
    assert "missing-page/raw.html" in caplog.text
    assert "Nessuna scansione è stata eliminata" in response.json()["detail"]
    assert "cleanup_pending" not in caplog.text


def test_stage_raises_preflight_error_for_unresolved_relative_path(
    db_session: Session,
    test_settings: Settings,
    caplog: pytest.LogCaptureFixture,
) -> None:
    root = test_settings.artifacts_base_path
    site, scan, paths = _site_and_scan(db_session, root, name="Unit preflight")
    scan_id = scan.id
    result = db_session.scalar(
        select(ScanPageResult).where(ScanPageResult.scan_id == scan_id)
    )
    assert result is not None
    result.raw_html_path = f"site_{site.id}/scan_{scan_id}/missing/raw.html"
    db_session.commit()
    cleanup = artifact_cleanup.ArtifactCleanup(
        db_session,
        site_id=site.id,
        scan_ids={scan_id},
        artifacts_dir=root,
    )

    with pytest.raises(artifact_cleanup.ArtifactCleanupPreflightError):
        cleanup.stage()

    assert cleanup.staging_dir is None
    assert db_session.get(ScanExecution, scan_id) is not None
    assert all(path.is_file() for path in paths)
    assert not list(root.glob(".cleanup-*"))
    assert "cleanup_pending" not in caplog.text


def _fail_second_safe_join_once(monkeypatch: pytest.MonkeyPatch) -> None:
    safe_join = artifact_cleanup._safe_join
    call_count = 0

    def fail_second(
        root: Path, relative: PurePosixPath
    ) -> Path:
        nonlocal call_count
        call_count += 1
        if call_count == 2:
            raise artifact_cleanup.ArtifactCleanupError(
                "simulated unsafe staging path"
            )
        return safe_join(root, relative)

    monkeypatch.setattr(artifact_cleanup, "_safe_join", fail_second)


def test_staging_safety_error_returns_500_and_restores_artifacts(
    client: TestClient,
    db_session: Session,
    test_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    root = test_settings.artifacts_base_path
    site, scan, paths = _site_and_scan(db_session, root, name="Stage safety")
    scan_id = scan.id
    _fail_second_safe_join_once(monkeypatch)

    response = client.post(
        f"/api/v1/sites/{site.id}/cleanup-history", json={"mode": "all"}
    )

    assert response.status_code == 500
    assert db_session.get(ScanExecution, scan_id) is not None
    assert all(path.is_file() for path in paths)
    assert not list(root.glob(".cleanup-*"))
    assert "simulated unsafe staging path" in caplog.text
    assert "cleanup_pending" not in caplog.text


def test_incomplete_stage_restore_remains_for_recovery(
    db_session: Session,
    test_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    root = test_settings.artifacts_base_path
    site, scan, paths = _site_and_scan(db_session, root, name="Incomplete restore")
    cleanup = artifact_cleanup.ArtifactCleanup(
        db_session,
        site_id=site.id,
        scan_ids={scan.id},
        artifacts_dir=root,
    )
    safe_join = artifact_cleanup._safe_join
    call_count = 0

    def fail_restore(
        base: Path, relative: PurePosixPath
    ) -> Path:
        nonlocal call_count
        call_count += 1
        if call_count >= 2:
            raise artifact_cleanup.ArtifactCleanupError(
                "simulated restore safety failure"
            )
        return safe_join(base, relative)

    monkeypatch.setattr(artifact_cleanup, "_safe_join", fail_restore)

    with pytest.raises(artifact_cleanup.ArtifactCleanupError):
        cleanup.stage()

    staging_dirs = list(root.glob(".cleanup-*"))
    assert len(staging_dirs) == 1
    assert any(path.is_file() for path in paths)
    assert db_session.get(ScanExecution, scan.id) is not None
    assert "recovery is required" in caplog.text
    assert "cleanup_pending" not in caplog.text

    monkeypatch.setattr(artifact_cleanup, "_safe_join", safe_join)
    artifact_cleanup.recover_artifact_cleanups(db_session, root)
    assert all(path.is_file() for path in paths)
    assert not list(root.glob(".cleanup-*"))


def test_delete_site_staging_safety_error_returns_500_and_keeps_job(
    client: TestClient,
    db_session: Session,
    test_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    root = test_settings.artifacts_base_path
    site, scan, paths = _site_and_scan(db_session, root, name="Delete stage safety")
    site_id = site.id
    scan_id = scan.id
    job_removal = MagicMock()
    monkeypatch.setattr(
        "app.api.v1.sites.sentinel_scheduler.remove_site_job", job_removal
    )
    _fail_second_safe_join_once(monkeypatch)

    response = client.delete(f"/api/v1/sites/{site_id}")

    assert response.status_code == 500
    assert db_session.get(MonitoredSite, site_id) is not None
    assert db_session.get(ScanExecution, scan_id) is not None
    assert all(path.is_file() for path in paths)
    assert not list(root.glob(".cleanup-*"))
    job_removal.assert_not_called()
    assert "simulated unsafe staging path" in caplog.text
    assert "cleanup_pending" not in caplog.text


def test_cleanup_preserves_shared_artifact_with_relative_paths(
    client: TestClient,
    db_session: Session,
    test_settings: Settings,
) -> None:
    root = test_settings.artifacts_base_path
    site, selected_scan, selected_paths = _site_and_scan(
        db_session, root, name="Relative shared"
    )
    selected_scan_id = selected_scan.id
    other_scan = ScanExecution(
        site_id=site.id,
        status="COMPLETED",
        finished_at=utcnow(),
    )
    db_session.add(other_scan)
    db_session.flush()
    other_paths = [
        root / f"site_{site.id}" / f"scan_{other_scan.id}" / "page_en-US" / name
        for name in ("raw.html", "normalized.txt", "screenshot.png")
    ]
    for path in other_paths:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("other artifact", encoding="utf-8")
    db_session.add(
        ScanPageResult(
            scan_id=other_scan.id,
            page_url=site.root_url,
            language="en-US",
            raw_html_path=selected_paths[0].relative_to(root).as_posix(),
            normalized_text_path=other_paths[1].relative_to(root).as_posix(),
            screenshot_path=other_paths[2].relative_to(root).as_posix(),
        )
    )
    _store_relative_paths(db_session, root, selected_scan_id, selected_paths)
    other_scan_id = other_scan.id
    db_session.commit()

    response = client.post(
        f"/api/v1/sites/{site.id}/cleanup-history",
        json={"mode": "selected", "scan_ids": [selected_scan_id]},
    )

    assert response.status_code == 200
    assert db_session.get(ScanExecution, selected_scan_id) is None
    assert db_session.get(ScanExecution, other_scan_id) is not None
    assert selected_paths[0].is_file()
    assert not selected_paths[1].exists()
    assert not selected_paths[2].exists()
    assert not list(root.glob(".cleanup-*"))


def test_delete_site_resolves_relative_paths_and_purges_artifacts(
    client: TestClient,
    db_session: Session,
    test_settings: Settings,
) -> None:
    root = test_settings.artifacts_base_path
    site, scan, paths = _site_and_scan(db_session, root, name="Relative delete")
    site_id = site.id
    scan_id = scan.id
    _store_relative_paths(db_session, root, scan_id, paths)

    response = client.delete(f"/api/v1/sites/{site_id}")

    assert response.status_code == 204
    assert db_session.get(MonitoredSite, site_id) is None
    assert db_session.get(ScanExecution, scan_id) is None
    assert all(not path.exists() for path in paths)
    assert not list(root.glob(".cleanup-*"))


def test_delete_site_rejects_unresolved_relative_path_before_commit(
    client: TestClient,
    db_session: Session,
    test_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    root = test_settings.artifacts_base_path
    site, scan, paths = _site_and_scan(db_session, root, name="Unresolved delete")
    site_id = site.id
    scan_id = scan.id
    result = db_session.scalar(
        select(ScanPageResult).where(ScanPageResult.scan_id == scan_id)
    )
    assert result is not None
    result.screenshot_path = f"site_{site_id}/scan_{scan_id}/missing.png"
    db_session.commit()
    job_removal = MagicMock()
    monkeypatch.setattr(
        "app.api.v1.sites.sentinel_scheduler.remove_site_job", job_removal
    )
    monkeypatch.setattr(
        db_session,
        "commit",
        lambda: pytest.fail(
            "site deletion committed despite unresolved relative artifact"
        ),
    )

    response = client.delete(f"/api/v1/sites/{site_id}")

    assert response.status_code == 409
    assert db_session.get(MonitoredSite, site_id) is not None
    assert db_session.get(ScanExecution, scan_id) is not None
    assert all(path.is_file() for path in paths)
    assert not list(root.glob(".cleanup-*"))
    assert "missing.png" in caplog.text
    assert "cleanup_pending" not in caplog.text
    job_removal.assert_not_called()
    assert "Il sito non è stato eliminato" in response.json()["detail"]


def test_relative_artifact_root_is_resolved(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.chdir(tmp_path)
    settings = Settings(ARTIFACTS_DIR="./data/artifacts")

    assert settings.artifacts_base_path == (tmp_path / "data" / "artifacts").resolve()
    assert settings.artifacts_base_path.is_absolute()


def test_crawler_persists_absolute_paths_for_relative_artifact_root(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    working_dir = tmp_path / "runtime"
    working_dir.mkdir()
    monkeypatch.chdir(working_dir)

    page = MagicMock()
    page.goto = AsyncMock(return_value=type("Response", (), {"status": 200})())
    page.content = AsyncMock(return_value="<html><body>ok</body></html>")
    page.screenshot = AsyncMock()
    page.close = AsyncMock()
    context = MagicMock()
    context.new_page = AsyncMock(return_value=page)
    context.close = AsyncMock()
    browser = MagicMock()
    browser.new_context = AsyncMock(return_value=context)

    artifact = asyncio.run(
        crawler.capture_page_for_language(
            browser,
            1,
            1,
            "https://crawler-paths.test/",
            "en-US",
            Path("./data/artifacts"),
        )
    )

    paths = [
        Path(artifact.raw_html_path),
        Path(artifact.normalized_text_path),
        Path(artifact.screenshot_path),
    ]
    assert all(path.is_absolute() for path in paths)
    assert all(path.is_relative_to(working_dir / "data" / "artifacts") for path in paths)


def test_cleanup_purge_failure_after_commit_keeps_artifacts_pending(
    client: TestClient,
    db_session: Session,
    test_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    root = Path(test_settings.ARTIFACTS_DIR)
    site, scan, paths = _site_and_scan(db_session, root, name="Purge pending")

    def fail_purge(self: artifact_cleanup.ArtifactCleanup) -> bool:
        assert self.staging_dir is not None
        assert all((self.staging_dir / relative).is_file() for relative in self.files)
        return False

    with monkeypatch.context() as patch:
        patch.setattr(artifact_cleanup.ArtifactCleanup, "purge_staged", fail_purge)
        response = client.post(
            f"/api/v1/sites/{site.id}/cleanup-history", json={"mode": "all"}
        )
    assert response.status_code == 200
    assert db_session.get(ScanExecution, scan.id) is None
    staging_dirs = list(root.glob(".cleanup-*"))
    assert len(staging_dirs) == 1
    manifest = json.loads(
        (staging_dirs[0] / artifact_cleanup.MANIFEST_NAME).read_text(encoding="utf-8")
    )
    assert all((staging_dirs[0] / relative).is_file() for relative in manifest["files"])
    assert all(not path.exists() for path in paths)
    assert "cleanup_pending" in caplog.text

    artifact_cleanup.recover_artifact_cleanups(db_session, root)
    assert not list(root.glob(".cleanup-*"))
    assert all(not path.exists() for path in paths)
    artifact_cleanup.recover_artifact_cleanups(db_session, root)


def test_partial_purge_is_resumed_by_recovery(
    client: TestClient,
    db_session: Session,
    test_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = Path(test_settings.ARTIFACTS_DIR)
    site, scan, paths = _site_and_scan(db_session, root, name="Partial purge")
    original_unlink = Path.unlink
    removed_count = 0

    def fail_second_staged_unlink(path: Path, *args, **kwargs) -> None:
        nonlocal removed_count
        if (
            any(part.startswith(".cleanup-") for part in path.parts)
            and path.name != artifact_cleanup.MANIFEST_NAME
        ):
            removed_count += 1
            if removed_count == 2:
                raise OSError("simulated partial purge")
        original_unlink(path, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "unlink", fail_second_staged_unlink)
        response = client.post(
            f"/api/v1/sites/{site.id}/cleanup-history", json={"mode": "all"}
        )
    assert response.status_code == 200
    assert db_session.get(ScanExecution, scan.id) is None
    staging_dirs = list(root.glob(".cleanup-*"))
    assert len(staging_dirs) == 1
    manifest = json.loads(
        (staging_dirs[0] / artifact_cleanup.MANIFEST_NAME).read_text(encoding="utf-8")
    )
    staged_paths = [staging_dirs[0] / relative for relative in manifest["files"]]
    assert sum(path.exists() for path in staged_paths) == 2
    assert sum(path.exists() for path in paths) == 0

    artifact_cleanup.recover_artifact_cleanups(db_session, root)
    assert not list(root.glob(".cleanup-*"))
    assert all(not path.exists() for path in paths)


def test_recovery_restores_before_commit_and_purges_after_commit(
    db_session: Session,
    test_settings: Settings,
) -> None:
    root = Path(test_settings.ARTIFACTS_DIR)
    site, scan, restore_paths = _site_and_scan(
        db_session, root, name="Recovery before commit"
    )
    restore_cleanup = artifact_cleanup.ArtifactCleanup(
        db_session,
        site_id=site.id,
        scan_ids={scan.id},
        artifacts_dir=root,
    )
    restore_cleanup.acquire()
    try:
        restore_cleanup.stage()
    finally:
        restore_cleanup.release()
    assert not restore_paths[0].exists()
    artifact_cleanup.recover_artifact_cleanups(db_session, root)
    assert all(path.is_file() for path in restore_paths)
    assert not list(root.glob(".cleanup-*"))
    assert db_session.get(ScanExecution, scan.id) is not None

    purge_site, purge_scan, purge_paths = _site_and_scan(
        db_session, root, name="Recovery after commit"
    )
    purge_cleanup = artifact_cleanup.ArtifactCleanup(
        db_session,
        site_id=purge_site.id,
        scan_ids={purge_scan.id},
        artifacts_dir=root,
    )
    purge_cleanup.acquire()
    try:
        purge_cleanup.stage()
        db_session.delete(purge_scan)
        db_session.commit()
    finally:
        purge_cleanup.release()
    assert not purge_paths[0].exists()
    artifact_cleanup.recover_artifact_cleanups(db_session, root)
    assert all(not path.exists() for path in purge_paths)
    assert not list(root.glob(".cleanup-*"))
    artifact_cleanup.recover_artifact_cleanups(db_session, root)


def test_delete_site_purge_failure_is_successful_and_recovered(
    client: TestClient,
    db_session: Session,
    test_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    root = Path(test_settings.ARTIFACTS_DIR)
    site, scan, paths = _site_and_scan(db_session, root, name="Delete pending")
    scan_id = scan.id

    def fail_purge(self: artifact_cleanup.ArtifactCleanup) -> bool:
        assert self.staging_dir is not None
        raise RuntimeError("simulated purge failure")

    with monkeypatch.context() as patch:
        patch.setattr(artifact_cleanup.ArtifactCleanup, "purge_staged", fail_purge)
        response = client.delete(f"/api/v1/sites/{site.id}")
    assert response.status_code == 204
    assert db_session.get(MonitoredSite, site.id) is None
    assert db_session.get(ScanExecution, scan_id) is None
    staging_dirs = list(root.glob(".cleanup-*"))
    assert len(staging_dirs) == 1
    manifest = json.loads(
        (staging_dirs[0] / artifact_cleanup.MANIFEST_NAME).read_text(encoding="utf-8")
    )
    assert all((staging_dirs[0] / relative).is_file() for relative in manifest["files"])
    assert all(not path.exists() for path in paths)
    assert "cleanup_pending" in caplog.text

    artifact_cleanup.recover_artifact_cleanups(db_session, root)
    assert all(not path.exists() for path in paths)
    assert not list(root.glob(".cleanup-*"))


def test_recovery_leaves_staging_without_valid_manifest_untouched(
    db_session: Session,
    test_settings: Settings,
    caplog: pytest.LogCaptureFixture,
) -> None:
    root = Path(test_settings.ARTIFACTS_DIR)
    unknown = root / ".cleanup-legacy"
    unknown.mkdir()
    unknown_file = unknown / "raw.html"
    unknown_file.write_text("unknown", encoding="utf-8")
    invalid = root / ".cleanup-invalid"
    invalid.mkdir()
    (invalid / artifact_cleanup.MANIFEST_NAME).write_text(
        json.dumps({"version": 1, "operation": "delete_site", "site_id": -1}),
        encoding="utf-8",
    )
    invalid_file = invalid / "untrusted.bin"
    invalid_file.write_text("unknown", encoding="utf-8")

    artifact_cleanup.recover_artifact_cleanups(db_session, root)
    assert unknown_file.is_file() and invalid_file.is_file()
    assert unknown.exists() and invalid.exists()
    assert "no valid manifest" in caplog.text
    assert "Invalid artifact cleanup manifest" in caplog.text


def test_readme_documents_3_1_5_and_preserves_release_history() -> None:
    readme = Path(__file__).resolve().parents[1].joinpath("README.md").read_text(
        encoding="utf-8"
    )
    normalized_readme = " ".join(readme.split())
    assert readme.startswith("# OGS Web Integrity Sentinel (v3.1.5)")
    assert "## Novità della Versione 3.1.5 (Schema DB v19)" in readme
    assert "## Novità della Versione 3.1.4 (Schema DB v19)" in readme
    assert "## Novità della Versione 3.1.3 (Schema DB v19)" in readme
    assert "## Novità della Versione 3.1.2 (Schema DB v19)" in readme
    assert "path relativi legacy" in normalized_readme
    assert "nessuna tabella, colonna o campo API nuovo" in normalized_readme
    assert "Path relativo non risolto (3.1.4)" in readme
    assert "Errore stage/sicurezza staging (3.1.5)" in readme
    assert "`cleanup_pending` resta esclusivamente nei log post-commit" in normalized_readme
    assert "non è un campo delle risposte API" in normalized_readme
    assert "Separazione release" in readme
    assert "Rollback app-only 3.1.5" in normalized_readme
    assert "nessun campo API nuovo" in normalized_readme
    assert "WS-314-PATH-ARTIFACTS" in readme
    assert "WS-314-PREFLIGHT" in readme
    assert "Path relativo non risolto" in readme
    assert "WS-313-ARTIFACT-TRANSACTION" in readme
    assert "WS-313-RECOVERY" in readme
    assert "Nessun artifact viene eliminato per un fallimento del commit" in normalized_readme
    assert "commit DB fallisce dopo la rimozione" not in readme


def test_artifact_cleanup_lock_rejects_concurrent_operation(
    db_session: Session,
    test_settings: Settings,
) -> None:
    root = Path(test_settings.ARTIFACTS_DIR)
    first = artifact_cleanup.ArtifactCleanup(
        db_session, site_id=1, scan_ids=set(), artifacts_dir=root
    )
    second = artifact_cleanup.ArtifactCleanup(
        db_session, site_id=1, scan_ids=set(), artifacts_dir=root
    )
    first.acquire()
    try:
        with pytest.raises(artifact_cleanup.ArtifactCleanupBusy):
            second.acquire()
    finally:
        first.release()


def test_site_commit_failure_restores_site_and_artifacts(
    client: TestClient,
    db_session: Session,
    test_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = Path(test_settings.ARTIFACTS_DIR)
    site, scan, paths = _site_and_scan(db_session, root, name="Delete rollback")

    def fail_commit() -> None:
        assert not paths[0].exists()
        assert list(root.glob(".cleanup-*"))
        raise SQLAlchemyError("simulated commit failure")

    monkeypatch.setattr(db_session, "commit", fail_commit)
    response = client.delete(f"/api/v1/sites/{site.id}")
    assert response.status_code == 500
    db_session.expire_all()
    assert db_session.get(MonitoredSite, site.id) is not None
    assert db_session.get(ScanExecution, scan.id) is not None
    assert all(path.is_file() for path in paths)
    assert not list(root.glob(".cleanup-*"))
