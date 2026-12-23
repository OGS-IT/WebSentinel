"""Transactional staging and recovery for unreferenced scan artifacts."""

import json
import logging
import os
import shutil
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.domain import MonitoredSite, PageBaseline, ScanExecution, ScanPageResult

logger = logging.getLogger(__name__)

MANIFEST_NAME = "cleanup-manifest.json"
MANIFEST_VERSION = 1
LOCK_NAME = ".artifact-cleanup.lock"
RESULT_PATH_FIELDS = (
    "raw_html_path",
    "normalized_text_path",
    "screenshot_path",
    "diff_patch_path",
    "baseline_raw_html_path",
    "baseline_normalized_text_path",
    "baseline_screenshot_path",
)
BASELINE_PATH_FIELDS = (
    "raw_html_path",
    "normalized_text_path",
    "screenshot_path",
)
_PROCESS_LOCK = threading.Lock()
_RELATIVE_BASES_LOGGED: set[tuple[str, str]] = set()
_RELATIVE_BASES_LOG_LOCK = threading.Lock()


class ArtifactCleanupError(OSError):
    """Raised when an artifact staging operation cannot safely complete."""


class ArtifactCleanupPreflightError(ArtifactCleanupError):
    """Unresolved relative artifact path; the API must respond with 409."""


class ArtifactCleanupBusy(RuntimeError):
    """Raised when another process is already cleaning this artifact directory."""


class _ArtifactCleanupLock:
    def __init__(self, root: Path) -> None:
        self.path = root / LOCK_NAME
        self.handle: Any = None
        self.process_locked = False

    def acquire(self) -> None:
        if not _PROCESS_LOCK.acquire(blocking=False):
            raise ArtifactCleanupBusy("Artifact cleanup is already active in this process.")
        self.process_locked = True
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.handle = self.path.open("a+b")
            if os.name == "nt":
                import msvcrt

                self.handle.seek(0, os.SEEK_END)
                if self.handle.tell() == 0:
                    self.handle.write(b"\0")
                    self.handle.flush()
                self.handle.seek(0)
                msvcrt.locking(self.handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(self.handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (ImportError, OSError) as exc:
            if self.handle is not None:
                self.handle.close()
                self.handle = None
            if self.process_locked:
                _PROCESS_LOCK.release()
                self.process_locked = False
            raise ArtifactCleanupBusy("Artifact cleanup lock is already held.") from exc

    def release(self) -> None:
        if self.handle is not None:
            try:
                if os.name == "nt":
                    import msvcrt

                    self.handle.seek(0)
                    msvcrt.locking(self.handle.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(self.handle.fileno(), fcntl.LOCK_UN)
            except (ImportError, OSError):
                logger.exception("Could not release artifact cleanup lock %s.", self.path)
            finally:
                self.handle.close()
                self.handle = None
        if self.process_locked:
            _PROCESS_LOCK.release()
            self.process_locked = False


def _is_within(path: Path, root: Path) -> bool:
    try:
        common = os.path.commonpath((str(root), str(path)))
    except ValueError:
        return False
    return os.path.normcase(common) == os.path.normcase(str(root))


def _has_symlink_component(path: Path, stop_at: Path) -> bool:
    current = path
    while current != current.parent:
        if current.is_symlink():
            return True
        if current == stop_at:
            return False
        current = current.parent
    return False


def _resolve_artifact_path(
    raw_path: str | None, root: Path
) -> tuple[Path | None, str | None]:
    if not raw_path:
        return None, "empty"

    path = Path(raw_path)
    is_absolute = path.is_absolute()
    if (
        raw_path not in {path.as_posix(), str(path)}
        or ".." in path.parts
        or "." in path.parts
    ):
        if is_absolute:
            logger.warning("Ignoring non-normalized artifact path: %s", raw_path)
        return None, "non_normalized"

    root = root.resolve(strict=False)
    if is_absolute:
        if _has_symlink_component(path, root):
            logger.warning("Ignoring artifact path with symlink component: %s", raw_path)
            return None, "symlink"
        try:
            resolved = path.resolve(strict=False)
        except OSError:
            logger.warning("Could not resolve artifact path: %s", raw_path)
            return None, "missing"
        if not _is_within(resolved, root):
            logger.warning("Ignoring artifact outside ARTIFACTS_DIR: %s", raw_path)
            return None, "outside_root"
        if not resolved.is_file():
            logger.warning("Ignoring missing artifact path: %s", raw_path)
            return None, "missing"
        return resolved, None

    bases = (
        Path.cwd(),
        root.parent.parent,
        root,
        root.parent,
    )
    for base in bases:
        candidate = base / path
        if _has_symlink_component(candidate, root):
            continue
        try:
            resolved = candidate.resolve(strict=False)
        except OSError:
            continue
        if not _is_within(resolved, root) or not resolved.is_file():
            continue
        log_key = (str(root), str(base))
        with _RELATIVE_BASES_LOG_LOCK:
            should_log = log_key not in _RELATIVE_BASES_LOGGED
            if should_log:
                _RELATIVE_BASES_LOGGED.add(log_key)
        if should_log:
            logger.warning(
                "Resolved legacy relative artifact paths using base %s under %s.",
                base,
                root,
            )
        return resolved, None

    return None, "relative_unresolved"


def _relative_path(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


def _validated_relative_path(raw_path: object) -> PurePosixPath:
    if not isinstance(raw_path, str) or not raw_path or "\\" in raw_path:
        raise ArtifactCleanupError("Invalid relative path in artifact cleanup manifest.")
    relative = PurePosixPath(raw_path)
    if (
        relative.is_absolute()
        or PureWindowsPath(raw_path).drive
        or relative.as_posix() != raw_path
        or any(part in {"", ".", ".."} for part in relative.parts)
    ):
        raise ArtifactCleanupError("Unsafe relative path in artifact cleanup manifest.")
    return relative


def _safe_join(root: Path, relative: PurePosixPath) -> Path:
    candidate = root.joinpath(*relative.parts)
    if _has_symlink_component(candidate, root):
        raise ArtifactCleanupError(f"Symlink found in artifact staging path: {candidate}")
    resolved = candidate.resolve(strict=False)
    if not _is_within(resolved, root):
        raise ArtifactCleanupError(f"Artifact staging path escapes its base: {candidate}")
    return resolved


def _path_values(db: Session, model: type, fields: tuple[str, ...], *conditions) -> list[str]:
    columns = [getattr(model, field) for field in fields]
    rows = db.execute(select(*columns).where(*conditions)).all()
    return [
        value
        for row in rows
        for value in row
        if isinstance(value, str) and value
    ]


def _resolve_path_values(
    raw_paths: list[str], root: Path
) -> tuple[set[Path], dict[str, str]]:
    resolved_paths: set[Path] = set()
    unresolved: dict[str, str] = {}
    for raw_path in raw_paths:
        path, reason = _resolve_artifact_path(raw_path, root)
        if path is not None:
            resolved_paths.add(path)
        elif reason == "relative_unresolved" or (
            reason != "empty" and not Path(raw_path).is_absolute()
        ):
            unresolved[raw_path] = reason
    return resolved_paths, unresolved


def _write_manifest(staging_dir: Path, manifest: dict[str, Any]) -> None:
    manifest_path = staging_dir / MANIFEST_NAME
    temporary_path = staging_dir / f".{MANIFEST_NAME}.{uuid.uuid4().hex}.tmp"
    try:
        with temporary_path.open("x", encoding="utf-8") as file:
            json.dump(manifest, file, ensure_ascii=True, sort_keys=True)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary_path, manifest_path)
    except OSError:
        try:
            temporary_path.unlink(missing_ok=True)
        except OSError:
            logger.exception("Could not remove incomplete artifact manifest %s.", temporary_path)
        raise


def _read_manifest(staging_dir: Path) -> dict[str, Any] | None:
    manifest_path = staging_dir / MANIFEST_NAME
    if manifest_path.is_symlink() or not manifest_path.is_file():
        logger.error("Artifact staging has no valid manifest; leaving it untouched: %s", staging_dir)
        return None
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        version = data.get("version") if isinstance(data, dict) else None
        if not isinstance(version, int) or isinstance(version, bool) or version != MANIFEST_VERSION:
            raise ArtifactCleanupError("Unknown artifact cleanup manifest version.")
        operation = data.get("operation")
        if not isinstance(operation, str) or operation not in {
            "cleanup_history",
            "delete_site",
        }:
            raise ArtifactCleanupError("Unknown artifact cleanup operation.")
        site_id = data.get("site_id")
        if not isinstance(site_id, int) or isinstance(site_id, bool) or site_id < 1:
            raise ArtifactCleanupError("Invalid site_id in artifact cleanup manifest.")
        scan_ids = data.get("scan_ids")
        if (
            not isinstance(scan_ids, list)
            or any(not isinstance(value, int) or isinstance(value, bool) or value < 1 for value in scan_ids)
            or len(set(scan_ids)) != len(scan_ids)
            or (operation == "cleanup_history" and not scan_ids)
        ):
            raise ArtifactCleanupError("Invalid scan_ids in artifact cleanup manifest.")
        created_at = data.get("created_at")
        if not isinstance(created_at, str) or not created_at:
            raise ArtifactCleanupError("Invalid created_at in artifact cleanup manifest.")
        datetime.fromisoformat(created_at.replace("Z", "+00:00"))
        raw_files = data.get("files")
        if not isinstance(raw_files, list) or not raw_files:
            raise ArtifactCleanupError("Invalid files in artifact cleanup manifest.")
        files = [_validated_relative_path(value).as_posix() for value in raw_files]
        if len(set(files)) != len(files):
            raise ArtifactCleanupError("Duplicate files in artifact cleanup manifest.")
        data["files"] = files
        return data
    except (
        OSError,
        UnicodeError,
        ValueError,
        json.JSONDecodeError,
        ArtifactCleanupError,
    ) as exc:
        logger.error("Invalid artifact cleanup manifest; leaving %s untouched: %s", staging_dir, exc)
        return None


def _remove_empty_directories(root: Path) -> None:
    directories = sorted(
        (path for path in root.rglob("*") if path.is_dir() and not path.is_symlink()),
        key=lambda path: len(path.parts),
        reverse=True,
    )
    for directory in directories:
        try:
            directory.rmdir()
        except FileNotFoundError:
            continue
        except OSError:
            try:
                if next(directory.iterdir(), None) is None:
                    raise
            except FileNotFoundError:
                continue


def _remove_completed_staging(staging_dir: Path) -> bool:
    manifest_path = staging_dir / MANIFEST_NAME
    try:
        _remove_empty_directories(staging_dir)
        remaining = list(staging_dir.iterdir())
        if remaining != [manifest_path] or manifest_path.is_symlink():
            logger.error("Unexpected contents in artifact staging directory %s.", staging_dir)
            return False
        manifest_path.unlink()
        staging_dir.rmdir()
        return True
    except OSError:
        logger.exception("Could not remove completed artifact staging directory %s.", staging_dir)
        return False


def _restore_stage(root: Path, staging_dir: Path, files: list[str]) -> bool:
    complete = True
    for raw_path in files:
        try:
            relative = _validated_relative_path(raw_path)
            staged = _safe_join(staging_dir, relative)
            original = _safe_join(root, relative)
            staged_exists = staged.is_file() and not staged.is_symlink()
            original_exists = original.is_file() and not original.is_symlink()
            if staged_exists and original_exists:
                logger.error("Restore conflict; both artifact paths exist: %s", original)
                complete = False
            elif staged_exists:
                original.parent.mkdir(parents=True, exist_ok=True)
                os.replace(staged, original)
            elif not original_exists:
                logger.error("Artifact missing from both staging and original path: %s", original)
                complete = False
        except (OSError, ArtifactCleanupError):
            logger.exception("Could not restore artifact from staging %s.", staging_dir)
            complete = False

    if complete:
        if not _remove_completed_staging(staging_dir):
            complete = False
    return complete


def _purge_stage(staging_dir: Path, files: list[str], *, site_dir: Path | None = None) -> bool:
    try:
        for raw_path in sorted(files, key=lambda value: len(PurePosixPath(value).parts), reverse=True):
            relative = _validated_relative_path(raw_path)
            staged = _safe_join(staging_dir, relative)
            if staged.is_symlink():
                raise ArtifactCleanupError(f"Refusing to purge symlink: {staged}")
            if staged.exists():
                if not staged.is_file():
                    raise ArtifactCleanupError(f"Refusing to purge non-file artifact: {staged}")
                staged.unlink()

        if not _remove_completed_staging(staging_dir):
            return False
        if site_dir is not None and site_dir.is_dir() and not site_dir.is_symlink():
            try:
                _remove_empty_directories(site_dir)
            except OSError:
                logger.exception("Could not remove empty site artifact subdirectories: %s", site_dir)
            try:
                site_dir.rmdir()
            except OSError:
                try:
                    empty = not any(site_dir.iterdir())
                except OSError:
                    empty = False
                if empty:
                    logger.exception("Could not remove empty site artifact directory %s.", site_dir)
                else:
                    logger.warning(
                        "Site artifact directory retained because it is not empty: %s",
                        site_dir,
                    )
        return True
    except (OSError, ArtifactCleanupError):
        logger.exception("cleanup_pending: artifact purge remains in %s.", staging_dir)
        return False


class ArtifactCleanup:
    """Stage removable files, then commit or restore using a filesystem manifest."""

    def __init__(
        self,
        db: Session,
        *,
        site_id: int,
        scan_ids: set[int],
        delete_site: bool = False,
        artifacts_dir: Path | None = None,
    ) -> None:
        self.db = db
        self.site_id = site_id
        self.scan_ids = scan_ids
        self.delete_site = delete_site
        self.operation = "delete_site" if delete_site else "cleanup_history"
        self.root = (artifacts_dir or get_settings().artifacts_base_path).resolve()
        self.staging_dir: Path | None = None
        self.files: list[str] = []
        self.lock = _ArtifactCleanupLock(self.root)

    def acquire(self) -> None:
        self.lock.acquire()

    def release(self) -> None:
        self.lock.release()

    def _target_paths(self) -> tuple[set[Path], dict[str, str]]:
        target_results = (
            _path_values(
                self.db,
                ScanPageResult,
                RESULT_PATH_FIELDS,
                ScanPageResult.scan_id.in_(self.scan_ids),
            )
            if self.scan_ids
            else []
        )
        if self.delete_site:
            target_results.extend(
                _path_values(
                    self.db,
                    PageBaseline,
                    BASELINE_PATH_FIELDS,
                    PageBaseline.site_id == self.site_id,
                )
            )

        if self.delete_site:
            site_dir = self.root / f"site_{self.site_id}"
            if site_dir.is_dir() and not site_dir.is_symlink():
                for directory, dirnames, filenames in os.walk(site_dir, followlinks=False):
                    dirnames[:] = [
                        name
                        for name in dirnames
                        if not (Path(directory) / name).is_symlink()
                    ]
                    target_results.extend(
                        str(Path(directory) / name) for name in filenames
                    )
        return _resolve_path_values(target_results, self.root)

    def _externally_referenced_paths(self) -> tuple[set[Path], dict[str, str]]:
        scan_conditions = (
            (ScanPageResult.scan_id.not_in(self.scan_ids),)
            if self.scan_ids
            else ()
        )
        raw_paths = _path_values(self.db, ScanPageResult, RESULT_PATH_FIELDS, *scan_conditions)
        baseline_condition = PageBaseline.site_id != self.site_id if self.delete_site else True
        raw_paths.extend(
            _path_values(self.db, PageBaseline, BASELINE_PATH_FIELDS, baseline_condition)
        )
        return _resolve_path_values(raw_paths, self.root)

    def stage(self) -> None:
        candidates, unresolved_targets = self._target_paths()
        external, unresolved_external = self._externally_referenced_paths()
        unresolved_relative = unresolved_targets | unresolved_external
        shared = candidates & external
        for path in sorted(shared):
            logger.warning("Preserving externally referenced artifact: %s", path)
        removable = sorted(candidates - external)
        logger.info(
            "Artifact cleanup preflight for site %s: candidates=%d shared=%d "
            "removable=%d unresolved_relative=%d.",
            self.site_id,
            len(candidates),
            len(shared),
            len(removable),
            len(unresolved_relative),
        )
        if unresolved_relative:
            sample = list(unresolved_relative.items())[:20]
            logger.error(
                "Artifact cleanup preflight blocked for site %s: %d relative paths "
                "are unresolved: %s",
                self.site_id,
                len(unresolved_relative),
                sample,
            )
            if self.staging_dir is not None:
                self.restore()
            raise ArtifactCleanupPreflightError(
                "Pulizia interrotta: path relative non risolte; nessuna scansione eliminata."
            )
        if not removable:
            logger.info(
                "No removable artifacts for site %s: all candidates are shared or absent.",
                self.site_id,
            )
            return

        self.files = [_relative_path(path, self.root) for path in removable]
        self.staging_dir = self.root / f".cleanup-{uuid.uuid4().hex}"
        self.staging_dir.mkdir()
        manifest = {
            "version": MANIFEST_VERSION,
            "operation": self.operation,
            "site_id": self.site_id,
            "scan_ids": sorted(self.scan_ids),
            "created_at": datetime.now(timezone.utc).isoformat(),
            "files": self.files,
        }
        try:
            _write_manifest(self.staging_dir, manifest)
        except OSError:
            try:
                shutil.rmtree(self.staging_dir)
                self.staging_dir = None
                self.files.clear()
            except OSError:
                logger.exception(
                    "Manifest write failed and empty staging could not be removed: %s",
                    self.staging_dir,
                )
            raise
        try:
            for original, relative_text in zip(removable, self.files, strict=True):
                relative = _validated_relative_path(relative_text)
                staged = _safe_join(self.staging_dir, relative)
                staged.parent.mkdir(parents=True, exist_ok=True)
                os.replace(original, staged)
        except (OSError, ArtifactCleanupError):
            if not self.restore():
                logger.error(
                    "Artifact staging restore incomplete; recovery is required for %s.",
                    self.staging_dir,
                )
            raise

    def restore(self) -> bool:
        if self.staging_dir is None:
            return True
        complete = _restore_stage(self.root, self.staging_dir, self.files)
        if complete:
            self.staging_dir = None
            self.files.clear()
        return complete

    def purge_staged(self) -> bool:
        if self.staging_dir is None:
            return True
        site_dir = self.root / f"site_{self.site_id}" if self.delete_site else None
        complete = _purge_stage(self.staging_dir, self.files, site_dir=site_dir)
        if complete:
            self.staging_dir = None
            self.files.clear()
        return complete

    def finalize(self) -> None:
        if self.staging_dir is not None:
            raise ArtifactCleanupError("Cannot finalize artifact cleanup while staging is pending.")
        self.files.clear()


def recover_artifact_cleanups(db: Session, root: Path) -> None:
    """Recover manifest-backed staging left by a crash; unknown staging is retained."""
    root = root.resolve(strict=False)
    if not root.is_dir():
        return
    lock = _ArtifactCleanupLock(root)
    try:
        lock.acquire()
    except ArtifactCleanupBusy:
        logger.warning("Artifact cleanup recovery skipped; another process holds the lock.")
        return
    try:
        for staging_dir in sorted(root.glob(".cleanup-*")):
            if not staging_dir.is_dir() or staging_dir.is_symlink():
                continue
            manifest = _read_manifest(staging_dir)
            if manifest is None:
                continue
            try:
                if manifest["operation"] == "delete_site":
                    restore = db.scalar(
                        select(MonitoredSite.id)
                        .where(MonitoredSite.id == manifest["site_id"])
                        .limit(1)
                    ) is not None
                else:
                    restore = bool(
                        manifest["scan_ids"]
                        and db.scalar(
                            select(ScanExecution.id)
                            .where(
                                ScanExecution.site_id == manifest["site_id"],
                                ScanExecution.id.in_(manifest["scan_ids"]),
                            )
                            .limit(1)
                        )
                        is not None
                    )
            except SQLAlchemyError:
                db.rollback()
                logger.exception(
                    "Artifact recovery could not read DB state; retaining %s.",
                    staging_dir,
                )
                continue

            if restore:
                _restore_stage(root, staging_dir, manifest["files"])
            else:
                site_dir = (
                    root / f"site_{manifest['site_id']}"
                    if manifest["operation"] == "delete_site"
                    else None
                )
                _purge_stage(staging_dir, manifest["files"], site_dir=site_dir)
    finally:
        lock.release()
