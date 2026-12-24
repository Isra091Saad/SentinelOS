"""File Integrity Monitoring (FIM) using Watchdog and SHA-256 hashing."""

from datetime import datetime, timezone
import hashlib
import os
import stat
import threading
from typing import Any, Callable

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from backend.database.models import (
    delete_fim_baseline_entry,
    get_all_settings,
    get_fim_baseline_map,
    insert_fim_event,
    list_fim_directories,
    update_fim_directory_scan_stats,
    upsert_fim_baseline_entry,
)

FORBIDDEN_ROOT_PATHS = {"/", "c:\\", "c:/", "/proc", "/sys", "/dev", "/run"}


def compute_sha256(file_path: str) -> str | None:
    """Compute SHA-256 hex digest for a regular file; return None if unreadable."""
    try:
        h = hashlib.sha256()
        with open(file_path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except (OSError, PermissionError):
        return None


def format_mode(st_mode: int) -> str:
    """Format file permission bits cleanly (e.g., 0644)."""
    return oct(stat.S_IMODE(st_mode))


class _FimWatchdogHandler(FileSystemEventHandler):
    """Forwards Watchdog filesystem notifications into the FIM verification engine."""

    def __init__(self, directory_id: int, callback: Callable[[int, str, str], None]) -> None:
        super().__init__()
        self.directory_id = directory_id
        self.callback = callback

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.callback(self.directory_id, "created", event.src_path)

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.callback(self.directory_id, "modified", event.src_path)

    def on_deleted(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.callback(self.directory_id, "deleted", event.src_path)

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.callback(self.directory_id, "deleted", event.src_path)
            if hasattr(event, "dest_path") and event.dest_path:
                self.callback(self.directory_id, "created", event.dest_path)


class FileIntegrityMonitor:
    """Maintains SHA-256 baselines, runs Watchdog observers, and detects integrity violations."""

    def __init__(self, alert_manager: Any = None, db_path: str | None = None) -> None:
        self.alert_manager = alert_manager
        self.db_path = db_path
        self._lock = threading.RLock()
        self._observer: Observer | None = None
        self._running = False
        self._recent_events: dict[str, float] = {}

    @staticmethod
    def is_safe_directory(path: str) -> tuple[bool, str]:
        """Prevent dangerous whole-filesystem recursive monitoring like '/'."""
        norm = os.path.abspath(path).rstrip("\\/").lower()
        if not path or norm in ("", "/", "c:", "/proc", "/sys", "/dev"):
            return False, "Monitoring the entire root or virtual kernel filesystem is blocked for safety."
        if path.strip() in FORBIDDEN_ROOT_PATHS:
            return False, "Monitoring root or pseudo-filesystems is not allowed."
        if not os.path.isdir(path):
            return False, f"Directory does not exist or is inaccessible: {path}"
        return True, ""

    def scan_directory_baseline(self, directory: dict[str, Any], verify_only: bool = False) -> dict[str, Any]:
        """
        Scan a monitored directory to initialize or verify SHA-256 file baselines.
        Never modifies or deletes any monitored files.
        """
        dir_id = int(directory["id"])
        root_path = directory["path"]
        recursive = bool(directory.get("recursive", 0))
        settings = get_all_settings(self.db_path)
        max_files = int(settings.get("fim_max_files_per_dir", 5000))

        if not os.path.isdir(root_path):
            return {"directory": root_path, "status": "unavailable", "scanned": 0, "events": 0}

        existing = get_fim_baseline_map(directory_id=dir_id, db_path=self.db_path)
        seen_paths: set[str] = set()
        scanned = 0
        events_found = 0
        permission_errors = 0

        def _iter_files():
            if recursive:
                for dirpath, _, filenames in os.walk(root_path, followlinks=False):
                    for fn in filenames:
                        yield os.path.join(dirpath, fn)
            else:
                try:
                    for entry in os.scandir(root_path):
                        if entry.is_file(follow_symlinks=False):
                            yield entry.path
                except (PermissionError, OSError):
                    return

        for fpath in _iter_files():
            if scanned >= max_files:
                break
            abs_path = os.path.abspath(fpath)
            try:
                st = os.stat(abs_path, follow_symlinks=False)
            except (PermissionError, OSError):
                permission_errors += 1
                continue

            if not stat.S_ISREG(st.st_mode):
                continue

            # Skip huge binaries > 25MB during rapid baseline hashing
            if st.st_size > 25 * 1024 * 1024:
                continue

            digest = compute_sha256(abs_path)
            if digest is None:
                permission_errors += 1
                continue

            scanned += 1
            seen_paths.add(abs_path)
            mode_str = format_mode(st.st_mode)
            prev = existing.get(abs_path)

            if prev is None:
                upsert_fim_baseline_entry(
                    dir_id, abs_path, digest, st.st_size, mode_str, st.st_mtime, db_path=self.db_path
                )
                if verify_only and len(existing) > 0:
                    self._record_event(
                        "created",
                        abs_path,
                        new_hash=digest,
                        new_mode=mode_str,
                        severity="Medium",
                        details=f"New file detected in monitored directory '{root_path}'.",
                    )
                    events_found += 1
            else:
                if prev["sha256"] != digest:
                    self._record_event(
                        "hash_mismatch",
                        abs_path,
                        old_hash=prev["sha256"],
                        new_hash=digest,
                        old_mode=prev["mode"],
                        new_mode=mode_str,
                        severity="High",
                        details=f"SHA-256 digest changed for '{abs_path}'.",
                    )
                    upsert_fim_baseline_entry(
                        dir_id, abs_path, digest, st.st_size, mode_str, st.st_mtime, db_path=self.db_path
                    )
                    events_found += 1
                elif prev["mode"] != mode_str:
                    self._record_event(
                        "permission_changed",
                        abs_path,
                        old_hash=prev["sha256"],
                        new_hash=digest,
                        old_mode=prev["mode"],
                        new_mode=mode_str,
                        severity="High",
                        details=f"File permissions changed from {prev['mode']} to {mode_str}.",
                    )
                    upsert_fim_baseline_entry(
                        dir_id, abs_path, digest, st.st_size, mode_str, st.st_mtime, db_path=self.db_path
                    )
                    events_found += 1

        # Detect deletions when verifying an existing baseline
        if verify_only:
            for old_path, prev in existing.items():
                if old_path not in seen_paths and not os.path.exists(old_path):
                    self._record_event(
                        "deleted",
                        old_path,
                        old_hash=prev["sha256"],
                        old_mode=prev["mode"],
                        severity="High",
                        details=f"Monitored file '{old_path}' was deleted.",
                    )
                    delete_fim_baseline_entry(old_path, db_path=self.db_path)
                    events_found += 1

        update_fim_directory_scan_stats(dir_id, scanned, db_path=self.db_path)
        return {
            "directory": root_path,
            "status": "ok",
            "scanned": scanned,
            "events": events_found,
            "permission_errors": permission_errors,
        }

    def initialize_all_baselines(self, verify_only: bool = False) -> list[dict[str, Any]]:
        """Scan all enabled FIM directories."""
        results = []
        for d in list_fim_directories(db_path=self.db_path):
            if d.get("enabled"):
                results.append(self.scan_directory_baseline(d, verify_only=verify_only))
        return results

    def _handle_watchdog_event(self, directory_id: int, action: str, file_path: str) -> None:
        """Process a real-time Watchdog event and verify SHA-256 against SQLite baseline."""
        abs_path = os.path.abspath(file_path)
        # Ignore temporary swap/SQLite journal files
        lower = abs_path.lower()
        if lower.endswith((".swp", ".tmp", "-wal", "-shm", "-journal")):
            return

        with self._lock:
            baseline = get_fim_baseline_map(directory_id=directory_id, db_path=self.db_path)
            prev = baseline.get(abs_path)

            if action == "deleted":
                if prev:
                    self._record_event(
                        "deleted",
                        abs_path,
                        old_hash=prev["sha256"],
                        old_mode=prev["mode"],
                        severity="High",
                        details=f"Monitored file '{abs_path}' was removed.",
                    )
                    delete_fim_baseline_entry(abs_path, db_path=self.db_path)
                return

            if not os.path.isfile(abs_path):
                return

            try:
                st = os.stat(abs_path, follow_symlinks=False)
            except (PermissionError, OSError):
                return

            digest = compute_sha256(abs_path)
            if digest is None:
                return
            mode_str = format_mode(st.st_mode)

            if prev is None:
                upsert_fim_baseline_entry(
                    directory_id, abs_path, digest, st.st_size, mode_str, st.st_mtime, db_path=self.db_path
                )
                self._record_event(
                    "created",
                    abs_path,
                    new_hash=digest,
                    new_mode=mode_str,
                    severity="Medium",
                    details=f"New file created in monitored path: '{abs_path}'.",
                )
            else:
                if prev["sha256"] != digest:
                    self._record_event(
                        "modified",
                        abs_path,
                        old_hash=prev["sha256"],
                        new_hash=digest,
                        old_mode=prev["mode"],
                        new_mode=mode_str,
                        severity="High",
                        details=f"File content modified (SHA-256 mismatch) on '{abs_path}'.",
                    )
                    upsert_fim_baseline_entry(
                        directory_id, abs_path, digest, st.st_size, mode_str, st.st_mtime, db_path=self.db_path
                    )
                elif prev["mode"] != mode_str:
                    self._record_event(
                        "permission_changed",
                        abs_path,
                        old_hash=prev["sha256"],
                        new_hash=digest,
                        old_mode=prev["mode"],
                        new_mode=mode_str,
                        severity="High",
                        details=f"Permissions changed from {prev['mode']} to {mode_str} on '{abs_path}'.",
                    )
                    upsert_fim_baseline_entry(
                        directory_id, abs_path, digest, st.st_size, mode_str, st.st_mtime, db_path=self.db_path
                    )

    def _record_event(
        self,
        event_type: str,
        file_path: str,
        old_hash: str = "",
        new_hash: str = "",
        old_mode: str = "",
        new_mode: str = "",
        severity: str = "Medium",
        details: str = "",
    ) -> None:
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "file_path": file_path,
            "old_hash": old_hash,
            "new_hash": new_hash,
            "old_mode": old_mode,
            "new_mode": new_mode,
            "severity": severity,
            "details": details,
        }
        insert_fim_event(event, db_path=self.db_path)

        if self.alert_manager:
            critical_sensitive = any(
                seg in file_path.replace("\\", "/").lower()
                for seg in ("/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/ssh/", "/usr/bin/", "/usr/sbin/")
            )
            alert_sev = "Critical" if critical_sensitive and event_type in ("modified", "hash_mismatch", "deleted") else severity
            self.alert_manager.emit_alert(
                title=f"File Integrity Violation: {event_type.replace('_', ' ').title()}",
                description=details or f"Integrity event '{event_type}' observed on {file_path}.",
                severity=alert_sev,
                source="File Integrity",
                related_entity=file_path,
                recommended_steps=(
                    "1. Verify whether an authorized change or package update occurred.\n"
                    "2. Compare old vs new SHA-256 digests and inspect file timestamps.\n"
                    "3. Review recent user logins and process execution logs around this timestamp."
                ),
                dedupe_key=f"fim:{event_type}:{file_path}",
                cooldown_seconds=10,
                metadata={
                    "event_type": event_type,
                    "old_hash": old_hash,
                    "new_hash": new_hash,
                },
            )

    def start(self) -> None:
        """Start Watchdog observer across all enabled monitored directories."""
        with self._lock:
            self.stop()
            settings = get_all_settings(self.db_path)
            if not settings.get("fim_enabled", True):
                return

            observer = Observer()
            scheduled = 0
            for d in list_fim_directories(db_path=self.db_path):
                if not d.get("enabled"):
                    continue
                path = d["path"]
                ok, _ = self.is_safe_directory(path)
                if not ok:
                    continue
                try:
                    handler = _FimWatchdogHandler(int(d["id"]), self._handle_watchdog_event)
                    observer.schedule(handler, path, recursive=bool(d.get("recursive", 0)))
                    scheduled += 1
                except (PermissionError, OSError):
                    continue

            if scheduled > 0:
                observer.start()
                self._observer = observer
                self._running = True

    def stop(self) -> None:
        """Stop the Watchdog observer cleanly."""
        with self._lock:
            if self._observer is not None:
                try:
                    self._observer.stop()
                    self._observer.join(timeout=3)
                except Exception:
                    pass
                self._observer = None
            self._running = False

    def reload(self) -> None:
        """Rebuild baselines for new directories and restart Watchdog watchers."""
        self.initialize_all_baselines(verify_only=False)
        self.start()

    @property
    def is_running(self) -> bool:
        return self._running
