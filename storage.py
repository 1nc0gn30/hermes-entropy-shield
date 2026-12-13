"""Durable aggregate telemetry storage for Hermes Entropy Shield.

Stores ONLY non-sensitive aggregate counts (category, count, tool_name, timestamp)
under ``<HERMES_HOME>/plugin-data/entropy-shield/stats.json``.
Never persists raw secrets, token fragments, or tool payload text.
Never writes into the plugin installation directory.
Refuses symlinks on ``plugin-data``, ``entropy-shield``, and ``stats.json``.
"""

from __future__ import annotations

import errno
import json
import math
import os
import re
import stat
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PLUGIN_DATA_NAMESPACE = "entropy-shield"
STATS_FILENAME = "stats.json"
LOCK_FILENAME = ".stats.lock"
SCHEMA_VERSION = 1
MAX_RECENT_EVENTS = 50
MAX_MAP_KEYS = 200
MAX_STATS_FILE_BYTES = 1024 * 1024  # 1 MiB ceiling on stats.json reads
LOCK_TIMEOUT_SECONDS = 2.0

_LOCK = threading.Lock()
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]+")


def resolve_hermes_home() -> Path:
    """Resolve active HERMES_HOME via public hermes_constants API with env/home fallback."""
    try:
        from hermes_constants import get_hermes_home

        return Path(get_hermes_home())
    except ImportError:
        env_home = os.environ.get("HERMES_HOME", "").strip()
        if env_home:
            return Path(env_home).expanduser()
        return Path.home() / ".hermes"


def _assert_no_symlinks(home: Path, stats_path: Path, lock_path: Path | None = None) -> None:
    """Refuse symlinks on plugin-data, namespace dir, stats.json, and lockfile."""
    plugin_data_dir = home / "plugin-data"
    namespace_dir = plugin_data_dir / PLUGIN_DATA_NAMESPACE

    for candidate in (plugin_data_dir, namespace_dir, stats_path):
        if candidate.is_symlink():
            raise PermissionError(
                f"Refusing to follow symlink in plugin-data storage path: {candidate.name}"
            )
    if lock_path is not None and lock_path.is_symlink():
        raise PermissionError("Refusing to follow symlink at plugin-data lock file")

    if plugin_data_dir.exists() and not plugin_data_dir.is_dir():
        raise PermissionError("Refusing non-directory plugin-data path")
    if namespace_dir.exists() and not namespace_dir.is_dir():
        raise PermissionError("Refusing non-directory plugin-data namespace path")
    if stats_path.exists() and not stats_path.is_file():
        raise PermissionError("Refusing non-regular file at stats.json")


def _ensure_dir(path: Path) -> Path:
    """Create a directory under HERMES_HOME safely via public helper with stdlib fallback.

    Wraps BOTH the import AND the call to ``mkdir_under_hermes_home`` inside
    ``try ... except ImportError`` so partial ``hermes_constants`` installs
    lacking ``hermes_dir_acl`` fall back cleanly.
    """
    try:
        from hermes_constants import mkdir_under_hermes_home

        mkdir_under_hermes_home(path)
        return path
    except ImportError:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        return path


def get_stats_path() -> Path:
    """Return the canonical telemetry path under <HERMES_HOME>/plugin-data/entropy-shield/."""
    return resolve_hermes_home() / "plugin-data" / PLUGIN_DATA_NAMESPACE / STATS_FILENAME


def _utc_now_iso() -> str:
    return datetime.now(tz=timezone.utc).isoformat()


def _sanitize_label(raw: Any, fallback: str = "unknown") -> str:
    text = _CONTROL_CHAR_RE.sub("_", str(raw)).strip()
    return (text or fallback)[:64]


def _safe_nonneg_int(val: Any) -> int:
    if isinstance(val, bool) or val is None:
        return 0
    if isinstance(val, int):
        return max(0, val)
    if isinstance(val, float) and math.isfinite(val):
        return max(0, int(val))
    return 0


def _empty_stats() -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "updated_at": _utc_now_iso(),
        "total_scans": 0,
        "total_findings": 0,
        "total_redactions": 0,
        "by_category": {},
        "by_tool": {},
        "recent_events": [],
    }


def _normalize_loaded(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        return _empty_stats()
    base = _empty_stats()
    raw_updated = data.get("updated_at")
    if isinstance(raw_updated, str) and raw_updated.strip():
        base["updated_at"] = _sanitize_label(raw_updated, base["updated_at"])
    base["total_scans"] = _safe_nonneg_int(data.get("total_scans"))
    base["total_findings"] = _safe_nonneg_int(data.get("total_findings"))
    base["total_redactions"] = _safe_nonneg_int(data.get("total_redactions"))

    raw_cat = data.get("by_category")
    if isinstance(raw_cat, dict):
        cleaned_cats: dict[str, int] = {}
        for k, v in raw_cat.items():
            if len(cleaned_cats) >= MAX_MAP_KEYS:
                break
            if isinstance(k, str):
                count = _safe_nonneg_int(v)
                if count > 0:
                    cleaned_cats[_sanitize_label(k)] = count
        base["by_category"] = cleaned_cats

    raw_tool = data.get("by_tool")
    if isinstance(raw_tool, dict):
        cleaned_tools: dict[str, int] = {}
        for k, v in raw_tool.items():
            if len(cleaned_tools) >= MAX_MAP_KEYS:
                break
            if isinstance(k, str):
                count = _safe_nonneg_int(v)
                if count > 0:
                    cleaned_tools[_sanitize_label(k)] = count
        base["by_tool"] = cleaned_tools

    raw_events = data.get("recent_events")
    if isinstance(raw_events, list):
        cleaned: list[dict[str, Any]] = []
        for ev in raw_events[-MAX_RECENT_EVENTS:]:
            if isinstance(ev, dict):
                cleaned.append({
                    "timestamp": _sanitize_label(ev.get("timestamp") or "", ""),
                    "tool_name": _sanitize_label(ev.get("tool_name") or "unknown"),
                    "category": _sanitize_label(ev.get("category") or "unknown"),
                    "count": _safe_nonneg_int(ev.get("count")),
                    "redacted": bool(ev.get("redacted", False)),
                })
        base["recent_events"] = cleaned
    return base


@contextmanager
def _advisory_file_lock(lock_path: Path, timeout_s: float = LOCK_TIMEOUT_SECONDS) -> Iterator[None]:
    """Best-effort bounded cross-process advisory lock (never hangs unattended runs)."""
    try:
        import fcntl
    except ImportError:
        yield
        return

    if lock_path.is_symlink():
        raise PermissionError("Refusing to follow symlink at plugin-data lock file")

    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd: int | None = None
    locked = False
    try:
        fd = os.open(str(lock_path), flags, 0o600)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError("Refusing non-regular lock file")
        deadline = time.monotonic() + max(0.05, timeout_s)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError("Timed out waiting for telemetry lock") from None
                time.sleep(0.01)
        yield
    finally:
        if fd is not None:
            if locked:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            try:
                os.close(fd)
            except OSError:
                pass


def _read_unlocked(home: Path, path: Path) -> dict[str, Any]:
    _assert_no_symlinks(home, path)
    if not path.exists():
        return _empty_stats()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except FileNotFoundError:
        return _empty_stats()
    except OSError as exc:
        # ELOOP (or EMLINK on BSD) occurs when O_NOFOLLOW hits a symlink swapped via TOCTOU.
        if exc.errno in {errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)}:
            raise PermissionError("Refusing to follow symlink at stats.json") from exc
        return _empty_stats()

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError("Refusing non-regular file at stats.json")
        if st.st_size > MAX_STATS_FILE_BYTES:
            return _empty_stats()
        with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as fh:
            fd = -1
            raw = fh.read(MAX_STATS_FILE_BYTES + 1)
    except PermissionError:
        raise
    except OSError:
        return _empty_stats()
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass

    if len(raw) > MAX_STATS_FILE_BYTES:
        return _empty_stats()
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, ValueError, RecursionError):
        return _empty_stats()
    return _normalize_loaded(parsed)


def _write_atomic_unlocked(home: Path, path: Path, payload: dict[str, Any]) -> None:
    _assert_no_symlinks(home, path)
    _ensure_dir(path.parent)
    _assert_no_symlinks(home, path)

    encoded = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".stats.", suffix=".tmp", dir=str(path.parent))
    try:
        try:
            os.chmod(tmp_name, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(encoded)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        _assert_no_symlinks(home, path)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def load_stats() -> dict[str, Any]:
    """Load current aggregate telemetry from stats.json (or return empty counters)."""
    home = resolve_hermes_home()
    path = home / "plugin-data" / PLUGIN_DATA_NAMESPACE / STATS_FILENAME
    with _LOCK:
        return _read_unlocked(home, path)


def record_scan_telemetry(
    tool_name: str,
    category_counts: dict[str, int],
    *,
    redacted_count: int = 0,
) -> dict[str, Any]:
    """Persist non-sensitive aggregate scan counts into stats.json.

    Only records category labels, integer counts, tool_name, redaction boolean,
    and UTC timestamp — never raw secrets or payload text.
    """
    safe_tool = _sanitize_label(tool_name, "unknown")
    clean_cats: dict[str, int] = {}
    if isinstance(category_counts, dict):
        for k, v in category_counts.items():
            label = _sanitize_label(k, "")
            count = _safe_nonneg_int(v)
            if label and count > 0:
                clean_cats[label] = clean_cats.get(label, 0) + count
    finding_total = sum(clean_cats.values())
    now_iso = _utc_now_iso()

    home = resolve_hermes_home()
    ns_dir = home / "plugin-data" / PLUGIN_DATA_NAMESPACE
    path = ns_dir / STATS_FILENAME
    lock_path = ns_dir / LOCK_FILENAME

    with _LOCK:
        _assert_no_symlinks(home, path, lock_path)
        _ensure_dir(ns_dir)
        _assert_no_symlinks(home, path, lock_path)
        with _advisory_file_lock(lock_path):
            stats = _read_unlocked(home, path)
            stats["updated_at"] = now_iso
            stats["total_scans"] += 1
            stats["total_findings"] += finding_total
            stats["total_redactions"] += _safe_nonneg_int(redacted_count)

            if finding_total > 0:
                if safe_tool in stats["by_tool"] or len(stats["by_tool"]) < MAX_MAP_KEYS:
                    stats["by_tool"][safe_tool] = stats["by_tool"].get(safe_tool, 0) + finding_total
                for cat, count in clean_cats.items():
                    if cat in stats["by_category"] or len(stats["by_category"]) < MAX_MAP_KEYS:
                        stats["by_category"][cat] = stats["by_category"].get(cat, 0) + count
                    stats["recent_events"].append({
                        "timestamp": now_iso,
                        "tool_name": safe_tool,
                        "category": cat,
                        "count": count,
                        "redacted": _safe_nonneg_int(redacted_count) > 0,
                    })
                stats["recent_events"] = stats["recent_events"][-MAX_RECENT_EVENTS:]

            _write_atomic_unlocked(home, path, stats)
            return stats


def reset_stats() -> dict[str, Any]:
    """Reset all aggregate telemetry counters in stats.json."""
    home = resolve_hermes_home()
    ns_dir = home / "plugin-data" / PLUGIN_DATA_NAMESPACE
    path = ns_dir / STATS_FILENAME
    lock_path = ns_dir / LOCK_FILENAME
    fresh = _empty_stats()

    with _LOCK:
        _assert_no_symlinks(home, path, lock_path)
        _ensure_dir(ns_dir)
        _assert_no_symlinks(home, path, lock_path)
        with _advisory_file_lock(lock_path):
            _write_atomic_unlocked(home, path, fresh)
            return fresh
