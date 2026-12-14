"""Tool handlers, lifecycle hook callback, and /entropy slash command for Hermes Entropy Shield."""

from __future__ import annotations

import json
import math
from collections.abc import Callable
from typing import Any

from .engine import (
    DEFAULT_CLOCK_SKEW_SECONDS,
    DEFAULT_DEOBFUSCATE_DEPTH,
    DEFAULT_ENTROPY_THRESHOLD,
    DEFAULT_MIN_TOKEN_LEN,
    DEFAULT_WINDOW_SIZE,
    DEFAULT_WINDOW_STEP,
    MAX_CLOCK_SKEW_SECONDS,
    MAX_DEOBFUSCATE_DEPTH,
    MAX_IGNORE_SUBSTRING_LEN,
    MAX_IGNORE_SUBSTRINGS,
    MAX_INPUT_BYTES,
    MIN_DEOBFUSCATE_DEPTH,
    analyze_entropy,
    deobfuscate_text,
    inspect_jwt,
    normalize_layers,
    redact_secrets_in_text,
    sanitize_control_chars,
    scrub_error_text,
    slice_utf8_prefix,
)
from .storage import get_stats_path, load_stats, record_scan_telemetry, reset_stats

TOOLSET_NAME = "entropy_shield"

OWN_TOOL_NAMES: frozenset[str] = frozenset({
    "entropy_analyze",
    "entropy_deobfuscate",
    "entropy_inspect_jwt",
    "entropy_shield_stats",
})

# Active PluginContext bound at register(ctx) and cleared at on_unload().
_BOUND_CTX: Any = None


def bind_runtime(ctx: Any) -> None:
    """Bind the active PluginContext for config reads and ctx.redact_text."""
    global _BOUND_CTX
    _BOUND_CTX = ctx


def unbind_runtime() -> None:
    """Release the bound PluginContext on plugin unload."""
    global _BOUND_CTX
    _BOUND_CTX = None


def get_bound_ctx() -> Any:
    """Return the currently bound PluginContext, or None."""
    return _BOUND_CTX


def _read_config(key: str, default: Any) -> Any:
    ctx = _BOUND_CTX
    if ctx is None:
        return default
    getter = getattr(ctx, "get_config", None)
    if not callable(getter):
        return default
    try:
        value = getter(key, default)
        return default if value is None else value
    except Exception:
        return default


def _cfg_bool(key: str, default: bool) -> bool:
    raw = _read_config(key, default)
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        low = raw.strip().lower()
        if low in {"true", "1", "yes", "on"}:
            return True
        if low in {"false", "0", "no", "off"}:
            return False
    return default


def _cfg_float(key: str, default: float, *, low: float = 0.0, high: float = 8.0) -> float:
    raw = _read_config(key, default)
    if isinstance(raw, bool):
        return default
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(val):
        return default
    return max(low, min(high, val))


def _cfg_int(key: str, default: int, *, low: int = 4, high: int = 512) -> int:
    raw = _read_config(key, default)
    if isinstance(raw, bool):
        return default
    try:
        val = int(raw)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, val))


def _get_redact_fn() -> Callable[..., str] | None:
    ctx = _BOUND_CTX
    if ctx is None:
        return None
    fn = getattr(ctx, "redact_text", None)
    return fn if callable(fn) else None


def _ok(payload: dict[str, Any]) -> str:
    return json.dumps({"ok": True, **payload}, ensure_ascii=False)


def _err(code: str, message: str) -> str:
    safe_msg = scrub_error_text(message, redact_fn=_get_redact_fn())
    return json.dumps({"ok": False, "error": {"code": code, "message": safe_msg}}, ensure_ascii=False)


# ─── Tool Handlers ───────────────────────────────────────────────────────────


def handle_entropy_analyze(args: dict[str, Any], **kwargs: Any) -> str:
    """Tool handler for ``entropy_analyze``."""
    del kwargs
    try:
        if not isinstance(args, dict):
            return _err("INVALID_ARGUMENT", "Arguments must be a JSON object.")
        text = args.get("text")
        if not isinstance(text, str):
            return _err("INVALID_ARGUMENT", "Field 'text' is required and must be a string.")

        default_thresh = _cfg_float("entropy_threshold", DEFAULT_ENTROPY_THRESHOLD)
        default_min_len = _cfg_int("min_token_len", DEFAULT_MIN_TOKEN_LEN)

        raw_thresh = args.get("entropy_threshold", default_thresh)
        if isinstance(raw_thresh, bool) or not isinstance(raw_thresh, (int, float)):
            return _err("INVALID_ARGUMENT", "Field 'entropy_threshold' must be a number between 0.0 and 8.0.")
        threshold = float(raw_thresh)
        if not math.isfinite(threshold) or not (0.0 <= threshold <= 8.0):
            return _err("INVALID_ARGUMENT", "Field 'entropy_threshold' must be between 0.0 and 8.0.")

        raw_min_len = args.get("min_token_len", default_min_len)
        if isinstance(raw_min_len, bool) or not isinstance(raw_min_len, int):
            return _err("INVALID_ARGUMENT", "Field 'min_token_len' must be an integer between 4 and 512.")
        if not (4 <= raw_min_len <= 512):
            return _err("INVALID_ARGUMENT", "Field 'min_token_len' must be between 4 and 512.")

        raw_win = args.get("window_size", DEFAULT_WINDOW_SIZE)
        if isinstance(raw_win, bool) or not isinstance(raw_win, int) or not (8 <= raw_win <= 512):
            return _err("INVALID_ARGUMENT", "Field 'window_size' must be an integer between 8 and 512.")

        raw_step = args.get("window_step", DEFAULT_WINDOW_STEP)
        if isinstance(raw_step, bool) or not isinstance(raw_step, int) or raw_step < 1:
            return _err("INVALID_ARGUMENT", "Field 'window_step' must be a positive integer.")

        raw_ignore = args.get("ignore_substrings")
        if raw_ignore is not None:
            if not isinstance(raw_ignore, list) or not all(isinstance(x, str) for x in raw_ignore):
                return _err(
                    "INVALID_ARGUMENT",
                    "Field 'ignore_substrings' must be an array of strings.",
                )
            if len(raw_ignore) > MAX_IGNORE_SUBSTRINGS:
                return _err(
                    "INVALID_ARGUMENT",
                    f"Field 'ignore_substrings' supports at most {MAX_IGNORE_SUBSTRINGS} items.",
                )
            if any(len(x) > MAX_IGNORE_SUBSTRING_LEN for x in raw_ignore):
                return _err(
                    "INVALID_ARGUMENT",
                    f"Each 'ignore_substrings' entry must be at most {MAX_IGNORE_SUBSTRING_LEN} characters.",
                )

        analysis = analyze_entropy(
            text,
            entropy_threshold=threshold,
            min_token_len=raw_min_len,
            window_size=raw_win,
            window_step=raw_step,
            ignore_substrings=raw_ignore,
            redact_fn=_get_redact_fn(),
        )
        return _ok({"analysis": analysis})
    except Exception as exc:
        return _err("INTERNAL_ERROR", f"Entropy analysis failed: {exc}")


def handle_entropy_deobfuscate(args: dict[str, Any], **kwargs: Any) -> str:
    """Tool handler for ``entropy_deobfuscate``."""
    del kwargs
    try:
        if not isinstance(args, dict):
            return _err("INVALID_ARGUMENT", "Arguments must be a JSON object.")
        text = args.get("text")
        if not isinstance(text, str):
            return _err("INVALID_ARGUMENT", "Field 'text' is required and must be a string.")

        raw_depth = args.get("max_depth", DEFAULT_DEOBFUSCATE_DEPTH)
        if isinstance(raw_depth, bool) or not isinstance(raw_depth, int):
            return _err(
                "INVALID_ARGUMENT",
                f"Field 'max_depth' must be an integer between {MIN_DEOBFUSCATE_DEPTH} and {MAX_DEOBFUSCATE_DEPTH}.",
            )
        if not (MIN_DEOBFUSCATE_DEPTH <= raw_depth <= MAX_DEOBFUSCATE_DEPTH):
            return _err(
                "INVALID_ARGUMENT",
                f"Field 'max_depth' must be between {MIN_DEOBFUSCATE_DEPTH} and {MAX_DEOBFUSCATE_DEPTH}.",
            )

        raw_layers = args.get("layers")
        if raw_layers is not None:
            if not isinstance(raw_layers, list) or not all(isinstance(x, str) for x in raw_layers):
                return _err("INVALID_ARGUMENT", "Field 'layers' must be an array of layer names.")
            valid_layers, invalid_layers = normalize_layers(raw_layers)
            if invalid_layers:
                return _err(
                    "INVALID_ARGUMENT",
                    f"Unsupported deobfuscation layer(s): {', '.join(invalid_layers)}. "
                    "Supported: url, base64, hex, unicode, html.",
                )
            if not valid_layers:
                return _err("INVALID_ARGUMENT", "Field 'layers' must specify at least one valid layer.")
        else:
            valid_layers = None

        result = deobfuscate_text(
            text,
            max_depth=raw_depth,
            layers=valid_layers,
            redact_fn=_get_redact_fn(),
        )
        return _ok({"deobfuscation": result})
    except Exception as exc:
        return _err("INTERNAL_ERROR", f"Deobfuscation failed: {exc}")


def handle_entropy_inspect_jwt(args: dict[str, Any], **kwargs: Any) -> str:
    """Tool handler for ``entropy_inspect_jwt``."""
    del kwargs
    try:
        if not isinstance(args, dict):
            return _err("INVALID_ARGUMENT", "Arguments must be a JSON object.")
        token = args.get("token")
        if not isinstance(token, str) or not token.strip():
            return _err("INVALID_ARGUMENT", "Field 'token' is required and must be a non-empty string.")

        raw_skew = args.get("clock_skew_seconds", DEFAULT_CLOCK_SKEW_SECONDS)
        if isinstance(raw_skew, bool) or not isinstance(raw_skew, int):
            return _err(
                "INVALID_ARGUMENT",
                f"Field 'clock_skew_seconds' must be an integer (clamped to 0..{MAX_CLOCK_SKEW_SECONDS}).",
            )
        skew = max(0, min(raw_skew, MAX_CLOCK_SKEW_SECONDS))

        try:
            inspection = inspect_jwt(
                token,
                clock_skew_seconds=skew,
                redact_fn=_get_redact_fn(),
            )
        except ValueError as exc:
            return _err("MALFORMED_JWT", str(exc))
        return _ok({"jwt": inspection})
    except Exception as exc:
        return _err("INTERNAL_ERROR", f"JWT inspection failed: {exc}")


def handle_entropy_shield_stats(args: dict[str, Any], **kwargs: Any) -> str:
    """Tool handler for ``entropy_shield_stats``."""
    del kwargs
    try:
        if args is None:
            args = {}
        if not isinstance(args, dict):
            return _err("INVALID_ARGUMENT", "Arguments must be a JSON object.")
        reset_flag = args.get("reset", False)
        if not isinstance(reset_flag, bool):
            return _err("INVALID_ARGUMENT", "Field 'reset' must be a boolean.")

        stats = reset_stats() if reset_flag else load_stats()
        return _ok({
            "reset": reset_flag,
            "stats_path": str(get_stats_path()),
            "stats": stats,
        })
    except Exception as exc:
        return _err("STORAGE_ERROR", f"Failed to read/reset entropy shield telemetry: {exc}")


# ─── Lifecycle Hook: transform_tool_result ───────────────────────────────────


def on_transform_tool_result(
    tool_name: str = "",
    args: dict[str, Any] | None = None,
    result: Any = None,
    **kwargs: Any,
) -> str | None:
    """Inspect tool output (bounded to 64 KiB) for high-entropy secrets and obfuscation.

    Matches Hermes ``tools/calls.py::_apply_transform_tool_result_hook`` contract:
    - Accepts keyword arguments ``tool_name``, ``args``, ``result``, plus observability
      kwargs (``duration_ms``, ``status``, ``error_type``, ``error_message``, ``task_id``,
      ``session_id``, ``tool_call_id``, ``turn_id``, ``api_request_id``, ``conversation_id``).
    - Returns ``None`` to leave tool output untouched, or a replacement ``str``.
    - Fail-open: never raises, never blocks or auto-approves anything.
    - Records ONLY non-sensitive aggregate telemetry counts in stats.json.
    - Leaves tool output untouched when ``redact_detected_secrets`` is false (default).
    - Redacts detected high-entropy secrets when ``redact_detected_secrets`` is true.
    """
    del args, kwargs
    try:
        if not _cfg_bool("scan_tool_results", True):
            return None
        if not isinstance(result, str) or not result:
            return None
        if isinstance(tool_name, str) and tool_name in OWN_TOOL_NAMES:
            return None

        threshold = _cfg_float("entropy_threshold", DEFAULT_ENTROPY_THRESHOLD)
        min_len = _cfg_int("min_token_len", DEFAULT_MIN_TOKEN_LEN)
        should_redact = _cfg_bool("redact_detected_secrets", False)

        # Bound scan to first 64 KiB in O(64 KiB) time; keep tail byte-for-byte untouched.
        head = slice_utf8_prefix(result, MAX_INPUT_BYTES)
        tail = result[len(head):]

        redact_fn = _get_redact_fn()
        analysis = analyze_entropy(
            head,
            entropy_threshold=threshold,
            min_token_len=min_len,
            redact_fn=redact_fn,
        )

        category_counts: dict[str, int] = {}
        for cand in analysis["candidates"]:
            cat = str(cand["category"])
            category_counts[cat] = category_counts.get(cat, 0) + 1
        for sig in analysis["obfuscation_signals"]:
            cat = f"obfuscation:{sig['layer']}"
            category_counts[cat] = category_counts.get(cat, 0) + int(sig["count"])

        transformed: str | None = None
        redacted_count = 0

        if should_redact and (analysis["candidates"] or redact_fn is not None):
            redacted_head, redacted_count = redact_secrets_in_text(
                head,
                entropy_threshold=threshold,
                min_token_len=min_len,
                redact_fn=redact_fn,
            )
            if redacted_head != head:
                transformed = redacted_head + tail
                if redacted_count > 0 and not category_counts:
                    category_counts["ctx_redacted_secret"] = redacted_count

        try:
            record_scan_telemetry(
                tool_name=tool_name or "unknown",
                category_counts=category_counts,
                redacted_count=redacted_count,
            )
        except Exception:
            pass

        return transformed
    except Exception:
        return None


# ─── Slash Command: /entropy ─────────────────────────────────────────────────


def _format_help() -> str:
    return (
        "Hermes Entropy Shield — offline entropy, deobfuscation, and JWT security auditor\n"
        "Usage:\n"
        "  /entropy analyze <text>   Compute Shannon entropy, hotspots, and secret candidates\n"
        "  /entropy decode <text>    Safely peel up to 4 encoding layers (url/base64/hex/unicode/html)\n"
        "  /entropy jwt <token>      Offline RFC 7519/7515 JWT decode & security lint (signature redacted)\n"
        "  /entropy stats [reset]    Show (or reset) aggregate non-sensitive telemetry counts\n"
        "  /entropy mode             Show active guard mode, thresholds, and redaction policy (read-only)\n"
        "  /entropy help             Show this help text"
    )


def handle_entropy_command(raw_args: str = "", **kwargs: Any) -> str:
    """In-session slash command handler for ``/entropy``."""
    del kwargs
    try:
        cleaned = raw_args.strip() if isinstance(raw_args, str) else ""
        if not cleaned:
            return _format_help()

        parts = cleaned.split(None, 1)
        sub = parts[0].lower()
        rest = parts[1].strip() if len(parts) > 1 else ""

        if sub in {"help", "-h", "--help"}:
            return _format_help()

        if sub == "analyze":
            if not rest:
                return "Usage: /entropy analyze <text>"
            threshold = _cfg_float("entropy_threshold", DEFAULT_ENTROPY_THRESHOLD)
            min_len = _cfg_int("min_token_len", DEFAULT_MIN_TOKEN_LEN)
            res = analyze_entropy(
                rest,
                entropy_threshold=threshold,
                min_token_len=min_len,
                redact_fn=_get_redact_fn(),
            )
            lines = [
                f"Entropy Shield Analysis — risk={res['risk_level']} | "
                f"shannon={res['shannon_entropy']} bits/char ({res['entropy_rating']}) | "
                f"byte_entropy={res['byte_entropy']}",
                f"Classes: chars={res['character_classes']['total_chars']} "
                f"hex={res['character_classes']['hex_ratio']:.0%} "
                f"base64={res['character_classes']['base64_ratio']:.0%} "
                f"hint={res['character_classes']['dominant_encoding_hint']}",
                f"Hotspots: {res['hotspot_count']} | Candidates: {res['candidate_count']}",
            ]
            for cand in res["candidates"][:10]:
                lines.append(
                    f"  - [{cand['severity']}] {cand['category']} "
                    f"(len={cand['length']}, H={cand['entropy']}): {cand['masked_preview']}"
                )
            if res["hotspots"]:
                fps = ", ".join(h["fingerprint"] for h in res["hotspots"][:5])
                lines.append(f"Hotspot fingerprints: {fps}")
            if res["obfuscation_signals"]:
                sig_str = ", ".join(f"{s['layer']}({s['count']})" for s in res["obfuscation_signals"])
                lines.append(f"Obfuscation signals: {sig_str}")
            return "\n".join(lines)

        if sub == "decode":
            if not rest:
                return "Usage: /entropy decode <text>"
            res = deobfuscate_text(rest, max_depth=DEFAULT_DEOBFUSCATE_DEPTH, redact_fn=_get_redact_fn())
            lines = [
                f"Entropy Shield Deobfuscator — layers_peeled={res['layers_peeled']}/{res['max_depth']} "
                f"({res['stopped_reason']})",
                f"Entropy: {res['initial_entropy']} -> {res['final_entropy']} bits/char",
            ]
            for step in res["trace"]:
                lines.append(
                    f"  [{step['depth']}] {step['layer']} "
                    f"({step['input_len']} -> {step['output_len']} chars, "
                    f"H: {step['entropy_before']} -> {step['entropy_after']})"
                )
            preview = sanitize_control_chars(res["decoded_preview"], preserve_whitespace=True)
            if len(preview) > 500:
                preview = preview[:500] + "... [truncated]"
            lines.append(f"Decoded preview: {preview}")
            return "\n".join(lines)

        if sub == "jwt":
            if not rest:
                return "Usage: /entropy jwt <token>"
            try:
                res = inspect_jwt(rest, redact_fn=_get_redact_fn())
            except ValueError as exc:
                return f"JWT error: {scrub_error_text(str(exc), redact_fn=_get_redact_fn())}"
            safe_header = sanitize_control_chars(json.dumps(res["header"], sort_keys=True))
            safe_payload = sanitize_control_chars(json.dumps(res["payload"], sort_keys=True))
            lines = [
                f"Entropy Shield JWT Audit (offline) — score={res['security_score']}/100 | "
                f"risk={res['risk_level']} | alg={res['header'].get('alg')!r}",
                f"Signature: {res['signature']['redacted']} (verified=False, offline only)",
                f"Header: {safe_header}",
                f"Payload (sensitive values redacted): {safe_payload}",
            ]
            if res["findings"]:
                lines.append(f"Findings ({res['finding_count']}):")
                for f in res["findings"]:
                    lines.append(f"  - [{f['severity']}] {f['id']} ({f['field']}): {f['message']}")
            else:
                lines.append("Findings: none (clean offline lint)")
            return "\n".join(lines)

        if sub == "stats":
            do_reset = rest.lower() == "reset"
            stats = reset_stats() if do_reset else load_stats()
            header = "Entropy Shield Telemetry (RESET)" if do_reset else "Entropy Shield Telemetry"
            lines = [
                f"{header} — scans={stats['total_scans']} | "
                f"findings={stats['total_findings']} | redactions={stats['total_redactions']}",
            ]
            if stats["by_category"]:
                cats = ", ".join(f"{k}={v}" for k, v in sorted(stats["by_category"].items()))
                lines.append(f"By category: {cats}")
            if stats["by_tool"]:
                tools_s = ", ".join(f"{k}={v}" for k, v in sorted(stats["by_tool"].items()))
                lines.append(f"By tool: {tools_s}")
            return "\n".join(lines)

        if sub == "mode":
            scan_enabled = _cfg_bool("scan_tool_results", True)
            redact_enabled = _cfg_bool("redact_detected_secrets", False)
            threshold = _cfg_float("entropy_threshold", DEFAULT_ENTROPY_THRESHOLD)
            min_len = _cfg_int("min_token_len", DEFAULT_MIN_TOKEN_LEN)
            ctx_redact_available = _get_redact_fn() is not None

            if not scan_enabled:
                guard_mode = "disabled"
                redaction_policy = "disabled (scan_tool_results=false; outputs untouched)"
            elif redact_enabled:
                guard_mode = "active_redact"
                redaction_policy = (
                    "opt-in redaction (redact_detected_secrets=true; "
                    f"ctx.redact_text={'bound' if ctx_redact_available else 'unavailable'} + [ENTROPY_REDACTED])"
                )
            else:
                guard_mode = "passive_audit"
                redaction_policy = (
                    "passive audit only (redact_detected_secrets=false; outputs untouched)"
                )

            lines = [
                f"Entropy Shield Mode (read-only) — guard_mode={guard_mode}",
                f"Tool-result scanning: scan_tool_results={scan_enabled} (first {MAX_INPUT_BYTES // 1024} KiB)",
                f"Redaction policy: {redaction_policy}",
                f"Thresholds: entropy_threshold={threshold} bits/char | min_token_len={min_len} chars",
                "Telemetry policy: non-sensitive aggregates only (<HERMES_HOME>/plugin-data/entropy-shield/stats.json)",
            ]
            if rest:
                lines.append(
                    "Note: /entropy mode is read-only and does not modify settings; "
                    "configure under plugins.entries.entropy-shield.settings."
                )
            return "\n".join(lines)

        return f"Unknown /entropy subcommand {sub!r}.\n\n{_format_help()}"
    except Exception as exc:
        return f"Entropy Shield command error: {scrub_error_text(str(exc), redact_fn=_get_redact_fn())}"
