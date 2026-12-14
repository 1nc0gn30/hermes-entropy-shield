"""OpenAI-compatible JSON schemas for Hermes Entropy Shield tools."""

from __future__ import annotations

ENTROPY_ANALYZE_SCHEMA: dict = {
    "name": "entropy_analyze",
    "description": (
        "Compute Shannon entropy (bits/char and bits/byte), character-class breakdown, "
        "sliding-window entropy hotspots (with 8-char non-reversible SHA-256 fingerprints "
        "and optional ignore_substrings filtering), secret-shape classifications, and "
        "obfuscation signals on text completely offline (capped at 64 KiB)."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "text": {
                "type": "string",
                "description": "Text or payload to profile (bounded to first 64 KiB).",
            },
            "entropy_threshold": {
                "type": "number",
                "description": "Minimum Shannon entropy (bits/char) to flag candidate tokens/hotspots (default: configured threshold, 4.5).",
            },
            "min_token_len": {
                "type": "integer",
                "description": "Minimum character length for candidate high-entropy token detection (default: configured min_token_len, 24).",
            },
            "window_size": {
                "type": "integer",
                "description": "Sliding window size in characters for hotspot profiling (8..512, default: 32).",
            },
            "window_step": {
                "type": "integer",
                "description": "Sliding window stride in characters (default: 16).",
            },
            "ignore_substrings": {
                "type": "array",
                "items": {"type": "string"},
                "maxItems": 32,
                "description": (
                    "Optional list of substrings to ignore when reporting sliding-window "
                    "entropy hotspots (max 32 items, max 128 chars each; hotspots containing "
                    "any listed substring are skipped)."
                ),
            },
        },
        "required": ["text"],
    },
}

ENTROPY_DEOBFUSCATE_SCHEMA: dict = {
    "name": "entropy_deobfuscate",
    "description": (
        "Safely peel up to 6 encoding layers (url, base64, hex, unicode, html) offline "
        "with zero code execution, bounded to 64 KiB input and 64 KiB output, returning "
        "a step-by-step layer trace and decoded preview."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "text": {
                "type": "string",
                "description": "Encoded or multi-layer obfuscated string to decode offline.",
            },
            "max_depth": {
                "type": "integer",
                "description": "Maximum number of decoding layers to peel (1..6, default: 4).",
            },
            "layers": {
                "type": "array",
                "items": {"type": "string"},
                "description": (
                    "Optional subset of decoder layers to apply: url/url_decode, "
                    "base64/base64_decode, hex/hex_escape, unicode/unicode_escape, "
                    "html/html_entity."
                ),
            },
        },
        "required": ["text"],
    },
}

ENTROPY_INSPECT_JWT_SCHEMA: dict = {
    "name": "entropy_inspect_jwt",
    "description": (
        "Offline RFC 7519/7515 JWT Base64URL decoder and security linter. Inspects alg=none, "
        "empty signatures, exp/nbf/iat/iss/aud claims (with optional 0..300s clock skew), "
        "RFC 7515 section 4.1.11 'crit' header compliance, sensitive payload claim keys, "
        "and jku/x5u/jwk/kid header injection risks without network egress. Always "
        "redacts the raw signature and sensitive claim values."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "token": {
                "type": "string",
                "description": "JWT string (optional leading 'Bearer ' prefix is stripped automatically).",
            },
            "clock_skew_seconds": {
                "type": "integer",
                "minimum": 0,
                "maximum": 300,
                "description": (
                    "Optional clock skew tolerance in seconds when evaluating 'exp' and 'nbf' "
                    "claims (clamped to 0..300, default: 0)."
                ),
            },
        },
        "required": ["token"],
    },
}

ENTROPY_SHIELD_STATS_SCHEMA: dict = {
    "name": "entropy_shield_stats",
    "description": (
        "Return non-sensitive aggregate telemetry counts from "
        "<HERMES_HOME>/plugin-data/entropy-shield/stats.json, with optional reset."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "reset": {
                "type": "boolean",
                "description": "If true, reset all stored aggregate counters to zero (default: false).",
            },
        },
        "required": [],
    },
}
