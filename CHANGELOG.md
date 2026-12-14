# Changelog

All notable changes to `hermes-entropy-shield` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-14

### Added
- **Hotspot & candidate SHA-256 fingerprints (`entropy_analyze`)**: Every detected sliding-window hotspot (and secret candidate) now emits an 8-character non-reversible SHA-256 `fingerprint` (`hashlib.sha256(chunk.encode("utf-8")).hexdigest()[:8]`) so operators can correlate recurring spikes without exposing raw token material.
- **Bounded hotspot filtering (`ignore_substrings`)**: Added optional `ignore_substrings: list[str]` parameter to `entropy_analyze` (capped at 32 items, max 128 chars each; empty strings ignored safely) to skip known benign hotspot substrings, plus updated OpenAI tool JSON schema.
- **Configurable JWT clock skew (`clock_skew_seconds`)**: Added optional `clock_skew_seconds: int` (clamped `0..300`, default `0`) to `entropy_inspect_jwt` for RFC 7519 `exp` and `nbf` temporal validity evaluation, reporting the effective clamped skew in `timestamps.clock_skew_seconds`.
- **RFC 7515 §4.1.11 `crit` header validation**: `entropy_inspect_jwt` now validates that `crit` (when present) is a non-empty list of non-empty strings without duplicates, rejects all 11 standard JWS header parameter names (`alg`, `jku`, `jwk`, `kid`, `x5u`, `x5c`, `x5t`, `x5t#S256`, `typ`, `cty`, `crit`), verifies that every listed extension header exists in the JOSE header object, and flags unsupported critical extensions (`header_crit_invalid`, `header_crit_duplicate`, `header_crit_standard_header`, `header_crit_missing_extension`, `header_crit_unsupported`).
- **Read-only `/entropy mode` slash subcommand**: Displays active guard mode (`passive_audit`, `active_redact`, or `disabled`), configured thresholds (`entropy_threshold`, `min_token_len`), and redaction policy without mutating config or telemetry storage.
- **Documentation & metadata**: Added `SECURITY.md`, `CHANGELOG.md`, `__version__ = "1.1.0"`, and embedded `docs/banner.png` in `README.md`.
- **Expanded regression tests**: Added tests covering hotspot fingerprint stability and non-reversibility, `ignore_substrings` filtering and bounds handling, `clock_skew_seconds` clamping and `exp`/`nbf` tolerance, RFC 7515 `crit` valid/invalid/standard/missing/duplicate/unsupported cases, `/entropy mode` read-only guarantees, hot-reload (`register` -> `on_unload` -> `register`), multi-profile `HERMES_HOME` switching, and multi-threaded concurrency.

### Fixed
- **CI plugin admission workflow (`.github/workflows/ci.yml`)**: Fixed invalid action input `plugin-path:` -> `path:` on `NousResearch/hermes-agent/.github/actions/plugin-validate@main` and upgraded `actions/checkout@v7` and `actions/setup-python@v7`.

## [1.0.0] - 2026-12-13

### Added
- Initial open-access MIT release of `entropy-shield` (Hermes manifest v2, Python 3.10+ stdlib-only, host-isolation compatible).
- `entropy_analyze` offline Shannon entropy profiler, character-class telemetry, sliding-window hotspots, secret-shape classification with benign exclusions, and obfuscation signal detection.
- `entropy_deobfuscate` bounded multi-layer decoder (`url_decode`, `html_entity`, `unicode_escape`, `hex_escape`, `base64_decode`) with 64 KiB caps, `4.0x` expansion ceiling, strict Base64 validation, and cycle detection.
- `entropy_inspect_jwt` offline RFC 7519 JWT Base64URL decoder and security linter with automatic signature and sensitive-claim redaction.
- `entropy_shield_stats` aggregate non-sensitive telemetry tool backed by symlink-hardened atomic storage at `<HERMES_HOME>/plugin-data/entropy-shield/stats.json`.
- Passive-by-default `transform_tool_result` lifecycle hook with opt-in `redact_detected_secrets` mode, `/entropy` slash command, and `entropy-shield` skill.
