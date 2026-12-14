---
name: entropy-shield
description: "Offline Shannon entropy profiler, bounded multi-layer deobfuscator (URL/Base64/hex/Unicode/HTML), and RFC 7519/7515 JWT security inspector."
version: "1.1.0"
author: "Neal Frazier Tech (@1nc0gn30)"
---

# Hermes Entropy Shield

Use this skill when inspecting suspicious payloads, checking text for accidental credential exposure, peeling multi-layer text encodings safely, or auditing JSON Web Tokens (JWTs) offline.

## Available Tools (`entropy_shield` toolset)

1. **`entropy_analyze`**
   - Computes character and byte Shannon entropy, character-class ratios (hex, Base64, printable ASCII, non-ASCII), sliding-window entropy hotspots (each carrying an 8-char non-reversible SHA-256 `fingerprint` for safe correlation), secret-shape candidate tokens, and obfuscation layer signals.
   - Supports optional bounded `ignore_substrings` (up to 32 entries, max 128 chars each) to skip known benign hotspot substrings without weakening secret-candidate detection.
   - Benign URLs, source/config file paths, dotted identifiers, RFC 4122 UUIDs, standard hex/0x/SRI digests (`sha256-...`/`sha384-...`/`sha512-...`), binary `data:` URIs, public PEM certificates, and OpenSSH public keys are excluded to minimize false positives.
   - Candidate previews are automatically masked so raw secrets are not echoed back unnecessarily.

2. **`entropy_deobfuscate`**
   - Safely peels up to `max_depth` (`1..6`, default `4`) encoding layers with zero code execution:
     - `url_decode` (`url`)
     - `html_entity` (`html`)
     - `unicode_escape` (`unicode`)
     - `hex_escape` (`hex`)
     - `base64_decode` (`base64`)
   - Enforces strict 64 KiB input and 64 KiB output caps, a `4.0x` expansion-ratio ceiling, strict Base64/Base64URL padding validation, and cycle detection.
   - Returns a step-by-step layer trace (`depth`, `layer`, length delta, entropy delta) and final decoded preview.

3. **`entropy_inspect_jwt`**
   - Completely offline RFC 7519/7515 Base64URL header/payload decoder and security linter. Never transmits tokens over any network.
   - Supports optional `clock_skew_seconds` (clamped `0..300`, default `0`) when evaluating `exp` and `nbf` temporal validity.
   - Flags:
     - `alg: "none"`, empty signatures (`critical`), and malformed non-Base64URL signature segments (`high`)
     - Header injection risks: `jku`, `x5u`, embedded `jwk`, and path-traversal or SQL/shell metacharacters in `kid`
     - RFC 7515 section 4.1.11 `crit` header validation: non-empty list of non-empty strings, no duplicates, no standard JWS header names (`alg`, `jku`, `jwk`, `kid`, `x5u`, `x5c`, `x5t`, `x5t#S256`, `typ`, `cty`, `crit`), presence of every listed extension header in the JOSE header, and unsupported critical extensions
     - Claim hygiene: missing/invalid/expired `exp`, future `nbf`, missing/invalid/future `iat`, missing `iss`/`aud`, excessive JSON nesting depth (>32)
     - Sensitive unencrypted payload claim keys (`password`, `ssn`, `secret`, `private_key`, etc.)
   - Always redacts the raw signature segment and masks sensitive claim values in output.
   - Note: offline linting does **not** cryptographically verify the JWT signature against a signing key.

4. **`entropy_shield_stats`**
   - Returns non-sensitive aggregate counts (`total_scans`, `total_findings`, `total_redactions`, `by_category`, `by_tool`, `recent_events`) stored under `<HERMES_HOME>/plugin-data/entropy-shield/stats.json`.
   - Pass `{"reset": true}` to clear stored counters.

## Slash Command

- `/entropy analyze <text>` — quick Shannon entropy & secret-shape profile
- `/entropy decode <text>` — recursive offline layer peeling
- `/entropy jwt <token>` — offline RFC 7519 JWT lint
- `/entropy stats [reset]` — view or reset aggregate audit counters
- `/entropy mode` — display active guard mode, thresholds, and redaction policy (read-only)
- `/entropy help` — command reference

## Recommended Workflows

- **Suspicious Encoded Blob**: Run `entropy_analyze` first to see entropy and obfuscation hints, then pass the string to `entropy_deobfuscate` (with `max_depth: 4..6`), and re-run `entropy_analyze` on the decoded preview if nested secrets are suspected.
- **JWT Security Review**: Pass the token to `entropy_inspect_jwt` directly. Review critical findings (`alg_none`, `empty_signature`, `header_jku_external`, `header_x5u_external`, `header_kid_injection`) and high findings (`missing_exp`, `sensitive_payload_claim`, `header_jwk_embedded`) before approving auth code.
- **Passive vs Redacting Tool Audits**: By default `transform_tool_result` audits outputs passively without mutating tool results. Users who want automatic redaction of detected high-entropy secrets in tool outputs can set `redact_detected_secrets: true` in their plugin settings.
