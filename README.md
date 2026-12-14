# Hermes Entropy Shield (`entropy-shield`)

![Entropy Shield Hermes Plugin Banner](docs/banner.png)

**Version `1.1.0`** · Offline Shannon entropy profiler, bounded multi-layer deobfuscator, RFC 7519/7515 JWT security inspector, and optional redacting `transform_tool_result` auditor for [NousResearch Hermes Agent](https://github.com/NousResearch/hermes-agent).

- **Zero third-party dependencies** (Python 3.10+ standard library only)
- **100% offline** (zero outbound network calls; tokens and payloads never leave the machine)
- **Host-isolation ready** (`isolation.verdict: "host"`, `host_ready: true`)
- **Passive by default** (tool outputs are audited without mutation unless `redact_detected_secrets: true` is opted in)
- **Open-access MIT license** (zero paywalls, zero license keys)

---

## Install

```bash
hermes plugins install https://github.com/1nc0gn30/hermes-entropy-shield
```

For local development or validation:

```bash
hermes plugins validate --install-deps --json /path/to/hermes-entropy-shield
hermes plugins doctor /path/to/hermes-entropy-shield
```

---

## Tools (`entropy_shield` toolset)

| Tool | Purpose |
| :--- | :--- |
| `entropy_analyze` | Computes character and byte Shannon entropy, character-class ratios (hex, Base64, printable ASCII, non-ASCII), sliding-window entropy hotspots (each tagged with an 8-char non-reversible SHA-256 `fingerprint` for correlation without exposing raw text), optional bounded `ignore_substrings` hotspot filtering (up to 32 entries, max 128 chars each), candidate high-entropy secret classifications (excluding benign UUIDs, URLs, file paths, dotted identifiers, standard hex/0x/SRI digests, binary `data:` URIs, public PEM certificates, and OpenSSH public keys), and obfuscation signals. |
| `entropy_deobfuscate` | Recursively peels `1..6` encoding layers (`url_decode`, `html_entity`, `unicode_escape`, `hex_escape`, `base64_decode`) with zero code execution, strict 64 KiB input/output caps, `4.0x` expansion-ratio ceiling, strict Base64 padding validation, cycle detection, and step-by-step layer trace. |
| `entropy_inspect_jwt` | Offline RFC 7519/7515 Base64URL header/payload decoder and security linter. Supports optional `clock_skew_seconds` (clamped `0..300`, default `0`) for `exp`/`nbf` validity checks and enforces RFC 7515 section 4.1.11 `crit` header validation (non-empty list of non-empty strings, no duplicates, no standard JWS header names, presence check in the JOSE header, and unsupported critical extension flagging). Also flags `alg="none"`, empty or malformed Base64URL signatures, missing/invalid/expired `exp`, future `nbf`, missing/invalid/future `iat`, missing `iss`/`aud`, sensitive unencrypted payload claim keys, excessive JSON nesting depth, and `jku`/`x5u`/`jwk`/`kid` header injection risks. Always redacts raw signature bytes and sensitive claim values. |
| `entropy_shield_stats` | Reads non-sensitive aggregate telemetry counts from `<HERMES_HOME>/plugin-data/entropy-shield/stats.json` (pass `{"reset": true}` to clear counters). |

---

## Lifecycle Hook

### `transform_tool_result`

- Runs when `scan_tool_results` is `true` (default) on the first 64 KiB of non-empty string tool outputs (skips its own `entropy_*` tools).
- Detects high-entropy secret-shaped tokens and multi-layer obfuscation signals.
- Persists **only** non-sensitive aggregate counters (`timestamp`, `tool_name`, `category`, `count`, `redacted`) in `<HERMES_HOME>/plugin-data/entropy-shield/stats.json` — raw secrets and tool payloads are never written to disk.
- **Passive mode (`redact_detected_secrets: false`, default)**: leaves tool output untouched (`None` return).
- **Opt-in redaction mode (`redact_detected_secrets: true`)**: scrubs detected secret tokens using `ctx.redact_text(text, force=True)` (when bound) plus `[ENTROPY_REDACTED]` and returns the transformed string while leaving any bytes beyond 64 KiB intact.
- Fail-open and non-blocking: wrapped in `try/except Exception` so it never crashes or stalls Hermes sessions and never modifies approval flows.

---

## Slash Command

```text
/entropy analyze <text>   Profile Shannon entropy, hotspot fingerprints, and secret candidates
/entropy decode <text>    Peel up to 4 encoding layers safely offline
/entropy jwt <token>      Offline RFC 7519/7515 JWT decode & security audit
/entropy stats [reset]    Display or reset aggregate non-sensitive telemetry
/entropy mode             Show active guard mode, thresholds, and redaction policy (read-only)
/entropy help             Show usage summary
```

`/entropy mode` is strictly read-only: it displays the active guard mode (`passive_audit`, `active_redact`, or `disabled`), effective `entropy_threshold` and `min_token_len` values, and redaction policy without modifying configuration or writing telemetry files.

---

## Configuration

Configure under `plugins.entries.entropy-shield.settings`:

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `scan_tool_results` | `bool` | `true` | Inspect the first 64 KiB of tool outputs in `transform_tool_result`. |
| `redact_detected_secrets` | `bool` | `false` | Opt-in redaction of detected high-entropy secrets in tool results (`ctx.redact_text` + `[ENTROPY_REDACTED]`). |
| `entropy_threshold` | `float` | `4.5` | Minimum Shannon entropy (bits/char) to flag candidate tokens and hotspots (`0.0..8.0`). |
| `min_token_len` | `int` | `24` | Minimum character length for candidate high-entropy token detection (`4..512`). |

---

## Examples

### 1. Analyze Shannon Entropy, Hotspot Fingerprints, and `ignore_substrings`

```json
{
  "tool": "entropy_analyze",
  "args": {
    "text": "deployment_id=550e8400-e29b-41d4-a716-446655440000 commit=0123456789abcdef0123456789abcdef01234567",
    "ignore_substrings": ["KNOWN_BUILD_ASSET_TAG"]
  }
}
```

- Benign UUIDs and 40-char unprefixed hex commit hashes are filtered out so `candidate_count` stays `0`.
- Each reported hotspot includes an 8-character non-reversible SHA-256 `fingerprint` (`hashlib.sha256(chunk.encode("utf-8")).hexdigest()[:8]`) so recurring spikes can be correlated without exposing raw token material.
- Hotspots containing any entry in `ignore_substrings` (bounded to at most 32 items of at most 128 characters each) are skipped.

### 2. Multi-Layer Offline Deobfuscation

```json
{
  "tool": "entropy_deobfuscate",
  "args": {
    "text": "U0VMRUNUJTIwKiUyMEZST00lMjB1c2Vycw%3D%3D",
    "max_depth": 4
  }
}
```

Peels `url_decode` -> `base64_decode` -> `url_decode` and returns the step-by-step entropy trace plus decoded preview.

### 3. Offline RFC 7519/7515 JWT Audit with Clock Skew and `crit` Checks

```json
{
  "tool": "entropy_inspect_jwt",
  "args": {
    "token": "<header_b64url>.<payload_b64url>.<signature_b64url>",
    "clock_skew_seconds": 30
  }
}
```

- Returns decoded `header`, redacted `payload` (sensitive claim keys masked as `"[REDACTED_CLAIM]"`), redacted `signature` (`"[REDACTED_SIG len=... sha256_8=...]"`), parsed UTC timestamps (including clamped `clock_skew_seconds`), `findings`, `risk_level`, and `security_score` (`0..100`).
- `clock_skew_seconds` is clamped to `0..300` (default `0`) and applied to `exp` and `nbf` validity checks.
- RFC 7515 section 4.1.11 `crit` validation checks that `crit` (if present) is a non-empty list of non-empty strings without duplicates, contains no standard JWS header names (`alg`, `jku`, `jwk`, `kid`, `x5u`, `x5c`, `x5t`, `x5t#S256`, `typ`, `cty`, `crit`), and that every listed extension header exists in the JOSE header object, flagging violations (`header_crit_invalid`, `header_crit_duplicate`, `header_crit_standard_header`, `header_crit_missing_extension`) and unsupported critical extensions (`header_crit_unsupported`).

---

## Error Codes

Every tool returns a JSON envelope: `{"ok": true, ...}` on success or `{"ok": false, "error": {"code": "...", "message": "..."}}` on failure.

| Code | Meaning |
| :--- | :--- |
| `INVALID_ARGUMENT` | Missing required field, wrong type, unsupported layer name, oversized `ignore_substrings` list/entry, or out-of-range numeric parameter. |
| `MALFORMED_JWT` | Token is empty, exceeds 64 KiB, does not have 3 dot-separated segments, or header/payload is not valid Base64URL UTF-8 JSON. |
| `STORAGE_ERROR` | Unable to read or write `<HERMES_HOME>/plugin-data/entropy-shield/stats.json`. |
| `INTERNAL_ERROR` | Unexpected runtime error caught defensively by the handler boundary. |

---

## Security & Disclosures

See [SECURITY.md](SECURITY.md) for the full threat model, offline guarantee, NousResearch Rules 11/12/13 disclosures, and responsible disclosure contact, and [CHANGELOG.md](CHANGELOG.md) for release history.

Key invariants:
- **Registered Surfaces**: 4 tools (`entropy_analyze`, `entropy_deobfuscate`, `entropy_inspect_jwt`, `entropy_shield_stats`), 1 lifecycle hook (`transform_tool_result`), 1 in-session slash command (`/entropy`), and 1 read-only skill (`entropy-shield`).
- **Network Access**: None. Every analyzer, decoder, and JWT linter runs 100% offline.
- **Filesystem Persistence & Symlink Safety**: Writes only non-sensitive aggregate counters to `<HERMES_HOME>/plugin-data/entropy-shield/stats.json` via atomic temporary-file replacement (`0o600`, `O_NOFOLLOW`, bounded 2 s cross-process lock, symlink refusal on all storage path components).
- **Cryptographic Note**: `entropy_inspect_jwt` performs offline structural and security linting only; it does not cryptographically verify JWT signatures (`signature_verified: false`).

---

## Development

```bash
pytest -v
ruff check .
hermes plugins validate --install-deps --json .
hermes plugins doctor .
```

---

Engineered by Neal Frazier Tech (@1nc0gn30) • NullAI Platform  
MIT © 2026 Neal Frazier Tech (1nc0gn30) · [GitHub](https://github.com/1nc0gn30/hermes-entropy-shield) · [nullai.tech](https://nullai.tech)
