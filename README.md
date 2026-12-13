# Hermes Entropy Shield (`entropy-shield`)

Offline Shannon entropy profiler, bounded multi-layer deobfuscator, RFC 7519 JWT security inspector, and optional redacting `transform_tool_result` auditor for [NousResearch Hermes Agent](https://github.com/NousResearch/hermes-agent).

- **Zero third-party dependencies** (Python 3.10+ standard library only)
- **100% offline** (zero outbound network calls; tokens and payloads never leave the machine)
- **Host-isolation ready** (`isolation.verdict: "host"`, `host_ready: true`)
- **Passive by default** (tool outputs are audited without mutation unless `redact_detected_secrets: true` is opted in)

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
| `entropy_analyze` | Computes character and byte Shannon entropy, character-class ratios (hex, Base64, printable ASCII, non-ASCII), sliding-window entropy hotspots, candidate high-entropy secret classifications (excluding benign UUIDs, URLs, file paths, dotted identifiers, standard hex/0x/SRI digests, binary `data:` URIs, public PEM certificates, and OpenSSH public keys), and obfuscation signals. |
| `entropy_deobfuscate` | Recursively peels `1..6` encoding layers (`url_decode`, `html_entity`, `unicode_escape`, `hex_escape`, `base64_decode`) with zero code execution, strict 64 KiB input/output caps, `4.0x` expansion-ratio ceiling, strict Base64 padding validation, cycle detection, and step-by-step layer trace. |
| `entropy_inspect_jwt` | Offline RFC 7519 Base64URL header/payload decoder and security linter. Flags `alg="none"`, empty or malformed Base64URL signatures, missing/invalid/expired `exp`, future `nbf`, missing/invalid/future `iat`, missing `iss`/`aud`, sensitive unencrypted payload claim keys, excessive JSON nesting depth, and `jku`/`x5u`/`jwk`/`kid` header injection risks. Always redacts raw signature bytes and sensitive claim values. |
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
/entropy analyze <text>   Profile Shannon entropy, hotspots, and secret candidates
/entropy decode <text>    Peel up to 4 encoding layers safely offline
/entropy jwt <token>      Offline RFC 7519 JWT decode & security audit
/entropy stats [reset]    Display or reset aggregate non-sensitive telemetry
/entropy help             Show usage summary
```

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

### 1. Analyze Shannon Entropy & Hotspots

```json
{
  "tool": "entropy_analyze",
  "args": {
    "text": "deployment_id=550e8400-e29b-41d4-a716-446655440000 commit=0123456789abcdef0123456789abcdef01234567"
  }
}
```

Benign UUIDs and 40-char unprefixed hex commit hashes are filtered out so `candidate_count` stays `0`.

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

### 3. Offline RFC 7519 JWT Audit

```json
{
  "tool": "entropy_inspect_jwt",
  "args": {
    "token": "<header_b64url>.<payload_b64url>.<signature_b64url>"
  }
}
```

Returns decoded `header`, redacted `payload` (sensitive claim keys masked as `"[REDACTED_CLAIM]"`), redacted `signature` (`"[REDACTED_SIG len=... sha256_8=...]"`), parsed UTC timestamps, `findings`, `risk_level`, and `security_score` (`0..100`).

---

## Error Codes

Every tool returns a JSON envelope: `{"ok": true, ...}` on success or `{"ok": false, "error": {"code": "...", "message": "..."}}` on failure.

| Code | Meaning |
| :--- | :--- |
| `INVALID_ARGUMENT` | Missing required field, wrong type, unsupported layer name, or out-of-range numeric parameter. |
| `MALFORMED_JWT` | Token is empty, exceeds 64 KiB, does not have 3 dot-separated segments, or header/payload is not valid Base64URL UTF-8 JSON. |
| `STORAGE_ERROR` | Unable to read or write `<HERMES_HOME>/plugin-data/entropy-shield/stats.json`. |
| `INTERNAL_ERROR` | Unexpected runtime error caught defensively by the handler boundary. |

---

## NousResearch Rule 13 Disclosures

- **Registered Surfaces**: Registers 4 tools (`entropy_analyze`, `entropy_deobfuscate`, `entropy_inspect_jwt`, `entropy_shield_stats`), 1 lifecycle hook (`transform_tool_result`), 1 in-session slash command (`/entropy`), and 1 read-only skill (`entropy-shield`).
- **Network Access**: None. Every analyzer, decoder, and JWT linter runs 100% offline with zero network calls.
- **Filesystem Persistence & Symlink Safety**: Writes only non-sensitive aggregate telemetry counters to `<HERMES_HOME>/plugin-data/entropy-shield/stats.json` via atomic temporary-file replacement (`0o600` file permissions, bounded cross-process advisory lock with 2 s timeout). Explicitly refuses symlinks on `plugin-data`, `entropy-shield`, `stats.json`, and `.stats.lock` before reading or writing. Never writes inside the plugin installation directory and never persists raw secrets, home paths, or tool payloads.
- **Credential & Host Access**: Never reads `.env`, `auth.json`, external credential stores, environment secrets, or Hermes profile configuration files directly. Uses only `ctx.get_config` and optional `ctx.redact_text(text, force=True)`. Error strings scrub detected secrets, home directory usernames (Linux/macOS/Windows), and control characters.
- **Execution & Safety**: Zero subprocess calls, zero dynamic code execution, and zero third-party packages. All decoding operates on bounded strings capped at 64 KiB input/output, `4.0x` expansion-ratio ceiling, and at most 6 recursion layers; JWT JSON inspection bounds nesting depth to 32 levels and rejects non-standard `NaN`/`Infinity` tokens.
- **Hook Behavior & Approvals**: `transform_tool_result` matches Hermes's `tools/calls.py::_apply_transform_tool_result_hook` contract (`str | None` return), scans only the first 64 KiB in O(64 KiB) time, is fail-open, operates in passive audit mode by default (`redact_detected_secrets: false`), never auto-approves or bypasses Hermes approval prompts, and never blocks unattended runs.
- **Isolation Compatibility**: Uses strictly public `ctx` registration surfaces and `hermes_constants` (`get_hermes_home`, `mkdir_under_hermes_home` wrapped across both import and call with stdlib fallback), maintaining `isolation.verdict == "host"` (`host_ready: true`).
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
Repository: [https://github.com/1nc0gn30/hermes-entropy-shield](https://github.com/1nc0gn30/hermes-entropy-shield) · [https://nullai.tech](https://nullai.tech)
