# Security Policy — Hermes Entropy Shield (`entropy-shield`)

## Threat Model & Core Guarantees

Hermes Entropy Shield is engineered as an **offline-only** security inspection and telemetry plugin for NousResearch Hermes Agent using exclusively Python 3.10+ standard library modules.

### 1. Offline-Only Execution (Zero Network Egress)
- All Shannon entropy profiling, multi-layer deobfuscation, and RFC 7519/7515 JWT linting execute locally in-process.
- The plugin imports no network clients (`urllib.request`, `http.client`, `socket`, `ssl`), performs no DNS lookups, and never sends tokens, payloads, or telemetry to any remote endpoint.

### 2. Zero Secret Exfiltration & Non-Reversible Fingerprinting
- **Disk persistence**: Only non-sensitive aggregate counters (`timestamp`, `tool_name`, `category`, `count`, `redacted`) are stored in `<HERMES_HOME>/plugin-data/entropy-shield/stats.json`. Raw secrets, token slices, home directory paths, and tool output text are never persisted.
- **Hotspot & candidate fingerprints**: Every detected hotspot and candidate includes an 8-character truncated SHA-256 hex digest (`hashlib.sha256(chunk.encode("utf-8")).hexdigest()[:8]`). This lets operators correlate recurring high-entropy findings across runs without ever exposing raw token text.
- **Hotspot previews & JWT redaction**: Hotspot previews mask the middle of high-entropy windows and escape C0/DEL control characters (including ANSI ESC and NUL). `entropy_inspect_jwt` always redacts raw signature bytes (`[REDACTED_SIG len=... sha256_8=...]`) and masks sensitive unencrypted payload claim values as `[REDACTED_CLAIM]`.
- **Error scrubbing**: Error envelopes pass through `scrub_error_text`, removing detected secret shapes, OS home directory usernames (Linux/macOS/Windows), and control characters.

### 3. Bounded Resource & Storage Hardening
- **Input/output ceilings**: Entropy analysis, JWT inspection, hook scanning, and deobfuscation bound inspected input and decoded output to 64 KiB (`MAX_INPUT_BYTES = 65536`, `MAX_OUTPUT_BYTES = 65536`).
- **Anti-bomb ceilings**: Deobfuscation enforces a `4.0x` expansion-ratio ceiling, a hard maximum recursion depth of 6 layers, strict Base64/Base64URL padding validation, and SHA-256 cycle detection.
- **Parameter bounds**: `ignore_substrings` is capped at 32 items of at most 128 characters each (empty strings are dropped so they can never blank out hotspot detection). `clock_skew_seconds` is clamped to `0..300`. JWT JSON inspection bounds nesting depth to 32 levels and rejects non-standard `NaN`/`Infinity` tokens.
- **Symlink & race safety**: Storage operations explicitly refuse symlinks on `plugin-data`, `entropy-shield`, `stats.json`, and `.stats.lock`, open files with `O_NOFOLLOW`, verify regular-file `fstat` types, serialize cross-process updates behind a bounded 2 s advisory lock, and write atomically via `0o600` temporary files plus `os.replace`.

---

## NousResearch Community Plugin Disclosures (Rules 11, 12, 13)

### Rule 11 — Host Isolation & Minimal Privilege
- Uses strictly public `PluginContext` surfaces: `register_tool`, `register_hook`, `register_command`, `register_skill`, `get_config`, `redact_text`, and `on_unload` (all optional methods guarded with `getattr`/`callable`).
- Uses public `hermes_constants` helpers (`get_hermes_home`, `mkdir_under_hermes_home`) with both the import and call wrapped in `try ... except ImportError:` and clean stdlib fallback.
- Performs zero monkeypatching of Hermes internals, invokes no subprocesses, and executes no dynamic code (`eval`/`exec`/`compile`).
- Passes Hermes plugin admission with `isolation.verdict == "host"` and `host_ready: true`.

### Rule 12 — Credential Hygiene & Approval Integrity
- Never reads `.env`, `auth.json`, OS keychains, external credential stores, or Hermes configuration files directly.
- `transform_tool_result` runs in **passive audit mode by default** (`redact_detected_secrets: false`), returning `None` so tool outputs remain untouched unless the operator explicitly opts into redaction.
- When `redact_detected_secrets: true` is configured, redaction uses `ctx.redact_text(text, force=True)` (when bound) plus `[ENTROPY_REDACTED]` strictly on the first 64 KiB, preserving any trailing bytes intact.
- Hook execution is strictly fail-open (`try ... except Exception: return None`), never blocks unattended sessions, and never bypasses or modifies Hermes approval prompts.

### Rule 13 — Registered Surfaces & Explicit Limitations
- **Tools (`entropy_shield` toolset)**: `entropy_analyze`, `entropy_deobfuscate`, `entropy_inspect_jwt`, `entropy_shield_stats`.
- **Lifecycle hook**: `transform_tool_result`.
- **Slash command**: `/entropy` (`analyze`, `decode`, `jwt`, `stats`, read-only `mode`, `help`).
- **Skill**: `entropy-shield` (`skills/entropy-shield/SKILL.md`).
- **Storage path**: `<HERMES_HOME>/plugin-data/entropy-shield/stats.json` (never writes inside the plugin install directory).
- **Cryptographic scope**: `entropy_inspect_jwt` is an offline structural and RFC 7519/7515 security linter only. It does **not** perform cryptographic signature verification (`signature_verified: false`).

---

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.1.x` | Yes |
| `< 1.1.0` | Upgrade to `1.1.0` |

---

## Reporting a Vulnerability

If you discover a security bug (such as a redaction bypass, false-negative in RFC 7515 `crit` linting, symlink/path traversal issue, or parser denial-of-service vector):

1. **Do not open a public issue with live credentials or production tokens.** Use synthetic, minimal test payloads only.
2. Submit a private report via GitHub Security Advisories at:  
   `https://github.com/1nc0gn30/hermes-entropy-shield/security/advisories/new`
3. Include:
   - Affected plugin version and Python / Hermes Agent version
   - Minimal synthetic reproduction steps or test vector
   - Expected vs. observed behavior
4. Maintainers target initial acknowledgment within 72 hours and coordinated disclosure once a patched release is validated.

---

Engineered by Neal Frazier Tech (@1nc0gn30) • NullAI Platform  
MIT © 2026 Neal Frazier Tech (1nc0gn30)
