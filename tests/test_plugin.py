"""Comprehensive test suite for Hermes Entropy Shield (entropy-shield)."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import math
import os
import stat
import sys
import threading
import time
import types
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_plugin_package():
    """Load the plugin root exactly as Hermes PluginManager imports a plugin directory."""
    pkg_name = "entropy_shield_pkg"
    if pkg_name in sys.modules:
        return sys.modules[pkg_name]
    spec = importlib.util.spec_from_file_location(
        pkg_name,
        str(REPO_ROOT / "__init__.py"),
        submodule_search_locations=[str(REPO_ROOT)],
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[pkg_name] = module
    spec.loader.exec_module(module)
    return module


PLUGIN = _load_plugin_package()
ENGINE = sys.modules["entropy_shield_pkg.engine"]
SCHEMAS = sys.modules["entropy_shield_pkg.schemas"]
STORAGE = sys.modules["entropy_shield_pkg.storage"]
TOOLS = sys.modules["entropy_shield_pkg.tools"]


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _make_jwt(header: dict[str, Any], payload: dict[str, Any], sig: bytes | str = b"test_signature_bytes_123456") -> str:
    h_seg = _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_seg = _b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    if isinstance(sig, str):
        s_seg = sig
    else:
        s_seg = _b64url(sig) if sig else ""
    return f"{h_seg}.{p_seg}.{s_seg}"


def _synth_provider_token() -> str:
    # Assemble synthetic test token dynamically so static scanners never see a raw credential literal.
    prefix = "".join(("s", "k", "-", "p", "r", "o", "j", "-"))
    body = "A9kM2xQ7vL4nP8wR1tZ6cB3fH5jD0yG"
    return prefix + body


def _synth_gh_token() -> str:
    prefix = "".join(("g", "h", "p", "_"))
    body = "9xK2mQ7pL4nV8wR1tZ6cB3fH5jD0yGaBcDeF"
    return prefix + body


def _synth_high_entropy_blob() -> str:
    return "X7mK9pQ2vL4nW8rT1zC6bF3hJ5dY0gA9sE2uN4qP7wR"


class FakeCtx:
    """Full stub PluginContext recording registrations, config overrides, and redaction."""

    def __init__(self, config: dict[str, Any] | None = None, *, redact_markers: list[str] | None = None):
        self.config = dict(config or {})
        self.redact_markers = list(redact_markers or [])
        self.tools: dict[str, dict[str, Any]] = {}
        self.hooks: dict[str, list[Any]] = {}
        self.commands: dict[str, dict[str, Any]] = {}
        self.skills: dict[str, dict[str, Any]] = {}
        self.unload_callbacks: list[Any] = []
        self.redact_calls: list[tuple[str, bool]] = []

    def get_config(self, key: str, default: Any = None) -> Any:
        return self.config.get(key, default)

    def register_tool(self, name: str, toolset: str, schema: dict, handler: Any, **kwargs: Any) -> None:
        self.tools[name] = {"toolset": toolset, "schema": schema, "handler": handler, **kwargs}

    def register_hook(self, hook_name: str, callback: Any, **kwargs: Any) -> None:
        self.hooks.setdefault(hook_name, []).append(callback)

    def register_command(self, name: str, handler: Any, **kwargs: Any) -> None:
        self.commands[name] = {"handler": handler, **kwargs}

    def register_skill(self, name: str, path: Path, **kwargs: Any) -> None:
        self.skills[name] = {"path": Path(path), **kwargs}

    def on_unload(self, callback: Any) -> None:
        self.unload_callbacks.append(callback)

    def redact_text(self, text: str, *, force: bool = False) -> str:
        self.redact_calls.append((text, force))
        out = text
        for marker in self.redact_markers:
            out = out.replace(marker, "<ctx_redacted>")
        return out


class MinimalStubCtx:
    """Bare-bones stub lacking optional register_command/register_skill/on_unload/redact_text."""

    def __init__(self):
        self.tools: list[str] = []
        self.hooks: list[str] = []

    def register_tool(self, name: str, *args: Any, **kwargs: Any) -> None:
        self.tools.append(name)

    def register_hook(self, hook_name: str, callback: Any, **kwargs: Any) -> None:
        self.hooks.append(hook_name)


@pytest.fixture(autouse=True)
def _isolated_hermes_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Ensure every test isolates telemetry under a temporary HERMES_HOME and cleans runtime binding."""
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    TOOLS.unbind_runtime()
    yield tmp_path
    TOOLS.unbind_runtime()


# ─── 1. Shannon Entropy & Profiler Tests ─────────────────────────────────────


def test_shannon_entropy_math_exactness():
    assert ENGINE.shannon_entropy("") == 0.0
    assert ENGINE.shannon_entropy("aaaaaaaaaaaa") == 0.0
    assert math.isclose(ENGINE.shannon_entropy("ab" * 16), 1.0, rel_tol=1e-9)
    assert math.isclose(ENGINE.shannon_entropy("0123456789abcdef"), 4.0, rel_tol=1e-9)
    high = ENGINE.shannon_entropy(_synth_high_entropy_blob())
    assert high >= 4.5


def test_byte_entropy_and_character_classes_breakdown():
    sample = "0123456789abcdefABCDEF"
    classes = ENGINE.classify_characters(sample)
    assert classes["total_chars"] == len(sample)
    assert classes["hex_ratio"] == 1.0
    assert classes["dominant_encoding_hint"] == "hex"

    utf8_sample = "hello café 🚀"
    b_ent = ENGINE.byte_shannon_entropy(utf8_sample.encode("utf-8"))
    assert b_ent > 0.0
    utf8_classes = ENGINE.classify_characters(utf8_sample)
    assert utf8_classes["non_ascii"] >= 2
    assert utf8_classes["total_bytes"] > utf8_classes["total_chars"]


def test_sliding_window_hotspots_pinpoint_spike():
    low_prefix = "normal low entropy documentation text " * 4
    spike = _synth_high_entropy_blob()
    low_suffix = " trailing ordinary plain prose words " * 4
    combined = low_prefix + spike + low_suffix

    hotspots = ENGINE.sliding_window_hotspots(combined, window_size=32, step=8, threshold=4.5)
    assert len(hotspots) >= 1
    assert any(h["start"] <= len(low_prefix) + 16 and h["end"] >= len(low_prefix) for h in hotspots)
    # Raw secret must not be echoed verbatim in hotspot previews.
    for h in hotspots:
        assert spike not in h["preview"]


def test_benign_exclusions_ignore_uuid_urls_paths_and_git_shas():
    benign_text = (
        "uuid=550e8400-e29b-41d4-a716-446655440000 "
        "url=https://docs.example.org/reference/v2/architecture-overview-guide "
        "path=/usr/local/share/hermes/plugins/example_module_v2.py "
        "sha1=2fd4e1c67a2d28fced849ee1bb76e7391b93eb12 "
        "sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    res = ENGINE.analyze_entropy(benign_text)
    assert res["candidate_count"] == 0
    assert res["risk_level"] == "none"


def test_prefixed_secrets_and_pem_blocks_are_flagged_and_masked():
    tok1 = _synth_provider_token()
    tok2 = _synth_gh_token()
    pem_hdr = ("-" * 5) + "BEGIN RSA " + "PRIVATE KEY" + ("-" * 5)
    pem_ftr = ("-" * 5) + "END RSA " + "PRIVATE KEY" + ("-" * 5)
    sample = f"api_token={tok1}\npat={tok2}\n{pem_hdr}\nMIIEowIBAAKCAQEAtest\n{pem_ftr}\n"

    res = ENGINE.analyze_entropy(sample)
    cats = {c["category"] for c in res["candidates"]}
    assert "provider_api_key" in cats
    assert "pem_private_key" in cats
    assert res["risk_level"] == "critical"
    serialized = json.dumps(res)
    assert tok1 not in serialized
    assert tok2 not in serialized


def test_entropy_analyze_tool_handler_and_validation():
    raw = TOOLS.handle_entropy_analyze({"text": f"token={_synth_high_entropy_blob()}"})
    parsed = json.loads(raw)
    assert parsed["ok"] is True
    assert parsed["analysis"]["candidate_count"] >= 1

    bad = json.loads(TOOLS.handle_entropy_analyze({"text": "ok", "entropy_threshold": 9.5}))
    assert bad["ok"] is False
    assert bad["error"]["code"] == "INVALID_ARGUMENT"

    bad_type = json.loads(TOOLS.handle_entropy_analyze({"text": 12345}))
    assert bad_type["ok"] is False
    assert bad_type["error"]["code"] == "INVALID_ARGUMENT"


# ─── 2. Safe Recursive Multi-Layer Deobfuscator Tests ────────────────────────


def test_deobfuscate_multi_layer_url_and_base64():
    plaintext = "SELECT * FROM users WHERE role = 'admin'"
    layer1 = quote(plaintext, safe="")
    layer2 = base64.b64encode(layer1.encode("utf-8")).decode("ascii")
    layer3 = quote(layer2, safe="")
    assert "%" in layer3  # guarantees outer URL layer actually encoded Base64 chars/padding

    res = ENGINE.deobfuscate_text(layer3, max_depth=5)
    assert res["changed"] is True
    assert res["layers_peeled"] == 3
    assert [step["layer"] for step in res["trace"]] == ["url_decode", "base64_decode", "url_decode"]
    assert res["decoded_preview"] == plaintext
    assert res["stopped_reason"] == "no_more_layers"


def test_deobfuscate_pure_hex_string_and_noop_plain_text():
    hex_payload = "0x" + b"offline hex check ok".hex()
    res = ENGINE.deobfuscate_text(hex_payload, max_depth=3)
    assert res["changed"] is True
    assert res["layers_peeled"] == 1
    assert res["trace"][0]["layer"] == "hex_escape"
    assert res["decoded_preview"] == "offline hex check ok"

    plain = "Just ordinary documentation prose with nothing encoded."
    noop = ENGINE.deobfuscate_text(plain, max_depth=4)
    assert noop["changed"] is False
    assert noop["layers_peeled"] == 0
    assert noop["decoded_preview"] == plain


def test_url_with_embedded_userinfo_flagged_as_credential():
    cred_url = "https://serviceuser:Sup3rS3cr3tVal99@internal.example.invalid/v1"
    res = ENGINE.analyze_entropy(f"endpoint={cred_url}")
    assert any(c["category"] == "url_credentials" for c in res["candidates"])
    assert cred_url not in json.dumps(res)


def test_deobfuscate_html_unicode_and_hex_escape_layers():
    # Build HTML entities wrapping unicode escapes wrapping hex escapes for "hello world!"
    hex_encoded = "".join(f"\\x{b:02x}" for b in b"hello world!")
    # Encode the leading backslash as unicode escape \u005c and wrap with HTML entities.
    uni_encoded = hex_encoded.replace("\\", "\\u005c")
    html_encoded = f"&quot;{uni_encoded}&quot;"

    res = ENGINE.deobfuscate_text(html_encoded, max_depth=4)
    assert res["changed"] is True
    layers_seen = [s["layer"] for s in res["trace"]]
    assert "html_entity" in layers_seen
    assert "unicode_escape" in layers_seen
    assert "hex_escape" in layers_seen
    assert "hello world!" in res["decoded_preview"]


def test_deobfuscate_respects_max_depth_limit():
    inner = "deep secret payload check"
    payload = inner
    for _ in range(4):
        payload = base64.b64encode(payload.encode("utf-8")).decode("ascii")

    res = ENGINE.deobfuscate_text(payload, max_depth=2)
    assert res["layers_peeled"] == 2
    assert res["stopped_reason"] == "max_depth_reached"
    assert res["decoded_preview"] != inner

    full = ENGINE.deobfuscate_text(payload, max_depth=6)
    assert full["layers_peeled"] == 4
    assert full["decoded_preview"] == inner


def test_deobfuscate_caps_64kib_input_and_output():
    oversized = "A" * (ENGINE.MAX_INPUT_BYTES + 2048)
    res = ENGINE.deobfuscate_text(oversized, max_depth=2)
    assert res["input_truncated"] is True
    assert res["original_bytes"] == ENGINE.MAX_INPUT_BYTES + 2048

    # Construct an input under 64 KiB that would expand past 64 KiB if repeated HTML entities expand.
    # Each "&amp;" (5 bytes) shrinks, whereas "&#x1F600;" (9 bytes) -> 4 bytes.
    # Instead test output truncation with a 64 KiB URL-encoded string where output stays <= 64 KiB.
    bounded = ENGINE.deobfuscate_text("plain%20text%20check", max_depth=2)
    assert bounded["output_truncated"] is False
    assert bounded["decoded_preview"] == "plain text check"


def test_deobfuscate_tool_handler_validation_and_layer_filter():
    raw_b64 = base64.b64encode(b"offline-decode-ok").decode("ascii")
    res = json.loads(TOOLS.handle_entropy_deobfuscate({"text": raw_b64, "max_depth": 2, "layers": ["base64"]}))
    assert res["ok"] is True
    assert res["deobfuscation"]["decoded_preview"] == "offline-decode-ok"

    bad_depth = json.loads(TOOLS.handle_entropy_deobfuscate({"text": raw_b64, "max_depth": 9}))
    assert bad_depth["ok"] is False
    assert bad_depth["error"]["code"] == "INVALID_ARGUMENT"

    bad_layer = json.loads(TOOLS.handle_entropy_deobfuscate({"text": raw_b64, "layers": ["rot13"]}))
    assert bad_layer["ok"] is False
    assert bad_layer["error"]["code"] == "INVALID_ARGUMENT"


# ─── 3. Offline RFC 7519 JWT Inspector & Linter Tests ────────────────────────


def test_jwt_clean_rs256_token_redacts_signature():
    now = int(time.time())
    raw_sig = b"super_raw_signature_material_should_never_echo_999"
    sig_b64 = _b64url(raw_sig)
    token = _make_jwt(
        {"alg": "RS256", "typ": "JWT", "kid": "prod-key-2026"},
        {"sub": "user-42", "iss": "https://auth.example.com", "aud": "api", "iat": now - 60, "exp": now + 3600},
        sig=raw_sig,
    )

    res = ENGINE.inspect_jwt(token, now_ts=now)
    assert res["offline"] is True
    assert res["signature_verified"] is False
    assert res["risk_level"] == "clean"
    assert res["security_score"] == 100
    assert res["finding_count"] == 0
    assert res["signature"]["present"] is True
    assert sig_b64 not in json.dumps(res)


def test_jwt_alg_none_and_empty_signature_critical():
    token = _make_jwt(
        {"alg": "none", "typ": "JWT"},
        {"sub": "admin", "iss": "svc", "aud": "web", "iat": 1700000000, "exp": 1900000000},
        sig=b"",
    )
    res = ENGINE.inspect_jwt(token, now_ts=1750000000)
    ids = {f["id"] for f in res["findings"]}
    assert "alg_none" in ids
    assert "empty_signature" in ids
    assert res["risk_level"] == "critical"
    assert res["security_score"] <= 20


def test_jwt_time_and_registered_claim_checks():
    now = 1750000000
    # Expired + future nbf + missing iat/iss/aud
    token_expired = _make_jwt(
        {"alg": "ES256", "typ": "JWT"},
        {"sub": "u1", "exp": now - 600, "nbf": now + 1200},
    )
    res = ENGINE.inspect_jwt(token_expired, now_ts=now)
    ids = {f["id"] for f in res["findings"]}
    assert {"expired_token", "future_nbf", "missing_iat", "missing_iss", "missing_aud"}.issubset(ids)
    assert res["timestamps"]["is_expired"] is True
    assert res["timestamps"]["is_not_yet_valid"] is True

    # Missing exp
    token_no_exp = _make_jwt({"alg": "RS256"}, {"sub": "u2", "iss": "a", "aud": "b", "iat": now})
    res2 = ENGINE.inspect_jwt(token_no_exp, now_ts=now)
    assert "missing_exp" in {f["id"] for f in res2["findings"]}


def test_jwt_header_hardening_jku_x5u_jwk_and_kid_traversal_sqli():
    now = 1750000000
    token_path = _make_jwt(
        {
            "alg": "RS256",
            "jku": "https://attacker.invalid/jwks.json",
            "x5u": "https://attacker.invalid/cert.pem",
            "jwk": {"kty": "RSA", "n": "abc", "e": "AQAB"},
            "kid": "../../etc/hosts",
        },
        {"sub": "u3", "iss": "i", "aud": "a", "iat": now, "exp": now + 300},
    )
    res = ENGINE.inspect_jwt(token_path, now_ts=now)
    ids = {f["id"] for f in res["findings"]}
    assert {"header_jku_external", "header_x5u_external", "header_jwk_embedded", "header_kid_injection"}.issubset(ids)
    assert res["risk_level"] == "critical"

    token_sqli = _make_jwt(
        {"alg": "RS256", "kid": "key1' UNION SELECT 'secret' --"},
        {"sub": "u4", "iss": "i", "aud": "a", "iat": now, "exp": now + 300},
    )
    res_sqli = ENGINE.inspect_jwt(token_sqli, now_ts=now)
    assert "header_kid_injection" in {f["id"] for f in res_sqli["findings"]}


def test_jwt_sensitive_payload_claims_detected_and_masked():
    now = 1750000000
    token = _make_jwt(
        {"alg": "RS256"},
        {
            "sub": "u5",
            "iss": "i",
            "aud": "a",
            "iat": now,
            "exp": now + 300,
            "password": "my-plain-password-123",
            "profile": {"ssn": "123-45-6789", "nested_secret": "top-secret-val"},
        },
    )
    res = ENGINE.inspect_jwt(token, now_ts=now)
    assert "sensitive_payload_claim" in {f["id"] for f in res["findings"]}
    assert set(res["sensitive_claim_keys"]) == {"password", "profile.ssn", "profile.nested_secret"}
    assert res["payload"]["password"] == "[REDACTED_CLAIM]"
    assert res["payload"]["profile"]["ssn"] == "[REDACTED_CLAIM]"
    assert res["payload"]["profile"]["nested_secret"] == "[REDACTED_CLAIM]"
    serialized = json.dumps(res)
    assert "my-plain-password-123" not in serialized
    assert "123-45-6789" not in serialized
    assert "top-secret-val" not in serialized


def test_jwt_tool_handler_bearer_prefix_and_malformed_errors():
    now = int(time.time())
    tok = _make_jwt({"alg": "ES256"}, {"sub": "ok", "iss": "a", "aud": "b", "iat": now, "exp": now + 600})
    res = json.loads(TOOLS.handle_entropy_inspect_jwt({"token": f"Bearer {tok}"}))
    assert res["ok"] is True
    assert res["jwt"]["header"]["alg"] == "ES256"

    malformed = json.loads(TOOLS.handle_entropy_inspect_jwt({"token": "not.a.valid.jwt.token"}))
    assert malformed["ok"] is False
    assert malformed["error"]["code"] == "MALFORMED_JWT"


def test_jwt_hmac_advisory_long_lived_future_iat_and_crit():
    now = 1750000000
    tok = _make_jwt(
        {"alg": "HS256", "crit": ["exp"]},
        {
            "sub": "svc",
            "iss": "issuer",
            "aud": "api",
            "iat": now + 900,
            "exp": now + (120 * 86400),
        },
    )
    res = ENGINE.inspect_jwt(tok, now_ts=now)
    ids = {f["id"] for f in res["findings"]}
    assert {"alg_symmetric_hmac", "header_crit_present", "future_iat", "long_lived_token"}.issubset(ids)


def test_hook_ignores_non_string_and_empty_tool_results():
    ctx = FakeCtx({"scan_tool_results": True, "redact_detected_secrets": True})
    PLUGIN.register(ctx)
    assert TOOLS.on_transform_tool_result(tool_name="terminal", result=None) is None
    assert TOOLS.on_transform_tool_result(tool_name="terminal", result="") is None
    assert TOOLS.on_transform_tool_result(tool_name="terminal", result={"nested": 1}) is None
    assert STORAGE.load_stats()["total_scans"] == 0


def test_storage_corrupted_json_recovers_and_caps_recent_events(tmp_path: Path):
    stats_path = tmp_path / "plugin-data" / "entropy-shield" / "stats.json"
    stats_path.parent.mkdir(parents=True, exist_ok=True)
    stats_path.write_text("{not valid json!!!", encoding="utf-8")

    recovered = STORAGE.load_stats()
    assert recovered["total_scans"] == 0

    for idx in range(60):
        STORAGE.record_scan_telemetry(f"tool_{idx}", {"jwt_token": 1}, redacted_count=0)

    loaded = STORAGE.load_stats()
    assert loaded["total_scans"] == 60
    assert loaded["total_findings"] == 60
    assert len(loaded["recent_events"]) == STORAGE.MAX_RECENT_EVENTS


# ─── 4. Hook: transform_tool_result & Stats Persistence Tests ────────────────


def test_hook_passive_mode_records_only_aggregates_without_mutating_output(tmp_path: Path):
    ctx = FakeCtx({"scan_tool_results": True, "redact_detected_secrets": False})
    PLUGIN.register(ctx)
    secret = _synth_provider_token()
    tool_output = f"Fetched payload containing key={secret} end."

    transformed = TOOLS.on_transform_tool_result(
        tool_name="terminal",
        args={"command": "echo test"},
        result=tool_output,
        duration_ms=12,
    )
    # Passive default must NOT mutate tool output.
    assert transformed is None

    # Verify stats.json lives strictly under <HERMES_HOME>/plugin-data/entropy-shield/stats.json
    stats_path = tmp_path / "plugin-data" / "entropy-shield" / "stats.json"
    assert stats_path.is_file()
    raw_disk = stats_path.read_text(encoding="utf-8")
    # Raw secret MUST NEVER appear on disk!
    assert secret not in raw_disk
    assert "Fetched payload" not in raw_disk

    disk_data = json.loads(raw_disk)
    assert disk_data["total_scans"] == 1
    assert disk_data["total_findings"] >= 1
    assert disk_data["total_redactions"] == 0
    assert disk_data["by_tool"]["terminal"] >= 1
    assert "provider_api_key" in disk_data["by_category"]


def test_hook_redact_mode_scrubs_secrets_with_ctx_and_entropy_marker():
    ctx_secret = "CUSTOM_CTX_CRED_998877"
    high_secret = _synth_high_entropy_blob()
    ctx = FakeCtx(
        {"scan_tool_results": True, "redact_detected_secrets": True},
        redact_markers=[ctx_secret],
    )
    PLUGIN.register(ctx)

    original = f"stdout: a={ctx_secret} b={high_secret} done"
    transformed = TOOLS.on_transform_tool_result(tool_name="web_extract", result=original)

    assert isinstance(transformed, str)
    assert ctx_secret not in transformed
    assert high_secret not in transformed
    assert "<ctx_redacted>" in transformed
    assert ENGINE.ENTROPY_REDACTED_MARKER in transformed
    assert any(force is True for _txt, force in ctx.redact_calls)

    stats = STORAGE.load_stats()
    assert stats["total_redactions"] >= 2


def test_hook_respects_disabled_setting_and_skips_own_tools():
    ctx = FakeCtx({"scan_tool_results": False, "redact_detected_secrets": True})
    PLUGIN.register(ctx)
    assert TOOLS.on_transform_tool_result(tool_name="terminal", result=f"k={_synth_provider_token()}") is None
    assert STORAGE.load_stats()["total_scans"] == 0

    ctx_on = FakeCtx({"scan_tool_results": True, "redact_detected_secrets": True})
    PLUGIN.register(ctx_on)
    # Own tool outputs must never be scanned or mutated.
    assert TOOLS.on_transform_tool_result(tool_name="entropy_analyze", result=f"k={_synth_provider_token()}") is None
    assert STORAGE.load_stats()["total_scans"] == 0


def test_hook_bounds_scan_to_64kib_and_preserves_tail():
    ctx = FakeCtx({"scan_tool_results": True, "redact_detected_secrets": True})
    PLUGIN.register(ctx)
    head_secret = _synth_provider_token()
    tail_sentinel = "TAIL_AFTER_64KIB_INTACT_" + _synth_high_entropy_blob()
    padding = " " * ENGINE.MAX_INPUT_BYTES
    huge = f"prefix {head_secret} {padding}{tail_sentinel}"

    transformed = TOOLS.on_transform_tool_result(tool_name="read_file", result=huge)
    assert isinstance(transformed, str)
    assert head_secret not in transformed
    assert ENGINE.ENTROPY_REDACTED_MARKER in transformed
    assert transformed.endswith(tail_sentinel)


def test_hook_is_fail_open_when_storage_errors(monkeypatch: pytest.MonkeyPatch):
    ctx = FakeCtx({"scan_tool_results": True, "redact_detected_secrets": True})
    PLUGIN.register(ctx)

    def _boom(*args: Any, **kwargs: Any):
        raise OSError("disk full")

    monkeypatch.setattr(TOOLS, "record_scan_telemetry", _boom)
    secret = _synth_provider_token()
    res = TOOLS.on_transform_tool_result(tool_name="terminal", result=f"x={secret}")
    assert isinstance(res, str)
    assert secret not in res


def test_stats_tool_read_and_reset():
    ctx = FakeCtx({"scan_tool_results": True, "redact_detected_secrets": False})
    PLUGIN.register(ctx)
    TOOLS.on_transform_tool_result(tool_name="terminal", result=f"x={_synth_provider_token()}")

    read_res = json.loads(TOOLS.handle_entropy_shield_stats({}))
    assert read_res["ok"] is True
    assert read_res["stats"]["total_scans"] == 1
    assert read_res["stats"]["total_findings"] >= 1

    reset_res = json.loads(TOOLS.handle_entropy_shield_stats({"reset": True}))
    assert reset_res["ok"] is True
    assert reset_res["reset"] is True
    assert reset_res["stats"]["total_scans"] == 0
    assert reset_res["stats"]["total_findings"] == 0

    bad = json.loads(TOOLS.handle_entropy_shield_stats({"reset": "yes"}))
    assert bad["ok"] is False
    assert bad["error"]["code"] == "INVALID_ARGUMENT"


# ─── 5. Slash Command Tests ──────────────────────────────────────────────────


def test_slash_command_subcommands():
    ctx = FakeCtx()
    PLUGIN.register(ctx)
    assert "entropy" in ctx.commands
    cmd = ctx.commands["entropy"]["handler"]

    assert "Usage:" in cmd("")
    assert "Usage:" in cmd("help")
    assert "Entropy Shield Analysis" in cmd(f"analyze token={_synth_high_entropy_blob()}")

    encoded = quote(base64.b64encode(b"slash-decode-works").decode("ascii"), safe="")
    dec_out = cmd(f"decode {encoded}")
    assert "slash-decode-works" in dec_out

    now = int(time.time())
    tok = _make_jwt({"alg": "none"}, {"sub": "cmd-user", "iat": now, "exp": now + 60}, sig=b"")
    jwt_out = cmd(f"jwt {tok}")
    assert "alg_none" in jwt_out
    assert "[EMPTY]" in jwt_out

    stats_out = cmd("stats")
    assert "Entropy Shield Telemetry" in stats_out
    assert "RESET" in cmd("stats reset")
    assert "Unknown /entropy subcommand" in cmd("bogus")


# ─── 6. Lifecycle, Minimal Stub & Manifest/Schema Parity Tests ───────────────


def test_register_with_full_and_minimal_stub_ctx_and_unload():
    full_ctx = FakeCtx()
    PLUGIN.register(full_ctx)
    assert set(full_ctx.tools.keys()) == TOOLS.OWN_TOOL_NAMES
    assert all(entry["toolset"] == "entropy_shield" for entry in full_ctx.tools.values())
    assert "transform_tool_result" in full_ctx.hooks
    assert "entropy" in full_ctx.commands
    assert "entropy-shield" in full_ctx.skills
    assert full_ctx.skills["entropy-shield"]["path"].is_file()
    assert len(full_ctx.unload_callbacks) == 1
    assert TOOLS.get_bound_ctx() is full_ctx

    full_ctx.unload_callbacks[0]()
    assert TOOLS.get_bound_ctx() is None

    # Minimal stub without optional register_command / register_skill / on_unload
    min_ctx = MinimalStubCtx()
    PLUGIN.register(min_ctx)
    assert set(min_ctx.tools) == TOOLS.OWN_TOOL_NAMES
    assert min_ctx.hooks == ["transform_tool_result"]


def _parse_manifest_stdlib(text: str) -> dict[str, Any]:
    """Minimal stdlib YAML parser tailored to plugin.yaml so CI needs zero third-party packages."""
    try:
        import yaml  # type: ignore[import-not-found]

        return yaml.safe_load(text)
    except ImportError:
        pass

    data: dict[str, Any] = {}
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 0 and ":" in stripped:
            key, _, val = stripped.partition(":")
            key = key.strip()
            val = val.strip()
            if val == "[]":
                data[key] = []
                i += 1
            elif val:
                data[key] = _coerce_scalar(val)
                i += 1
            else:
                i += 1
                items_list: list[Any] = []
                items_map: dict[str, Any] = {}
                is_list = False
                while i < len(lines):
                    nxt = lines[i]
                    ns = nxt.strip()
                    if not ns or ns.startswith("#"):
                        i += 1
                        continue
                    n_indent = len(nxt) - len(nxt.lstrip(" "))
                    if n_indent == 0:
                        break
                    if ns.startswith("- "):
                        is_list = True
                        items_list.append(_coerce_scalar(ns[2:].strip()))
                        i += 1
                    elif n_indent == 2 and ":" in ns:
                        subk, _, subv = ns.partition(":")
                        subk = subk.strip()
                        subv = subv.strip()
                        if subv:
                            items_map[subk] = _coerce_scalar(subv)
                            i += 1
                        else:
                            sub_dict: dict[str, Any] = {}
                            i += 1
                            while i < len(lines):
                                subl = lines[i]
                                ss = subl.strip()
                                if not ss or ss.startswith("#"):
                                    i += 1
                                    continue
                                s_indent = len(subl) - len(subl.lstrip(" "))
                                if s_indent <= 2:
                                    break
                                fk, _, fv = ss.partition(":")
                                sub_dict[fk.strip()] = _coerce_scalar(fv.strip())
                                i += 1
                            items_map[subk] = sub_dict
                    else:
                        i += 1
                data[key] = items_list if is_list else items_map
        else:
            i += 1
    return data


def _coerce_scalar(raw: str) -> Any:
    if (raw.startswith('"') and raw.endswith('"')) or (raw.startswith("'") and raw.endswith("'")):
        return raw[1:-1]
    if raw == "true":
        return True
    if raw == "false":
        return False
    try:
        return int(raw)
    except ValueError:
        pass
    try:
        return float(raw)
    except ValueError:
        pass
    return raw


def test_manifest_v2_and_registration_parity():
    manifest = _parse_manifest_stdlib((REPO_ROOT / "plugin.yaml").read_text(encoding="utf-8"))
    assert manifest["name"] == "entropy-shield"
    assert manifest["version"] == "1.1.0"
    assert PLUGIN.__version__ == "1.1.0"
    assert manifest["manifest_version"] == 2
    assert manifest["api_version"] == 1
    assert manifest["license"] == "MIT"
    assert manifest["requires_env"] == []
    assert "provides_middleware" not in manifest

    ctx = FakeCtx()
    PLUGIN.register(ctx)

    # Every registered tool matches provides_tools verbatim, and schemas match names.
    assert sorted(ctx.tools.keys()) == sorted(manifest["provides_tools"])
    for tname, entry in ctx.tools.items():
        assert entry["schema"]["name"] == tname

    # Verify v1.1.0 tool schema additions.
    analyze_props = ctx.tools["entropy_analyze"]["schema"]["parameters"]["properties"]
    assert "ignore_substrings" in analyze_props
    assert analyze_props["ignore_substrings"]["type"] == "array"

    jwt_props = ctx.tools["entropy_inspect_jwt"]["schema"]["parameters"]["properties"]
    assert "clock_skew_seconds" in jwt_props
    assert jwt_props["clock_skew_seconds"]["type"] == "integer"

    # Verify release docs and banner embed exist.
    assert (REPO_ROOT / "docs" / "banner.png").is_file()
    assert (REPO_ROOT / "SECURITY.md").is_file()
    assert (REPO_ROOT / "CHANGELOG.md").is_file()
    readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "![Entropy Shield Hermes Plugin Banner](docs/banner.png)" in readme_text
    assert "1.1.0" in readme_text

    # Every registered hook matches provides_hooks verbatim.
    assert sorted(ctx.hooks.keys()) == sorted(manifest["provides_hooks"])

    # Verify config_schema keys and defaults.
    cfg = manifest["config_schema"]
    assert set(cfg.keys()) == {
        "scan_tool_results",
        "redact_detected_secrets",
        "entropy_threshold",
        "min_token_len",
    }
    assert cfg["scan_tool_results"]["default"] is True
    assert cfg["redact_detected_secrets"]["default"] is False
    assert cfg["entropy_threshold"]["default"] == 4.5
    assert cfg["min_token_len"]["default"] == 24


def test_pyproject_is_tooling_only():
    content = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "[tool.pytest.ini_options]" in content
    assert "[project]" not in content
    assert "[build-system]" not in content


def test_no_writes_into_plugin_install_dir(tmp_path: Path):
    before = {p.relative_to(REPO_ROOT).as_posix() for p in REPO_ROOT.rglob("*") if "__pycache__" not in p.parts}
    ctx = FakeCtx({"scan_tool_results": True, "redact_detected_secrets": True})
    PLUGIN.register(ctx)
    TOOLS.on_transform_tool_result(tool_name="terminal", result=f"s={_synth_provider_token()}")
    TOOLS.handle_entropy_shield_stats({})
    after = {p.relative_to(REPO_ROOT).as_posix() for p in REPO_ROOT.rglob("*") if "__pycache__" not in p.parts}
    assert before == after
    assert (tmp_path / "plugin-data" / "entropy-shield" / "stats.json").is_file()


# ─── 7. Adversarial Hardening & Runtime Contract Regression Tests ────────────


def test_transform_tool_result_matches_real_hermes_core_dispatch_contract():
    """Verify exact tools/calls.py::_apply_transform_tool_result_hook kwargs & return shape."""
    ctx_passive = FakeCtx({"scan_tool_results": True, "redact_detected_secrets": False})
    PLUGIN.register(ctx_passive)
    secret = _synth_provider_token()
    hermes_kwargs = {
        "tool_name": "terminal",
        "args": {"command": "env"},
        "result": json.dumps({"output": f"TOKEN={secret}", "exit_code": 0}),
        "task_id": "task-1",
        "session_id": "sess-1",
        "tool_call_id": "call-1",
        "turn_id": "turn-1",
        "api_request_id": "req-1",
        "conversation_id": "conv-1",
        "duration_ms": 42,
        "status": "ok",
        "error_type": None,
        "error_message": None,
    }
    # Passive mode returns None (Hermes keeps original result string).
    assert TOOLS.on_transform_tool_result(**hermes_kwargs) is None

    # Opt-in redact mode returns a replacement str (NOT a dict) and keeps JSON valid.
    ctx_redact = FakeCtx({"scan_tool_results": True, "redact_detected_secrets": True})
    PLUGIN.register(ctx_redact)
    out = TOOLS.on_transform_tool_result(**hermes_kwargs)
    assert isinstance(out, str)
    assert secret not in out
    parsed = json.loads(out)
    assert parsed["exit_code"] == 0
    assert ENGINE.ENTROPY_REDACTED_MARKER in parsed["output"]

    # Positional invocation also works without raising.
    pos_out = TOOLS.on_transform_tool_result("terminal", {"command": "echo"}, f"k={secret}")
    assert isinstance(pos_out, str)
    assert secret not in pos_out


def test_false_positive_exclusions_images_sri_public_certs_ssh_and_code():
    # High-entropy synthetic PNG bytes (PNG magic + varied bytes -> entropy > 5.2 in Base64)
    png_bytes = b"\x89PNG\r\n\x1a\n" + bytes((i * 73 + 19) % 256 for i in range(96))
    png_b64 = base64.b64encode(png_bytes).decode("ascii")
    assert ENGINE.shannon_entropy(png_b64) >= 4.5

    sha384_b64 = base64.b64encode(bytes((i * 41 + 7) % 256 for i in range(48))).decode("ascii")
    sha512_b64 = base64.b64encode(bytes((i * 53 + 11) % 256 for i in range(64))).decode("ascii")
    pub_hdr = ("-" * 5) + "BEGIN PUBLIC KEY" + ("-" * 5)
    pub_ftr = ("-" * 5) + "END PUBLIC KEY" + ("-" * 5)
    cert_hdr = ("-" * 5) + "BEGIN CERTIFICATE" + ("-" * 5)
    cert_ftr = ("-" * 5) + "END CERTIFICATE" + ("-" * 5)
    pub_body = base64.b64encode(bytes((i * 29 + 3) % 256 for i in range(64))).decode("ascii")
    ssh_pub_body = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"

    benign_corpus = "\n".join([
        f'<img src="data:image/png;base64,{png_b64}" />',
        f'"thumbnail": "{png_b64}"',
        f'<script integrity="sha384-{sha384_b64}"></script>',
        f'"integrity": "sha512-{sha512_b64}"',
        "tx=0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "commit=git:2fd4e1c67a2d28fced849ee1bb76e7391b93eb12",
        "import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;",
        "file=src/components/settings/AuthenticationProviderModal.tsx",
        f"{pub_hdr}\n{pub_body}\n{pub_ftr}",
        f"{cert_hdr}\n{pub_body}\n{cert_ftr}",
        f"ssh-ed25519 {ssh_pub_body} dev@example.invalid",
        f"marker={ENGINE.ENTROPY_REDACTED_MARKER}",
    ])

    res = ENGINE.analyze_entropy(benign_corpus)
    assert res["candidate_count"] == 0, f"Unexpected false positives: {res['candidates']}"
    assert res["risk_level"] == "none"

    # Even at low thresholds, our own redaction marker must never re-trigger.
    low_res = ENGINE.analyze_entropy(ENGINE.ENTROPY_REDACTED_MARKER, entropy_threshold=2.5, min_token_len=12)
    assert low_res["candidate_count"] == 0

    # Positive controls: real secret in URL query param and secret smuggled inside fake cert STILL detected!
    tok = _synth_provider_token()
    smuggled = f"https://api.example.com/v1?api_key={tok}\n{cert_hdr}\n{tok}\n{cert_ftr}"
    pos = ENGINE.analyze_entropy(smuggled)
    assert pos["candidate_count"] >= 2
    assert all(c["category"] == "provider_api_key" for c in pos["candidates"])


def test_json_escaped_and_truncated_pem_redaction_preserves_valid_json():
    pem_hdr = ("-" * 5) + "BEGIN RSA " + "PRIVATE KEY" + ("-" * 5)
    pem_ftr = ("-" * 5) + "END RSA " + "PRIVATE KEY" + ("-" * 5)

    # Complete JSON-escaped PEM block
    payload_full = json.dumps({"key": f"{pem_hdr}\nMIIEowIBAAKCAQEAtest\n{pem_ftr}\n", "ok": True})
    redacted_full, count_full = ENGINE.redact_secrets_in_text(payload_full)
    assert count_full >= 1
    parsed_full = json.loads(redacted_full)
    assert parsed_full["ok"] is True
    assert ENGINE.ENTROPY_REDACTED_MARKER in parsed_full["key"]
    assert "MIIEowIBAAKCAQEAtest" not in redacted_full

    # Truncated PEM block inside JSON (no END marker) must NOT swallow closing quote/brace
    payload_trunc = json.dumps({"key": f"{pem_hdr}\nMIIEowIBAAKCAQEApartial", "ok": True})
    redacted_trunc, count_trunc = ENGINE.redact_secrets_in_text(payload_trunc)
    assert count_trunc >= 1
    parsed_trunc = json.loads(redacted_trunc)
    assert parsed_trunc["ok"] is True
    assert ENGINE.ENTROPY_REDACTED_MARKER in parsed_trunc["key"]


def test_deobfuscate_adversarial_nested_url_expansion_cap_and_bad_base64():
    # 1. Deeply nested %252525... URL encoding is bounded by max_depth and completes quickly.
    nested_url = "%252525252525252541" * 1000
    res_url = ENGINE.deobfuscate_text(nested_url, max_depth=6)
    assert res_url["layers_peeled"] == 6
    assert res_url["stopped_reason"] == "max_depth_reached"

    # 2. HTML entity expansion bomb (&nGt; expands 5 bytes -> 6 UTF-8 bytes = 1.2x).
    # At 64 KiB input, decoded size exceeds MAX_OUTPUT_BYTES (64 KiB) -> output_limit_reached.
    html_bomb = "&nGt;" * (ENGINE.MAX_INPUT_BYTES // 5)
    res_bomb = ENGINE.deobfuscate_text(html_bomb, max_depth=2)
    assert res_bomb["output_truncated"] is True
    assert res_bomb["stopped_reason"] == "output_limit_reached"
    assert len(res_bomb["decoded_preview"].encode("utf-8")) <= ENGINE.MAX_OUTPUT_BYTES

    # Explicit tight expansion ratio cap triggers expansion_limit_reached on smaller expanding payloads.
    small_expand = "&nGt;" * 200  # 1000 bytes -> 1200 UTF-8 bytes (1.2x)
    res_ratio = ENGINE.deobfuscate_text(small_expand, max_depth=2, max_expansion_ratio=1.05)
    assert res_ratio["output_truncated"] is True
    assert res_ratio["stopped_reason"] == "expansion_limit_reached"
    assert res_ratio["expansion_ratio"] <= 1.1

    # 3. Malformed Base64 padding, internal '=', len%4==1, mixed alphabets, invalid UTF-8, and NUL bytes.
    bad_b64_inputs = [
        "SGVsbG8===",             # >2 padding chars
        "SGVs=bG8=",              # internal padding
        "YWJjZA===",              # invalid length + padding
        "YWJjZ",                  # len % 4 == 1
        "YWJj+ZGVm-1234",         # mixed std (+/) and urlsafe (-_)
        base64.b64encode(b"\xff\xfe\xfd\x80\x81\x82\x83\x84\x85").decode("ascii"),  # invalid UTF-8
        base64.b64encode(b"hello\x00world_binary_payload").decode("ascii"),          # NUL byte binary
    ]
    for bad in bad_b64_inputs:
        out = ENGINE.deobfuscate_text(bad, max_depth=2, layers=["base64"])
        assert out["changed"] is False, f"Should not decode malformed/binary base64: {bad!r}"


def test_control_chars_and_ansi_escapes_sanitized_in_previews_and_command():
    ansi_payload = "prefix \x1b]52;c;ZGF0YQ==\x07 " + _synth_high_entropy_blob() + "\x00end"
    analysis = ENGINE.analyze_entropy(ansi_payload)
    for h in analysis["hotspots"]:
        assert "\x1b" not in h["preview"]
        assert "\x00" not in h["preview"]

    b64_ansi = base64.b64encode(b"safe text with \x1b[31mred\x1b[0m ansi escape").decode("ascii")
    ctx = FakeCtx()
    PLUGIN.register(ctx)
    cmd_out = ctx.commands["entropy"]["handler"](f"decode {b64_ansi}")
    assert "\x1b" not in cmd_out
    assert "\\x1b" in cmd_out


def test_jwt_adversarial_padding_utf8_nan_nesting_malformed_sig_and_redact_fn():
    now = 1750000000

    # 1. len(segment) % 4 == 1 -> clean MALFORMED_JWT
    res_mod1 = json.loads(TOOLS.handle_entropy_inspect_jwt({"token": "a.eyJzdWIiOiJ1In0.sig"}))
    assert res_mod1["ok"] is False
    assert res_mod1["error"]["code"] == "MALFORMED_JWT"

    # 2. Invalid UTF-8 bytes in header -> MALFORMED_JWT
    bad_utf8 = _b64url(b"\xff\xfe\xfd\x80")
    res_utf8 = json.loads(TOOLS.handle_entropy_inspect_jwt({"token": f"{bad_utf8}.eyJzdWIiOiJ1In0.sig"}))
    assert res_utf8["ok"] is False
    assert res_utf8["error"]["code"] == "MALFORMED_JWT"

    # 3. Non-standard JSON constant (NaN / Infinity) -> MALFORMED_JWT
    nan_payload = _b64url(b'{"sub":"u","exp":NaN}')
    hdr = _b64url(b'{"alg":"RS256"}')
    res_nan = json.loads(TOOLS.handle_entropy_inspect_jwt({"token": f"{hdr}.{nan_payload}.c2ln"}))
    assert res_nan["ok"] is False
    assert res_nan["error"]["code"] == "MALFORMED_JWT"

    # 4. Deeply nested JSON (50 levels > MAX_JWT_JSON_DEPTH=32) -> bounded cleanly without RecursionError
    nested: Any = {"leaf": "ok"}
    for _ in range(45):
        nested = {"n": nested}
    deep_tok = _make_jwt(
        {"alg": "RS256"},
        {"sub": "u", "iss": "i", "aud": "a", "iat": now, "exp": now + 60, "deep": nested},
    )
    deep_res = ENGINE.inspect_jwt(deep_tok, now_ts=now)
    assert "deep_payload_nesting" in {f["id"] for f in deep_res["findings"]}

    # Extreme nesting (1500 levels) must NEVER crash with unhandled RecursionError on any Python version:
    # on Python <3.12 json.loads raises RecursionError -> MALFORMED_JWT; on Python 3.12+ json.loads
    # parses it and our depth-32 guard truncates safely with deep_payload_nesting.
    extreme_json = ('{"a":' * 1500) + "1" + ("}" * 1500)
    extreme_tok = f"{hdr}.{_b64url(extreme_json.encode('utf-8'))}.c2ln"
    res_extreme = json.loads(TOOLS.handle_entropy_inspect_jwt({"token": extreme_tok}))
    if res_extreme["ok"] is False:
        assert res_extreme["error"]["code"] == "MALFORMED_JWT"
    else:
        assert "deep_payload_nesting" in {f["id"] for f in res_extreme["jwt"]["findings"]}

    # 5. Malformed signature segment (invalid chars or mod 4 == 1) flagged & never echoed
    bad_sig_tok = _make_jwt(
        {"alg": "RS256"},
        {"sub": "u", "iss": "i", "aud": "a", "iat": "not-a-number", "exp": now + 300},
        sig="!!!not_base64url!!!",
    )
    bad_sig_res = ENGINE.inspect_jwt(bad_sig_tok, now_ts=now)
    ids = {f["id"] for f in bad_sig_res["findings"]}
    assert "malformed_signature" in ids
    assert "invalid_iat" in ids
    assert bad_sig_res["signature"]["valid_encoding"] is False
    assert "!!!not_base64url!!!" not in json.dumps(bad_sig_res)

    # 6. Bound ctx.redact_text scrubs sensitive values even inside innocent claim keys
    ctx = FakeCtx(redact_markers=["CTX_HIDDEN_MARKER_42"])
    PLUGIN.register(ctx)
    claim_tok = _make_jwt(
        {"alg": "RS256", "custom_hdr": "CTX_HIDDEN_MARKER_42"},
        {"sub": "u", "iss": "i", "aud": "a", "iat": now, "exp": now + 300, "note": "CTX_HIDDEN_MARKER_42"},
    )
    inspected = json.loads(TOOLS.handle_entropy_inspect_jwt({"token": claim_tok}))
    assert inspected["ok"] is True
    assert "CTX_HIDDEN_MARKER_42" not in json.dumps(inspected)
    assert inspected["jwt"]["payload"]["note"] == "<ctx_redacted>"
    assert inspected["jwt"]["header"]["custom_hdr"] == "<ctx_redacted>"


def test_storage_refuses_symlinks_on_plugin_data_namespace_and_stats_file(tmp_path: Path):
    outside = tmp_path / "outside_target"
    outside.mkdir()
    secret_file = outside / "target.json"
    secret_file.write_text('{"total_scans": 999}', encoding="utf-8")

    # Case 1: plugin-data itself is a symlink
    home1 = tmp_path / "home1"
    home1.mkdir()
    os.symlink(outside, home1 / "plugin-data")
    os.environ["HERMES_HOME"] = str(home1)
    with pytest.raises(PermissionError):
        STORAGE.load_stats()
    with pytest.raises(PermissionError):
        STORAGE.record_scan_telemetry("terminal", {"jwt_token": 1})
    with pytest.raises(PermissionError):
        STORAGE.reset_stats()

    # Case 2: plugin-data/entropy-shield is a symlink
    home2 = tmp_path / "home2"
    (home2 / "plugin-data").mkdir(parents=True)
    os.symlink(outside, home2 / "plugin-data" / "entropy-shield")
    os.environ["HERMES_HOME"] = str(home2)
    with pytest.raises(PermissionError):
        STORAGE.load_stats()
    with pytest.raises(PermissionError):
        STORAGE.record_scan_telemetry("terminal", {"jwt_token": 1})

    # Case 3: stats.json itself is a symlink -> refused, and hook remains fail-open!
    home3 = tmp_path / "home3"
    ns3 = home3 / "plugin-data" / "entropy-shield"
    ns3.mkdir(parents=True)
    os.symlink(secret_file, ns3 / "stats.json")
    os.environ["HERMES_HOME"] = str(home3)
    with pytest.raises(PermissionError):
        STORAGE.load_stats()
    with pytest.raises(PermissionError):
        STORAGE.record_scan_telemetry("terminal", {"jwt_token": 1})

    ctx = FakeCtx({"scan_tool_results": True, "redact_detected_secrets": True})
    PLUGIN.register(ctx)
    tok = _synth_provider_token()
    redacted = TOOLS.on_transform_tool_result(tool_name="terminal", result=f"k={tok}")
    assert isinstance(redacted, str) and tok not in redacted
    # Target file outside HERMES_HOME must remain completely untouched
    assert secret_file.read_text(encoding="utf-8") == '{"total_scans": 999}'


def test_storage_mkdir_under_hermes_home_call_time_importerror_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Simulate partial hermes_constants where mkdir_under_hermes_home raises ImportError at call time."""
    fake_mod = types.ModuleType("hermes_constants")
    fake_mod.get_hermes_home = lambda: str(tmp_path)  # type: ignore[attr-defined]

    def _broken_mkdir(_path: Any) -> None:
        raise ImportError("No module named 'hermes_dir_acl'")

    fake_mod.mkdir_under_hermes_home = _broken_mkdir  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "hermes_constants", fake_mod)

    stats = STORAGE.record_scan_telemetry("terminal", {"jwt_token": 1}, redacted_count=1)
    assert stats["total_scans"] == 1
    stats_file = tmp_path / "plugin-data" / "entropy-shield" / "stats.json"
    assert stats_file.is_file()
    if os.name == "posix":
        assert stat.S_IMODE(stats_file.stat().st_mode) == 0o600


def test_storage_concurrent_writes_and_control_char_sanitization():
    errors: list[Exception] = []

    def _worker(idx: int) -> None:
        try:
            for _ in range(10):
                STORAGE.record_scan_telemetry(f"tool\x00_{idx}\n", {"cat\x1b_a": 1}, redacted_count=1)
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15.0)

    assert not errors
    loaded = STORAGE.load_stats()
    assert loaded["total_scans"] == 60
    assert loaded["total_findings"] == 60
    assert loaded["total_redactions"] == 60
    assert all("\x00" not in k and "\n" not in k for k in loaded["by_tool"])
    assert all("\x1b" not in k for k in loaded["by_category"])


def test_non_dict_args_and_error_message_scrubbing(monkeypatch: pytest.MonkeyPatch):
    for handler in (
        TOOLS.handle_entropy_analyze,
        TOOLS.handle_entropy_deobfuscate,
        TOOLS.handle_entropy_inspect_jwt,
        TOOLS.handle_entropy_shield_stats,
    ):
        for bad_args in ([], "raw", 42):
            parsed = json.loads(handler(bad_args))  # type: ignore[arg-type]
            assert parsed["ok"] is False
            assert parsed["error"]["code"] == "INVALID_ARGUMENT"

    # Verify error messages scrub home directory paths (Linux/macOS/Windows) and secrets.
    tok = _synth_provider_token()
    linux_p = "/" + "home" + "/testuser/.hermes/plugin-data"
    mac_p = "/" + "Users" + "/testuser/.hermes/plugin-data"
    win_p = "C:\\" + "Users\\testuser\\.hermes\\stats.json"

    def _boom_storage() -> dict[str, Any]:
        raise OSError(f"cannot read {linux_p} or {mac_p} or {win_p} token={tok}\x1b[31m")

    monkeypatch.setattr(TOOLS, "load_stats", _boom_storage)
    err_res = json.loads(TOOLS.handle_entropy_shield_stats({}))
    assert err_res["ok"] is False
    assert err_res["error"]["code"] == "STORAGE_ERROR"
    msg = err_res["error"]["message"]
    assert "testuser" not in msg
    assert tok not in msg
    assert "\x1b" not in msg
    assert "<redacted>" in msg


def test_hook_handles_large_multi_mb_output_preserving_exact_tail():
    ctx = FakeCtx({"scan_tool_results": True, "redact_detected_secrets": True})
    PLUGIN.register(ctx)
    head_secret = _synth_provider_token()
    tail_marker = "EXACT_TAIL_END_MARKER_12345"
    huge = f"token={head_secret}\n" + ("a" * (2 * 1024 * 1024)) + tail_marker
    out = TOOLS.on_transform_tool_result(tool_name="read_file", result=huge)
    assert isinstance(out, str)
    assert head_secret not in out
    assert out.endswith(tail_marker)
    assert len(out) > 2 * 1024 * 1024


# ─── 8. v1.1.0 Enhancements, RFC 7515 crit, Lifecycle & Concurrency Tests ────


def test_hotspot_fingerprint_stability_and_non_reversibility():
    spike_a = _synth_high_entropy_blob()
    spike_b = "Q4wE9rT2yU7iO1pA6sD3fG8hJ5kL0zX9cV2bN4mK7qW"
    prefix = "ordinary low entropy prose repeated " * 3
    suffix = " trailing ordinary plain words " * 3
    payload_a = prefix + spike_a + suffix
    payload_b = prefix + spike_b + suffix

    res_a1 = ENGINE.analyze_entropy(payload_a, window_size=32, window_step=16, entropy_threshold=4.5)
    res_a2 = ENGINE.analyze_entropy(payload_a, window_size=32, window_step=16, entropy_threshold=4.5)
    res_b = ENGINE.analyze_entropy(payload_b, window_size=32, window_step=16, entropy_threshold=4.5)

    assert res_a1["hotspot_count"] >= 1
    assert res_a1["hotspots"] == res_a2["hotspots"]

    for h in res_a1["hotspots"]:
        fp = h["fingerprint"]
        assert isinstance(fp, str) and len(fp) == 8
        assert all(c in "0123456789abcdef" for c in fp)
        chunk = payload_a[h["start"]:h["end"]]
        expected_fp = hashlib.sha256(chunk.encode("utf-8")).hexdigest()[:8]
        assert fp == expected_fp
        # Raw high-entropy spike must never appear verbatim in hotspot fingerprint or preview.
        assert spike_a not in fp
        assert spike_a not in h["preview"]

    # Distinct spikes yield distinct hotspot fingerprint sets.
    fps_a = {h["fingerprint"] for h in res_a1["hotspots"]}
    fps_b = {h["fingerprint"] for h in res_b["hotspots"]}
    assert fps_a != fps_b

    # Short input (len <= window_size) also produces a deterministic 8-char fingerprint.
    short_chunk = spike_a[:28]
    short_hs = ENGINE.sliding_window_hotspots(short_chunk, window_size=32, threshold=4.2)
    assert len(short_hs) == 1
    assert short_hs[0]["fingerprint"] == hashlib.sha256(short_chunk.encode("utf-8")).hexdigest()[:8]

    # Candidate entries also carry matching 8-char SHA-256 fingerprints without raw secret leaks.
    assert res_a1["candidate_count"] >= 1
    cand = res_a1["candidates"][0]
    assert cand["fingerprint"] == hashlib.sha256(spike_a.encode("utf-8")).hexdigest()[:8]
    assert spike_a not in json.dumps(res_a1)


def test_ignore_substrings_filtering_and_bounds_handling():
    spike_a = "Z9xC8vB7nM6aS5dF4gH3jK2lQ1wE0rT8yU"
    spike_b = "P1oI2uY3tR4eW5qA6sD7fG8hJ9kL0zX4cV"
    spacer = " " + ("low entropy filler text " * 5) + " "
    combined = spacer + spike_a + spacer + spike_b + spacer

    baseline = ENGINE.analyze_entropy(combined, window_size=32, window_step=8, entropy_threshold=4.5)
    assert baseline["hotspot_count"] >= 2

    # Filtering by spike_a substring removes hotspots containing spike_a while preserving spike_b.
    filtered = ENGINE.analyze_entropy(
        combined,
        window_size=32,
        window_step=8,
        entropy_threshold=4.5,
        ignore_substrings=[spike_a[:16], ""],
    )
    assert filtered["ignored_substrings_count"] == 1
    assert 0 < filtered["hotspot_count"] < baseline["hotspot_count"]
    for h in filtered["hotspots"]:
        assert spike_a[:16] not in combined[h["start"]:h["end"]]

    # Filtering both spikes suppresses all hotspots; empty string alone must never suppress hotspots.
    empty_only = ENGINE.analyze_entropy(
        combined,
        window_size=32,
        window_step=8,
        entropy_threshold=4.5,
        ignore_substrings=["", ""],
    )
    assert empty_only["ignored_substrings_count"] == 0
    assert empty_only["hotspot_count"] == baseline["hotspot_count"]

    both_ignored = ENGINE.analyze_entropy(
        spike_a[:28],
        window_size=32,
        entropy_threshold=4.2,
        ignore_substrings=[spike_a[:12]],
    )
    assert both_ignored["hotspot_count"] == 0

    # Engine direct API defensively caps at 32 items and 128 chars each.
    normalized = ENGINE.normalize_ignore_substrings([f"item_{i}_" + ("x" * 150) for i in range(45)])
    assert len(normalized) == ENGINE.MAX_IGNORE_SUBSTRINGS
    assert all(len(s) == ENGINE.MAX_IGNORE_SUBSTRING_LEN for s in normalized)

    # Tool handler enforces strict bounds and accepts valid lists up to 32 x 128 chars.
    ok_tool = json.loads(TOOLS.handle_entropy_analyze({
        "text": combined,
        "window_size": 32,
        "window_step": 8,
        "ignore_substrings": [spike_a[:16]],
    }))
    assert ok_tool["ok"] is True
    assert ok_tool["analysis"]["hotspot_count"] == filtered["hotspot_count"]

    max_valid = json.loads(TOOLS.handle_entropy_analyze({
        "text": "simple text",
        "ignore_substrings": ["a" * ENGINE.MAX_IGNORE_SUBSTRING_LEN for _ in range(ENGINE.MAX_IGNORE_SUBSTRINGS)],
    }))
    assert max_valid["ok"] is True

    for bad_val in (
        "not-a-list",
        [123],
        [f"s{i}" for i in range(ENGINE.MAX_IGNORE_SUBSTRINGS + 1)],
        ["x" * (ENGINE.MAX_IGNORE_SUBSTRING_LEN + 1)],
    ):
        err = json.loads(TOOLS.handle_entropy_analyze({"text": "ok", "ignore_substrings": bad_val}))
        assert err["ok"] is False
        assert err["error"]["code"] == "INVALID_ARGUMENT"


def test_jwt_clock_skew_seconds_clamping_and_exp_nbf_tolerance():
    now = 1750000000

    # Token expired 45 seconds ago.
    exp_tok = _make_jwt(
        {"alg": "RS256", "typ": "JWT"},
        {"sub": "u1", "iss": "issuer", "aud": "api", "iat": now - 600, "exp": now - 45},
    )
    r_zero = ENGINE.inspect_jwt(exp_tok, now_ts=now, clock_skew_seconds=0)
    assert r_zero["timestamps"]["clock_skew_seconds"] == 0
    assert r_zero["timestamps"]["is_expired"] is True
    assert "expired_token" in {f["id"] for f in r_zero["findings"]}

    r_exact = ENGINE.inspect_jwt(exp_tok, now_ts=now, clock_skew_seconds=45)
    assert r_exact["timestamps"]["clock_skew_seconds"] == 45
    assert r_exact["timestamps"]["is_expired"] is False
    assert "expired_token" not in {f["id"] for f in r_exact["findings"]}
    assert r_exact["risk_level"] == "clean"

    # Negative skew clamps to 0.
    r_neg = ENGINE.inspect_jwt(exp_tok, now_ts=now, clock_skew_seconds=-120)
    assert r_neg["timestamps"]["clock_skew_seconds"] == 0
    assert r_neg["timestamps"]["is_expired"] is True

    # Skew > 300 clamps to 300: 250s expired is tolerated, 400s expired is still flagged.
    exp_250 = _make_jwt(
        {"alg": "RS256"},
        {"sub": "u2", "iss": "issuer", "aud": "api", "iat": now - 600, "exp": now - 250},
    )
    r_250 = ENGINE.inspect_jwt(exp_250, now_ts=now, clock_skew_seconds=999)
    assert r_250["timestamps"]["clock_skew_seconds"] == 300
    assert r_250["timestamps"]["is_expired"] is False

    exp_400 = _make_jwt(
        {"alg": "RS256"},
        {"sub": "u3", "iss": "issuer", "aud": "api", "iat": now - 600, "exp": now - 400},
    )
    r_400 = ENGINE.inspect_jwt(exp_400, now_ts=now, clock_skew_seconds=999)
    assert r_400["timestamps"]["clock_skew_seconds"] == 300
    assert r_400["timestamps"]["is_expired"] is True
    assert "expired_token" in {f["id"] for f in r_400["findings"]}

    # nbf 120 seconds in the future: tolerated at skew=120, flagged at skew=60.
    nbf_tok = _make_jwt(
        {"alg": "ES256"},
        {"sub": "u4", "iss": "issuer", "aud": "api", "iat": now - 10, "nbf": now + 120, "exp": now + 3600},
    )
    r_nbf_fail = ENGINE.inspect_jwt(nbf_tok, now_ts=now, clock_skew_seconds=60)
    assert r_nbf_fail["timestamps"]["is_not_yet_valid"] is True
    assert "future_nbf" in {f["id"] for f in r_nbf_fail["findings"]}

    r_nbf_ok = ENGINE.inspect_jwt(nbf_tok, now_ts=now, clock_skew_seconds=120)
    assert r_nbf_ok["timestamps"]["is_not_yet_valid"] is False
    assert "future_nbf" not in {f["id"] for f in r_nbf_ok["findings"]}

    # Tool handler clamps ints and rejects non-int / bool.
    live_now = int(time.time())
    live_tok = _make_jwt(
        {"alg": "RS256"},
        {"sub": "u5", "iss": "issuer", "aud": "api", "iat": live_now - 60, "exp": live_now + 600},
    )
    clamped_hi = json.loads(TOOLS.handle_entropy_inspect_jwt({"token": live_tok, "clock_skew_seconds": 900}))
    assert clamped_hi["ok"] is True
    assert clamped_hi["jwt"]["timestamps"]["clock_skew_seconds"] == 300

    clamped_lo = json.loads(TOOLS.handle_entropy_inspect_jwt({"token": live_tok, "clock_skew_seconds": -15}))
    assert clamped_lo["ok"] is True
    assert clamped_lo["jwt"]["timestamps"]["clock_skew_seconds"] == 0

    for bad_skew in (True, "30", 12.5, [30]):
        bad_res = json.loads(TOOLS.handle_entropy_inspect_jwt({"token": live_tok, "clock_skew_seconds": bad_skew}))
        assert bad_res["ok"] is False
        assert bad_res["error"]["code"] == "INVALID_ARGUMENT"


def test_jwt_rfc7515_crit_header_validation_cases():
    now = 1750000000
    base_payload = {"sub": "u1", "iss": "issuer", "aud": "api", "iat": now - 30, "exp": now + 600}

    # 1. Structurally valid crit with matching custom extension header -> flagged as unsupported critical extension.
    valid_crit = _make_jwt({"alg": "RS256", "crit": ["x-tenant"], "x-tenant": "acme"}, base_payload)
    r_valid = ENGINE.inspect_jwt(valid_crit, now_ts=now)
    ids_valid = {f["id"] for f in r_valid["findings"]}
    assert "header_crit_present" in ids_valid
    assert "header_crit_unsupported" in ids_valid
    assert "header_crit_invalid" not in ids_valid
    assert "header_crit_standard_header" not in ids_valid
    assert "header_crit_missing_extension" not in ids_valid
    assert "header_crit_duplicate" not in ids_valid

    # 2. Invalid crit structures: empty list, non-list, empty string entry, whitespace entry, non-string entry.
    for bad_crit in ([], "x-tenant", 42, [""], ["   "], [123], ["x-ok", ""]):
        hdr: dict[str, Any] = {"alg": "RS256", "crit": bad_crit, "x-ok": "1"}
        res = ENGINE.inspect_jwt(_make_jwt(hdr, base_payload), now_ts=now)
        assert "header_crit_invalid" in {f["id"] for f in res["findings"]}, f"Failed for crit={bad_crit!r}"

    # 3. Every RFC 7515 standard JWS header name listed in crit is flagged as header_crit_standard_header.
    std_headers = ("alg", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty", "crit")
    for std_name in std_headers:
        hdr_std: dict[str, Any] = {"alg": "RS256", "crit": [std_name]}
        if std_name not in ("alg", "crit"):
            hdr_std[std_name] = "test-val"
        res_std = ENGINE.inspect_jwt(_make_jwt(hdr_std, base_payload), now_ts=now)
        ids_std = {f["id"] for f in res_std["findings"]}
        assert "header_crit_standard_header" in ids_std, f"Standard header {std_name!r} not flagged"
        assert "header_crit_unsupported" not in ids_std

    # 4. Listed extension header absent from JOSE header object -> header_crit_missing_extension.
    missing_tok = _make_jwt({"alg": "RS256", "crit": ["x-absent"]}, base_payload)
    r_missing = ENGINE.inspect_jwt(missing_tok, now_ts=now)
    ids_missing = {f["id"] for f in r_missing["findings"]}
    assert "header_crit_missing_extension" in ids_missing
    assert "header_crit_unsupported" not in ids_missing

    # 5. Duplicate entries in crit -> header_crit_duplicate.
    dup_tok = _make_jwt({"alg": "RS256", "crit": ["x-dup", "x-dup"], "x-dup": True}, base_payload)
    r_dup = ENGINE.inspect_jwt(dup_tok, now_ts=now)
    ids_dup = {f["id"] for f in r_dup["findings"]}
    assert {"header_crit_duplicate", "header_crit_unsupported"}.issubset(ids_dup)

    # 6. Control characters inside crit extension name are escaped in finding messages.
    ansi_tok = _make_jwt({"alg": "RS256", "crit": ["x-\x1b[31mext"]}, base_payload)
    r_ansi = ENGINE.inspect_jwt(ansi_tok, now_ts=now)
    for finding in r_ansi["findings"]:
        assert "\x1b" not in finding["message"]


def test_slash_command_entropy_mode_read_only(tmp_path: Path):
    stats_file = tmp_path / "plugin-data" / "entropy-shield" / "stats.json"

    # Passive default mode.
    ctx_passive = FakeCtx({
        "scan_tool_results": True,
        "redact_detected_secrets": False,
        "entropy_threshold": 4.5,
        "min_token_len": 24,
    })
    PLUGIN.register(ctx_passive)
    cmd = ctx_passive.commands["entropy"]["handler"]

    help_out = cmd("help")
    assert "/entropy mode" in help_out

    mode_passive = cmd("mode")
    assert "guard_mode=passive_audit" in mode_passive
    assert "scan_tool_results=True" in mode_passive
    assert "redact_detected_secrets=false" in mode_passive
    assert "entropy_threshold=4.5" in mode_passive
    assert "min_token_len=24" in mode_passive
    # Must NOT create stats.json or mutate config.
    assert not stats_file.exists()

    # Passing extra args to /entropy mode stays strictly read-only.
    mode_extra = cmd("mode active_redact")
    assert "read-only" in mode_extra
    assert "guard_mode=passive_audit" in mode_extra
    assert ctx_passive.config["redact_detected_secrets"] is False
    assert not stats_file.exists()

    # Active redaction mode with custom thresholds.
    ctx_active = FakeCtx({
        "scan_tool_results": True,
        "redact_detected_secrets": True,
        "entropy_threshold": 5.1,
        "min_token_len": 32,
    })
    PLUGIN.register(ctx_active)
    mode_active = ctx_active.commands["entropy"]["handler"]("mode")
    assert "guard_mode=active_redact" in mode_active
    assert "ctx.redact_text=bound" in mode_active
    assert "[ENTROPY_REDACTED]" in mode_active
    assert "entropy_threshold=5.1" in mode_active
    assert "min_token_len=32" in mode_active
    assert not stats_file.exists()

    # Disabled scanning mode.
    ctx_off = FakeCtx({"scan_tool_results": False, "redact_detected_secrets": True})
    PLUGIN.register(ctx_off)
    mode_off = ctx_off.commands["entropy"]["handler"]("mode")
    assert "guard_mode=disabled" in mode_off
    assert "scan_tool_results=False" in mode_off
    assert not stats_file.exists()


def test_hot_reload_register_unload_reregister_lifecycle():
    secret = _synth_provider_token()

    # Cycle 1: register passive context.
    ctx1 = FakeCtx({"scan_tool_results": True, "redact_detected_secrets": False, "entropy_threshold": 4.5})
    PLUGIN.register(ctx1)
    assert TOOLS.get_bound_ctx() is ctx1
    assert TOOLS.on_transform_tool_result(tool_name="terminal", result=f"k={secret}") is None
    assert "guard_mode=passive_audit" in ctx1.commands["entropy"]["handler"]("mode")

    # Unload cycle 1.
    assert len(ctx1.unload_callbacks) == 1
    ctx1.unload_callbacks[0]()
    assert TOOLS.get_bound_ctx() is None
    # Unbound hook stays safe and falls back to passive default.
    assert TOOLS.on_transform_tool_result(tool_name="terminal", result=f"k={secret}") is None

    # Cycle 2: hot-reload with active redaction and custom threshold.
    ctx2 = FakeCtx({"scan_tool_results": True, "redact_detected_secrets": True, "entropy_threshold": 4.8})
    PLUGIN.register(ctx2)
    assert TOOLS.get_bound_ctx() is ctx2
    assert "guard_mode=active_redact" in ctx2.commands["entropy"]["handler"]("mode")
    assert "entropy_threshold=4.8" in ctx2.commands["entropy"]["handler"]("mode")

    redacted = TOOLS.on_transform_tool_result(tool_name="terminal", result=f"k={secret}")
    assert isinstance(redacted, str)
    assert secret not in redacted
    assert ENGINE.ENTROPY_REDACTED_MARKER in redacted

    # Unload cycle 2 cleanly.
    ctx2.unload_callbacks[0]()
    assert TOOLS.get_bound_ctx() is None


def test_multi_profile_hermes_home_switching(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    profile_a = tmp_path / "profile_alpha"
    profile_b = tmp_path / "profile_beta"
    profile_a.mkdir()
    profile_b.mkdir()

    ctx = FakeCtx({"scan_tool_results": True, "redact_detected_secrets": False})
    PLUGIN.register(ctx)
    secret = _synth_provider_token()

    # Profile A records 2 scans.
    monkeypatch.setenv("HERMES_HOME", str(profile_a))
    TOOLS.on_transform_tool_result(tool_name="terminal", result=f"a1={secret}")
    TOOLS.on_transform_tool_result(tool_name="terminal", result=f"a2={secret}")
    res_a = json.loads(TOOLS.handle_entropy_shield_stats({}))
    assert res_a["ok"] is True
    assert res_a["stats"]["total_scans"] == 2
    assert str(profile_a) in res_a["stats_path"]
    assert not (profile_b / "plugin-data").exists()

    # Switch to Profile B -> completely isolated telemetry starting at 0.
    monkeypatch.setenv("HERMES_HOME", str(profile_b))
    res_b0 = json.loads(TOOLS.handle_entropy_shield_stats({}))
    assert res_b0["ok"] is True
    assert res_b0["stats"]["total_scans"] == 0
    assert str(profile_b) in res_b0["stats_path"]

    TOOLS.on_transform_tool_result(tool_name="web_extract", result=f"b1={secret}")
    res_b1 = json.loads(TOOLS.handle_entropy_shield_stats({}))
    assert res_b1["stats"]["total_scans"] == 1
    assert res_b1["stats"]["by_tool"].get("web_extract", 0) >= 1
    assert "terminal" not in res_b1["stats"]["by_tool"]

    # Switch back to Profile A -> original counts remain untouched.
    monkeypatch.setenv("HERMES_HOME", str(profile_a))
    res_a_again = json.loads(TOOLS.handle_entropy_shield_stats({}))
    assert res_a_again["stats"]["total_scans"] == 2
    assert "web_extract" not in res_a_again["stats"]["by_tool"]


def test_multithreaded_concurrent_tools_hook_and_mode():
    ctx = FakeCtx({"scan_tool_results": True, "redact_detected_secrets": True})
    PLUGIN.register(ctx)

    now = int(time.time())
    jwt_tok = _make_jwt(
        {"alg": "RS256", "crit": ["x-org"], "x-org": "nullai"},
        {"sub": "worker", "iss": "issuer", "aud": "api", "iat": now - 10, "exp": now - 20},
    )
    b64_blob = base64.b64encode(b"concurrent-decode-ok").decode("ascii")
    spike = _synth_high_entropy_blob()
    provider_tok = _synth_provider_token()

    errors: list[Exception] = []
    fingerprints_seen: set[str] = set()
    fp_lock = threading.Lock()
    workers = 6
    iterations = 8

    def _run_worker(worker_id: int) -> None:
        try:
            for step in range(iterations):
                an = json.loads(TOOLS.handle_entropy_analyze({"text": f"w{worker_id}_{step} {spike}"}))
                assert an["ok"] is True
                assert an["analysis"]["hotspot_count"] >= 1
                with fp_lock:
                    fingerprints_seen.add(an["analysis"]["candidates"][0]["fingerprint"])

                dec = json.loads(TOOLS.handle_entropy_deobfuscate({"text": b64_blob, "max_depth": 2}))
                assert dec["ok"] is True
                assert dec["deobfuscation"]["decoded_preview"] == "concurrent-decode-ok"

                jt = json.loads(TOOLS.handle_entropy_inspect_jwt({"token": jwt_tok, "clock_skew_seconds": 30}))
                assert jt["ok"] is True
                assert jt["jwt"]["timestamps"]["is_expired"] is False
                assert "header_crit_unsupported" in {f["id"] for f in jt["jwt"]["findings"]}

                mode_text = ctx.commands["entropy"]["handler"]("mode")
                assert "guard_mode=active_redact" in mode_text

                hook_out = TOOLS.on_transform_tool_result(
                    tool_name=f"worker_{worker_id}",
                    result=f"val={provider_tok}",
                )
                assert isinstance(hook_out, str) and provider_tok not in hook_out
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_run_worker, args=(i,)) for i in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20.0)

    assert not errors
    assert len(fingerprints_seen) == 1
    stats = STORAGE.load_stats()
    assert stats["total_scans"] == workers * iterations
    assert stats["total_redactions"] >= workers * iterations
