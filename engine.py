"""Pure-Python offline analysis engine for Hermes Entropy Shield.

Provides three zero-dependency stdlib capabilities:
1. Shannon entropy profiling, character-class telemetry, sliding-window hotspots,
   and high-entropy secret-candidate detection with benign-pattern exclusions.
2. Bounded, zero-execution recursive multi-layer deobfuscation
   (URL, Base64/Base64URL, hex escapes, Unicode escapes, HTML entities).
3. Offline RFC 7519 JWT header/payload inspection and security linting with
   automatic signature and sensitive-claim redaction.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import html
import json
import math
import re
import time
from collections import Counter
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote

MAX_INPUT_BYTES = 64 * 1024  # 64 KiB
MAX_OUTPUT_BYTES = 64 * 1024  # 64 KiB
MAX_EXPANSION_RATIO = 4.0
MIN_DEOBFUSCATE_DEPTH = 1
MAX_DEOBFUSCATE_DEPTH = 6
DEFAULT_DEOBFUSCATE_DEPTH = 4
DEFAULT_ENTROPY_THRESHOLD = 4.5
DEFAULT_MIN_TOKEN_LEN = 24
DEFAULT_WINDOW_SIZE = 32
DEFAULT_WINDOW_STEP = 16
MAX_HOTSPOTS = 24
MAX_CANDIDATES = 50
MAX_IGNORE_SUBSTRINGS = 32
MAX_IGNORE_SUBSTRING_LEN = 128
DEFAULT_CLOCK_SKEW_SECONDS = 0
MAX_CLOCK_SKEW_SECONDS = 300
MAX_JWT_JSON_DEPTH = 32
MAX_PEM_BLOCK_BYTES = 16 * 1024
ENTROPY_REDACTED_MARKER = "[ENTROPY_REDACTED]"

# Supported deobfuscation layers (canonical names and user-friendly aliases).
CANONICAL_LAYERS: tuple[str, ...] = (
    "url_decode",
    "html_entity",
    "unicode_escape",
    "hex_escape",
    "base64_decode",
)

LAYER_ALIASES: dict[str, str] = {
    "url": "url_decode",
    "url_decode": "url_decode",
    "html": "html_entity",
    "html_entity": "html_entity",
    "unicode": "unicode_escape",
    "unicode_escape": "unicode_escape",
    "hex": "hex_escape",
    "hex_escape": "hex_escape",
    "base64": "base64_decode",
    "b64": "base64_decode",
    "base64_decode": "base64_decode",
}

_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_BASE64_STD_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
_BASE64_URL_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=")
_B64URL_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_-]+$")

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_PURE_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_HEX_0X_DIGEST_RE = re.compile(r"^0[xX]([0-9a-fA-F]+)$")
_GIT_SHA_RE = re.compile(r"^git:[0-9a-fA-F]{40}$")
_COMMON_DIGEST_LENGTHS = frozenset({32, 40, 64, 128})
_SRI_DIGEST_RE = re.compile(
    r"^(md5|sha1|sha256|sha384|sha512|blake2b(?:256|512)?)-([A-Za-z0-9+/=_-]{20,128})$",
    re.IGNORECASE,
)
_SRI_BYTE_LENGTHS: dict[str, int] = {
    "md5": 16,
    "sha1": 20,
    "sha256": 32,
    "sha384": 48,
    "sha512": 64,
    "blake2b256": 32,
    "blake2b512": 64,
    "blake2b": 64,
}
_DATA_URI_BINARY_RE = re.compile(
    r"data:(?:(?:image|font|audio|video)/[A-Za-z0-9.+_-]+|"
    r"application/(?:octet-stream|pdf|wasm|font-[A-Za-z0-9._-]+|vnd\.[A-Za-z0-9._-]+))"
    r"(?:;[A-Za-z0-9=._+-]+)*;base64,[A-Za-z0-9+/=_-]+",
    re.IGNORECASE,
)
_B64_ASSET_MAGIC_PREFIXES: tuple[str, ...] = (
    "iVBORw0KGgo",  # PNG
    "/9j/4AAQ",     # JPEG
    "R0lGODlh",     # GIF89a
    "R0lGODdh",     # GIF87a
    "UklGR",        # RIFF/WebP
    "JVBERi0",      # PDF
)
_SSH_PUBKEY_B64_PREFIXES: tuple[str, ...] = (
    "AAAAB3NzaC1yc2E",            # ssh-rsa
    "AAAAC3NzaC1lZDI1NTE5",       # ssh-ed25519
    "AAAAE2VjZHNhLXNoYTIt",       # ecdsa-sha2-*
    "AAAAB3NzaC1kc3M",            # ssh-dss
    "AAAAGnNrLXNzaC1lZDI1NTE5",   # sk-ssh-ed25519
    "AAAAGnNrLWVjZHNhLXNoYTIt",   # sk-ecdsa-sha2-*
)
_DOTTED_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*){3,}$")
_BENIGN_PATH_EXTS: tuple[str, ...] = (
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".json", ".yaml", ".yml",
    ".toml", ".md", ".txt", ".html", ".htm", ".css", ".scss", ".svg", ".png", ".jpg",
    ".jpeg", ".gif", ".webp", ".ico", ".woff", ".woff2", ".rs", ".go", ".java", ".kt",
    ".c", ".cc", ".cpp", ".h", ".hpp", ".rb", ".php", ".sh", ".bash", ".zsh", ".sql",
    ".xml", ".lock", ".ini", ".cfg", ".conf",
)
_OWN_REDACTION_TOKENS = frozenset({"ENTROPY_REDACTED", "REDACTED_CLAIM", "REDACTED_SIG"})
_URL_PREFIX_RE = re.compile(r"^(?:https?|ftp|wss?|mailto|file)://", re.IGNORECASE)
_URL_USERINFO_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:[^/\s@]+@")
_WIN_PATH_RE = re.compile(r"^[A-Za-z]:\\")
_UNIX_PATH_RE = re.compile(r"^(?:/|\./|\.\./|~/)[A-Za-z0-9._/@-]+$")
_TOKEN_SCAN_RE = re.compile(r"[A-Za-z0-9_+/=.:~%@-]{12,}")
_HOME_PATH_LINUX_RE = re.compile(r"/home/[A-Za-z0-9._-]+")
_HOME_PATH_MACOS_RE = re.compile(r"/Users/[A-Za-z0-9._-]+")
_HOME_PATH_WIN_RE = re.compile(r"([A-Za-z]):\\Users\\[A-Za-z0-9._ -]+")
_PEM_BODY_CHAR_RE = re.compile(r"^[A-Za-z0-9+/=\s\\nr-]+$")

# Obfuscation signal regexes.
_URL_ENC_RUN_RE = re.compile(r"(?:%[0-9A-Fa-f]{2}){3,}")
_HEX_ESC_RUN_RE = re.compile(r"(?:\\x[0-9A-Fa-f]{2})+")
_UNICODE_ESC_RE = re.compile(r"\\u([0-9A-Fa-f]{4})|\\U([0-9A-Fa-f]{8})")
_HTML_ENTITY_RE = re.compile(r"&(?:#[0-9]{1,7}|#x[0-9A-Fa-f]{1,6}|[A-Za-z][A-Za-z0-9]{1,20});")
_EMBEDDED_B64_RE = re.compile(r"(?<![A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{24,}={0,2})(?![A-Za-z0-9+/_-])")

# Prefix descriptors built from neutral character tuples so static scanners do not
# mistake detector definitions for embedded credentials.
_PREFIX_SPECS: tuple[tuple[str, str, int], ...] = (
    ("provider_api_key", "".join(("s", "k", "-", "p", "r", "o", "j", "-")), 20),
    ("provider_api_key", "".join(("s", "k", "-", "a", "n", "t", "-")), 20),
    ("provider_api_key", "".join(("s", "k", "-", "l", "i", "v", "e", "_")), 20),
    ("provider_api_key", "".join(("s", "k", "-", "t", "e", "s", "t", "_")), 20),
    ("provider_api_key", "".join(("s", "k", "_")), 20),
    ("provider_api_key", "".join(("s", "k", "-")), 20),
    ("provider_api_key", "".join(("g", "h", "p", "_")), 20),
    ("provider_api_key", "".join(("g", "h", "o", "_")), 20),
    ("provider_api_key", "".join(("g", "h", "s", "_")), 20),
    ("provider_api_key", "".join(("g", "h", "u", "_")), 20),
    ("provider_api_key", "".join(("g", "i", "t", "h", "u", "b", "_", "p", "a", "t", "_")), 24),
    ("provider_api_key", "".join(("g", "l", "p", "a", "t", "-")), 20),
    ("provider_api_key", "".join(("x", "o", "x", "b", "-")), 20),
    ("provider_api_key", "".join(("x", "o", "x", "p", "-")), 20),
    ("provider_api_key", "".join(("A", "K", "I", "A")), 16),
    ("provider_api_key", "".join(("A", "S", "I", "A")), 16),
    ("provider_api_key", "".join(("A", "I", "z", "a")), 24),
    ("provider_api_key", "".join(("h", "f", "_")), 20),
    ("provider_api_key", "".join(("n", "p", "m", "_")), 20),
    ("provider_api_key", "".join(("p", "y", "p", "i", "-")), 20),
    ("provider_api_key", "".join(("w", "h", "s", "e", "c", "_")), 20),
)

_JWT_HEADER_PREFIX = "".join(("e", "y", "J"))
_PEM_DASHES = "-" * 5
_PEM_BEGIN_MARKER = "".join((_PEM_DASHES, "BEGIN "))
_PEM_PRIVATE_WORD = "".join(("PRIVATE", " ", "KEY"))
_PEM_END_MARKER = "".join((_PEM_DASHES, "END "))
_PEM_PRIVATE_BEGIN_RE = re.compile(
    re.escape(_PEM_BEGIN_MARKER) + r"[A-Z0-9 ]{0,40}" + re.escape(_PEM_PRIVATE_WORD) + r"[A-Z0-9 ]{0,16}" + re.escape(_PEM_DASHES)
)
_PEM_PRIVATE_END_RE = re.compile(
    re.escape(_PEM_END_MARKER) + r"[A-Z0-9 ]{0,40}" + re.escape(_PEM_PRIVATE_WORD) + r"[A-Z0-9 ]{0,16}" + re.escape(_PEM_DASHES)
)
_PUBLIC_PEM_LABELS = "|".join((
    "PUBLIC KEY",
    "RSA PUBLIC KEY",
    "EC PUBLIC KEY",
    "CERTIFICATE",
    "X509 CERTIFICATE",
    "TRUSTED CERTIFICATE",
    "CERTIFICATE REQUEST",
    "NEW CERTIFICATE REQUEST",
    "X509 CRL",
))
_PEM_PUBLIC_BEGIN_RE = re.compile(
    re.escape(_PEM_BEGIN_MARKER) + r"(" + _PUBLIC_PEM_LABELS + r")" + re.escape(_PEM_DASHES)
)
_PEM_PUBLIC_END_RE = re.compile(
    re.escape(_PEM_END_MARKER) + r"(?:" + _PUBLIC_PEM_LABELS + r")" + re.escape(_PEM_DASHES)
)

# Sensitive JWT payload key hints (case-insensitive substring match).
_SENSITIVE_CLAIM_HINTS: tuple[str, ...] = (
    "password",
    "passwd",
    "pwd",
    "ssn",
    "social_security",
    "secret",
    "private_key",
    "priv_key",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "credit_card",
    "card_number",
    "cvv",
    "pin",
    "seed_phrase",
    "mnemonic",
)

# Characters indicating path traversal, SQLi, or command injection inside JWT `kid`.
_KID_TRAVERSAL_MARKERS: tuple[str, ...] = ("..", "/", "\\", "\x00", "%00", "%2e", "%2f", "%5c")
_KID_INJECTION_RE = re.compile(r"['\";`|$\r\n]|--|/\*|\*/")

_KNOWN_SAFE_ALGS = frozenset({
    "RS256", "RS384", "RS512",
    "ES256", "ES384", "ES512",
    "PS256", "PS384", "PS512",
    "EdDSA",
})
_HMAC_ALGS = frozenset({"HS256", "HS384", "HS512"})

# Standard JWS Header Parameter names defined by RFC 7515 section 4.1.
_JWS_STANDARD_HEADERS = frozenset({
    "alg",
    "jku",
    "jwk",
    "kid",
    "x5u",
    "x5c",
    "x5t",
    "x5t#S256",
    "typ",
    "cty",
    "crit",
})

_SEVERITY_ORDER = {"clean": 0, "none": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
_SEVERITY_PENALTY = {"critical": 40, "high": 20, "medium": 10, "low": 5, "info": 0}


def truncate_utf8(text: str, max_bytes: int = MAX_INPUT_BYTES) -> tuple[str, bool, int]:
    """Truncate *text* cleanly on a UTF-8 boundary to at most *max_bytes* bytes."""
    raw = text.encode("utf-8", errors="replace")
    orig_len = len(raw)
    if orig_len <= max_bytes:
        return text, False, orig_len
    sliced = raw[:max_bytes]
    return sliced.decode("utf-8", errors="ignore"), True, orig_len


def slice_utf8_prefix(text: str, max_bytes: int = MAX_INPUT_BYTES) -> str:
    """Return the longest character prefix of *text* fitting in *max_bytes* UTF-8 bytes in O(max_bytes)."""
    if max_bytes <= 0 or not text:
        return ""
    # Fast path: every Unicode codepoint encodes to at most 4 UTF-8 bytes.
    if len(text) <= max_bytes // 4:
        return text
    # At most max_bytes characters can fit in max_bytes UTF-8 bytes.
    window = text[:max_bytes]
    total = 0
    cut = 0
    for ch in window:
        code = ord(ch)
        if code <= 0x7F:
            step = 1
        elif code <= 0x7FF:
            step = 2
        elif code <= 0xFFFF:
            step = 3
        else:
            step = 4
        if total + step > max_bytes:
            break
        total += step
        cut += 1
    return text[:cut]


def sanitize_control_chars(text: str, *, preserve_whitespace: bool = False) -> str:
    """Escape ASCII C0/DEL control characters (including NUL and ANSI ESC) safely."""
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if preserve_whitespace and ch in "\t\n\r":
            out.append(ch)
        elif code < 0x20 or code == 0x7F:
            if ch == "\n":
                out.append("\\n")
            elif ch == "\r":
                out.append("\\r")
            elif ch == "\t":
                out.append("\\t")
            else:
                out.append(f"\\x{code:02x}")
        else:
            out.append(ch)
    return "".join(out)


def scrub_home_paths(text: str) -> str:
    """Scrub OS home directory usernames on Linux, macOS, and Windows paths."""
    scrubbed = _HOME_PATH_LINUX_RE.sub("/home/<redacted>", text)
    scrubbed = _HOME_PATH_MACOS_RE.sub("/Users/<redacted>", scrubbed)
    scrubbed = _HOME_PATH_WIN_RE.sub(r"\1:\\Users\\<redacted>", scrubbed)
    return scrubbed


def shannon_entropy(text: str) -> float:
    """Compute character-level Shannon entropy in bits per character."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def byte_shannon_entropy(data: bytes) -> float:
    """Compute byte-level Shannon entropy in bits per byte."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def entropy_rating(score: float) -> str:
    """Map a Shannon entropy score (bits/char) to a descriptive tier."""
    if score < 3.0:
        return "low"
    if score < 4.0:
        return "moderate"
    if score < 4.5:
        return "elevated"
    if score < 5.2:
        return "high"
    return "very_high"


def classify_characters(text: str) -> dict[str, Any]:
    """Return character-class counts, ratios, and dominant encoding hint."""
    total_chars = len(text)
    total_bytes = len(text.encode("utf-8", errors="replace"))
    if total_chars == 0:
        return {
            "total_chars": 0,
            "total_bytes": 0,
            "unique_chars": 0,
            "hex_chars": 0,
            "hex_ratio": 0.0,
            "base64_chars": 0,
            "base64_ratio": 0.0,
            "ascii_printable": 0,
            "ascii_printable_ratio": 0.0,
            "ascii_control": 0,
            "whitespace": 0,
            "digits": 0,
            "uppercase": 0,
            "lowercase": 0,
            "symbols": 0,
            "non_ascii": 0,
            "non_ascii_ratio": 0.0,
            "dominant_encoding_hint": "empty",
        }

    hex_count = 0
    b64_std = 0
    b64_url = 0
    ascii_printable = 0
    ascii_control = 0
    whitespace = 0
    digits = 0
    uppercase = 0
    lowercase = 0
    symbols = 0
    non_ascii = 0

    for ch in text:
        code = ord(ch)
        if ch in _HEX_CHARS:
            hex_count += 1
        if ch in _BASE64_STD_CHARS:
            b64_std += 1
        if ch in _BASE64_URL_CHARS:
            b64_url += 1
        if code > 127:
            non_ascii += 1
        elif ch.isspace():
            whitespace += 1
            if 32 <= code <= 126:
                ascii_printable += 1
            else:
                ascii_control += 1
        elif 32 <= code <= 126:
            ascii_printable += 1
            if "0" <= ch <= "9":
                digits += 1
            elif "A" <= ch <= "Z":
                uppercase += 1
            elif "a" <= ch <= "z":
                lowercase += 1
            else:
                symbols += 1
        else:
            ascii_control += 1

    b64_count = max(b64_std, b64_url)
    hex_ratio = round(hex_count / total_chars, 4)
    b64_ratio = round(b64_count / total_chars, 4)
    ascii_ratio = round(ascii_printable / total_chars, 4)
    non_ascii_ratio = round(non_ascii / total_chars, 4)

    stripped = text.strip()
    if non_ascii_ratio > 0.15 or ascii_control / total_chars > 0.15:
        hint = "binary_or_non_ascii"
    elif stripped and all(c in _HEX_CHARS for c in stripped) and len(stripped) >= 8:
        hint = "hex"
    elif stripped and all(c in _BASE64_URL_CHARS for c in stripped) and ("-" in stripped or "_" in stripped):
        hint = "base64url"
    elif stripped and all(c in _BASE64_STD_CHARS for c in stripped) and len(stripped) >= 12:
        hint = "base64"
    else:
        hint = "ascii_text"

    return {
        "total_chars": total_chars,
        "total_bytes": total_bytes,
        "unique_chars": len(set(text)),
        "hex_chars": hex_count,
        "hex_ratio": hex_ratio,
        "base64_chars": b64_count,
        "base64_ratio": b64_ratio,
        "ascii_printable": ascii_printable,
        "ascii_printable_ratio": ascii_ratio,
        "ascii_control": ascii_control,
        "whitespace": whitespace,
        "digits": digits,
        "uppercase": uppercase,
        "lowercase": lowercase,
        "symbols": symbols,
        "non_ascii": non_ascii,
        "non_ascii_ratio": non_ascii_ratio,
        "dominant_encoding_hint": hint,
    }


def _token_char_classes(token: str) -> list[str]:
    classes: list[str] = []
    if any("a" <= c <= "z" for c in token):
        classes.append("lower")
    if any("A" <= c <= "Z" for c in token):
        classes.append("upper")
    if any("0" <= c <= "9" for c in token):
        classes.append("digit")
    if any(not c.isalnum() for c in token):
        classes.append("symbol")
    return classes


def _sha256_fingerprint(text: str) -> str:
    """Return an 8-character non-reversible SHA-256 hex fingerprint of *text*."""
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:8]


def _mask_token(token: str) -> str:
    """Return a non-recoverable masked representation of a secret-like token."""
    n = len(token)
    if n <= 8:
        return f"[masked len={n}]"
    digest = _sha256_fingerprint(token)
    return f"{token[:3]}...{token[-2:]} (len={n}, sha256_8={digest})"


def _is_jwt_shape(token: str) -> bool:
    parts = token.split(".")
    if len(parts) != 3:
        return False
    h, p, _s = parts
    if len(h) < 8 or len(p) < 8:
        return False
    if not (_B64URL_SEGMENT_RE.match(h) and _B64URL_SEGMENT_RE.match(p)):
        return False
    return h.startswith(_JWT_HEADER_PREFIX)


def _match_known_prefix(token: str) -> tuple[str, str] | None:
    for category, prefix, min_len in _PREFIX_SPECS:
        if token.startswith(prefix) and len(token) >= min_len:
            return category, prefix
    return None


def _strict_b64_decode_raw(compact: str) -> bytes | None:
    """Strictly decode standard Base64 or Base64URL without allowing mixed alphabets or bad padding."""
    if not compact or len(compact) % 4 == 1:
        return None
    has_std = "+" in compact or "/" in compact
    has_url = "-" in compact or "_" in compact
    if has_std and has_url:
        return None
    alphabet = _BASE64_URL_CHARS if has_url else _BASE64_STD_CHARS
    if not all(c in alphabet for c in compact):
        return None
    eq_idx = compact.find("=")
    if eq_idx != -1:
        trailing = compact[eq_idx:]
        if not all(c == "=" for c in trailing) or len(trailing) > 2 or len(compact) % 4 != 0:
            return None
        padded = compact
    else:
        padded = compact + ("=" * ((4 - len(compact) % 4) % 4))
    normalized = padded.replace("-", "+").replace("_", "/") if has_url else padded
    try:
        return base64.b64decode(normalized.encode("ascii"), validate=True)
    except (ValueError, binascii.Error):
        return None


def _is_sri_digest(token: str) -> bool:
    """Return True if *token* is a valid Subresource Integrity hash (e.g. sha384-...)."""
    m = _SRI_DIGEST_RE.match(token)
    if not m:
        return False
    alg = m.group(1).lower()
    raw = _strict_b64_decode_raw(m.group(2))
    if raw is None:
        return False
    expected = _SRI_BYTE_LENGTHS.get(alg)
    return expected is not None and len(raw) == expected


def _is_benign_token(token: str) -> bool:
    """Filter out benign UUIDs, URLs (without userinfo), paths, digests, SRI hashes, public keys, and asset blobs."""
    if token in _OWN_REDACTION_TOKENS:
        return True
    if _UUID_RE.match(token):
        return True
    if _URL_PREFIX_RE.match(token):
        return not bool(_URL_USERINFO_RE.match(token))
    if _WIN_PATH_RE.match(token) or _UNIX_PATH_RE.match(token):
        return True
    if _GIT_SHA_RE.match(token):
        return True
    m_0x = _HEX_0X_DIGEST_RE.match(token)
    if m_0x is not None and len(m_0x.group(1)) in _COMMON_DIGEST_LENGTHS:
        return True
    if _PURE_HEX_RE.match(token) and len(token) in _COMMON_DIGEST_LENGTHS:
        return True
    if _is_sri_digest(token):
        return True
    if _DOTTED_IDENT_RE.match(token):
        return True
    if token.count("/") >= 1 and not token.startswith(_JWT_HEADER_PREFIX):
        low = token.lower()
        if any(low.endswith(ext) for ext in _BENIGN_PATH_EXTS):
            return True
    if len(token) >= 32 and all(c in _BASE64_STD_CHARS for c in token):
        if token.startswith(_B64_ASSET_MAGIC_PREFIXES) or token.startswith(_SSH_PUBKEY_B64_PREFIXES):
            return True
    return False


def _extract_candidate_spans(text: str, min_token_len: int) -> list[tuple[int, int, str]]:
    """Yield candidate (start, end, token) spans, splitting key=value pairs cleanly."""
    spans: list[tuple[int, int, str]] = []
    seen_ranges: set[tuple[int, int]] = set()

    def _add(start: int, end: int, tok: str) -> None:
        tok_stripped = tok.strip(".,;:'\"()[]{}<>")
        if not tok_stripped:
            return
        lead = tok.find(tok_stripped)
        adj_start = start + lead
        adj_end = adj_start + len(tok_stripped)
        key = (adj_start, adj_end)
        if key not in seen_ranges:
            seen_ranges.add(key)
            spans.append((adj_start, adj_end, tok_stripped))

    for match in _TOKEN_SCAN_RE.finditer(text):
        raw_tok = match.group(0)
        raw_start = match.start()
        raw_end = match.end()

        # Check URL userinfo first before splitting on ':' or '='.
        if _URL_USERINFO_RE.match(raw_tok):
            _add(raw_start, raw_end, raw_tok)
            continue

        # If a whole URL has query params, inspect query values individually while skipping the URL root.
        if _URL_PREFIX_RE.match(raw_tok):
            continue

        # Split assignment-style tokens (e.g. token=VALUE or key:VALUE) unless base64 trailing '='.
        split_done = False
        for sep in ("=", ":"):
            idx = raw_tok.find(sep)
            if idx > 0:
                rhs = raw_tok[idx + 1:]
                # Do not split base64 padding at the end of a token.
                if sep == "=" and (not rhs or rhs == "="):
                    continue
                if _URL_USERINFO_RE.match(rhs):
                    _add(raw_start + idx + 1, raw_end, rhs)
                    split_done = True
                    break
                if _URL_PREFIX_RE.match(rhs):
                    split_done = True
                    break
                if len(rhs) >= min(min_token_len, 16):
                    _add(raw_start + idx + 1, raw_end, rhs)
                    split_done = True
                    break
        if not split_done:
            _add(raw_start, raw_end, raw_tok)

    return spans


def find_secret_candidates(
    text: str,
    *,
    entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD,
    min_token_len: int = DEFAULT_MIN_TOKEN_LEN,
) -> list[dict[str, Any]]:
    """Identify high-entropy secret-like tokens and structural credential markers."""
    candidates: list[dict[str, Any]] = []
    occupied: list[tuple[int, int]] = []

    def _overlaps(start: int, end: int) -> bool:
        return any(not (end <= s or start >= e) for s, e in occupied)

    # 1. Detect PEM private-key blocks cleanly across both raw newlines and JSON-escaped strings.
    for match in _PEM_PRIVATE_BEGIN_RE.finditer(text):
        if len(candidates) >= MAX_CANDIDATES:
            break
        idx = match.start()
        hdr_end = match.end()
        if _overlaps(idx, hdr_end):
            continue
        search_limit = min(len(text), hdr_end + MAX_PEM_BLOCK_BYTES)
        end_match = _PEM_PRIVATE_END_RE.search(text, hdr_end, search_limit)
        if end_match is not None and '"' not in text[hdr_end:end_match.start()]:
            block_end = end_match.end()
        else:
            # Truncated PEM block: stop before JSON string/object delimiters or double newlines
            # so redacting a truncated key inside JSON never corrupts enclosing structure.
            cap = min(len(text), hdr_end + 256)
            block_end = cap
            for delim in ('"', "'", "{", "}", "[", "]", "\n\n"):
                d_pos = text.find(delim, hdr_end, block_end)
                if d_pos != -1:
                    block_end = d_pos
            if block_end < hdr_end:
                block_end = hdr_end
        span_text = text[idx:block_end]
        candidates.append({
            "category": "pem_private_key",
            "severity": "critical",
            "start": idx,
            "end": block_end,
            "length": block_end - idx,
            "entropy": round(shannon_entropy(span_text), 4),
            "char_classes": _token_char_classes(span_text),
            "fingerprint": _sha256_fingerprint(span_text),
            "masked_preview": f"[PEM_BLOCK len={block_end - idx}]",
            "reason": "Private key block header detected",
        })
        occupied.append((idx, block_end))

    # 1b. Mark benign binary data URIs and public PEM blocks as excluded spans so their
    # high-entropy Base64 bodies do not trigger false positives (while guarding against
    # known secret prefixes smuggled inside them).
    for m in _DATA_URI_BINARY_RE.finditer(text):
        span = m.group(0)
        b64_part = span.partition(";base64,")[2]
        if len(b64_part) >= 12 and _match_known_prefix(b64_part) is None:
            occupied.append((m.start(), m.end()))

    for pub_m in _PEM_PUBLIC_BEGIN_RE.finditer(text):
        p_start = pub_m.start()
        p_hdr_end = pub_m.end()
        if _overlaps(p_start, p_hdr_end):
            continue
        end_pub = _PEM_PUBLIC_END_RE.search(text, p_hdr_end, min(len(text), p_hdr_end + MAX_PEM_BLOCK_BYTES))
        if end_pub is not None:
            body = text[p_hdr_end:end_pub.start()]
            if _PEM_BODY_CHAR_RE.match(body) and not any(
                pref in body for _cat, pref, _ml in _PREFIX_SPECS
            ):
                occupied.append((p_start, end_pub.end()))

    # 2. Scan candidate token spans.
    for start, end, token in _extract_candidate_spans(text, min_token_len):
        if len(candidates) >= MAX_CANDIDATES:
            break
        if _overlaps(start, end):
            continue

        tok_len = len(token)
        ent = shannon_entropy(token)
        classes = _token_char_classes(token)

        # URL with embedded credentials (scheme://user:pass@host)
        if _URL_USERINFO_RE.match(token):
            candidates.append({
                "category": "url_credentials",
                "severity": "high",
                "start": start,
                "end": end,
                "length": tok_len,
                "entropy": round(ent, 4),
                "char_classes": classes,
                "fingerprint": _sha256_fingerprint(token),
                "masked_preview": _mask_token(token),
                "reason": "URL contains embedded user:password credentials",
            })
            occupied.append((start, end))
            continue

        # RFC 7519 JWT shape
        if _is_jwt_shape(token):
            candidates.append({
                "category": "jwt_token",
                "severity": "high",
                "start": start,
                "end": end,
                "length": tok_len,
                "entropy": round(ent, 4),
                "char_classes": classes,
                "fingerprint": _sha256_fingerprint(token),
                "masked_preview": _mask_token(token),
                "reason": "Three-segment Base64URL JWT structure detected",
            })
            occupied.append((start, end))
            continue

        # Known secret prefix (always inspected even if length < min_token_len or hex-like)
        prefix_hit = _match_known_prefix(token)
        if prefix_hit is not None:
            category, _prefix = prefix_hit
            # Require reasonable entropy so repeated-character placeholders aren't false positives.
            if ent >= max(2.8, entropy_threshold - 1.5) and len(classes) >= 2:
                candidates.append({
                    "category": category,
                    "severity": "critical",
                    "start": start,
                    "end": end,
                    "length": tok_len,
                    "entropy": round(ent, 4),
                    "char_classes": classes,
                    "fingerprint": _sha256_fingerprint(token),
                    "masked_preview": _mask_token(token),
                    "reason": "Known provider secret prefix with high character diversity",
                })
                occupied.append((start, end))
            continue

        # Generic high-entropy token filtering.
        if tok_len < min_token_len:
            continue
        if _is_benign_token(token):
            continue
        if ent < entropy_threshold:
            continue

        # Require mixed character classes to filter prose/repeated patterns.
        has_alpha = "lower" in classes or "upper" in classes
        if len(classes) < 2 or not has_alpha:
            continue
        # If no digits and no symbols (pure mixed-case identifier like CamelCaseLongIdentifier),
        # require higher entropy (>= max(4.8, entropy_threshold + 0.3)).
        if "digit" not in classes and "symbol" not in classes and ent < max(4.8, entropy_threshold + 0.3):
            continue

        if _PURE_HEX_RE.match(token):
            cat = "high_entropy_hex_secret"
            reason = "High-entropy non-standard-digest hexadecimal token"
        elif all(c in _BASE64_STD_CHARS or c in _BASE64_URL_CHARS for c in token) and (
            len(classes) >= 3 or token.endswith("=")
        ):
            cat = "high_entropy_base64_secret"
            reason = "High-entropy Base64/Base64URL token"
        else:
            cat = "high_entropy_generic_secret"
            reason = "High-entropy mixed-class token exceeding configured threshold"

        sev = "high" if ent >= max(5.0, entropy_threshold + 0.4) else "medium"
        candidates.append({
            "category": cat,
            "severity": sev,
            "start": start,
            "end": end,
            "length": tok_len,
            "entropy": round(ent, 4),
            "char_classes": classes,
            "fingerprint": _sha256_fingerprint(token),
            "masked_preview": _mask_token(token),
            "reason": reason,
        })
        occupied.append((start, end))

    return candidates


def normalize_ignore_substrings(
    ignore_substrings: list[str] | tuple[str, ...] | None,
) -> tuple[str, ...]:
    """Return deduplicated, bounded non-empty ignore substrings (<=32 items, <=128 chars each)."""
    if not ignore_substrings:
        return ()
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in ignore_substrings:
        if len(cleaned) >= MAX_IGNORE_SUBSTRINGS:
            break
        if not isinstance(item, str) or not item:
            continue
        bounded = item[:MAX_IGNORE_SUBSTRING_LEN]
        if bounded not in seen:
            seen.add(bounded)
            cleaned.append(bounded)
    return tuple(cleaned)


def _contains_ignored(chunk: str, ignores: tuple[str, ...]) -> bool:
    return bool(ignores) and any(sub in chunk for sub in ignores)


def sliding_window_hotspots(
    text: str,
    *,
    window_size: int = DEFAULT_WINDOW_SIZE,
    step: int = DEFAULT_WINDOW_STEP,
    threshold: float = DEFAULT_ENTROPY_THRESHOLD,
    max_hotspots: int = MAX_HOTSPOTS,
    ignore_substrings: list[str] | tuple[str, ...] | None = None,
    redact_fn: Callable[[str], str] | None = None,
) -> list[dict[str, Any]]:
    """Locate sliding-window entropy spikes across bounded input text."""
    if not text:
        return []
    win = max(8, min(window_size, 512))
    stride = max(1, min(step, win))
    ignores = normalize_ignore_substrings(ignore_substrings)
    n = len(text)
    hotspots: list[dict[str, Any]] = []

    if n <= win:
        if not _contains_ignored(text, ignores):
            ent = shannon_entropy(text)
            if ent >= threshold:
                hotspots.append({
                    "start": 0,
                    "end": n,
                    "length": n,
                    "entropy": round(ent, 4),
                    "fingerprint": _sha256_fingerprint(text),
                    "preview": _safe_window_preview(text, redact_fn=redact_fn),
                })
        return hotspots

    pos = 0
    while pos < n and len(hotspots) < max_hotspots:
        end = min(n, pos + win)
        chunk = text[pos:end]
        if len(chunk) >= min(16, win) and not _contains_ignored(chunk, ignores):
            ent = shannon_entropy(chunk)
            if ent >= threshold:
                hotspots.append({
                    "start": pos,
                    "end": end,
                    "length": len(chunk),
                    "entropy": round(ent, 4),
                    "fingerprint": _sha256_fingerprint(chunk),
                    "preview": _safe_window_preview(chunk, redact_fn=redact_fn),
                })
        if end == n:
            break
        pos += stride
    return hotspots


def _safe_window_preview(chunk: str, *, redact_fn: Callable[[str], str] | None = None) -> str:
    """Return a scrubbed, short preview for a hotspot window without echoing raw secrets or control chars."""
    cleaned = sanitize_control_chars(chunk, preserve_whitespace=False)
    if redact_fn is not None:
        cleaned = _invoke_redact_fn(redact_fn, cleaned)
        cleaned = sanitize_control_chars(cleaned, preserve_whitespace=False)
    # Mask middle of high-entropy chunks so full secrets never appear in hotspot reports.
    if len(cleaned) > 12:
        return f"{cleaned[:4]}...{cleaned[-3:]} (len={len(chunk)})"
    return f"[window len={len(chunk)}]"


def detect_obfuscation_signals(text: str) -> list[dict[str, Any]]:
    """Detect common encoding/obfuscation signatures without executing anything."""
    signals: list[dict[str, Any]] = []
    url_hits = len(_URL_ENC_RUN_RE.findall(text))
    if url_hits:
        signals.append({"layer": "url_decode", "count": url_hits})

    hex_hits = len(_HEX_ESC_RUN_RE.findall(text))
    if hex_hits:
        signals.append({"layer": "hex_escape", "count": hex_hits})

    uni_hits = len(_UNICODE_ESC_RE.findall(text))
    if uni_hits >= 2:
        signals.append({"layer": "unicode_escape", "count": uni_hits})

    html_hits = len(_HTML_ENTITY_RE.findall(text))
    if html_hits >= 2:
        signals.append({"layer": "html_entity", "count": html_hits})

    b64_valid = 0
    for m in _EMBEDDED_B64_RE.finditer(text):
        blob = m.group(1)
        if _try_decode_base64_printable(blob) is not None:
            b64_valid += 1
            if b64_valid >= 10:
                break
    if b64_valid:
        signals.append({"layer": "base64_decode", "count": b64_valid})

    return signals


def analyze_entropy(
    text: str,
    *,
    entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD,
    min_token_len: int = DEFAULT_MIN_TOKEN_LEN,
    window_size: int = DEFAULT_WINDOW_SIZE,
    window_step: int = DEFAULT_WINDOW_STEP,
    ignore_substrings: list[str] | tuple[str, ...] | None = None,
    redact_fn: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """Run full Shannon entropy, character-class, hotspot, and secret-shape analysis."""
    bounded, truncated, orig_bytes = truncate_utf8(text, MAX_INPUT_BYTES)
    analyzed_bytes = len(bounded.encode("utf-8", errors="replace"))
    normalized_ignores = normalize_ignore_substrings(ignore_substrings)

    char_ent = shannon_entropy(bounded)
    b_ent = byte_shannon_entropy(bounded.encode("utf-8", errors="replace"))
    char_classes = classify_characters(bounded)
    candidates = find_secret_candidates(
        bounded,
        entropy_threshold=entropy_threshold,
        min_token_len=min_token_len,
    )
    hotspots = sliding_window_hotspots(
        bounded,
        window_size=window_size,
        step=window_step,
        threshold=entropy_threshold,
        ignore_substrings=normalized_ignores,
        redact_fn=redact_fn,
    )
    obfuscation = detect_obfuscation_signals(bounded)

    risk = "none"
    for cand in candidates:
        sev = cand["severity"]
        if _SEVERITY_ORDER.get(sev, 0) > _SEVERITY_ORDER.get(risk, 0):
            risk = sev
    if risk == "none" and obfuscation:
        risk = "low"

    return {
        "truncated": truncated,
        "original_bytes": orig_bytes,
        "analyzed_bytes": analyzed_bytes,
        "shannon_entropy": round(char_ent, 4),
        "byte_entropy": round(b_ent, 4),
        "entropy_rating": entropy_rating(char_ent),
        "entropy_threshold": entropy_threshold,
        "min_token_len": min_token_len,
        "ignored_substrings_count": len(normalized_ignores),
        "character_classes": char_classes,
        "hotspots": hotspots,
        "hotspot_count": len(hotspots),
        "candidates": candidates,
        "candidate_count": len(candidates),
        "obfuscation_signals": obfuscation,
        "risk_level": risk,
        "summary": (
            f"Shannon entropy {char_ent:.2f} bits/char ({entropy_rating(char_ent)}); "
            f"{len(candidates)} candidate secret(s), {len(hotspots)} hotspot(s), "
            f"{len(obfuscation)} obfuscation signal(s)."
        ),
    }


# ─── Safe Recursive Multi-Layer Deobfuscator ─────────────────────────────────


def _is_mostly_printable(text: str, min_ratio: float = 0.85) -> bool:
    if not text:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\t\n\r")
    return (printable / len(text)) >= min_ratio


def _try_decode_base64_printable(text: str) -> str | None:
    """Decode a strictly valid Base64 or Base64URL string if it yields printable UTF-8 text."""
    compact = re.sub(r"\s+", "", text)
    if len(compact) < 8 or len(compact) % 4 == 1:
        return None
    if _PURE_HEX_RE.match(compact) and len(compact) in _COMMON_DIGEST_LENGTHS:
        return None
    raw = _strict_b64_decode_raw(compact)
    if not raw or len(raw) > MAX_OUTPUT_BYTES:
        return None
    if b"\x00" in raw:
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if decoded == text or not _is_mostly_printable(decoded):
        return None
    return decoded


def _decode_url_layer(text: str) -> str | None:
    if "%" not in text or not re.search(r"%[0-9A-Fa-f]{2}", text):
        return None
    decoded = unquote(text)
    return decoded if decoded != text else None


def _decode_html_layer(text: str) -> str | None:
    if "&" not in text or not _HTML_ENTITY_RE.search(text):
        return None
    decoded = html.unescape(text)
    return decoded if decoded != text else None


def _decode_unicode_escape_layer(text: str) -> str | None:
    if "\\u" not in text and "\\U" not in text:
        return None
    if not _UNICODE_ESC_RE.search(text):
        return None

    def _replace(match: re.Match[str]) -> str:
        hex_code = match.group(1) or match.group(2)
        codepoint = int(hex_code, 16)
        if 0 <= codepoint <= 0x10FFFF and not (0xD800 <= codepoint <= 0xDFFF):
            return chr(codepoint)
        return match.group(0)

    decoded = _UNICODE_ESC_RE.sub(_replace, text)
    return decoded if decoded != text else None


def _decode_hex_escape_layer(text: str) -> str | None:
    # Mode 1: \xHH escape sequences (decoded as UTF-8 runs).
    if "\\x" in text and _HEX_ESC_RUN_RE.search(text):
        def _replace_run(match: re.Match[str]) -> str:
            pairs = re.findall(r"\\x([0-9A-Fa-f]{2})", match.group(0))
            raw = bytes(int(p, 16) for p in pairs)
            return raw.decode("utf-8", errors="replace")

        decoded = _HEX_ESC_RUN_RE.sub(_replace_run, text)
        return decoded if decoded != text else None

    # Mode 2: Continuous even-length hex string (optional 0x prefix) yielding printable UTF-8.
    stripped = text.strip()
    if stripped.lower().startswith("0x"):
        stripped = stripped[2:]
    if len(stripped) >= 16 and len(stripped) % 2 == 0 and _PURE_HEX_RE.match(stripped):
        try:
            raw = bytes.fromhex(stripped)
            if b"\x00" in raw:
                return None
            decoded = raw.decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return None
        if decoded != text and _is_mostly_printable(decoded):
            return decoded
    return None


def _decode_base64_layer(text: str) -> str | None:
    return _try_decode_base64_printable(text)


_LAYER_DECODERS: dict[str, Callable[[str], str | None]] = {
    "url_decode": _decode_url_layer,
    "html_entity": _decode_html_layer,
    "unicode_escape": _decode_unicode_escape_layer,
    "hex_escape": _decode_hex_escape_layer,
    "base64_decode": _decode_base64_layer,
}


def normalize_layers(layers: list[str] | None) -> tuple[list[str], list[str]]:
    """Resolve user-supplied layer names to canonical order; returns (valid, invalid)."""
    if not layers:
        return list(CANONICAL_LAYERS), []
    resolved: list[str] = []
    invalid: list[str] = []
    for item in layers:
        key = str(item).strip().lower()
        canon = LAYER_ALIASES.get(key)
        if canon is None:
            invalid.append(str(item))
        elif canon not in resolved:
            resolved.append(canon)
    return resolved, invalid


def deobfuscate_text(
    text: str,
    *,
    max_depth: int = DEFAULT_DEOBFUSCATE_DEPTH,
    layers: list[str] | None = None,
    redact_fn: Callable[[str], str] | None = None,
    max_expansion_ratio: float = MAX_EXPANSION_RATIO,
) -> dict[str, Any]:
    """Recursively peel encoding layers safely without executing any code.

    Enforces 64 KiB input/output caps, an expansion-ratio ceiling against
    decompression/entity-expansion bombs, bounded recursion depth, and cycle detection.
    """
    depth_limit = max(MIN_DEOBFUSCATE_DEPTH, min(int(max_depth), MAX_DEOBFUSCATE_DEPTH))
    active_layers, _ = normalize_layers(layers)
    ratio_limit = max(1.0, float(max_expansion_ratio)) if math.isfinite(float(max_expansion_ratio)) else MAX_EXPANSION_RATIO

    current, input_truncated, orig_bytes = truncate_utf8(text, MAX_INPUT_BYTES)
    initial_ent = shannon_entropy(current)
    output_truncated = False

    if not current:
        return {
            "input_truncated": False,
            "output_truncated": False,
            "original_bytes": 0,
            "expansion_ratio": 0.0,
            "layers_peeled": 0,
            "max_depth": depth_limit,
            "stopped_reason": "empty_input",
            "initial_entropy": 0.0,
            "final_entropy": 0.0,
            "changed": False,
            "trace": [],
            "decoded_preview": "",
        }

    analyzed_bytes = max(1, len(current.encode("utf-8", errors="replace")))
    expansion_cap_bytes = max(64, int(math.ceil(analyzed_bytes * ratio_limit)))
    effective_max_bytes = min(MAX_OUTPUT_BYTES, expansion_cap_bytes)

    trace: list[dict[str, Any]] = []
    seen_digests: set[str] = {hashlib.sha256(current.encode("utf-8", errors="replace")).hexdigest()}
    stopped_reason = "no_more_layers"

    for depth in range(1, depth_limit + 1):
        step_applied = False
        for layer_name in active_layers:
            decoder = _LAYER_DECODERS[layer_name]
            decoded = decoder(current)
            if decoded is None or decoded == current:
                continue

            bounded_out, was_cut, decoded_bytes = truncate_utf8(decoded, effective_max_bytes)
            digest = hashlib.sha256(bounded_out.encode("utf-8", errors="replace")).hexdigest()
            if digest in seen_digests:
                stopped_reason = "cycle_detected"
                step_applied = False
                break

            ent_before = shannon_entropy(current)
            ent_after = shannon_entropy(bounded_out)
            safe_step_preview = _scrub_preview(bounded_out[:200], redact_fn=redact_fn)
            trace.append({
                "depth": depth,
                "layer": layer_name,
                "input_len": len(current),
                "output_len": len(bounded_out),
                "entropy_before": round(ent_before, 4),
                "entropy_after": round(ent_after, 4),
                "preview": safe_step_preview,
            })
            seen_digests.add(digest)
            current = bounded_out
            step_applied = True
            if was_cut:
                output_truncated = True
                if decoded_bytes > expansion_cap_bytes and expansion_cap_bytes < MAX_OUTPUT_BYTES:
                    stopped_reason = "expansion_limit_reached"
                else:
                    stopped_reason = "output_limit_reached"
            break

        if output_truncated or stopped_reason == "cycle_detected":
            break
        if not step_applied:
            stopped_reason = "no_more_layers"
            break
        if depth == depth_limit:
            stopped_reason = "max_depth_reached"

    final_bytes = len(current.encode("utf-8", errors="replace"))
    final_ent = shannon_entropy(current)
    safe_final = _scrub_preview(current, redact_fn=redact_fn)
    return {
        "input_truncated": input_truncated,
        "output_truncated": output_truncated,
        "original_bytes": orig_bytes,
        "expansion_ratio": round(final_bytes / analyzed_bytes, 4),
        "layers_peeled": len(trace),
        "max_depth": depth_limit,
        "stopped_reason": stopped_reason,
        "initial_entropy": round(initial_ent, 4),
        "final_entropy": round(final_ent, 4),
        "changed": len(trace) > 0,
        "trace": trace,
        "decoded_preview": safe_final,
    }


def _scrub_preview(text: str, *, redact_fn: Callable[[str], str] | None = None) -> str:
    """Scrub secret-shaped credentials from previews while keeping benign decoded text readable."""
    out = _invoke_redact_fn(redact_fn, text) if redact_fn is not None else text
    candidates = find_secret_candidates(out)
    # Only redact known-prefix credentials, PEM blocks, URL credentials, or JWTs inside decoded previews
    # so benign high-entropy payloads remain inspectable unless clearly credential-shaped.
    strict_cats = {"provider_api_key", "pem_private_key", "url_credentials"}
    strict_spans = [c for c in candidates if c["category"] in strict_cats]
    if strict_spans:
        out = _replace_spans(out, strict_spans, ENTROPY_REDACTED_MARKER)
    return out


# ─── Offline RFC 7519 JWT Inspector & Linter ─────────────────────────────────


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not allowed in JWT: {token!r}")


def _b64url_decode_bytes(segment: str) -> bytes:
    if not segment or not _B64URL_SEGMENT_RE.match(segment):
        raise ValueError("Segment contains non-Base64URL characters or is empty")
    if len(segment) % 4 == 1:
        raise ValueError("Malformed Base64URL segment: invalid length (mod 4 == 1)")
    pad = "=" * ((4 - len(segment) % 4) % 4)
    normalized = (segment + pad).replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(normalized.encode("ascii"), validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError(f"Invalid Base64URL encoding: {exc}") from exc


def _b64url_decode_json_object(segment: str, label: str) -> dict[str, Any]:
    raw = _b64url_decode_bytes(segment)
    try:
        parsed = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
    except RecursionError as exc:
        raise ValueError(f"JWT {label} JSON nesting exceeds maximum safe depth") from exc
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"JWT {label} is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"JWT {label} must decode to a JSON object")
    return parsed


def _format_unix_iso(ts: int | float) -> str | None:
    try:
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat()
    except (OSError, OverflowError, ValueError):
        return None


def _is_numeric_claim(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))


def _scan_sensitive_claims(
    obj: Any,
    prefix: str = "",
    *,
    depth: int = 0,
    redact_fn: Callable[..., str] | None = None,
) -> tuple[Any, list[str], bool]:
    """Deep-copy payload while finding/masking sensitive claim keys and bounding JSON nesting depth."""
    hits: list[str] = []
    if depth >= MAX_JWT_JSON_DEPTH:
        return "[MAX_DEPTH_TRUNCATED]", hits, True
    depth_exceeded = False
    if isinstance(obj, dict):
        sanitized: dict[str, Any] = {}
        for key, val in obj.items():
            key_str = str(key)
            path = f"{prefix}.{key_str}" if prefix else key_str
            lowered = key_str.lower()
            if any(hint in lowered for hint in _SENSITIVE_CLAIM_HINTS):
                hits.append(path)
                sanitized[key_str] = "[REDACTED_CLAIM]"
            else:
                clean_val, sub_hits, sub_exceeded = _scan_sensitive_claims(
                    val, path, depth=depth + 1, redact_fn=redact_fn
                )
                sanitized[key_str] = clean_val
                hits.extend(sub_hits)
                depth_exceeded = depth_exceeded or sub_exceeded
        return sanitized, hits, depth_exceeded
    if isinstance(obj, list):
        sanitized_list: list[Any] = []
        for idx, item in enumerate(obj):
            clean_item, sub_hits, sub_exceeded = _scan_sensitive_claims(
                item, f"{prefix}[{idx}]", depth=depth + 1, redact_fn=redact_fn
            )
            sanitized_list.append(clean_item)
            hits.extend(sub_hits)
            depth_exceeded = depth_exceeded or sub_exceeded
        return sanitized_list, hits, depth_exceeded
    if isinstance(obj, str) and redact_fn is not None:
        return _invoke_redact_fn(redact_fn, obj), hits, False
    return obj, hits, False


def _sanitize_header_values(obj: Any, *, depth: int = 0, redact_fn: Callable[..., str] | None = None) -> Any:
    """Copy JWT header safely with bounded depth and optional ctx.redact_text on string leaves."""
    if depth >= MAX_JWT_JSON_DEPTH:
        return "[MAX_DEPTH_TRUNCATED]"
    if isinstance(obj, dict):
        return {str(k): _sanitize_header_values(v, depth=depth + 1, redact_fn=redact_fn) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sanitize_header_values(v, depth=depth + 1, redact_fn=redact_fn) for v in obj]
    if isinstance(obj, str) and redact_fn is not None:
        return _invoke_redact_fn(redact_fn, obj)
    return obj


def _redact_signature(sig: str) -> dict[str, Any]:
    """Never echo raw JWT signature bytes; return length, validity, and short non-reversible digest."""
    if not sig:
        return {
            "present": False,
            "valid_encoding": True,
            "encoded_length": 0,
            "byte_length": 0,
            "redacted": "[EMPTY]",
        }
    valid_encoding = True
    try:
        byte_len = len(_b64url_decode_bytes(sig))
    except ValueError:
        byte_len = 0
        valid_encoding = False
    digest = hashlib.sha256(sig.encode("utf-8", errors="replace")).hexdigest()[:8]
    return {
        "present": True,
        "valid_encoding": valid_encoding,
        "encoded_length": len(sig),
        "byte_length": byte_len,
        "redacted": f"[REDACTED_SIG len={len(sig)} sha256_8={digest}]",
    }


def inspect_jwt(
    token: str,
    *,
    now_ts: float | None = None,
    clock_skew_seconds: int = DEFAULT_CLOCK_SKEW_SECONDS,
    redact_fn: Callable[..., str] | None = None,
) -> dict[str, Any]:
    """Decode and security-lint an RFC 7519/7515 JWT completely offline."""
    if isinstance(clock_skew_seconds, bool) or not isinstance(clock_skew_seconds, int):
        raise ValueError("clock_skew_seconds must be an integer")
    skew = max(0, min(clock_skew_seconds, MAX_CLOCK_SKEW_SECONDS))

    raw = token.strip()
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()
    if not raw:
        raise ValueError("JWT input is empty")
    if len(raw.encode("utf-8", errors="replace")) > MAX_INPUT_BYTES:
        raise ValueError("JWT input exceeds 64 KiB safety limit")

    parts = raw.split(".")
    if len(parts) != 3:
        raise ValueError(
            f"Malformed JWT: expected 3 dot-separated segments (header.payload.signature), got {len(parts)}"
        )

    header_seg, payload_seg, sig_seg = parts
    header = _b64url_decode_json_object(header_seg, "header")
    payload = _b64url_decode_json_object(payload_seg, "payload")
    sig_info = _redact_signature(sig_seg)

    now = float(time.time() if now_ts is None else now_ts)
    findings: list[dict[str, str]] = []

    def _add(fid: str, severity: str, field: str, message: str, recommendation: str) -> None:
        findings.append({
            "id": fid,
            "severity": severity,
            "field": field,
            "message": message,
            "recommendation": recommendation,
        })

    # 1. Algorithm checks
    alg = header.get("alg")
    if alg is None or not isinstance(alg, str) or not alg.strip():
        _add(
            "alg_missing",
            "critical",
            "header.alg",
            "JWT header is missing a valid 'alg' field.",
            "Enforce an explicit allowlisted asymmetric or vetted algorithm server-side.",
        )
    elif alg.strip().lower() == "none":
        _add(
            "alg_none",
            "critical",
            "header.alg",
            "JWT declares alg='none' (unsigned token / algorithm-none bypass risk).",
            "Reject alg='none' unconditionally and pin expected algorithms in verification config.",
        )
    elif alg in _HMAC_ALGS:
        _add(
            "alg_symmetric_hmac",
            "info",
            "header.alg",
            f"JWT uses symmetric HMAC ({alg}); vulnerable to RS->HS key confusion if verifier does not pin alg.",
            "Pin allowed algorithms explicitly and use >=256-bit random HMAC secrets.",
        )
    elif alg not in _KNOWN_SAFE_ALGS:
        _add(
            "alg_unrecognized",
            "medium",
            "header.alg",
            f"JWT uses non-standard or uncommon algorithm {alg!r}.",
            "Verify whether this algorithm is vetted and explicitly allowlisted.",
        )

    # 2. Empty or malformed signature check
    if not sig_info["present"]:
        _add(
            "empty_signature",
            "critical",
            "signature",
            "JWT signature segment is empty (token is unsigned).",
            "Reject unsigned tokens unless integrity is guaranteed by an outer authenticated channel.",
        )
    elif not sig_info["valid_encoding"]:
        _add(
            "malformed_signature",
            "high",
            "signature",
            "JWT signature segment is not valid unpadded Base64URL.",
            "Reject tokens with malformed Base64URL signature segments per RFC 7515.",
        )

    # 3. Header hardening checks (jku, x5u, jwk, kid, crit)
    if "jku" in header:
        _add(
            "header_jku_external",
            "critical",
            "header.jku",
            "Header contains 'jku' (JWK Set URL), enabling SSRF or attacker-hosted key injection.",
            "Ignore or strictly allowlist 'jku' origins and pin trusted JWKS endpoints out-of-band.",
        )
    if "x5u" in header:
        _add(
            "header_x5u_external",
            "critical",
            "header.x5u",
            "Header contains 'x5u' (X.509 URL), enabling SSRF or attacker-controlled certificate injection.",
            "Reject untrusted 'x5u' headers and load verification certificates from local trust stores.",
        )
    if "jwk" in header:
        _add(
            "header_jwk_embedded",
            "high",
            "header.jwk",
            "Header embeds an inline 'jwk' key, which can allow self-signed token forgery if trusted blindly.",
            "Never verify a JWT using an untrusted inline 'jwk' from the token header.",
        )
    if "kid" in header:
        kid = header.get("kid")
        if not isinstance(kid, str):
            _add(
                "header_kid_type",
                "medium",
                "header.kid",
                "Header 'kid' is not a string.",
                "Validate 'kid' against a strict identifier regex (e.g. ^[A-Za-z0-9_-]{1,64}$).",
            )
        else:
            kid_low = kid.lower()
            has_traversal = any(m in kid_low for m in _KID_TRAVERSAL_MARKERS)
            has_inj = bool(_KID_INJECTION_RE.search(kid))
            if has_traversal or has_inj:
                _add(
                    "header_kid_injection",
                    "critical",
                    "header.kid",
                    "Header 'kid' contains path-traversal or injection metacharacters.",
                    "Treat 'kid' as untrusted input; resolve against an in-memory map, never file paths or SQL.",
                )
    if "crit" in header:
        _add(
            "header_crit_present",
            "info",
            "header.crit",
            "Header declares 'crit' critical extensions; verifiers must validate and understand every listed header per RFC 7515 section 4.1.11.",
            "Ensure the verifier validates 'crit' syntax and rejects unknown critical extensions per RFC 7515 section 4.1.11.",
        )
        crit_val = header.get("crit")
        if not isinstance(crit_val, list) or len(crit_val) == 0:
            _add(
                "header_crit_invalid",
                "high",
                "header.crit",
                "Header 'crit' must be a non-empty JSON array of non-empty strings (violates RFC 7515 section 4.1.11).",
                "Reject tokens with malformed or empty 'crit' header parameters.",
            )
        else:
            invalid_items = [x for x in crit_val if not isinstance(x, str) or not x.strip()]
            if invalid_items:
                _add(
                    "header_crit_invalid",
                    "high",
                    "header.crit",
                    "Header 'crit' contains non-string or empty extension header name(s) (violates RFC 7515 section 4.1.11).",
                    "Reject tokens whose 'crit' array contains empty or non-string entries.",
                )

            valid_names = [x for x in crit_val if isinstance(x, str) and x.strip()]
            if len(set(valid_names)) != len(valid_names):
                _add(
                    "header_crit_duplicate",
                    "medium",
                    "header.crit",
                    "Header 'crit' contains duplicate extension header name(s) (violates RFC 7515 section 4.1.11).",
                    "Reject tokens with duplicate header names inside 'crit'.",
                )

            std_violations = sorted({name for name in valid_names if name in _JWS_STANDARD_HEADERS})
            if std_violations:
                safe_std = ", ".join(sanitize_control_chars(n) for n in std_violations[:10])
                _add(
                    "header_crit_standard_header",
                    "high",
                    "header.crit",
                    f"Header 'crit' illegally lists standard JWS header name(s): {safe_std} (violates RFC 7515 section 4.1.11).",
                    "Remove standard JWS header names from 'crit' and reject non-compliant tokens.",
                )

            missing_ext = sorted({
                name for name in valid_names
                if name not in _JWS_STANDARD_HEADERS and name not in header
            })
            if missing_ext:
                safe_missing = ", ".join(sanitize_control_chars(n) for n in missing_ext[:10])
                _add(
                    "header_crit_missing_extension",
                    "high",
                    "header.crit",
                    f"Header 'crit' references extension header(s) absent from the JOSE header: {safe_missing} (violates RFC 7515 section 4.1.11).",
                    "Reject tokens whose 'crit' parameter references headers missing from the JWS header object.",
                )

            present_ext = sorted({
                name for name in valid_names
                if name not in _JWS_STANDARD_HEADERS and name in header
            })
            if present_ext:
                safe_ext = ", ".join(sanitize_control_chars(n) for n in present_ext[:10])
                _add(
                    "header_crit_unsupported",
                    "medium",
                    "header.crit",
                    f"Header 'crit' requires unsupported critical extension(s): {safe_ext} (RFC 7515 section 4.1.11).",
                    "Reject tokens declaring critical extensions that the verifier does not explicitly implement.",
                )

    # 4. Registered time & audience claims (exp, nbf, iat, iss, aud)
    timestamps: dict[str, Any] = {
        "now_iso": _format_unix_iso(now),
        "clock_skew_seconds": skew,
        "exp_iso": None,
        "nbf_iso": None,
        "iat_iso": None,
        "is_expired": None,
        "is_not_yet_valid": None,
        "ttl_seconds": None,
    }

    if "exp" not in payload:
        _add(
            "missing_exp",
            "high",
            "payload.exp",
            "Token is missing 'exp' (expiration) claim and will never expire.",
            "Always set a short-lived 'exp' claim on access tokens.",
        )
    else:
        exp_val = payload["exp"]
        if not _is_numeric_claim(exp_val):
            _add(
                "invalid_exp",
                "high",
                "payload.exp",
                "Claim 'exp' is not a valid numeric Unix timestamp.",
                "Emit 'exp' as an integer NumericDate per RFC 7519.",
            )
        else:
            exp_f = float(exp_val)
            timestamps["exp_iso"] = _format_unix_iso(exp_f)
            delta = exp_f - now
            timestamps["ttl_seconds"] = round(delta, 2)
            is_expired = (delta + skew) < 0
            timestamps["is_expired"] = is_expired
            if is_expired:
                skew_note = f"; exceeds {skew}s clock skew tolerance" if skew > 0 else ""
                _add(
                    "expired_token",
                    "medium",
                    "payload.exp",
                    f"Token expired {int(abs(delta))}s ago ({timestamps['exp_iso']}{skew_note}).",
                    "Reject expired tokens and require re-authentication or refresh.",
                )
            elif delta > 90 * 86400:
                _add(
                    "long_lived_token",
                    "low",
                    "payload.exp",
                    f"Token lifetime exceeds 90 days (TTL {int(delta // 86400)} days).",
                    "Use short-lived access tokens paired with revocable refresh tokens.",
                )

    if "nbf" in payload:
        nbf_val = payload["nbf"]
        if not _is_numeric_claim(nbf_val):
            _add(
                "invalid_nbf",
                "medium",
                "payload.nbf",
                "Claim 'nbf' is not a valid numeric Unix timestamp.",
                "Emit 'nbf' as an integer NumericDate per RFC 7519.",
            )
        else:
            nbf_f = float(nbf_val)
            timestamps["nbf_iso"] = _format_unix_iso(nbf_f)
            not_yet = nbf_f > (now + skew)
            timestamps["is_not_yet_valid"] = not_yet
            if not_yet:
                skew_note = f"; exceeds {skew}s clock skew tolerance" if skew > 0 else ""
                _add(
                    "future_nbf",
                    "medium",
                    "payload.nbf",
                    f"Token is not yet valid ('nbf' is {int(nbf_f - now)}s in the future{skew_note}).",
                    "Reject tokens prior to their 'nbf' timestamp (allowing only bounded clock skew).",
                )

    if "iat" not in payload:
        _add(
            "missing_iat",
            "low",
            "payload.iat",
            "Claim 'iat' (issued-at) is missing.",
            "Include 'iat' to support token age auditing and revocation cutoffs.",
        )
    else:
        iat_val = payload["iat"]
        if not _is_numeric_claim(iat_val):
            _add(
                "invalid_iat",
                "low",
                "payload.iat",
                "Claim 'iat' is not a valid numeric Unix timestamp.",
                "Emit 'iat' as an integer NumericDate per RFC 7519.",
            )
        else:
            iat_f = float(iat_val)
            timestamps["iat_iso"] = _format_unix_iso(iat_f)
            if iat_f > now + 300:
                _add(
                    "future_iat",
                    "low",
                    "payload.iat",
                    f"Claim 'iat' is {int(iat_f - now)}s in the future (clock skew or forged timestamp).",
                    "Check issuer clock synchronization and reject anomalous future 'iat' values.",
                )

    if "iss" not in payload or not payload.get("iss"):
        _add(
            "missing_iss",
            "low",
            "payload.iss",
            "Claim 'iss' (issuer) is missing.",
            "Include and strictly validate 'iss' to prevent cross-issuer token confusion.",
        )

    if "aud" not in payload or not payload.get("aud"):
        _add(
            "missing_aud",
            "low",
            "payload.aud",
            "Claim 'aud' (audience) is missing.",
            "Include and verify 'aud' to prevent token replay across distinct services.",
        )

    # 5. Sensitive payload claim detection, depth bound, and value redaction
    sanitized_header = _sanitize_header_values(header, redact_fn=redact_fn)
    sanitized_payload, sensitive_paths, depth_exceeded = _scan_sensitive_claims(
        payload, redact_fn=redact_fn
    )
    if sensitive_paths:
        _add(
            "sensitive_payload_claim",
            "high",
            "payload",
            f"Unencrypted JWT payload contains sensitive claim key(s): {', '.join(sensitive_paths)}.",
            "JWT payloads are Base64URL-encoded, not encrypted. Remove sensitive data or use JWE.",
        )
    if depth_exceeded:
        _add(
            "deep_payload_nesting",
            "medium",
            "payload",
            f"JWT payload nesting exceeded maximum inspection depth ({MAX_JWT_JSON_DEPTH}); deep branches truncated.",
            "Keep JWT claim structures flat and bounded to prevent parser resource exhaustion.",
        )

    # Risk aggregation & score calculation
    risk = "clean"
    score = 100
    for f in findings:
        sev = f["severity"]
        if _SEVERITY_ORDER.get(sev, 0) > _SEVERITY_ORDER.get(risk, 0):
            risk = sev
        score -= _SEVERITY_PENALTY.get(sev, 0)
    score = max(0, min(100, score))

    return {
        "offline": True,
        "signature_verified": False,
        "header": sanitized_header,
        "payload": sanitized_payload,
        "signature": sig_info,
        "timestamps": timestamps,
        "sensitive_claim_keys": sensitive_paths,
        "findings": findings,
        "finding_count": len(findings),
        "risk_level": risk,
        "security_score": score,
        "summary": (
            f"JWT alg={alg!r}, score={score}/100, risk={risk}, "
            f"{len(findings)} finding(s) (offline inspection only; signature redacted & not cryptographically verified)."
        ),
    }


# ─── Secret Redaction Helpers ────────────────────────────────────────────────


def _invoke_redact_fn(redact_fn: Callable[..., str] | None, text: str) -> str:
    if redact_fn is None:
        return text
    try:
        return str(redact_fn(text, force=True))
    except TypeError:
        try:
            return str(redact_fn(text))
        except Exception:
            return text
    except Exception:
        return text


def _replace_spans(text: str, candidates: list[dict[str, Any]], marker: str) -> str:
    """Replace non-overlapping character spans from right to left."""
    if not candidates:
        return text
    spans = sorted(((int(c["start"]), int(c["end"])) for c in candidates), key=lambda p: (p[0], p[1]))
    merged: list[tuple[int, int]] = []
    for start, end in spans:
        if not merged or start > merged[-1][1]:
            merged.append((start, end))
        else:
            prev_s, prev_e = merged[-1]
            merged[-1] = (prev_s, max(prev_e, end))

    out = text
    for start, end in reversed(merged):
        out = out[:start] + marker + out[end:]
    return out


def redact_secrets_in_text(
    text: str,
    *,
    entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD,
    min_token_len: int = DEFAULT_MIN_TOKEN_LEN,
    redact_fn: Callable[..., str] | None = None,
) -> tuple[str, int]:
    """Redact detected high-entropy secrets using ctx.redact_text (if bound) + [ENTROPY_REDACTED].

    Returns ``(redacted_text, redaction_count)``.
    """
    working = text
    redacted_count = 0

    if redact_fn is not None:
        after_ctx = _invoke_redact_fn(redact_fn, working)
        if after_ctx != working:
            redacted_count += 1
            working = after_ctx

    candidates = find_secret_candidates(
        working,
        entropy_threshold=entropy_threshold,
        min_token_len=min_token_len,
    )
    if candidates:
        working = _replace_spans(working, candidates, ENTROPY_REDACTED_MARKER)
        redacted_count += len(candidates)

    return working, redacted_count


def scrub_error_text(
    text: str,
    *,
    redact_fn: Callable[..., str] | None = None,
    max_len: int = 512,
) -> str:
    """Scrub secrets, home directory usernames, and control characters from error strings."""
    cleaned = _invoke_redact_fn(redact_fn, str(text)) if redact_fn is not None else str(text)
    candidates = find_secret_candidates(cleaned)
    strict_cats = {"provider_api_key", "pem_private_key", "url_credentials", "jwt_token"}
    strict_spans = [c for c in candidates if c["category"] in strict_cats]
    if strict_spans:
        cleaned = _replace_spans(cleaned, strict_spans, ENTROPY_REDACTED_MARKER)
    cleaned = scrub_home_paths(cleaned)
    cleaned = sanitize_control_chars(cleaned, preserve_whitespace=False)
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len] + "... [truncated]"
    return cleaned
