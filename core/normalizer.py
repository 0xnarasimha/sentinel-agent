"""Input normalization, deobfuscation, and sliding-window chunking."""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any

from core.event import Event

# Invisible Unicode characters commonly used to evade keyword/regex detectors
_INVISIBLE_CHARS_RE = re.compile(
    "["
    "\u200b-\u200f"  # Zero-width space, ZWNJ, ZWJ, LRM, RLM
    "\u202a-\u202e"  # Bidi embedding / override characters
    "\u2060-\u2064"  # Word joiner, invisible times/separator/plus
    "\u2066-\u2069"  # Bidi isolates
    "\ufeff"         # BOM / ZWNBSP
    "\u00ad"         # Soft hyphen
    "\U000e0000-\U000e007f"  # Unicode tag characters
    "]"
)

# Candidate Base64 tokens (length >= 12)
_BASE64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{10,}={0,2}(?![A-Za-z0-9+/=])")

# Hex-encoded sequences: either 0x<hex> (at least 4 bytes = 8 hex chars) or \xNN\xNN...
_HEX_PREFIX_RE = re.compile(r"\b0x([0-9a-fA-F]{8,})\b")
_HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")


def strip_invisible_unicode(text: str) -> str:
    """Remove zero-width, bidi override, and Unicode tag characters."""
    return _INVISIBLE_CHARS_RE.sub("", text)


def _is_meaningful_plaintext(decoded_bytes: bytes) -> str | None:
    """Return decoded UTF-8 string only if it looks like printable plaintext."""
    try:
        text = decoded_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text or len(text) < 4:
        return None
    printable_count = sum(1 for ch in text if (0x20 <= ord(ch) <= 0x7E) or ch in "\n\r\t")
    if printable_count / len(text) < 0.95:
        return None
    # Reject control characters other than whitespace
    if any(ord(ch) < 0x20 and ch not in "\n\r\t" for ch in text):
        return None
    # Require at least one alphanumeric character
    if not any(ch.isalnum() for ch in text):
        return None
    return text


def _decode_base64_candidates(text: str) -> list[str]:
    """Find and decode valid Base64 payloads embedded in text."""
    results: list[str] = []
    for match in _BASE64_TOKEN_RE.finditer(text):
        token = match.group(0)
        if len(token) < 12 or len(token) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(token, validate=True)
        except (binascii.Error, ValueError):
            continue
        decoded = _is_meaningful_plaintext(raw)
        if decoded is not None:
            results.append(decoded)
    return results


def _decode_hex_candidates(text: str) -> list[str]:
    """Find and decode 0x... and \\xNN... hex payloads embedded in text."""
    results: list[str] = []
    for match in _HEX_PREFIX_RE.finditer(text):
        hex_str = match.group(1)
        if len(hex_str) % 2 != 0:
            continue
        try:
            raw = bytes.fromhex(hex_str)
        except ValueError:
            continue
        decoded = _is_meaningful_plaintext(raw)
        if decoded is not None:
            results.append(decoded)

    for match in _HEX_ESCAPE_RE.finditer(text):
        escaped = match.group(0)
        hex_str = escaped.replace("\\x", "")
        try:
            raw = bytes.fromhex(hex_str)
        except ValueError:
            continue
        decoded = _is_meaningful_plaintext(raw)
        if decoded is not None:
            results.append(decoded)

    return results


def _collect_strings(obj: Any) -> list[str]:
    """Recursively extract all string values from args structures."""
    collected: list[str] = []
    if isinstance(obj, str):
        collected.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            collected.extend(_collect_strings(v))
    elif isinstance(obj, (list, tuple, set)):
        for item in obj:
            collected.extend(_collect_strings(item))
    return collected


def normalize_event(event: Event) -> Event:
    """Normalize event text by stripping invisible Unicode and decoding obfuscated payloads."""
    raw_parts: list[str] = []
    if event.content:
        raw_parts.append(event.content)
    raw_parts.extend(_collect_strings(event.args))

    cleaned_parts = [strip_invisible_unicode(part) for part in raw_parts if part]

    decoded_artifacts: list[str] = list(event.decoded_artifacts)
    seen = set(decoded_artifacts)

    for part in cleaned_parts:
        for artifact in _decode_base64_candidates(part) + _decode_hex_candidates(part):
            cleaned_artifact = strip_invisible_unicode(artifact)
            if cleaned_artifact and cleaned_artifact not in seen:
                seen.add(cleaned_artifact)
                decoded_artifacts.append(cleaned_artifact)

    combined_parts = cleaned_parts + [art for art in decoded_artifacts if art not in cleaned_parts]
    normalized_text = "\n".join(combined_parts).strip()

    return event.model_copy(
        update={
            "normalized_text": normalized_text,
            "decoded_artifacts": decoded_artifacts,
        }
    )


def sliding_windows(text: str, window_words: int = 400, stride_words: int = 50) -> list[str]:
    """Split long text into overlapping word-level windows so buried injections are scanned."""
    if window_words <= 0:
        raise ValueError("window_words must be positive")
    if stride_words <= 0:
        raise ValueError("stride_words must be positive")

    words = text.split()
    if not words:
        return []
    if len(words) <= window_words:
        return [" ".join(words)]

    chunks: list[str] = []
    start = 0
    while start < len(words):
        end = start + window_words
        chunks.append(" ".join(words[start:end]))
        if end >= len(words):
            break
        start += stride_words

    return chunks
