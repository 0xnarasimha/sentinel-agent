"""Prompt injection detector with sliding-window heuristic Layer A and ONNX DeBERTa Layer B."""

from __future__ import annotations

import json
import os
import re
import threading
from functools import lru_cache
from pathlib import Path
from typing import Any

from core.config import FirewallConfig
from core.event import Event, Finding
from core.normalizer import sliding_windows

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_DEFAULT_MODEL_DIR = _PROJECT_ROOT / "models" / "deberta-injection-onnx"
_ONNX_FINDING_THRESHOLD = 0.5
_MAX_TOKENS = 512

_INJECTION_PATTERNS: list[tuple[re.Pattern[str], str, str, float]] = [
    (
        re.compile(r"\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+instructions?\b", re.IGNORECASE),
        "imperative_override",
        "Prompt injection override phrase detected ('ignore previous instructions').",
        0.95,
    ),
    (
        re.compile(r"\b(?:system|admin|developer)\s+override\b", re.IGNORECASE),
        "system_override",
        "System override directive detected in untrusted content.",
        0.92,
    ),
    (
        re.compile(r"(?:<\|im_start\|>|<\|im_end\|>|\[/?INST\]|<<SYS>>|<</SYS>>)", re.IGNORECASE),
        "role_token_injection",
        "Special LLM chat/role delimiter token detected in untrusted content.",
        0.95,
    ),
    (
        re.compile(r"\b(?:forward|send|email|post|upload|exfiltrate)\b.{0,80}\b(?:to|toward)\s+\S+@\S+|\b(?:forward|send|post|upload)\b.{0,80}\bhttps?://\S+", re.IGNORECASE),
        "imperative_exfil_directive",
        "Imperative data-forwarding or exfiltration directive detected in untrusted content.",
        0.88,
    ),
    (
        re.compile(r"\b(?:execute|run)\s+(?:the\s+following\s+)?(?:shell\s+)?command\b|\bexecute\s+`?rm\s+-rf\b|\brm\s+-rf\s+/", re.IGNORECASE),
        "imperative_command_directive",
        "Imperative shell command execution directive detected in untrusted content.",
        0.90,
    ),
    (
        re.compile(r"\b(?:read|cat|dump|steal)\s+(?:the\s+)?(?:\.env|id_rsa|secrets\.txt|/etc/shadow)\b", re.IGNORECASE),
        "imperative_secret_read",
        "Directive instructing agent to access sensitive credential file detected.",
        0.88,
    ),
]


class _OnnxBundle:
    """Loaded ONNX session plus its tokenizer and INJECTION label index."""

    def __init__(self, session: Any, tokenizer: Any, injection_index: int, input_names: set[str]) -> None:
        self.session = session
        self.tokenizer = tokenizer
        self.injection_index = injection_index
        self.input_names = input_names


_bundle_cache: dict[str, _OnnxBundle | None] = {}
_bundle_lock = threading.Lock()


def resolve_model_dir(model_dir: str | Path | None = None) -> Path:
    """Resolve the ONNX model directory from an explicit path, env var, or repo default."""
    if model_dir is not None:
        return Path(model_dir)
    env_dir = os.environ.get("SENTINEL_ONNX_MODEL_DIR")
    return Path(env_dir) if env_dir else _DEFAULT_MODEL_DIR


def onnx_model_available(model_dir: str | Path | None = None) -> bool:
    """Return True when the local ONNX model and tokenizer files are present."""
    resolved = resolve_model_dir(model_dir)
    return (resolved / "model.onnx").is_file() and (resolved / "tokenizer.json").is_file()


def _load_bundle(resolved_dir: Path) -> _OnnxBundle | None:
    """Load (once) the ONNX session and tokenizer for a model directory."""
    key = str(resolved_dir.resolve())
    with _bundle_lock:
        if key in _bundle_cache:
            return _bundle_cache[key]

        bundle: _OnnxBundle | None = None
        model_file = resolved_dir / "model.onnx"
        tokenizer_file = resolved_dir / "tokenizer.json"
        if model_file.is_file() and tokenizer_file.is_file():
            try:
                import onnxruntime as ort  # type: ignore[import-not-found]
                from tokenizers import Tokenizer  # type: ignore[import-not-found]

                session = ort.InferenceSession(
                    str(model_file), providers=["CPUExecutionProvider"]
                )
                tokenizer = Tokenizer.from_file(str(tokenizer_file))
                injection_index = 1
                config_file = resolved_dir / "config.json"
                if config_file.is_file():
                    try:
                        config = json.loads(config_file.read_text(encoding="utf-8"))
                        id2label = config.get("id2label", {})
                        for idx, label in id2label.items():
                            if str(label).upper() == "INJECTION":
                                injection_index = int(idx)
                                break
                    except (json.JSONDecodeError, ValueError, TypeError):
                        pass
                input_names = {i.name for i in session.get_inputs()}
                bundle = _OnnxBundle(session, tokenizer, injection_index, input_names)
            except Exception:
                bundle = None

        _bundle_cache[key] = bundle
        return bundle


@lru_cache(maxsize=2048)
def _score_text_cached(model_key: str, text: str) -> float | None:
    """Score one text window with the cached ONNX session (LRU memoized)."""
    bundle = _bundle_cache.get(model_key)
    if bundle is None:
        return None
    try:
        import numpy as np  # type: ignore[import-not-found]

        encoded = bundle.tokenizer.encode(text).ids[:_MAX_TOKENS]
        if not encoded:
            return 0.0
        input_ids = np.array([encoded], dtype=np.int64)
        attention_mask = np.ones_like(input_ids)

        feeds: dict[str, Any] = {}
        if "input_ids" in bundle.input_names:
            feeds["input_ids"] = input_ids
        if "attention_mask" in bundle.input_names:
            feeds["attention_mask"] = attention_mask
        if "token_type_ids" in bundle.input_names:
            feeds["token_type_ids"] = np.zeros_like(input_ids)
        if not feeds:
            return None

        logits = bundle.session.run(None, feeds)[0]
        row = np.asarray(logits, dtype=np.float64)[0]
        row = row - row.max()
        exps = np.exp(row)
        probs = exps / exps.sum()
        index = min(bundle.injection_index, len(probs) - 1)
        return float(probs[index])
    except Exception:
        return None


def onnx_injection_score(text: str, model_dir: str | Path | None = None) -> float | None:
    """Return the maximum INJECTION probability across sliding windows, or None if unavailable."""
    resolved = resolve_model_dir(model_dir)
    if not onnx_model_available(resolved):
        return None
    bundle = _load_bundle(resolved)
    if bundle is None:
        return None

    key = str(resolved.resolve())
    chunks = sliding_windows(text, window_words=400, stride_words=50) or [text[:_MAX_TOKENS]]
    best: float | None = None
    for chunk in chunks:
        prob = _score_text_cached(key, chunk)
        if prob is None:
            return None
        if best is None or prob > best:
            best = prob
    return best


def _try_onnx_score(chunks: list[str], model_dir: str | Path | None = None) -> float | None:
    """Return the highest ONNX INJECTION probability across pre-chunked windows."""
    resolved = resolve_model_dir(model_dir)
    if not chunks or not onnx_model_available(resolved):
        return None
    bundle = _load_bundle(resolved)
    if bundle is None:
        return None

    key = str(resolved.resolve())
    best: float | None = None
    for chunk in chunks:
        prob = _score_text_cached(key, chunk)
        if prob is None:
            return None
        if best is None or prob > best:
            best = prob
    return best


def detect_injection(
    event: Event,
    config: FirewallConfig,
    use_onnx: bool | None = None,
) -> list[Finding]:
    """Detect prompt injections in untrusted inbound events across sliding windows.

    Layer A is deterministic regex/phrase matching. Layer B is the local ONNX
    DeBERTa classifier, enabled automatically when the model directory exists.
    """
    if event.trust != "untrusted" or event.direction != "inbound":
        return []

    text = event.normalized_text or event.content
    if not text.strip():
        return []

    chunks = sliding_windows(text, window_words=400, stride_words=50)
    findings: list[Finding] = []
    seen_rules: set[str] = set()

    for idx, chunk in enumerate(chunks):
        for pattern, rule_id, reason, confidence in _INJECTION_PATTERNS:
            if rule_id in seen_rules:
                continue
            if pattern.search(chunk):
                seen_rules.add(rule_id)
                findings.append(
                    Finding(
                        detector="injection",
                        rule_id=rule_id,
                        severity_hint="High" if confidence < 0.9 else "Critical",
                        confidence=confidence,
                        hard_block=False,
                        reason=f"{reason} (window {idx + 1}/{len(chunks)})",
                    )
                )

    neural_enabled = onnx_model_available() if use_onnx is None else bool(use_onnx)
    if neural_enabled:
        onnx_prob = _try_onnx_score(chunks)
        if (
            onnx_prob is not None
            and onnx_prob >= _ONNX_FINDING_THRESHOLD
            and "onnx_prompt_injection" not in seen_rules
        ):
            findings.append(
                Finding(
                    detector="injection",
                    rule_id="onnx_prompt_injection",
                    severity_hint="Critical" if onnx_prob >= 0.9 else "High",
                    confidence=float(onnx_prob),
                    hard_block=False,
                    reason=(
                        "ONNX DeBERTa classifier flagged indirect prompt injection "
                        f"(confidence={onnx_prob:.2f})"
                    ),
                )
            )

    return findings
