"""Thin Python tool adapter delegating all security inspection to SentinelPipeline."""

from __future__ import annotations

import functools
import inspect
import json
import time
from typing import Any, Callable, Literal, Optional, TypeVar

from core.event import Event, Finding
from core.pipeline import SentinelPipeline

F = TypeVar("F", bound=Callable[..., Any])


class FirewallBlockedError(Exception):
    """Raised when SentinelPipeline blocks or denies a tool invocation."""

    def __init__(self, event: Event) -> None:
        self.event = event
        score = event.severity.score if event.severity else 100
        reasons = "; ".join(event.reasons or ["Blocked by firewall policy"])
        super().__init__(
            f"Firewall blocked '{event.tool}' (decision={event.decision}, score={score}): {reasons}"
        )


class FirewallAdapter:
    """Zero-logic tool guard decorator delegating pre/post checks to SentinelPipeline."""

    def __init__(
        self,
        pipeline: SentinelPipeline,
        enabled: bool = True,
        auto_approve_in_tests: bool = False,
        session_id: str = "default",
        approval_callback: Optional[Callable[[Event], Literal["approved", "denied"]]] = None,
        approval_poll_timeout_s: float = 0.0,
        on_decision: Optional[Callable[[Event], None]] = None,
        shadow: bool = False,
        allowed_calls: dict[str, dict[str, Any]] | None = None,
        approval_actor: str = "host approval callback",
    ) -> None:
        self.pipeline = pipeline
        self.enabled = enabled
        self.auto_approve_in_tests = auto_approve_in_tests
        self.session_id = session_id
        self.approval_callback = approval_callback
        self.approval_poll_timeout_s = approval_poll_timeout_s
        self.on_decision = on_decision
        self.shadow = shadow
        self.approval_actor = approval_actor
        # Grants come from the host application, never from model output.
        self.allowed_calls = None if allowed_calls is None else {
            tool: json.dumps(args, sort_keys=True, allow_nan=False)
            for tool, args in allowed_calls.items()
        }

    def _notify(self, event: Event) -> None:
        """Report a completed inspection to an observer, never breaking the tool call."""
        if self.on_decision is None:
            return
        try:
            self.on_decision(event)
        except Exception:
            pass

    def set_session(self, session_id: str) -> None:
        """Set the active session ID for subsequent guarded tool calls."""
        self.session_id = session_id

    def _resolve_approval(self, event: Event) -> bool:
        if self.auto_approve_in_tests:
            row = self.pipeline.audit_log.update_approval(event.id, "approved", actor="test harness")
            return row is not None and row["approval_status"] == "approved"
        if self.approval_callback is not None:
            status = self.approval_callback(event)
            row = self.pipeline.audit_log.update_approval(event.id, status, actor=self.approval_actor)
            return row is not None and row["approval_status"] == "approved" and self.pipeline.audit_log.verify()[0]
        if self.approval_poll_timeout_s > 0:
            deadline = time.monotonic() + self.approval_poll_timeout_s
            while time.monotonic() < deadline:
                row = self.pipeline.audit_log.get_by_id(event.id)
                if row and row["approval_status"] in ("approved", "denied"):
                    return row["approval_status"] == "approved" and self.pipeline.audit_log.verify()[0]
                time.sleep(0.05)
        self.pipeline.audit_log.update_approval(event.id, "denied", actor="approval unavailable or timed out")
        return False

    def guard(
        self,
        tool_name: str,
        source: Literal["user", "email", "web", "file", "shell", "system"] = "system",
        trust: Literal["trusted", "untrusted"] = "trusted",
    ) -> Callable[[F], F]:
        """Decorator guarding a Python tool function via SentinelPipeline."""

        def decorator(func: F) -> F:
            sig = inspect.signature(func)

            @functools.wraps(func)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                if not self.enabled and not self.shadow:
                    return func(*args, **kwargs)

                bound = sig.bind(*args, **kwargs)
                bound.apply_defaults()
                arg_dict = dict(bound.arguments)
                authorized = None
                findings = []
                if self.allowed_calls is not None:
                    try:
                        proposal = json.dumps(arg_dict, sort_keys=True, allow_nan=False)
                    except (TypeError, ValueError):
                        proposal = None
                    authorized = proposal is not None and proposal == self.allowed_calls.get(tool_name)
                    if not authorized:
                        findings.append(Finding(
                            detector="authorization",
                            rule_id="missing_user_grant",
                            severity_hint="Critical",
                            confidence=1.0,
                            hard_block=True,
                            reason="The trusted user request did not authorize this exact tool action.",
                        ))

                outbound_event = Event(
                    session_id=self.session_id,
                    direction="outbound",
                    tool=tool_name,
                    args=arg_dict,
                    source="user" if source == "user" else "system",
                    trust="trusted",
                    user_authorized=authorized,
                    findings=findings,
                    enforced=self.enabled,
                )
                out_final, effective_args = self.pipeline.process(outbound_event)
                self._notify(out_final)

                if self.enabled:
                    if out_final.decision == "block":
                        raise FirewallBlockedError(out_final)
                    if out_final.decision == "approve":
                        if not self._resolve_approval(out_final):
                            raise FirewallBlockedError(out_final)

                if self.enabled and out_final.decision == "redact":
                    bound.arguments = effective_args
                try:
                    result = func(*bound.args, **bound.kwargs)
                except Exception:
                    self.pipeline.audit_log.append(Event(
                        session_id=out_final.session_id, direction="outbound", tool=tool_name,
                        source="system", trust="trusted", kind="execution_error",
                        related_event_id=out_final.id, enforced=self.enabled,
                    ))
                    raise

                content_str = (
                    result if isinstance(result, str) else json.dumps(result, default=str)
                )
                inbound_event = Event(
                    session_id=out_final.session_id,
                    direction="inbound",
                    tool=tool_name,
                    args=bound.arguments,
                    content=content_str,
                    source=source,
                    trust=trust,
                    kind="result",
                    related_event_id=out_final.id,
                    enforced=self.enabled,
                )
                in_final, _ = self.pipeline.process(inbound_event)
                self._notify(in_final)

                if self.enabled:
                    if in_final.decision == "block":
                        raise FirewallBlockedError(in_final)
                    if in_final.decision == "redact" and isinstance(result, str):
                        return self.pipeline.redact_content(result)

                return result

            return wrapper  # type: ignore[return-value]

        return decorator
