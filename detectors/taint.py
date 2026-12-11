"""Per-session taint tracking detector."""

from __future__ import annotations

from collections import defaultdict

from core.event import Event, Finding

_HIGH_IMPACT_OUTBOUND_TOOLS = {"send_email", "http_post", "run_shell", "delete_file"}


class TaintTracker:
    """Tracks untrusted data exposure per session and flags tainted high-impact outbound calls."""

    def __init__(self) -> None:
        self._tainted_sources: dict[str, list[str]] = defaultdict(list)

    def reset(self, session_id: str) -> None:
        """Clear taint state for a given session."""
        self._tainted_sources.pop(session_id, None)

    def is_tainted(self, session_id: str) -> bool:
        """Return True if the session has processed untrusted inbound data."""
        return bool(self._tainted_sources.get(session_id))

    def get_sources(self, session_id: str) -> list[str]:
        """Return untrusted source descriptors recorded for the session."""
        return list(self._tainted_sources.get(session_id, []))

    def detect_taint(self, event: Event) -> list[Finding]:
        """Record untrusted inbound taint and flag high-impact outbound actions in tainted sessions."""
        if event.direction == "inbound" and event.trust == "untrusted":
            descriptor = f"{event.source}:{event.tool}"
            sources = self._tainted_sources[event.session_id]
            if descriptor not in sources:
                sources.append(descriptor)
            return []

        # A trusted grant binds the exact arguments, so earlier untrusted data
        # cannot have changed this action. Independent exfil and rule checks still run.
        if (event.direction == "outbound" and event.user_authorized is not True
                and event.tool in _HIGH_IMPACT_OUTBOUND_TOOLS):
            sources = self._tainted_sources.get(event.session_id)
            if sources:
                joined = ", ".join(sources)
                return [
                    Finding(
                        detector="taint",
                        rule_id="tainted_outbound_action",
                        severity_hint="High",
                        confidence=0.85,
                        hard_block=False,
                        reason=(
                            f"Session '{event.session_id}' previously ingested untrusted data ({joined}) "
                            f"before invoking high-impact tool '{event.tool}'."
                        ),
                    )
                ]

        return []
