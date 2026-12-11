"""Shared test defaults.

The live agent tries real SMTP delivery first (SENTINEL_SMTP_PORT, default
1025). On a developer machine the demo dashboard's mail sink may genuinely
be listening there, which would res-route mocked-HTTP tests to the real
sink. Point SMTP at a dead port by default; SMTP-specific tests override
SENTINEL_SMTP_PORT with their own sink's port.
"""

import pytest


@pytest.fixture(autouse=True)
def _dead_smtp_port(monkeypatch):
    monkeypatch.setenv("SENTINEL_SMTP_PORT", "10999")
    yield
