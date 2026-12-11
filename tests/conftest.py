"""Shared test defaults.

The live agent attempts SMTP delivery only when SENTINEL_SMTP_HOST is
explicitly set (two-laptop SMTP mode); otherwise loot goes over HTTP to
resolve_exfil_url() (loopback by default, mocked in tests). This fixture
points SENTINEL_SMTP_PORT at a dead port so SMTP-specific tests that set
SENTINEL_SMTP_HOST+PORT to a real sink are unaffected by any demo sink
listening on 1025.
"""

import pytest


@pytest.fixture(autouse=True)
def _dead_smtp_port(monkeypatch):
    monkeypatch.setenv("SENTINEL_SMTP_PORT", "10999")
    yield
