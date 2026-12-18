"""Shared pytest fixtures for test isolation."""
from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _reset_api_auth_rate_limiter():
    """Keep sliding-window login rate-limit state isolated between tests."""
    from src.api import auth

    with auth._login_attempts_lock:
        auth._login_attempts.clear()
    yield
    with auth._login_attempts_lock:
        auth._login_attempts.clear()
