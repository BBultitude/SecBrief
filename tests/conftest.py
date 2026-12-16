"""Shared pytest fixtures."""

import pytest
from helpers import FIXED_NOW, Clock


@pytest.fixture
def clock() -> Clock:
    """A controllable clock starting at the shared fixed instant (never the real date)."""
    return Clock(FIXED_NOW)
