"""Runs the watchlist's JavaScript unit tests (tests/js/*.test.mjs) with Node's built-in runner."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

JS_DIR = Path(__file__).parent / "js"


def test_watchlist_core_javascript_unit_tests() -> None:
    node = shutil.which("node")
    if node is None:
        # Locally a missing Node is a skip; in CI it must not silently hide the JavaScript tests.
        if os.environ.get("CI"):
            pytest.fail("Node.js is required in CI to run the watchlist JavaScript tests")
        pytest.skip("Node.js is not installed")
    done = subprocess.run(  # noqa: S603  # fixed command, no user input
        [node, "--test", str(JS_DIR)], capture_output=True, text=True, timeout=120, check=False
    )
    assert done.returncode == 0, done.stdout + done.stderr
    assert "# fail 0" in done.stdout
