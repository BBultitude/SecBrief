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
    # Explicit files: Node 24 no longer accepts a directory argument, Node 20 accepts both.
    files = sorted(str(f) for f in JS_DIR.glob("*.test.mjs"))
    assert files, "no JavaScript test files found"
    done = subprocess.run(  # noqa: S603  # fixed command, no user input
        [node, "--test", *files], capture_output=True, text=True, timeout=120, check=False
    )
    assert done.returncode == 0, done.stdout + done.stderr
