from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from secbrief.config import Settings
from secbrief.web.app import create_app


def test_healthz_ok(tmp_path: Path) -> None:
    with TestClient(create_app(Settings(data_dir=tmp_path))) as client:
        r = client.get("/healthz")
        assert (r.status_code, r.json()) == (200, {"status": "ok"})
        assert client.get("/docs").status_code == 404


def test_healthz_503_when_db_unavailable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    app = create_app(Settings(data_dir=tmp_path))
    with TestClient(app) as client:
        monkeypatch.setattr(
            app.state.engine, "connect", lambda: (_ for _ in ()).throw(RuntimeError("x"))
        )
        r = client.get("/healthz")
        assert (r.status_code, r.json()) == (503, {"status": "error"})
