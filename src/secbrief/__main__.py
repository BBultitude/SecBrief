import os

import uvicorn

from secbrief.config import Settings
from secbrief.logging_config import configure_logging

settings = Settings.from_env()
configure_logging(settings.log_level, [os.environ.get("SECBRIEF_NVD_API_KEY", "")])

# Single worker by design: keeps the scheduler and SQLite writes single-instance (Design-v1 §10).
# proxy_headers=False: client IP comes only from our trusted-proxy logic, never uvicorn's own.
uvicorn.run(
    "secbrief.web.app:create_app",
    factory=True,
    host=os.environ.get("SECBRIEF_HOST", "127.0.0.1"),
    port=int(os.environ.get("SECBRIEF_PORT", "8080")),
    workers=1,
    proxy_headers=False,
    server_header=False,
    access_log=False,
    log_config=None,
)
