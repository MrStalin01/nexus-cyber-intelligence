"""Logs de la aplicación: consola + fichero rotativo en data/logs/nexus.log."""

from __future__ import annotations

import logging
import logging.handlers

from nexus.config import Settings

_FORMAT = "%(asctime)s %(levelname)s [%(name)s] %(message)s"


def setup_logging(settings: Settings) -> None:
    settings.ensure_dirs()
    root = logging.getLogger()
    root.setLevel(settings.log_level.upper())
    if any(getattr(h, "_nexus", False) for h in root.handlers):
        return
    fh = logging.handlers.RotatingFileHandler(
        settings.logs_dir / "nexus.log", maxBytes=10 * 1024 * 1024, backupCount=5, encoding="utf-8"
    )
    fh.setFormatter(logging.Formatter(_FORMAT))
    fh._nexus = True  # type: ignore[attr-defined]
    root.addHandler(fh)
    sh = logging.StreamHandler()
    sh.setFormatter(logging.Formatter(_FORMAT))
    sh._nexus = True  # type: ignore[attr-defined]
    root.addHandler(sh)
