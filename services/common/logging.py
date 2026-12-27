"""Logging estructurado mínimo y homogéneo entre servicios."""

from __future__ import annotations

import logging
import sys

from services.common.config import settings

_CONFIGURED = False


def get_logger(name: str) -> logging.Logger:
    """Devuelve un logger configurado una sola vez por proceso."""
    global _CONFIGURED
    if not _CONFIGURED:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(
            logging.Formatter(
                fmt="%(asctime)s %(levelname)-7s [%(name)s] %(message)s",
                datefmt="%Y-%m-%dT%H:%M:%S%z",
            )
        )
        root = logging.getLogger()
        root.handlers[:] = [handler]
        root.setLevel(settings.log_level.upper())
        _CONFIGURED = True
    return logging.getLogger(name)