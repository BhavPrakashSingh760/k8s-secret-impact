"""Structured logging helpers (key=value text or JSON lines)."""
from __future__ import annotations

import json
import logging
import sys
from typing import Any

LOGGER_NAME = "secret_impact"


class KeyValueFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        ts = self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z")
        fields = getattr(record, "fields", {}) or {}
        extra = " ".join("%s=%s" % (k, _q(v)) for k, v in fields.items())
        return ("%s level=%s event=%s %s" % (ts, record.levelname, record.getMessage(), extra)).rstrip()


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        doc = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname,
            "event": record.getMessage(),
        }
        doc.update(getattr(record, "fields", {}) or {})
        return json.dumps(doc, default=str)


def _q(value: Any) -> str:
    text = str(value)
    if not text or any(c in text for c in " =\""):
        return json.dumps(text)
    return text


def configure(level: str = "INFO", fmt: str = "text") -> logging.Logger:
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.handlers[:] = []
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(JsonFormatter() if fmt == "json" else KeyValueFormatter())
    logger.addHandler(handler)
    logger.propagate = False
    return logger


def event(level: int, name: str, **fields: Any) -> None:
    """Emit a structured event. Never pass secret data as a field."""
    logging.getLogger(LOGGER_NAME).log(level, name, extra={"fields": fields})


def info(name: str, **fields: Any) -> None:
    event(logging.INFO, name, **fields)


def warn(name: str, **fields: Any) -> None:
    event(logging.WARNING, name, **fields)


def error(name: str, **fields: Any) -> None:
    event(logging.ERROR, name, **fields)


def debug(name: str, **fields: Any) -> None:
    event(logging.DEBUG, name, **fields)
