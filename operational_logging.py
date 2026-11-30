"""Structured operational logging for production diagnostics.

Operational events are written to the application log stream. They are kept
separate from the database-backed audit log, which records user and business
actions.
"""

import json
import logging
import os
from datetime import datetime, timezone


STANDARD_LOG_RECORD_FIELDS = {
    "args",
    "asctime",
    "created",
    "exc_info",
    "exc_text",
    "filename",
    "funcName",
    "levelname",
    "levelno",
    "lineno",
    "module",
    "msecs",
    "message",
    "msg",
    "name",
    "pathname",
    "process",
    "processName",
    "relativeCreated",
    "stack_info",
    "thread",
    "threadName",
}


class JsonOperationalFormatter(logging.Formatter):
    """Render one safe, machine-readable JSON object per log record."""

    def format(self, record):
        payload = {
            "timestamp": datetime.fromtimestamp(
                record.created, timezone.utc
            ).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }

        for key, value in record.__dict__.items():
            if key in STANDARD_LOG_RECORD_FIELDS or key.startswith("_"):
                continue
            if value is None or isinstance(value, (str, int, float, bool)):
                payload[key] = value

        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)

        return json.dumps(payload, ensure_ascii=True, sort_keys=True)


def configure_operational_logging():
    """Return the dedicated operational logger without duplicating handlers."""

    logger = logging.getLogger("wide_load.operations")
    level_name = os.getenv("OPERATIONAL_LOG_LEVEL", "INFO").upper()
    logger.setLevel(getattr(logging, level_name, logging.INFO))
    logger.propagate = False

    if not any(
        getattr(handler, "wide_load_operational", False)
        for handler in logger.handlers
    ):
        handler = logging.StreamHandler()
        handler.setFormatter(JsonOperationalFormatter())
        handler.wide_load_operational = True
        logger.addHandler(handler)

    return logger
