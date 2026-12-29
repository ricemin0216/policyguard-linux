"""Logging configuration shared by the CLI, MCP server, local API and gateway.

Environment variables:
  PG_AGENT_LOG_LEVEL   DEBUG / INFO / WARNING / ERROR / CRITICAL (default WARNING)
  PG_AGENT_LOG_FILE    optional path; adds a UTF-8 file handler (parent dirs created)
  PG_AGENT_LOG_FORMAT  text (default) or json (one JSON object per line)

Messages pass through a redacting filter that masks configured secrets
(PG_AGENT_TOKEN, PG_PROXY_TOKEN, PG_AGENT_LLM_API_KEY, PG_AGENT_SERVE_TOKEN)
and ``Bearer <token>`` fragments.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, TextIO

LOGGER_NAME = "policyguard_agent"
TEXT_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"

_SECRET_ENV_VARS = ("PG_AGENT_TOKEN", "PG_PROXY_TOKEN", "PG_AGENT_LLM_API_KEY", "PG_AGENT_SERVE_TOKEN")
_BEARER_RE = re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+|bearer\s+)[A-Za-z0-9._~+/=-]{8,}")
_HANDLER_MARK = "_pg_agent_handler"


def _secret_values() -> list[str]:
    values = []
    for name in _SECRET_ENV_VARS:
        value = os.environ.get(name)
        if value and len(value) >= 6:
            values.append(value)
    return values


def _redact_with(text: object, secrets: list[str]) -> str:
    result = str(text)
    for secret in secrets:
        result = result.replace(secret, "***")
    return _BEARER_RE.sub(lambda match: match.group(1) + "***", result)


def redact(text: object) -> str:
    """Mask configured secret values and Bearer tokens in a log message."""
    return _redact_with(text, sorted(_secret_values(), key=len, reverse=True))


def _redact_value(value: object, secrets: list[str]) -> object:
    return _redact_with(value, secrets) if isinstance(value, str) else value


class _RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        secrets = sorted(_secret_values(), key=len, reverse=True)
        if isinstance(record.msg, str):
            record.msg = _redact_with(record.msg, secrets)
        if record.args:
            if isinstance(record.args, dict):
                record.args = {key: _redact_value(value, secrets) for key, value in record.args.items()}
            else:
                record.args = tuple(_redact_value(item, secrets) for item in record.args)
        return True


class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.fromtimestamp(record.created, timezone.utc).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exc_info"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


def configure_logging(level: str | None = None, log_file: str | Path | None = None,
                      fmt: str | None = None,
                      stream: TextIO | Literal[False] | None = None) -> logging.Logger:
    """Configure the ``policyguard_agent`` logger hierarchy (idempotent)."""
    level_name = (level or os.environ.get("PG_AGENT_LOG_LEVEL") or "WARNING").strip().upper()
    numeric = getattr(logging, level_name, None)
    if not isinstance(numeric, int):
        raise ValueError(
            f"invalid log level: {level_name!r} (choose DEBUG/INFO/WARNING/ERROR/CRITICAL)"
        )
    fmt_name = (fmt or os.environ.get("PG_AGENT_LOG_FORMAT") or "text").strip().lower()
    if fmt_name not in ("text", "json"):
        raise ValueError(f"invalid log format: {fmt_name!r} (choose text or json)")

    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(numeric)
    logger.propagate = False
    for handler in list(logger.handlers):
        if getattr(handler, _HANDLER_MARK, False):
            logger.removeHandler(handler)
            handler.close()

    formatter = _JsonFormatter() if fmt_name == "json" else logging.Formatter(TEXT_FORMAT)
    targets: list[tuple[TextIO | None, Path | None]] = []
    if stream is not False:
        targets.append((stream or sys.stderr, None))
    configured_file = log_file if log_file is not None else os.environ.get("PG_AGENT_LOG_FILE")
    if configured_file:
        path = Path(configured_file).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        targets.append((None, path))
    for target_stream, target_file in targets:
        handler = logging.FileHandler(target_file, encoding="utf-8") if target_file else logging.StreamHandler(target_stream)
        handler.setFormatter(formatter)
        handler.addFilter(_RedactingFilter())
        setattr(handler, _HANDLER_MARK, True)
        logger.addHandler(handler)
    return logger
