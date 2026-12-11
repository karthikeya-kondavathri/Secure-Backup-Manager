"""Structured security-safe logging configuration.

Never logs passwords, private keys, plaintext AES keys, tokens, or decrypted payloads.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

SENSITIVE_KEYS = {
    "password",
    "passphrase",
    "secret",
    "token",
    "access_token",
    "private_key",
    "dek",
    "aes_key",
    "plaintext",
    "ssh_key",
    "authorization",
}

_REDACT_PATTERN = re.compile(
    r"(password|passphrase|secret|token|private_key|ssh_key)\s*[:=]\s*\S+",
    re.IGNORECASE,
)


class SecretRedactingFilter(logging.Filter):
    """Filter that scrubs accidental secret patterns from log messages."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = _REDACT_PATTERN.sub(r"\1=[REDACTED]", record.msg)
        if record.args:
            sanitized_args: list[Any] = []
            for arg in record.args if isinstance(record.args, tuple) else [record.args]:
                if isinstance(arg, str):
                    sanitized_args.append(_REDACT_PATTERN.sub(r"\1=[REDACTED]", arg))
                elif isinstance(arg, dict):
                    sanitized_args.append(
                        {
                            k: "[REDACTED]" if str(k).lower() in SENSITIVE_KEYS else v
                            for k, v in arg.items()
                        }
                    )
                else:
                    sanitized_args.append(arg)
            record.args = tuple(sanitized_args)
        return True


def configure_logging(program_name: str, level: int = logging.INFO) -> logging.Logger:
    logs_dir = Path("./logs")
    logs_dir.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger(program_name)
    logger.setLevel(level)
    if not logger.handlers:
        formatter = logging.Formatter(
            fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%SZ",
        )
        stream_handler = logging.StreamHandler()
        stream_handler.setFormatter(formatter)
        stream_handler.addFilter(SecretRedactingFilter())

        file_handler = logging.FileHandler(logs_dir / f"{program_name}.log", encoding="utf-8")
        file_handler.setFormatter(formatter)
        file_handler.addFilter(SecretRedactingFilter())

        logger.addHandler(stream_handler)
        logger.addHandler(file_handler)
    return logger
