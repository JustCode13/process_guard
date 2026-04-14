"""
Process Guard - Logging System
------------------------------

Centralized logging configuration.

All modules must use this logger.
Do NOT use print() in other files.
"""

import logging
from logging.handlers import RotatingFileHandler
from config.settings import LOG_FILE, LOG_LEVEL


# Prevent duplicate logger initialization
_logger_initialized = False


def setup_logger():
    """
    Configure root logger only once.
    """

    global _logger_initialized

    if _logger_initialized:
        return

    log_level = getattr(logging, LOG_LEVEL.upper(), logging.INFO)

    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )

    # File Handler with rotation (5MB per file, keep 3 backups)
    file_handler = RotatingFileHandler(
        LOG_FILE,
        maxBytes=5 * 1024 * 1024,
        backupCount=3
    )
    file_handler.setFormatter(formatter)
    file_handler.setLevel(log_level)

    # Console Handler
    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)
    console_handler.setLevel(log_level)

    root_logger = logging.getLogger()
    root_logger.setLevel(log_level)

    root_logger.addHandler(file_handler)
    root_logger.addHandler(console_handler)

    _logger_initialized = True


def get_logger(name: str) -> logging.Logger:
    """
    Returns a configured logger instance.
    """
    setup_logger()
    return logging.getLogger(name)