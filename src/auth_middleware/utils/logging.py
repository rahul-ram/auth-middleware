"""
Logging utilities for authentication middleware.
"""

import logging
import sys
from typing import Optional


def setup_logging(
    level: str = "INFO",
    format_string: Optional[str] = None,
    log_file: Optional[str] = None,
) -> None:
    """
    Set up logging for authentication middleware.

    Args:
        level: Logging level (DEBUG, INFO, WARNING, ERROR)
        format_string: Custom log format string
        log_file: Optional log file path
    """
    if format_string is None:
        format_string = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"

    handlers = [logging.StreamHandler(sys.stdout)]

    if log_file:
        handlers.append(logging.FileHandler(log_file))

    logging.basicConfig(
        level=getattr(logging, level.upper()), format=format_string, handlers=handlers
    )

    # Set specific loggers for auth middleware
    auth_logger = logging.getLogger("auth_middleware")
    auth_logger.setLevel(getattr(logging, level.upper()))


def get_logger(name: str) -> logging.Logger:
    """Get logger for authentication middleware components."""
    return logging.getLogger(f"auth_middleware.{name}")
