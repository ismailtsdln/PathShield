"""Logging configuration for PathShield."""

import logging
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional

from rich.logging import RichHandler

from pathshield.config import LoggingConfig, PathShieldConfig


def setup_logging(config: PathShieldConfig) -> logging.Logger:
    """Set up logging for PathShield.

    Args:
        config: PathShieldConfig with logging settings.

    Returns:
        Configured root logger.
    """
    # Get log level from config
    log_level = getattr(logging, config.logging.level.upper(), logging.INFO)

    # Create formatter
    formatter = logging.Formatter(config.logging.format)

    # Get the root logger
    root_logger = logging.getLogger("pathshield")
    root_logger.setLevel(log_level)

    # Clear existing handlers
    root_logger.handlers.clear()

    # Add rich console handler
    console_handler = RichHandler(
        rich_tracebacks=True,
        tracebacks_show_locals=True,
    )
    console_handler.setLevel(log_level)
    console_handler.setFormatter(formatter)
    root_logger.addHandler(console_handler)

    # Add file handler if configured
    if config.logging.file:
        log_file = Path(config.logging.file)
        log_file.parent.mkdir(parents=True, exist_ok=True)

        # Create a file handler with rotation support
        try:
            from logging.handlers import RotatingFileHandler

            file_handler = RotatingFileHandler(
                log_file,
                maxBytes=10 * 1024 * 1024,  # 10MB
                backupCount=5,
            )
        except ImportError:
            # Fallback to basic file handler
            file_handler = logging.FileHandler(log_file)

        file_handler.setLevel(log_level)
        file_handler.setFormatter(formatter)
        root_logger.addHandler(file_handler)

    # Set verbose mode if enabled
    if config.logging.verbose:
        # Increase verbosity for all loggers
        logging.getLogger("boto3").setLevel(logging.WARNING)
        logging.getLogger("botocore").setLevel(logging.WARNING)
        logging.getLogger("urllib3").setLevel(logging.WARNING)

    return root_logger


def get_logger(name: str) -> logging.Logger:
    """Get a logger for a specific module.

    Args:
        name: Module name.

    Returns:
        Logger instance.
    """
    return logging.getLogger(f"pathshield.{name}")


class LoggerMixin:
    """Mixin class to add logging capability to classes."""

    @property
    def logger(self) -> logging.Logger:
        """Get logger for this class.

        Returns:
            Logger instance.
        """
        return logging.getLogger(f"pathshield.{self.__class__.__module__}.{self.__class__.__name__}")


def log_function_call(func):
    """Decorator to log function calls with arguments and return value.

    Args:
        func: Function to decorate.

    Returns:
        Decorated function.
    """
    import functools

    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        logger = get_logger(func.__module__)
        logger.debug(f"Calling {func.__name__}({args}, {kwargs})")
        result = func(*args, **kwargs)
        logger.debug(f"{func.__name__} returned: {result}")
        return result

    return wrapper

