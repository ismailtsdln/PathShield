"""Logging configuration for PathShield."""

import logging
import sys
from pathlib import Path
from typing import Optional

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

    # Add console handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(log_level)
    console_handler.setFormatter(formatter)
    root_logger.addHandler(console_handler)

    # Add file handler if configured
    if config.logging.file:
        log_file = Path(config.logging.file)
        log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_file)
        file_handler.setLevel(log_level)
        file_handler.setFormatter(formatter)
        root_logger.addHandler(file_handler)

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

