"""Configuration management for PathShield."""

import os
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml
from pydantic import BaseModel, Field

from pathshield.exceptions import ConfigurationException


class AWSConfig(BaseModel):
    """AWS configuration settings."""

    profile: str = "default"
    region: str = "us-east-1"
    role_arn: Optional[str] = None
    mfa_serial: Optional[str] = None
    session_duration: int = 3600
    endpoint_url: Optional[str] = None


class LoggingConfig(BaseModel):
    """Logging configuration settings."""

    level: str = "INFO"
    format: str = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    file: Optional[str] = None
    verbose: bool = False


class OutputConfig(BaseModel):
    """Output configuration settings."""

    format: str = "cli"
    output_file: Optional[str] = None
    verbose: bool = False


class AnalysisConfig(BaseModel):
    """Analysis configuration settings."""

    services: List[str] = Field(default_factory=lambda: ["ec2", "lambda", "s3", "kms", "rds", "iam"])
    depth: int = 3
    include_metadata: bool = True


class PathShieldConfig(BaseModel):
    """Main configuration class for PathShield."""

    aws: AWSConfig = Field(default_factory=AWSConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    output: OutputConfig = Field(default_factory=OutputConfig)
    analysis: AnalysisConfig = Field(default_factory=AnalysisConfig)

    class Config:
        """Pydantic model configuration."""

        arbitrary_types_allowed = True


def find_config_file() -> Optional[Path]:
    """Find configuration file in standard locations.

    Search order:
    1. Current directory
    2. Home directory (~/.pathshield/config.yaml)
    3. /etc/pathshield/config.yaml

    Returns:
        Path to config file or None if not found.
    """
    candidates = [
        Path("config.yaml"),
        Path.home() / ".pathshield" / "config.yaml",
        Path("/etc/pathshield/config.yaml"),
    ]

    for candidate in candidates:
        if candidate.exists():
            return candidate

    return None


def load_config(config_path: Optional[Path] = None) -> PathShieldConfig:
    """Load configuration from file.

    Args:
        config_path: Optional path to config file. If not provided,
                     searches in standard locations.

    Returns:
        PathShieldConfig instance.

    Raises:
        ConfigurationException: If config file cannot be loaded.
    """
    if config_path is None:
        config_path = find_config_file()

    if config_path is None:
        # Return default configuration
        return PathShieldConfig()

    if not config_path.exists():
        raise ConfigurationException(f"Configuration file not found: {config_path}")

    try:
        with open(config_path, "r") as f:
            config_data = yaml.safe_load(f) or {}
    except yaml.YAMLError as e:
        raise ConfigurationException(f"Failed to parse configuration file: {e}")

    try:
        return PathShieldConfig(**config_data)
    except Exception as e:
        raise ConfigurationException(f"Invalid configuration: {e}")


def get_env_override(key: str, default: Any = None) -> Any:
    """Get configuration value from environment variable.

    Environment variables should be prefixed with PATHSHIELD_.
    Example: PATHSHIELD_AWS_PROFILE -> aws.profile

    Args:
        key: Configuration key in dot notation (e.g., 'aws.profile').
        default: Default value if not found.

    Returns:
        Configuration value or default.
    """
    env_key = f"PATHSHIELD_{key.upper().replace('.', '_')}"
    return os.environ.get(env_key, default)


def apply_env_overrides(config: PathShieldConfig) -> PathShieldConfig:
    """Apply environment variable overrides to configuration.

    Args:
        config: PathShieldConfig instance.

    Returns:
        Modified PathShieldConfig instance.
    """
    # AWS overrides
    if get_env_override("aws.profile"):
        config.aws.profile = get_env_override("aws.profile")
    if get_env_override("aws.region"):
        config.aws.region = get_env_override("aws.region")
    if get_env_override("aws.role_arn"):
        config.aws.role_arn = get_env_override("aws.role_arn")
    if get_env_override("aws.mfa_serial"):
        config.aws.mfa_serial = get_env_override("aws.mfa_serial")

    # Logging overrides
    if get_env_override("logging.level"):
        config.logging.level = get_env_override("logging.level")
    if get_env_override("logging.verbose"):
        config.logging.verbose = get_env_override("logging.verbose", default=False)

    # Output overrides
    if get_env_override("output.format"):
        config.output.format = get_env_override("output.format")

    return config


def save_config(config: PathShieldConfig, config_path: Path) -> None:
    """Save configuration to file.

    Args:
        config: PathShieldConfig instance.
        config_path: Path to save configuration.
    """
    config_path.parent.mkdir(parents=True, exist_ok=True)

    with open(config_path, "w") as f:
        yaml.dump(config.dict(), f, default_flow_style=False)

