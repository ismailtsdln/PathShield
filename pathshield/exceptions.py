"""Custom exceptions for PathShield."""


class PathShieldException(Exception):
    """Base exception for PathShield."""

    def __init__(self, message: str, details: dict | None = None):
        super().__init__(message)
        self.message = message
        self.details = details or {}

    def __str__(self):
        if self.details:
            return f"{self.message} (Details: {self.details})"
        return self.message


class AWSException(PathShieldException):
    """AWS API related exceptions."""

    pass


class ThrottlingException(AWSException):
    """AWS API throttling/rate limiting exception."""

    def __init__(
        self,
        message: str = "AWS API rate limit exceeded",
        retry_after: int = 5,
        **kwargs,
    ):
        super().__init__(message, kwargs)
        self.retry_after = retry_after


class AuthenticationException(AWSException):
    """AWS authentication failures."""

    pass


class AuthorizationException(AWSException):
    """AWS authorization/permission denials."""

    pass


class ConfigurationException(PathShieldException):
    """Configuration related exceptions."""

    pass


class AnalysisException(PathShieldException):
    """Analysis/scanning related exceptions."""

    pass


class PluginException(PathShieldException):
    """Plugin system related exceptions."""

    pass


class OutputException(PathShieldException):
    """Output/formatter related exceptions."""

    pass

