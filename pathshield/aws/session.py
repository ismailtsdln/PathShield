"""AWS session management for PathShield."""

import time
from datetime import datetime, timedelta
from typing import Any, Dict, Optional

import boto3
import botocore
from botocore.config import Config
from botocore.exceptions import ClientError

from pathshield.config import AWSConfig
from pathshield.exceptions import (
    AuthenticationException,
    AuthorizationException,
    AWSException,
    ThrottlingException,
)
from pathshield.logger import get_logger

logger = get_logger(__name__)


class AWSRateLimiter:
    """Rate limiter for AWS API calls.

    Implements exponential backoff for handling throttling.
    """

    def __init__(self, initial_delay: float = 1.0, max_delay: float = 60.0, max_retries: int = 5):
        self.initial_delay = initial_delay
        self.max_delay = max_delay
        self.max_retries = max_retries
        self.current_delay = initial_delay

    def backoff(self) -> None:
        """Apply exponential backoff."""
        time.sleep(self.current_delay)
        self.current_delay = min(self.current_delay * 2, self.max_delay)

    def reset(self) -> None:
        """Reset delay to initial value."""
        self.current_delay = self.initial_delay


class AWSSession:
    """AWS session manager with rate limiting and error handling.

    Attributes:
        config: AWSConfig instance.
        session: boto3 session object.
        rate_limiter: AWSRateLimiter for API throttling.
    """

    def __init__(self, config: Optional[AWSConfig] = None):
        """Initialize AWS session manager.

        Args:
            config: Optional AWSConfig. If not provided, uses defaults.
        """
        self.config = config or AWSConfig()
        self.session: Optional[boto3.Session] = None
        self.clients: Dict[str, Any] = {}
        self.rate_limiter = AWSRateLimiter()
        self._initialize_session()

    def _initialize_session(self) -> None:
        """Initialize boto3 session with configuration."""
        try:
            session_kwargs: Dict[str, Any] = {
                "profile_name": self.config.profile,
            }

            if self.config.region:
                session_kwargs["region_name"] = self.config.region

            self.session = boto3.Session(**session_kwargs)
            logger.info(f"AWS session initialized with profile: {self.config.profile}")

            # Assume role if configured
            if self.config.role_arn:
                self._assume_role()

        except botocore.exceptions.ProfileNotFound as e:
            raise AuthenticationException(f"AWS profile not found: {self.config.profile}", details={"profile": self.config.profile}) from e
        except Exception as e:
            raise AuthenticationException(f"Failed to initialize AWS session: {e}") from e

    def _assume_role(self) -> None:
        """Assume configured IAM role."""
        try:
            sts_client = self.session.client("sts")
            response = sts_client.assume_role(
                RoleArn=self.config.role_arn,
                RoleSessionName="PathShieldSession",
                DurationSeconds=self.config.session_duration,
            )

            if self.config.mfa_serial:
                # MFA required - prompt user
                raise AuthenticationException("MFA authentication not yet implemented")

            # Store credentials for subsequent calls
            self._assumed_credentials = {
                "access_key": response["Credentials"]["AccessKeyId"],
                "secret_key": response["Credentials"]["SecretAccessKey"],
                "session_token": response["Credentials"]["SessionToken"],
                "expiration": response["Credentials"]["Expiration"],
            }

            logger.info(f"Assumed role: {self.config.role_arn}")

        except ClientError as e:
            error_code = e.response.get("Error", {}).get("Code", "Unknown")
            raise AuthenticationException(f"Failed to assume role: {error_code}", details={"role_arn": self.config.role_arn}) from e

    def get_client(self, service_name: str) -> Any:
        """Get boto3 client for a service with rate limiting.

        Args:
            service_name: AWS service name (e.g., 'ec2', 'iam').

        Returns:
            boto3 client instance.
        """
        if service_name in self.clients:
            return self.clients[service_name]

        client_kwargs: Dict[str, Any] = {
            "service_name": service_name,
            "session": self.session,
        }

        # Configure client for retries and timeouts
        client_kwargs["config"] = Config(
            retries={"max_attempts": 3, "mode": "adaptive"},
            connect_timeout=10,
            read_timeout=30,
        )

        # Add assumed role credentials if available
        if hasattr(self, "_assumed_credentials"):
            client_kwargs["aws_access_key_id"] = self._assumed_credentials["access_key"]
            client_kwargs["aws_secret_access_key"] = self._assumed_credentials["secret_key"]
            client_kwargs["aws_session_token"] = self._assumed_credentials["session_token"]

        if self.config.endpoint_url:
            client_kwargs["endpoint_url"] = self.config.endpoint_url

        try:
            client = boto3.client(**client_kwargs)
            self.clients[service_name] = client
            return client
        except Exception as e:
            raise AWSException(f"Failed to create client for {service_name}: {e}") from e

    def _handle_client_error(self, error: ClientError) -> AWSException:
        """Handle boto3 client error and convert to PathShield exception.

        Args:
            error: boto3 ClientError.

        Returns:
            PathShieldException instance.
        """
        error_code = error.response.get("Error", {}).get("Code", "Unknown")
        error_message = error.response.get("Error", {}).get("Message", str(error))
        error_details = {
            "error_code": error_code,
            "aws_service": error.operation_name if hasattr(error, "operation_name") else None,
        }

        if error_code == "ThrottlingException":
            self.rate_limiter.backoff()
            return ThrottlingException(
                message=f"AWS API throttling: {error_message}",
                retry_after=int(self.rate_limiter.current_delay),
                **error_details,
            )
        elif error_code in ("AccessDenied", "AccessDeniedException"):
            return AuthorizationException(
                message=f"Access denied: {error_message}",
                **error_details,
            )
        elif error_code in ("InvalidClientTokenId", "SignatureDoesNotMatch"):
            return AuthenticationException(
                message=f"Authentication failed: {error_message}",
                **error_details,
            )
        else:
            return AWSException(
                message=f"AWS API error: {error_code} - {error_message}",
                **error_details,
            )

    def _call_with_retry(self, client: Any, operation: str, **kwargs: Any) -> Dict[str, Any]:
        """Call AWS API with automatic retry on throttling.

        Args:
            client: boto3 client.
            operation: Operation name to call.
            **kwargs: Operation parameters.

        Returns:
            API response.
        """
        retries = 0

        while retries <= self.rate_limiter.max_retries:
            try:
                method = getattr(client, operation)
                response = method(**kwargs)
                self.rate_limiter.reset()
                return response

            except ClientError as e:
                exception = self._handle_client_error(e)

                if isinstance(exception, ThrottlingException) and retries < self.rate_limiter.max_retries:
                    logger.warning(f"Rate limited, retrying in {self.rate_limiter.current_delay}s...")
                    retries += 1
                    continue

                raise exception

        raise ThrottlingException("Max retries exceeded for throttling")

    def paginate(self, client: Any, operation: str, **kwargs: Any) -> list:
        """Paginate through AWS API results.

        Args:
            client: boto3 client.
            operation: Operation name (must be a paginated API).
            **kwargs: Operation parameters.

        Returns:
            List of all results.
        """
        paginator = client.get_paginator(operation)
        results = []

        try:
            for page in paginator.paginate(**kwargs):
                results.extend(page.get("Items", page.get("Roles", page.get("Users", []))))
            return results

        except ClientError as e:
            raise self._handle_client_error(e) from e

    def is_session_valid(self) -> bool:
        """Check if current session credentials are still valid.

        Returns:
            True if session is valid, False otherwise.
        """
        if not hasattr(self, "_assumed_credentials"):
            return True

        expiration = self._assumed_credentials.get("expiration")
        if not expiration:
            return True

        # Check if credentials expire within 5 minutes
        return datetime.utcnow() + timedelta(minutes=5) < expiration

    def refresh_credentials(self) -> None:
        """Refresh assumed role credentials if expired."""
        if self.is_session_valid():
            return

        if self.config.role_arn:
            logger.info("Refreshing assumed role credentials...")
            self._assume_role()
        else:
            logger.warning("Session may be expired but no role to refresh")


class AWSResource:
    """Represents an AWS resource for analysis."""

    def __init__(
        self,
        resource_type: str,
        resource_id: str,
        arn: str,
        metadata: Optional[Dict[str, Any]] = None,
    ):
        self.resource_type = resource_type
        self.resource_id = resource_id
        self.arn = arn
        self.metadata = metadata or {}

    def __repr__(self):
        return f"AWSResource({self.resource_type}, {self.resource_id})"

    def __eq__(self, other):
        if not isinstance(other, AWSResource):
            return False
        return self.arn == other.arn

    def __hash__(self):
        return hash(self.arn)

