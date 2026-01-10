"""Base plugin interface for PathShield services."""

from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional

from pathshield.aws.session import AWSSession, AWSResource
from pathshield.iam.analyzer import IAMGraph, EscalationPath


class BaseServicePlugin(ABC):
    """Base class for AWS service plugins."""

    name: str = "base"
    version: str = "1.0.0"
    description: str = "Base service plugin"

    def __init__(self, session: AWSSession):
        """Initialize plugin.

        Args:
            session: AWSSession instance.
        """
        self.session = session
        self.client = session.get_client(self.name)

    @abstractmethod
    def collect(self) -> List[AWSResource]:
        """Collect resources from AWS.

        Returns:
            List of AWSResource objects.
        """
        pass

    @abstractmethod
    def analyze_escalation_paths(
        self,
        resources: List[AWSResource],
        iam_graph: IAMGraph,
    ) -> List[EscalationPath]:
        """Analyze potential privilege escalation paths.

        Args:
            resources: Collected resources.
            iam_graph: IAM trust graph.

        Returns:
            List of EscalationPath objects.
        """
        pass

    @abstractmethod
    def get_required_permissions(self) -> List[str]:
        """Return required IAM permissions for this plugin.

        Returns:
            List of IAM action strings.
        """
        pass

    def get_client(self) -> Any:
        """Get the AWS client for this service.

        Returns:
            boto3 client.
        """
        return self.client

    def handle_throttling(self) -> None:
        """Handle AWS API throttling with exponential backoff."""
        self.session.rate_limiter.backoff()

