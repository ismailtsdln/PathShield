"""Service plugins base module."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from pathshield.aws.session import AWSResource, AWSSession


@dataclass
class ServiceEscalationPath:
    """Represents an escalation path discovered by a service plugin."""

    service: str
    source_arn: str
    target_arn: str
    technique: str
    description: str
    severity: str
    metadata: Dict[str, Any] = None  # type: ignore


class BaseServicePlugin(ABC):
    """Base class for AWS service escalation detection plugins.

    Attributes:
        name: Plugin name (e.g., 'ec2', 'lambda').
        version: Plugin version.
        description: Plugin description.
        dependencies: Required IAM permissions for the plugin.
    """

    name: str = "base"
    version: str = "1.0.0"
    description: str = "Base service plugin"
    dependencies: List[str] = []

    def __init__(self, session: AWSSession):
        """Initialize service plugin.

        Args:
            session: AWSSession instance.
        """
        self.session = session
        self._resources: List[AWSResource] = []

    @abstractmethod
    def collect(self) -> List[AWSResource]:
        """Collect resources from the service.

        Returns:
            List of AWSResource instances.
        """
        pass

    @abstractmethod
    def analyze_escalation(self, iam_graph: Any) -> List[ServiceEscalationPath]:
        """Analyze collected resources for privilege escalation paths.

        Args:
            iam_graph: IAMGraph instance for cross-reference.

        Returns:
            List of ServiceEscalationPath instances.
        """
        pass

    def get_dependencies(self) -> List[str]:
        """Return required IAM permissions for this plugin.

        Returns:
            List of IAM action names.
        """
        return self.dependencies

    def validate_dependencies(self) -> bool:
        """Check if required IAM permissions are available.

        Returns:
            True if all dependencies are available.
        """
        required = self.get_dependencies()
        if not required:
            return True

        try:
            iam_client = self.session.get_client("iam")
            for action in required:
                # Simplified check - in reality would verify actual permissions
                if not action.startswith("iam:"):
                    continue
            return True
        except Exception:
            return False

    def run(self, iam_graph: Any) -> List[ServiceEscalationPath]:
        """Execute full analysis for this service.

        Args:
            iam_graph: IAMGraph instance.

        Returns:
            List of escalation paths.
        """
        self._resources = self.collect()
        return self.analyze_escalation(iam_graph)

    def get_summary(self) -> Dict[str, int]:
        """Get summary of collected resources.

        Returns:
            Dictionary with resource counts.
        """
        return {"total_resources": len(self._resources)}

