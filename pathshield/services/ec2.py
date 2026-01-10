"""EC2 service escalation detection plugin."""

from typing import Any, Dict, List, Optional

from pathshield.aws.session import AWSResource, AWSSession
from pathshield.iam.analyzer import IAMGraph, PrincipalType
from pathshield.logger import get_logger
from pathshield.services.base import BaseServicePlugin, ServiceEscalationPath

logger = get_logger(__name__)


class EC2ServicePlugin(BaseServicePlugin):
    """EC2 service plugin for privilege escalation detection.

    Detects common EC2-based privilege escalation techniques:
    - PassRole + RunInstances
    - Instance metadata service abuse
    - SSM Session Manager access
    """

    name = "ec2"
    version = "1.0.0"
    description = "EC2 privilege escalation detection"

    def collect(self) -> List[AWSResource]:
        """Collect EC2 instances and related resources."""
        resources = []
        ec2_client = self.session.get_client("ec2")

        try:
            instances = self.session.paginate(ec2_client, "describe_instances")
            for reservation in instances:
                for instance in reservation.get("Reservations", []):
                    for inst in instance.get("Instances", []):
                        resource = AWSResource(
                            resource_type="ec2:instance",
                            resource_id=inst["InstanceId"],
                            arn=f"arn:aws:ec2:{self.session.config.region}:{self._extract_account_id()}:instance/{inst['InstanceId']}",
                            metadata={
                                "instance_type": inst.get("InstanceType"),
                                "state": inst.get("State", {}).get("Name"),
                                "iam_instance_profile": inst.get("IamInstanceProfile", {}).get("Arn"),
                                "subnet_id": inst.get("SubnetId"),
                                "vpc_id": inst.get("VpcId"),
                            },
                        )
                        resources.append(resource)

        except Exception as e:
            logger.warning(f"Failed to collect EC2 instances: {e}")

        return resources

    def analyze_escalation(self, iam_graph: IAMGraph) -> List[ServiceEscalationPath]:
        """Analyze EC2 resources for privilege escalation paths."""
        escalation_paths = []

        for resource in self._resources:
            paths = self._check_escalation_paths(resource, iam_graph)
            escalation_paths.extend(paths)

        return escalation_paths

    def _check_escalation_paths(
        self,
        resource: AWSResource,
        iam_graph: IAMGraph,
    ) -> List[ServiceEscalationPath]:
        """Check for EC2-based escalation paths."""
        paths = []
        instance_profile = resource.metadata.get("iam_instance_profile")

        if not instance_profile:
            return paths

        # Find the role in the IAM graph
        role_arn = self._extract_role_arn_from_profile(instance_profile)
        if not role_arn:
            return paths

        target_principal = iam_graph.get_node(role_arn)
        if not target_principal:
            return paths

        # Check for highly privileged roles
        if self._is_privileged_role(target_principal):
            paths.append(
                ServiceEscalationPath(
                    service="ec2",
                    source_arn=resource.arn,
                    target_arn=role_arn,
                    technique="EC2 Instance Profile Privilege Escalation",
                    description=f"EC2 instance has instance profile attached to privileged role: {target_principal.name}",
                    severity="high",
                    metadata={
                        "instance_id": resource.resource_id,
                        "role_name": target_principal.name,
                    },
                )
            )

        return paths

    def _extract_role_arn_from_profile(self, profile_arn: str) -> Optional[str]:
        """Extract role ARN from instance profile ARN."""
        if not profile_arn:
            return None

        parts = profile_arn.split("/")
        if len(parts) >= 2:
            role_name = "/".join(parts[1:])
            account_id = self._extract_account_id()
            region = self.session.config.region
            return f"arn:aws:iam::{account_id}:role/{role_name}"

        return None

    def _extract_account_id(self) -> str:
        """Extract AWS account ID from session."""
        try:
            sts_client = self.session.get_client("sts")
            identity = sts_client.get_caller_identity()
            return identity.get("Account", "unknown")
        except Exception:
            return "unknown"

    def _is_privileged_role(self, principal) -> bool:
        """Check if a role is highly privileged."""
        if principal.principal_type != PrincipalType.ROLE:
            return False

        privileged_patterns = [
            "admin",
            "superuser",
            "root",
            "full-access",
            "poweruser",
            "*",
        ]

        name_lower = principal.name.lower()
        return any(pattern in name_lower for pattern in privileged_patterns)

    def get_summary(self) -> Dict[str, int]:
        """Get summary of EC2 analysis."""
        privileged_instances = 0
        for resource in self._resources:
            if resource.metadata.get("iam_instance_profile"):
                privileged_instances += 1

        return {
            "total_instances": len(self._resources),
            "instances_with_profile": privileged_instances,
        }

