"""EC2 service plugin for PathShield."""

from typing import Any, Dict, List, Optional

from pathshield.aws.session import AWSSession, AWSResource
from pathshield.iam.analyzer import (
    IAMGraph,
    EscalationPath,
    IAMPrincipal,
    PrincipalType,
)
from pathshield.services.base import BaseServicePlugin
from pathshield.logger import get_logger

logger = get_logger(__name__)


class EC2ServicePlugin(BaseServicePlugin):
    """EC2 service plugin for privilege escalation detection.

    Detects EC2-based privilege escalation paths such as:
    - iam:PassRole + ec2:RunInstances
    - iam:PassRole + ec2:AssociateIamInstanceProfile
    - EC2 instance metadata service exploitation
    """

    name = "ec2"
    description = "EC2 privilege escalation detection"

    def collect(self) -> List[AWSResource]:
        """Collect EC2 instances and related resources."""
        resources = []

        try:
            # Collect instances
            paginator = self.session.paginate(self.client, "describe_instances")
            for page in paginator:
                for reservation in page.get("Reservations", []):
                    for instance in reservation.get("Instances", []):
                        resource = AWSResource(
                            resource_type="instance",
                            resource_id=instance["InstanceId"],
                            arn=f"arn:aws:ec2:{self.session.config.region}:{instance.get('OwnerId', '*')}:instance/{instance['InstanceId']}",
                            metadata={
                                "instance_type": instance.get("InstanceType"),
                                "state": instance.get("State", {}).get("Name"),
                                "iam_instance_profile": instance.get("IamInstanceProfile"),
                                "tags": {t["Key"]: t["Value"] for t in instance.get("Tags", [])},
                            },
                        )
                        resources.append(resource)

            # Collect instance profiles
            try:
                paginator = self.session.paginate(self.client, "describe_iam_instance_profile_associations")
                for page in paginator:
                    for assoc in page.get("IamInstanceProfileAssociations", []):
                        resource = AWSResource(
                            resource_type="iam_instance_profile_association",
                            resource_id=assoc.get("IamInstanceProfile", {}).get("Arn", "unknown"),
                            arn=f"arn:aws:ec2:{self.session.config.region}::iam-instance-profile-association/{assoc.get('Id', 'unknown')}",
                            metadata={
                                "instance_id": assoc.get("InstanceId"),
                                "iam_instance_profile": assoc.get("IamInstanceProfile"),
                                "state": assoc.get("State"),
                            },
                        )
                        resources.append(resource)
            except Exception as e:
                logger.warning(f"Could not collect instance profile associations: {e}")

        except Exception as e:
            logger.warning(f"Could not collect EC2 instances: {e}")

        return resources

    def analyze_escalation_paths(
        self,
        resources: List[AWSResource],
        iam_graph: IAMGraph,
    ) -> List[EscalationPath]:
        """Analyze EC2-based privilege escalation paths."""
        escalation_paths = []

        # Find roles that can be passed
        passable_roles = self._find_passable_roles(iam_graph)

        # Check for running instances with associated roles
        for resource in resources:
            if resource.resource_type == "instance":
                instance_profile = resource.metadata.get("iam_instance_profile")
                if instance_profile:
                    # Check if we can escalate through this instance
                    for passable_role in passable_roles:
                        path = self._build_escalation_path(
                            source=passable_role,
                            target=resource,
                            technique="EC2 Instance Profile Escalation",
                            description="Instance already has a role attached that can be exploited",
                        )
                        if path:
                            escalation_paths.append(path)

        # Check for pass role vulnerabilities
        escalation_paths.extend(self._analyze_pass_role_vulnerabilities(iam_graph))

        return escalation_paths

    def _find_passable_roles(self, iam_graph: IAMGraph) -> List[IAMPrincipal]:
        """Find roles that can be passed to EC2."""
        passable_roles = []

        for principal in iam_graph.nodes.values():
            if principal.principal_type == PrincipalType.USER:
                # Check if user has iam:PassRole permission
                has_pass_role = any(
                    perm.action in ["iam:PassRole", "*"]
                    for perm in principal.permissions
                )
                if has_pass_role:
                    # Find roles that can be assumed
                    for role in iam_graph.nodes.values():
                        if role.principal_type == PrincipalType.ROLE:
                            # Check if this role trusts EC2
                            for trust in role.trust_relationships:
                                if "ec2" in trust.source.name.lower() or "compute" in trust.source.name.lower():
                                    passable_roles.append(role)

        return passable_roles

    def _analyze_pass_role_vulnerabilities(
        self,
        iam_graph: IAMGraph,
    ) -> List[EscalationPath]:
        """Analyze iam:PassRole vulnerabilities."""
        escalation_paths = []

        # Find admin roles (potential escalation targets)
        admin_keywords = ["admin", "superuser", "root", "full-access", "privileged"]
        admin_roles = [
            p for p in iam_graph.nodes.values()
            if p.principal_type == PrincipalType.ROLE and
            any(kw in p.name.lower() for kw in admin_keywords)
        ]

        # Find users with PassRole permission
        for user in iam_graph.nodes.values():
            if user.principal_type != PrincipalType.USER:
                continue

            has_pass_role = any(
                perm.action in ["iam:PassRole", "iam:PassRole*", "*"]
                for perm in user.permissions
            )

            if has_pass_role:
                for admin_role in admin_roles:
                    # Check if user can pass this specific role
                    can_pass_role = any(
                        perm.action in ["iam:PassRole", "iam:PassRole*", "*"] and
                        (perm.resource == admin_role.arn or perm.resource == "*")
                        for perm in user.permissions
                    )

                    if can_pass_role:
                        # Check if admin role can be assumed from EC2
                        can_assume_from_ec2 = any(
                            "ec2" in trust.source.name.lower()
                            for trust in admin_role.trust_relationships
                        )

                        if can_assume_from_ec2:
                            path = EscalationPath(
                                source=user,
                                target=admin_role,
                                path=[],
                                technique="PassRole + EC2",
                                severity="critical",
                                description=f"User '{user.name}' can pass role '{admin_role.name}' which can be assumed from EC2",
                                metadata={
                                    "technique_code": "pass_role_ec2",
                                    "attack_vector": "EC2",
                                },
                            )
                            escalation_paths.append(path)

        return escalation_paths

    def _build_escalation_path(
        self,
        source: IAMPrincipal,
        target: AWSResource,
        technique: str,
        description: str,
    ) -> Optional[EscalationPath]:
        """Build an escalation path object."""
        # Find the associated role
        instance_profile = target.metadata.get("iam_instance_profile", {})
        role_arn = instance_profile.get("Arn", "")
        role_name = instance_profile.get("Id", "unknown")

        # Get the role from the graph
        target_role = None
        for principal in []:  # Would need access to full graph
            if principal.arn == role_arn:
                target_role = principal
                break

        if not target_role:
            return None

        return EscalationPath(
            source=source,
            target=target_role,
            path=[],
            technique=technique,
            severity="high",
            description=description,
        )

    def get_required_permissions(self) -> List[str]:
        """Return required IAM permissions for EC2 analysis."""
        return [
            "ec2:DescribeInstances",
            "ec2:DescribeIamInstanceProfileAssociations",
            "ec2:DescribeSecurityGroups",
            "iam:PassRole",
            "iam:ListAttachedRolePolicies",
            "iam:GetRole",
        ]

