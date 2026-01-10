"""IAM Analysis module for PathShield."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional

from pathshield.aws.session import AWSResource


class PrincipalType(Enum):
    """Types of IAM principals."""

    USER = "user"
    ROLE = "role"
    GROUP = "group"
    FEDERATED_USER = "federated_user"


class TrustRelationshipDirection(Enum):
    """Direction of trust relationship."""

    TRUSTS = "trusts"  # Source principal trusts target
    TRUSTED_BY = "trusted_by"  # Source is trusted by target


@dataclass
class IAMPrincipal:
    """Represents an IAM principal (user, role, or group)."""

    name: str
    arn: str
    principal_type: PrincipalType
    permissions: List["Permission"] = field(default_factory=list)
    trust_relationships: List["TrustRelationship"] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __repr__(self):
        return f"IAMPrincipal({self.principal_type.value}, {self.name})"

    def __hash__(self):
        return hash(self.arn)

    def __eq__(self, other):
        if not isinstance(other, IAMPrincipal):
            return False
        return self.arn == other.arn


@dataclass
class Permission:
    """Represents an IAM permission."""

    action: str
    resource: str
    effect: str  # "Allow" or "Deny"
    condition: Optional[Dict[str, Any]] = None

    def __repr__(self):
        return f"Permission({self.action}, {self.resource}, {self.effect})"

    def __iter__(self):
        """Allow Permission to be iterable for extend operations."""
        yield self


@dataclass
class TrustRelationship:
    """Represents an IAM trust relationship."""

    source: IAMPrincipal
    target: IAMPrincipal
    action: str = "sts:AssumeRole"
    condition: Optional[Dict[str, Any]] = None

    def __repr__(self):
        return f"TrustRelationship({self.source.name} -> {self.target.name})"


@dataclass
class EscalationPath:
    """Represents a privilege escalation path."""

    source: IAMPrincipal
    target: IAMPrincipal
    path: List[TrustRelationship]
    technique: str
    severity: str  # "critical", "high", "medium", "low"
    description: str
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __repr__(self):
        return f"EscalationPath({self.source.name} -> {self.target.name}, {self.technique})"


class IAMGraph:
    """Graph-based representation of IAM relationships.

    Nodes are IAM principals, edges are trust relationships.
    """

    def __init__(self):
        self.nodes: Dict[str, IAMPrincipal] = {}
        self.edges: List[TrustRelationship] = []
        self._adjacency: Dict[str, List[TrustRelationship]] = {}

    def add_node(self, principal: IAMPrincipal) -> None:
        """Add a principal to the graph.

        Args:
            principal: IAMPrincipal to add.
        """
        self.nodes[principal.arn] = principal
        if principal.arn not in self._adjacency:
            self._adjacency[principal.arn] = []

    def add_edge(self, trust_relationship: TrustRelationship) -> None:
        """Add a trust relationship to the graph.

        Args:
            trust_relationship: TrustRelationship to add.
        """
        self.edges.append(trust_relationship)
        self._adjacency.setdefault(trust_relationship.source.arn, []).append(trust_relationship)

    def get_trusted_principals(self, principal_arn: str) -> List[str]:
        """Get list of principals trusted by the given principal.

        Args:
            principal_arn: ARN of the principal.

        Returns:
            List of trusted principal ARNs.
        """
        return [edge.target.arn for edge in self._adjacency.get(principal_arn, [])]

    def get_trusting_principals(self, principal_arn: str) -> List[str]:
        """Get list of principals that trust the given principal.

        Args:
            principal_arn: ARN of the principal.

        Returns:
            List of trusting principal ARNs.
        """
        return [edge.source.arn for edge in self.edges if edge.target.arn == principal_arn]

    def find_paths(
        self,
        start_arn: str,
        end_arn: str,
        max_depth: int = 5,
    ) -> List[List[TrustRelationship]]:
        """Find all paths from start to end principal using BFS.

        Args:
            start_arn: Starting principal ARN.
            end_arn: Target principal ARN.
            max_depth: Maximum path depth.

        Returns:
            List of paths, where each path is a list of TrustRelationships.
        """
        if start_arn not in self.nodes or end_arn not in self.nodes:
            return []

        # BFS to find all paths
        paths: List[List[TrustRelationship]] = []
        queue: List[tuple[str, List[TrustRelationship]]] = [(start_arn, [])]
        visited: Dict[str, int] = {start_arn: 0}

        while queue:
            current_arn, current_path = queue.pop(0)

            if len(current_path) >= max_depth:
                continue

            if current_arn == end_arn:
                paths.append(current_path)
                continue

            for edge in self._adjacency.get(current_arn, []):
                next_arn = edge.target.arn
                depth = len(current_path) + 1

                if next_arn not in visited or visited[next_arn] > depth:
                    visited[next_arn] = depth
                    new_path = current_path + [edge]
                    queue.append((next_arn, new_path))

        return paths

    def get_node(self, arn: str) -> Optional[IAMPrincipal]:
        """Get a principal by ARN.

        Args:
            arn: Principal ARN.

        Returns:
            IAMPrincipal if found, None otherwise.
        """
        return self.nodes.get(arn)

    def summary(self) -> Dict[str, int]:
        """Get summary statistics of the graph.

        Returns:
            Dictionary with graph statistics.
        """
        users = sum(1 for p in self.nodes.values() if p.principal_type == PrincipalType.USER)
        roles = sum(1 for p in self.nodes.values() if p.principal_type == PrincipalType.ROLE)
        groups = sum(1 for p in self.nodes.values() if p.principal_type == PrincipalType.GROUP)

        return {
            "total_principals": len(self.nodes),
            "users": users,
            "roles": roles,
            "groups": groups,
            "trust_relationships": len(self.edges),
        }


# Late imports to avoid circular dependency
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathshield.aws.session import AWSSession


class IAMAnalyzer:
    """Analyzes IAM for privilege escalation paths."""

    # Known privilege escalation techniques
    ESCALATION_TECHNIQUES = {
        "pass_role_ec2": {
            "name": "PassRole + EC2 RunInstances",
            "description": "Can pass a role to EC2 and then assume it from EC2",
            "required_permissions": ["iam:PassRole", "ec2:RunInstances"],
            "target_permissions": ["ec2:AssociateIamInstanceProfile", "sts:AssumeRole"],
        },
        "pass_role_lambda": {
            "name": "PassRole + Lambda",
            "description": "Can pass a role to Lambda and invoke the function",
            "required_permissions": ["iam:PassRole", "lambda:CreateFunction"],
            "target_permissions": ["lambda:InvokeFunction"],
        },
        "update_assume_role": {
            "name": "UpdateAssumeRolePolicy",
            "description": "Can modify trust policy to assume a privileged role",
            "required_permissions": ["iam:UpdateAssumeRolePolicy"],
            "target_permissions": [],
        },
        "attach_role_policy": {
            "name": "AttachRolePolicy",
            "description": "Can attach policies to roles to gain privileges",
            "required_permissions": ["iam:AttachRolePolicy", "iam:ListAttachedRolePolicies"],
            "target_permissions": ["iam:GetPolicy", "iam:GetPolicyVersion"],
        },
        "create_policy_version": {
            "name": "CreatePolicyVersion",
            "description": "Can create new policy versions to escalate privileges",
            "required_permissions": ["iam:CreatePolicyVersion"],
            "target_permissions": [],
        },
        "set_default_policy_version": {
            "name": "SetDefaultPolicyVersion",
            "description": "Can set a policy version that grants elevated access",
            "required_permissions": ["iam:SetDefaultPolicyVersion"],
            "target_permissions": [],
        },
    }

    def __init__(self, session: "AWSSession"):
        """Initialize IAM analyzer.

        Args:
            session: AWSSession instance.
        """
        self.session = session
        self.iam_client = session.get_client("iam")
        self.graph = IAMGraph()

    def collect(self) -> IAMGraph:
        """Collect IAM data and build the trust graph.

        Returns:
            IAMGraph with all principals and trust relationships.
        """
        self._collect_users()
        self._collect_roles()
        self._collect_groups()
        self._collect_trust_relationships()
        return self.graph

    def _collect_users(self) -> None:
        """Collect IAM users."""
        try:
            paginator = self.session.paginate(self.iam_client, "list_users")
            users = []
            for page in paginator:
                users.extend(page.get("Users", []))

            for user in users:
                principal = IAMPrincipal(
                    name=user["UserName"],
                    arn=user["Arn"],
                    principal_type=PrincipalType.USER,
                    metadata={
                        "user_id": user.get("UserId"),
                        "create_date": str(user.get("CreateDate")),
                        "password_last_used": str(user.get("PasswordLastUsed")),
                    },
                )
                self.graph.add_node(principal)

            # Collect user policies
            for user in users:
                principal = self.graph.get_node(user["Arn"])
                if principal:
                    self._collect_user_policies(user["UserName"], principal)

        except Exception as e:
            from pathshield.logger import get_logger

            logger = get_logger(__name__)
            logger.warning(f"Failed to collect IAM users: {e}")

    def _collect_user_policies(self, username: str, principal: IAMPrincipal) -> None:
        """Collect inline policies for a user.

        Args:
            username: Username.
            principal: IAMPrincipal to add policies to.
        """
        try:
            response = self.session._call_with_retry(
                self.iam_client, "list_user_policies", UserName=username
            )
            policy_names = response.get("PolicyNames", [])

            for policy_name in policy_names:
                policy_response = self.session._call_with_retry(
                    self.iam_client, "get_user_policy", UserName=username, PolicyName=policy_name
                )
                policy_doc = policy_response.get("PolicyDocument", "{}")

                # Parse and add permissions
                for statement in self._parse_policy(policy_doc):
                    principal.permissions.extend(statement)

        except Exception:
            pass  # Skip if cannot access policies

    def _collect_roles(self) -> None:
        """Collect IAM roles."""
        try:
            paginator = self.session.paginate(self.iam_client, "list_roles")
            roles = []
            for page in paginator:
                roles.extend(page.get("Roles", []))

            for role in roles:
                principal = IAMPrincipal(
                    name=role["RoleName"],
                    arn=role["Arn"],
                    principal_type=PrincipalType.ROLE,
                    metadata={
                        "role_id": role.get("RoleId"),
                        "create_date": str(role.get("CreateDate")),
                        "assume_role_policy_document": role.get("AssumeRolePolicyDocument"),
                    },
                )
                self.graph.add_node(principal)

            # Collect role policies
            for role in roles:
                principal = self.graph.get_node(role["Arn"])
                if principal:
                    self._collect_role_policies(role["RoleName"], principal)

        except Exception as e:
            from pathshield.logger import get_logger

            logger = get_logger(__name__)
            logger.warning(f"Failed to collect IAM roles: {e}")

    def _collect_role_policies(self, role_name: str, principal: IAMPrincipal) -> None:
        """Collect inline and attached policies for a role.

        Args:
            role_name: Role name.
            principal: IAMPrincipal to add policies to.
        """
        # Collect inline policies
        try:
            response = self.session._call_with_retry(
                self.iam_client, "list_role_policies", RoleName=role_name
            )
            policy_names = response.get("PolicyNames", [])

            for policy_name in policy_names:
                policy_response = self.session._call_with_retry(
                    self.iam_client, "get_role_policy", RoleName=role_name, PolicyName=policy_name
                )
                policy_doc = policy_response.get("PolicyDocument", "{}")

                for statement in self._parse_policy(policy_doc):
                    principal.permissions.extend(statement)

        except Exception:
            pass

        # Collect attached managed policies
        try:
            response = self.session._call_with_retry(
                self.iam_client, "list_attached_role_policies", RoleName=role_name
            )
            attached_policies = response.get("AttachedPolicies", [])

            for policy in attached_policies:
                policy_arn = policy["PolicyArn"]
                policy_response = self.session._call_with_retry(
                    self.iam_client, "get_policy", PolicyArn=policy_arn
                )
                default_version = policy_response["Policy"]["DefaultVersionId"]

                version_response = self.session._call_with_retry(
                    self.iam_client,
                    "get_policy_version",
                    PolicyArn=policy_arn,
                    VersionId=default_version,
                )
                policy_doc = version_response["PolicyVersion"]["Document"]

                for statement in self._parse_policy(policy_doc):
                    principal.permissions.extend(statement)

        except Exception:
            pass

    def _collect_groups(self) -> None:
        """Collect IAM groups."""
        try:
            paginator = self.session.paginate(self.iam_client, "list_groups")
            groups = []
            for page in paginator:
                groups.extend(page.get("Groups", []))

            for group in groups:
                principal = IAMPrincipal(
                    name=group["GroupName"],
                    arn=group["Arn"],
                    principal_type=PrincipalType.GROUP,
                    metadata={
                        "group_id": group.get("GroupId"),
                        "create_date": str(group.get("CreateDate")),
                    },
                )
                self.graph.add_node(principal)

        except Exception as e:
            from pathshield.logger import get_logger

            logger = get_logger(__name__)
            logger.warning(f"Failed to collect IAM groups: {e}")

    def _collect_trust_relationships(self) -> None:
        """Collect trust relationships from role assume role policies."""
        for principal in self.graph.nodes.values():
            if principal.principal_type == PrincipalType.ROLE:
                # Get the assume role policy document
                try:
                    role_name = principal.name
                    response = self.session._call_with_retry(
                        self.iam_client, "get_role", RoleName=role_name
                    )
                    assume_policy = response["Role"].get("AssumeRolePolicyDocument", [])

                    for statement in assume_policy:
                        self._parse_trust_statement(principal, statement)

                except Exception:
                    pass

    def _parse_trust_statement(self, principal: IAMPrincipal, statement: Dict[str, Any]) -> None:
        """Parse a trust policy statement.

        Args:
            principal: The role that has this trust policy.
            statement: Trust policy statement.
        """
        effect = statement.get("Effect", "Allow")
        if effect != "Allow":
            return

        for action in statement.get("Action", []):
            if action != "sts:AssumeRole":
                continue

            for principal_arn in statement.get("Principal", {}).get("AWS", []):
                if isinstance(principal_arn, str):
                    target = self.graph.get_node(principal_arn)
                    if target:
                        trust = TrustRelationship(
                            source=principal,
                            target=target,
                            action=action,
                            condition=statement.get("Condition"),
                        )
                        self.graph.add_edge(trust)
                        principal.trust_relationships.append(trust)

    def _parse_policy(self, policy_doc: str) -> List[Permission]:
        """Parse an IAM policy document.

        Args:
            policy_doc: JSON policy document string.

        Returns:
            List of Permission objects.
        """
        import json

        permissions = []

        try:
            policy = json.loads(policy_doc)
            statements = policy.get("Statement", [])

            if isinstance(statements, dict):
                statements = [statements]

            for statement in statements:
                effect = statement.get("Effect", "Deny")

                for action in statement.get("Action", []):
                    resource = statement.get("Resource", "*")

                    permission = Permission(
                        action=action,
                        resource=resource,
                        effect=effect,
                        condition=statement.get("Condition"),
                    )
                    permissions.append(permission)

        except Exception:
            pass

        return permissions

    def analyze_privilege_escalation(self, max_depth: int = 5) -> List[EscalationPath]:
        """Analyze for privilege escalation paths.

        Args:
            max_depth: Maximum path depth to search.

        Returns:
            List of EscalationPath objects.
        """
        escalation_paths = []

        # Identify highly privileged roles (admin-like)
        admin_keywords = ["admin", "superuser", "root", "full-access"]
        privileged_roles = [
            p for p in self.graph.nodes.values()
            if p.principal_type == PrincipalType.ROLE and
            any(kw in p.name.lower() for kw in admin_keywords)
        ]

        # For each user, find paths to privileged roles
        for user in self.graph.nodes.values():
            if user.principal_type != PrincipalType.USER:
                continue

            for priv_role in privileged_roles:
                paths = self.graph.find_paths(user.arn, priv_role.arn, max_depth)

                for path in paths:
                    technique = self._identify_technique(path, user)
                    if technique:
                        escalation = EscalationPath(
                            source=user,
                            target=priv_role,
                            path=path,
                            technique=technique["name"],
                            severity=self._calculate_severity(path, technique),
                            description=technique["description"],
                            metadata={
                                "path_length": len(path),
                                "technique_code": technique.get("code"),
                            },
                        )
                        escalation_paths.append(escalation)

        return escalation_paths

    def _identify_technique(
        self,
        path: List[TrustRelationship],
        source: IAMPrincipal,
    ) -> Optional[Dict[str, str]]:
        """Identify the privilege escalation technique used in a path.

        Args:
            path: List of trust relationships.
            source: Source principal.

        Returns:
            Technique information or None.
        """
        if not path:
            return None

        # Check for direct PassRole escalation
        first_edge = path[0]
        if "iam:PassRole" in [p.action for p in source.permissions]:
            return {
                "name": "PassRole Attack",
                "description": f"User can pass a role that can be assumed via EC2/Lambda",
                "code": "pass_role",
            }

        # Check for UpdateAssumeRolePolicy
        if "iam:UpdateAssumeRolePolicy" in [p.action for p in source.permissions]:
            return {
                "name": "UpdateAssumeRolePolicy Attack",
                "description": "User can modify trust policy to assume privileged role directly",
                "code": "update_assume_role",
            }

        # Check for AttachRolePolicy
        if "iam:AttachRolePolicy" in [p.action for p in source.permissions]:
            return {
                "name": "AttachRolePolicy Attack",
                "description": "User can attach policies to roles to gain privileges",
                "code": "attach_role_policy",
            }

        return {
            "name": "Trust Chain Escalation",
            "description": "Privilege escalation through trust relationship chain",
            "code": "trust_chain",
        }

    def _calculate_severity(
        self,
        path: List[TrustRelationship],
        technique: Dict[str, str],
    ) -> str:
        """Calculate severity of an escalation path.

        Args:
            path: List of trust relationships.
            technique: Technique information.

        Returns:
            Severity level: "critical", "high", "medium", or "low".
        """
        # Critical severity for direct privilege escalation
        if len(path) == 1:
            return "critical"

        # High severity for short chains
        if len(path) <= 2:
            return "high"

        # Medium severity for longer chains
        if len(path) <= 4:
            return "medium"

        return "low"

