"""IAM Analysis module for PathShield."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class PrincipalType(Enum):
    """Types of IAM principals."""

    USER = "user"
    ROLE = "role"
    GROUP = "group"
    FEDERATED_USER = "federated_user"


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
        """Add a principal to the graph."""
        self.nodes[principal.arn] = principal
        if principal.arn not in self._adjacency:
            self._adjacency[principal.arn] = []

    def add_edge(self, trust_relationship: TrustRelationship) -> None:
        """Add a trust relationship to the graph."""
        self.edges.append(trust_relationship)
        self._adjacency.setdefault(trust_relationship.source.arn, []).append(trust_relationship)

    def find_paths(
        self,
        start_arn: str,
        end_arn: str,
        max_depth: int = 5,
    ) -> List[List[TrustRelationship]]:
        """Find all paths from start to end principal using BFS."""
        if start_arn not in self.nodes or end_arn not in self.nodes:
            return []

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
        """Get a principal by ARN."""
        return self.nodes.get(arn)

    def summary(self) -> Dict[str, int]:
        """Get summary statistics of the graph."""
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

    ESCALATION_TECHNIQUES = {
        "pass_role_ec2": {
            "name": "PassRole + EC2 RunInstances",
            "description": "Can pass a role to EC2 and then assume it from EC2",
        },
        "pass_role_lambda": {
            "name": "PassRole + Lambda",
            "description": "Can pass a role to Lambda and invoke the function",
        },
        "update_assume_role": {
            "name": "UpdateAssumeRolePolicy",
            "description": "Can modify trust policy to assume a privileged role",
        },
        "attach_role_policy": {
            "name": "AttachRolePolicy",
            "description": "Can attach policies to roles to gain privileges",
        },
    }

    def __init__(self, session: "AWSSession"):
        """Initialize IAM analyzer."""
        self.session = session
        self.iam_client = session.get_client("iam")
        self.graph = IAMGraph()

    def collect(self) -> IAMGraph:
        """Collect IAM data and build the trust graph."""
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
                    },
                )
                self.graph.add_node(principal)

        except Exception as e:
            from pathshield.logger import get_logger
            logger = get_logger(__name__)
            logger.warning(f"Failed to collect IAM users: {e}")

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
                    },
                )
                self.graph.add_node(principal)

        except Exception as e:
            from pathshield.logger import get_logger
            logger = get_logger(__name__)
            logger.warning(f"Failed to collect IAM roles: {e}")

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
        """Parse a trust policy statement."""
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
        """Parse an IAM policy document."""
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
        """Analyze for privilege escalation paths."""
        escalation_paths = []

        # Identify highly privileged roles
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
        """Identify the privilege escalation technique used in a path."""
        if not path:
            return None

        # Check for direct PassRole escalation
        if any(p.action in ["iam:PassRole", "*"] for p in source.permissions):
            return {
                "name": "PassRole Attack",
                "description": "User can pass a role that can be assumed via EC2/Lambda",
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
        """Calculate severity of an escalation path."""
        if len(path) == 1:
            return "critical"
        if len(path) <= 2:
            return "high"
        if len(path) <= 4:
            return "medium"
        return "low"

