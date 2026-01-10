"""Tests for PathShield."""

import pytest
from unittest.mock import MagicMock, patch
from dataclasses import dataclass

# Test fixtures and utilities
from pathshield.iam.analyzer import (
    IAMGraph,
    IAMPrincipal,
    Permission,
    TrustRelationship,
    EscalationPath,
    PrincipalType,
)


@pytest.fixture
def mock_session():
    """Create a mock AWS session."""
    session = MagicMock()
    session.config.region = "us-east-1"
    session.config.profile = "test"
    session.get_client.return_value = MagicMock()
    return session


@pytest.fixture
def sample_user():
    """Create a sample IAM user."""
    return IAMPrincipal(
        name="test-user",
        arn="arn:aws:iam::123456789012:user/test-user",
        principal_type=PrincipalType.USER,
        permissions=[
            Permission(action="iam:PassRole", resource="*", effect="Allow"),
        ],
    )


@pytest.fixture
def sample_role():
    """Create a sample IAM role."""
    return IAMPrincipal(
        name="ec2-admin",
        arn="arn:aws:iam::123456789012:role/ec2-admin",
        principal_type=PrincipalType.ROLE,
        permissions=[
            Permission(action="ec2:*", resource="*", effect="Allow"),
        ],
    )


@pytest.fixture
def admin_role():
    """Create an admin IAM role."""
    return IAMPrincipal(
        name="super-admin",
        arn="arn:aws:iam::123456789012:role/super-admin",
        principal_type=PrincipalType.ROLE,
        permissions=[
            Permission(action="*", resource="*", effect="Allow"),
        ],
    )


class TestIAMGraph:
    """Tests for IAMGraph class."""

    def test_add_node(self, sample_user):
        """Test adding a node to the graph."""
        graph = IAMGraph()
        graph.add_node(sample_user)

        assert sample_user.arn in graph.nodes
        assert graph.nodes[sample_user.arn] == sample_user

    def test_add_edge(self, sample_user, sample_role):
        """Test adding an edge to the graph."""
        graph = IAMGraph()
        graph.add_node(sample_user)
        graph.add_node(sample_role)

        trust = TrustRelationship(
            source=sample_role,
            target=sample_user,
            action="sts:AssumeRole",
        )
        graph.add_edge(trust)

        assert len(graph.edges) == 1
        assert graph.edges[0] == trust

    def test_find_paths(self, sample_user, sample_role, admin_role):
        """Test finding paths between principals."""
        graph = IAMGraph()
        graph.add_node(sample_user)
        graph.add_node(sample_role)
        graph.add_node(admin_role)

        # user -> role -> admin
        trust1 = TrustRelationship(
            source=sample_role,
            target=sample_user,
            action="sts:AssumeRole",
        )
        trust2 = TrustRelationship(
            source=admin_role,
            target=sample_role,
            action="sts:AssumeRole",
        )

        graph.add_edge(trust1)
        graph.add_edge(trust2)

        paths = graph.find_paths(sample_user.arn, admin_role.arn, max_depth=5)

        assert len(paths) == 1
        assert len(paths[0]) == 2

    def test_summary(self, sample_user, sample_role, admin_role):
        """Test graph summary."""
        graph = IAMGraph()
        graph.add_node(sample_user)
        graph.add_node(sample_role)
        graph.add_node(admin_role)

        trust = TrustRelationship(
            source=admin_role,
            target=sample_role,
            action="sts:AssumeRole",
        )
        graph.add_edge(trust)

        summary = graph.summary()

        assert summary["total_principals"] == 3
        assert summary["users"] == 1
        assert summary["roles"] == 2
        assert summary["trust_relationships"] == 1


class TestPermission:
    """Tests for Permission class."""

    def test_permission_iteration(self):
        """Test that Permission is iterable for list operations."""
        permission = Permission(
            action="iam:ListUsers",
            resource="arn:aws:iam::*:user/*",
            effect="Allow",
        )

        # Should be able to extend a list with a single permission
        permissions = []
        permissions.extend([permission])

        assert len(permissions) == 1
        assert permissions[0] == permission


class TestEscalationPath:
    """Tests for EscalationPath class."""

    def test_escalation_path_creation(self, sample_user, sample_role):
        """Test creating an escalation path."""
        trust = TrustRelationship(
            source=sample_role,
            target=sample_user,
            action="sts:AssumeRole",
        )

        path = EscalationPath(
            source=sample_user,
            target=sample_role,
            path=[trust],
            technique="PassRole Attack",
            severity="critical",
            description="User can pass role to EC2",
        )

        assert path.source == sample_user
        assert path.target == sample_role
        assert path.severity == "critical"
        assert len(path.path) == 1


class TestPrincipalType:
    """Tests for PrincipalType enum."""

    def test_principal_types(self):
        """Test all principal types exist."""
        assert PrincipalType.USER.value == "user"
        assert PrincipalType.ROLE.value == "role"
        assert PrincipalType.GROUP.value == "group"
        assert PrincipalType.FEDERATED_USER.value == "federated_user"

