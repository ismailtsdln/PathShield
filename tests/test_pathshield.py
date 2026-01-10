"""Tests for PathShield."""

import pytest
import sys
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))


class TestExceptions:
    """Tests for custom exceptions."""

    def test_base_exception(self):
        from pathshield.exceptions import PathShieldException
        exc = PathShieldException("Test error", {"key": "value"})
        assert exc.message == "Test error"
        assert exc.details == {"key": "value"}
        assert "Test error" in str(exc)

    def test_aws_exception(self):
        from pathshield.exceptions import AWSException
        exc = AWSException("AWS error")
        assert isinstance(exc, PathShieldException)
        assert "AWS error" in str(exc)

    def test_throttling_exception(self):
        from pathshield.exceptions import ThrottlingException
        exc = ThrottlingException(retry_after=10)
        assert exc.retry_after == 10

    def test_authentication_exception(self):
        from pathshield.exceptions import AuthenticationException
        exc = AuthenticationException("Auth failed")
        assert isinstance(exc, AWSException)

    def test_configuration_exception(self):
        from pathshield.exceptions import ConfigurationException
        exc = ConfigurationException("Config error")
        assert isinstance(exc, PathShieldException)


class TestConfig:
    """Tests for configuration management."""

    def test_default_config(self):
        from pathshield.config import PathShieldConfig
        config = PathShieldConfig()
        assert config.aws.profile == "default"
        assert config.aws.region == "us-east-1"
        assert config.logging.level == "INFO"

    def test_aws_config_defaults(self):
        from pathshield.config import AWSConfig
        config = AWSConfig()
        assert config.profile == "default"
        assert config.session_duration == 3600

    def test_logging_config_defaults(self):
        from pathshield.config import LoggingConfig
        config = LoggingConfig()
        assert config.level == "INFO"
        assert config.verbose is False


class TestIAMGraph:
    """Tests for IAM graph functionality."""

    def test_iam_graph_creation(self):
        from pathshield.iam.analyzer import IAMGraph, IAMPrincipal, PrincipalType
        graph = IAMGraph()
        assert len(graph.nodes) == 0
        assert len(graph.edges) == 0

    def test_add_node(self):
        from pathshield.iam.analyzer import IAMGraph, IAMPrincipal, PrincipalType
        graph = IAMGraph()
        principal = IAMPrincipal(
            name="test-user",
            arn="arn:aws:iam::123456789012:user/test-user",
            principal_type=PrincipalType.USER,
        )
        graph.add_node(principal)
        assert len(graph.nodes) == 1
        assert principal.arn in graph.nodes

    def test_get_node(self):
        from pathshield.iam.analyzer import IAMGraph, IAMPrincipal, PrincipalType
        graph = IAMGraph()
        principal = IAMPrincipal(
            name="test-user",
            arn="arn:aws:iam::123456789012:user/test-user",
            principal_type=PrincipalType.USER,
        )
        graph.add_node(principal)
        retrieved = graph.get_node(principal.arn)
        assert retrieved == principal

    def test_graph_summary(self):
        from pathshield.iam.analyzer import IAMGraph, IAMPrincipal, PrincipalType
        graph = IAMGraph()
        user = IAMPrincipal(
            name="test-user",
            arn="arn:aws:iam::123456789012:user/test-user",
            principal_type=PrincipalType.USER,
        )
        graph.add_node(user)
        summary = graph.summary()
        assert summary["total_principals"] == 1
        assert summary["users"] == 1


class TestPermission:
    """Tests for IAM permission."""

    def test_permission_creation(self):
        from pathshield.iam.analyzer import Permission
        perm = Permission(
            action="s3:GetObject",
            resource="arn:aws:s3:::bucket/*",
            effect="Allow",
        )
        assert perm.action == "s3:GetObject"
        assert perm.resource == "arn:aws:s3:::bucket/*"
        assert perm.effect == "Allow"


class TestServicePlugin:
    """Tests for service plugins."""

    def test_base_plugin_abstract(self):
        from pathshield.services.base import BaseServicePlugin
        assert BaseServicePlugin.name == "base"

    def test_service_escalation_path(self):
        from pathshield.services.base import ServiceEscalationPath
        path = ServiceEscalationPath(
            service="ec2",
            source_arn="arn:aws:ec2:us-east-1:123:i-123",
            target_arn="arn:aws:iam::123:role/admin",
            technique="EC2 Instance Profile",
            description="Test description",
            severity="high",
        )
        assert path.service == "ec2"
        assert path.severity == "high"


class TestOutputFormatters:
    """Tests for output formatters."""

    def test_json_formatter(self):
        from pathshield.output.base import JSONOutputFormatter
        formatter = JSONOutputFormatter()
        assert formatter is not None

    def test_sarif_formatter(self):
        from pathshield.output.base import SARIFOutputFormatter
        formatter = SARIFOutputFormatter()
        assert formatter is not None

    def test_output_engine_formats(self):
        from pathshield.output.base import OutputEngine
        for fmt in ["cli", "json", "sarif", "html"]:
            engine = OutputEngine(output_format=fmt)
            assert engine is not None


class TestCICDIntegration:
    """Tests for CI/CD integration."""

    def test_github_actions_generator(self):
        from pathshield.cicd.integration import GitHubActionsGenerator
        workflow = GitHubActionsGenerator.generate_scan_workflow()
        assert "name" in workflow
        assert "jobs" in workflow

    def test_github_actions_terraform(self):
        from pathshield.cicd.integration import GitHubActionsGenerator
        workflow = GitHubActionsGenerator.generate_terraform_scan_workflow()
        assert "terraform-scan" in workflow["jobs"]

    def test_localstack_integration(self):
        from pathshield.cicd.integration import LocalStackIntegration
        endpoints = LocalStackIntegration.get_endpoint_mapping()
        assert "ec2" in endpoints
        assert "iam" in endpoints


if __name__ == "__main__":
    pytest.main([__file__, "-v"])

