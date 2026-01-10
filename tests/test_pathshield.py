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


class TestLambdaPlugin:
    """Tests for Lambda service plugin."""

    def test_lambda_plugin_initialization(self):
        from pathshield.services.lambda_service import LambdaServicePlugin
        assert LambdaServicePlugin.name == "lambda"
        assert LambdaServicePlugin.version == "1.0.0"

    def test_lambda_plugin_dependencies(self):
        from pathshield.services.lambda_service import LambdaServicePlugin
        assert "lambda:ListFunctions" in LambdaServicePlugin.dependencies


class TestS3Plugin:
    """Tests for S3 service plugin."""

    def test_s3_plugin_initialization(self):
        from pathshield.services.s3 import S3ServicePlugin
        assert S3ServicePlugin.name == "s3"
        assert S3ServicePlugin.version == "1.0.0"

    def test_s3_plugin_dependencies(self):
        from pathshield.services.s3 import S3ServicePlugin
        assert "s3:ListAllMyBuckets" in S3ServicePlugin.dependencies

    def test_s3_sensitive_patterns(self):
        from pathshield.services.s3 import S3ServicePlugin
        assert "backup" in S3ServicePlugin.SENSITIVE_BUCKET_PATTERNS
        assert "secret" in S3ServicePlugin.SENSITIVE_BUCKET_PATTERNS


class TestKMSPlugin:
    """Tests for KMS service plugin."""

    def test_kms_plugin_initialization(self):
        from pathshield.services.kms import KMSServicePlugin
        assert KMSServicePlugin.name == "kms"
        assert KMSServicePlugin.version == "1.0.0"

    def test_kms_plugin_dependencies(self):
        from pathshield.services.kms import KMSServicePlugin
        assert "kms:ListKeys" in KMSServicePlugin.dependencies

    def test_kms_dangerous_permissions(self):
        from pathshield.services.kms import KMSServicePlugin
        assert "kms:Decrypt" in KMSServicePlugin.DANGEROUS_PERMISSIONS
        assert "kms:PutKeyPolicy" in KMSServicePlugin.DANGEROUS_PERMISSIONS


class TestAWSSession:
    """Tests for AWS session management."""

    def test_rate_limiter_initialization(self):
        from pathshield.aws.session import AWSRateLimiter
        limiter = AWSRateLimiter()
        assert limiter.initial_delay == 1.0
        assert limiter.max_delay == 60.0

    def test_rate_limiter_backoff(self):
        from pathshield.aws.session import AWSRateLimiter
        limiter = AWSRateLimiter(initial_delay=1.0)
        initial = limiter.current_delay
        limiter.backoff()
        assert limiter.current_delay > initial

    def test_rate_limiter_reset(self):
        from pathshield.aws.session import AWSRateLimiter
        limiter = AWSRateLimiter(initial_delay=1.0)
        limiter.backoff()
        limiter.reset()
        assert limiter.current_delay == limiter.initial_delay

    def test_aws_resource_creation(self):
        from pathshield.aws.session import AWSResource
        resource = AWSResource(
            resource_type="ec2:instance",
            resource_id="i-123456",
            arn="arn:aws:ec2:us-east-1:123456789012:instance/i-123456",
            metadata={"state": "running"}
        )
        assert resource.resource_type == "ec2:instance"
        assert resource.resource_id == "i-123456"
        assert resource.metadata["state"] == "running"


class TestEscalationPath:
    """Tests for EscalationPath."""

    def test_escalation_path_creation(self):
        from pathshield.iam.analyzer import EscalationPath, IAMPrincipal, PrincipalType

        source = IAMPrincipal(
            name="test-user",
            arn="arn:aws:iam::123456789012:user/test-user",
            principal_type=PrincipalType.USER,
        )
        target = IAMPrincipal(
            name="admin-role",
            arn="arn:aws:iam::123456789012:role/admin-role",
            principal_type=PrincipalType.ROLE,
        )

        path = EscalationPath(
            source=source,
            target=target,
            path=[],
            technique="PassRole Attack",
            severity="critical",
            description="Test escalation path"
        )

        assert path.source == source
        assert path.target == target
        assert path.severity == "critical"
        assert path.technique == "PassRole Attack"


class TestAdvancedOutputFormatters:
    """Advanced tests for output formatters."""

    def test_cli_formatter_with_paths(self):
        from pathshield.output.base import CLIOutputFormatter
        from pathshield.iam.analyzer import (
            IAMGraph, IAMPrincipal, PrincipalType, EscalationPath
        )

        formatter = CLIOutputFormatter(verbose=True)
        graph = IAMGraph()

        source = IAMPrincipal(
            name="test-user",
            arn="arn:aws:iam::123:user/test-user",
            principal_type=PrincipalType.USER,
        )
        target = IAMPrincipal(
            name="admin-role",
            arn="arn:aws:iam::123:role/admin-role",
            principal_type=PrincipalType.ROLE,
        )

        graph.add_node(source)
        graph.add_node(target)

        path = EscalationPath(
            source=source,
            target=target,
            path=[],
            technique="Test Technique",
            severity="high",
            description="Test description"
        )

        output = formatter.format(graph, [path])
        assert "test-user" in output
        assert "admin-role" in output
        assert "Test Technique" in output

    def test_json_formatter_structure(self):
        from pathshield.output.base import JSONOutputFormatter
        from pathshield.iam.analyzer import IAMGraph
        import json

        formatter = JSONOutputFormatter(pretty=True)
        graph = IAMGraph()

        output = formatter.format(graph, [])
        parsed = json.loads(output)

        assert "scan_metadata" in parsed
        assert "graph_summary" in parsed
        assert "escalation_paths" in parsed
        assert "timestamp" in parsed["scan_metadata"]

    def test_html_formatter_output(self):
        from pathshield.output.base import HTMLOutputFormatter
        from pathshield.iam.analyzer import IAMGraph

        formatter = HTMLOutputFormatter()
        graph = IAMGraph()

        output = formatter.format(graph, [])
        assert "<!DOCTYPE html>" in output
        assert "PathShield Security Report" in output
        assert "Total Principals" in output

    def test_sarif_formatter_rules(self):
        from pathshield.output.base import SARIFOutputFormatter
        from pathshield.iam.analyzer import IAMGraph
        import json

        formatter = SARIFOutputFormatter()
        graph = IAMGraph()

        output = formatter.format(graph, [])
        parsed = json.loads(output)

        assert parsed["version"] == "2.1.0"
        assert "runs" in parsed
        assert len(parsed["runs"]) > 0
        assert "tool" in parsed["runs"][0]


class TestConfigurationManagement:
    """Additional configuration tests."""

    def test_env_override_function(self):
        from pathshield.config import get_env_override
        import os

        os.environ["PATHSHIELD_AWS_PROFILE"] = "test-profile"
        value = get_env_override("aws.profile")
        assert value == "test-profile"
        del os.environ["PATHSHIELD_AWS_PROFILE"]

    def test_analysis_config_defaults(self):
        from pathshield.config import AnalysisConfig
        config = AnalysisConfig()
        assert "ec2" in config.services
        assert "lambda" in config.services
        assert config.depth == 3
        assert config.include_metadata is True


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
