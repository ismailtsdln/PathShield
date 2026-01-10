"""CI/CD integration module for PathShield."""

import json
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

from pathshield.config import PathShieldConfig
from pathshield.exceptions import AnalysisException
from pathshield.logger import get_logger

logger = get_logger(__name__)


class TerraformAnalyzer:
    """Analyze Terraform plans for privilege escalation paths."""

    def __init__(self, config: Optional[PathShieldConfig] = None):
        """Initialize Terraform analyzer.

        Args:
            config: Optional PathShieldConfig.
        """
        self.config = config or PathShieldConfig()

    def get_required_permissions(self) -> List[str]:
        """Return required permissions for Terraform analysis."""
        return ["terraform:plan", "terraform:show"]

    def plan(self, plan_file: str) -> Dict[str, Any]:
        """Run terraform plan and return the plan output.

        Args:
            plan_file: Path to save the plan file.

        Returns:
            Terraform plan output as dictionary.
        """
        try:
            result = subprocess.run(
                ["terraform", "plan", "-out", plan_file, "-json"],
                capture_output=True,
                text=True,
                check=True,
            )
            return json.loads(result.stdout)
        except subprocess.CalledProcessError as e:
            raise AnalysisException(f"Terraform plan failed: {e.stderr}") from e
        except FileNotFoundError:
            raise AnalysisException("Terraform CLI not found. Please install Terraform.")

    def show(self, plan_file: str) -> Dict[str, Any]:
        """Run terraform show on a plan file.

        Args:
            plan_file: Path to the plan file.

        Returns:
            Terraform plan output as dictionary.
        """
        try:
            result = subprocess.run(
                ["terraform", "show", "-json", plan_file],
                capture_output=True,
                text=True,
                check=True,
            )
            return json.loads(result.stdout)
        except subprocess.CalledProcessError as e:
            raise AnalysisException(f"Terraform show failed: {e.stderr}") from e
        except FileNotFoundError:
            raise AnalysisException("Terraform CLI not found. Please install Terraform.")

    def analyze_plan(self, plan_output: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze a Terraform plan for IAM/security issues.

        Args:
            plan_output: Terraform plan output.

        Returns:
            Analysis results.
        """
        findings = []
        resource_changes = plan_output.get("resource_changes", [])

        for resource in resource_changes:
            change = resource.get("change", {})
            actions = change.get("actions", [])

            # Check for IAM resource modifications
            if resource.get("type", "").startswith("aws_iam"):
                findings.append({
                    "resource": resource.get("address"),
                    "type": resource.get("type"),
                    "actions": actions,
                    "risk": self._assess_iam_risk(resource),
                })

            # Check for dangerous permission combinations
            findings.extend(self._check_dangerous_permissions(resource))

        return {
            "total_resources": len(resource_changes),
            "findings": findings,
            "high_risk_count": sum(1 for f in findings if f.get("risk") == "high"),
        }

    def _assess_iam_risk(self, resource: Dict[str, Any]) -> str:
        """Assess the risk level of an IAM resource change."""
        resource_type = resource.get("type", "")
        change = resource.get("change", {})
        actions = change.get("actions", [])

        # Critical: Creating or modifying admin policies
        if "create" in actions or "update" in actions:
            if "aws_iam_policy" in resource_type or "aws_iam_role" in resource_type:
                return "high"

        return "medium"

    def _check_dangerous_permissions(self, resource: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Check for dangerous permission combinations in IAM policies."""
        findings = []

        if resource.get("type") != "aws_iam_policy":
            return findings

        change = resource.get("change", {})
        after = change.get("after", {})

        if isinstance(after, dict):
            policy_document = after.get("policy", "")
            if isinstance(policy_document, str):
                try:
                    import json
                    policy = json.loads(policy_document)
                    dangerous = self._find_dangerous_actions(policy)
                    if dangerous:
                        findings.append({
                            "resource": resource.get("address"),
                            "type": resource.get("type"),
                            "risk": "critical",
                            "dangerous_actions": dangerous,
                            "message": f"Policy contains dangerous actions: {', '.join(dangerous)}",
                        })
                except (json.JSONDecodeError, TypeError):
                    pass

        return findings

    def _find_dangerous_actions(self, policy: Dict[str, Any]) -> List[str]:
        """Find dangerous IAM actions in a policy."""
        dangerous = []
        admin_actions = ["*", "iam:*", "iam:CreateUser", "iam:DeleteUser"]
        escalation_actions = [
            "iam:PassRole",
            "iam:UpdateAssumeRolePolicy",
            "iam:AttachRolePolicy",
        ]

        statements = policy.get("Statement", [])
        if not isinstance(statements, list):
            statements = [statements]

        json_module = json  # Ensure json is referenced
        for statement in statements:
            effect = statement.get("Effect")
            if effect != "Allow":
                continue

            actions = statement.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]

            for action in actions:
                if action in admin_actions:
                    if action not in dangerous:
                        dangerous.append(action)
                for escalation in escalation_actions:
                    if escalation in action or action.endswith("*"):
                        if escalation not in dangerous:
                            dangerous.append(escalation)

        return dangerous


class CloudFormationAnalyzer:
    """Analyze CloudFormation templates for security issues."""

    def __init__(self, config: Optional[PathShieldConfig] = None):
        """Initialize CloudFormation analyzer.

        Args:
            config: Optional PathShieldConfig.
        """
        self.config = config or PathShieldConfig()

    def analyze_template(self, template: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze a CloudFormation template for security issues.

        Args:
            template: CloudFormation template as dictionary.

        Returns:
            Analysis results.
        """
        findings = []
        resources = template.get("Resources", {})

        for resource_name, resource_config in resources.items():
            resource_type = resource_config.get("Type", "")

            # Check for IAM resources
            if "AWS::IAM" in resource_type:
                findings.extend(self._analyze_iam_resource(resource_name, resource_config))

            # Check for Lambda with execution role
            if resource_type == "AWS::Lambda::Function":
                findings.extend(self._analyze_lambda_function(resource_name, resource_config, resources))

        return {
            "total_resources": len(resources),
            "findings": findings,
            "critical_count": sum(1 for f in findings if f.get("risk") == "critical"),
        }

    def _analyze_iam_resource(
        self,
        resource_name: str,
        resource_config: Dict[str, Any],
    ) -> List[Dict[str, Any]]:
        """Analyze IAM resources for security issues."""
        findings = []
        properties = resource_config.get("Properties", {})

        # Check for broad IAM permissions
        if "AssumeRolePolicyDocument" in properties:
            document = properties["AssumeRolePolicyDocument"]
            findings.extend(self._check_trust_policy(resource_name, document))

        return findings

    def _check_trust_policy(
        self,
        resource_name: str,
        policy: Any,
    ) -> List[Dict[str, Any]]:
        """Check IAM trust policy for overly permissive principals."""
        findings = []

        if not isinstance(policy, dict):
            return findings

        statements = policy.get("Statement", [])
        if not isinstance(statements, list):
            statements = [statements]

        for statement in statements:
            if statement.get("Effect") != "Allow":
                continue

            principals = statement.get("Principal", {})
            aws_principals = principals.get("AWS", [])

            if isinstance(aws_principals, str):
                aws_principals = [aws_principals]

            for principal in aws_principals:
                # Check for wildcards
                if principal == "*" or (isinstance(principal, str) and principal.endswith("*")):
                    findings.append({
                        "resource": resource_name,
                        "type": "overly_permissive_trust",
                        "risk": "high",
                        "message": f"Trust policy allows access from '{principal}'",
                    })

        return findings

    def _analyze_lambda_function(
        self,
        resource_name: str,
        resource_config: Dict[str, Any],
        all_resources: Dict[str, Any],
    ) -> List[Dict[str, Any]]:
        """Analyze Lambda function for privilege escalation paths."""
        findings = []
        properties = resource_config.get("Properties", {})
        role = properties.get("Role")

        if role:
            # Check if role is a reference to another resource
            if isinstance(role, dict) and "Fn::GetAtt" in role:
                role_name = role.get("Fn::GetAtt", [{}])[0] if role.get("Fn::GetAtt") else None
                if role_name and role_name in all_resources:
                    role_resource = all_resources[role_name]
                    if "AWS::IAM::Role" in role_resource.get("Type", ""):
                        findings.append({
                            "resource": resource_name,
                            "type": "lambda_with_iam_role",
                            "risk": "medium",
                            "message": f"Lambda function '{resource_name}' has an IAM role attached",
                        })

        return findings


class GitHubActions:
    """GitHub Actions integration utilities."""

    @staticmethod
    def create_workflow(
        output_format: str = "sarif",
        severity_threshold: str = "medium",
    ) -> str:
        """Generate a GitHub Actions workflow for PathShield.

        Args:
            output_format: Output format (sarif, json).
            severity_threshold: Minimum severity level to fail on.

        Returns:
            YAML workflow content.
        """
        workflow = f'''name: PathShield Security Scan

on:
  pull_request:
    branches: [main, master]
  push:
    branches: [main, master]
  schedule:
    - cron: '0 0 * * 0'  # Weekly scan

jobs:
  security-scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    
    steps:
      - uses: actions/checkout@v4
      
      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.11'
      
      - name: Install PathShield
        run: |
          pip install pathshield
      
      - name: Run PathShield Scan
        run: |
          pathshield scan --region ${{{{ secrets.AWS_REGION }}}} --output-format {output_format} --output-file results.{output_format}
      
      - name: Upload SARIF
        if: '{output_format}' == 'sarif'
        uses: github/sarif-upload@v1
        with:
          sarif_file: results.{output_format}
      
      - name: Check Results
        if: always()
        run: |
          if [ -f "results.json" ]; then
            # Check for high severity issues
            CRITICAL=$(grep -o '"'"'critical'"'"' results.json | wc -l)
            if [ $CRITICAL -gt 0 ]; then
              echo "Found $CRITICAL critical privilege escalation paths!"
              exit 1
            fi
          fi
'''
        return workflow

    @staticmethod
    def save_workflow(workflow_content: str, path: str = ".github/workflows/pathshield.yml") -> None:
        """Save workflow to the specified path.

        Args:
            workflow_content: YAML workflow content.
            path: Path to save the workflow.
        """
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as f:
            f.write(workflow_content)
        logger.info(f"GitHub Actions workflow saved to {path}")


def terraform_scan(
    plan_file: str,
    output_format: str = "json",
    output_file: Optional[str] = None,
) -> Dict[str, Any]:
    """Convenience function to run Terraform analysis.

    Args:
        plan_file: Path to Terraform plan file.
        output_format: Output format.
        output_file: Optional file to write results.

    Returns:
        Analysis results.
    """
    analyzer = TerraformAnalyzer()

    if plan_file.endswith(".json"):
        # Already a JSON plan
        with open(plan_file) as f:
            plan_output = json.load(f)
    else:
        # Binary plan file
        plan_output = analyzer.show(plan_file)

    results = analyzer.analyze_plan(plan_output)

    if output_file:
        if output_format == "json":
            with open(output_file, "w") as f:
                json.dump(results, f, indent=2)
        else:
            import yaml
            with open(output_file, "w") as f:
                yaml.dump(results, f)

    return results


def cloudformation_scan(
    template_file: str,
    output_format: str = "json",
    output_file: Optional[str] = None,
) -> Dict[str, Any]:
    """Convenience function to run CloudFormation analysis.

    Args:
        template_file: Path to CloudFormation template.
        output_format: Output format.
        output_file: Optional file to write results.

    Returns:
        Analysis results.
    """
    analyzer = CloudFormationAnalyzer()

    with open(template_file) as f:
        if template_file.endswith(".json"):
            template = json.load(f)
        else:
            import yaml
            template = yaml.safe_load(f)

    results = analyzer.analyze_template(template)

    if output_file:
        if output_format == "json":
            with open(output_file, "w") as f:
                json.dump(results, f, indent=2)
        else:
            import yaml
            with open(output_file, "w") as f:
                yaml.dump(results, f)

    return results

