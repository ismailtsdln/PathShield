"""CI/CD Integration module for PathShield."""

import json
import subprocess
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml


class TerraformPlanParser:
    """Parser for Terraform plan output."""

    def __init__(self, plan_file: Path):
        self.plan_file = Path(plan_file)

    def parse(self) -> Dict[str, Any]:
        """Parse Terraform plan JSON output."""
        if not self.plan_file.exists():
            raise FileNotFoundError(f"Terraform plan file not found: {self.plan_file}")

        if self.plan_file.suffix == ".json":
            with open(self.plan_file) as f:
                return json.load(f)

        # Convert tfplan to JSON if it's binary
        try:
            result = subprocess.run(
                ["terraform", "show", "-json", str(self.plan_file)],
                capture_output=True,
                text=True,
                check=True,
            )
            return json.loads(result.stdout)
        except Exception as e:
            raise ValueError(f"Failed to parse Terraform plan: {e}")

    def extract_iam_changes(self) -> List[Dict[str, Any]]:
        """Extract IAM-related changes from the plan."""
        plan = self.parse()
        changes = []

        for resource in plan.get("planned_values", {}).get("root_module", {}).get("resources", []):
            if resource.get("type", "").startswith("aws_iam"):
                changes.append({
                    "type": resource.get("type"),
                    "name": resource.get("name"),
                    "address": resource.get("address"),
                    "change": resource.get("change", {}),
                })

        return changes


class CloudFormationAnalyzer:
    """Analyzer for CloudFormation templates."""

    def __init__(self, template_file: Path):
        self.template_file = Path(template_file)

    def parse(self) -> Dict[str, Any]:
        """Parse CloudFormation template."""
        if not self.template_file.exists():
            raise FileNotFoundError(f"CloudFormation template not found: {self.template_file}")

        with open(self.template_file) as f:
            if self.template_file.suffix in [".json", ".template"]:
                return json.load(f)
            elif self.template_file.suffix in [".yaml", ".yml"]:
                return yaml.safe_load(f)
            else:
                raise ValueError(f"Unsupported template format: {self.template_file.suffix}")

    def extract_iam_resources(self) -> List[Dict[str, Any]]:
        """Extract IAM resources from the template."""
        template = self.parse()
        resources = template.get("Resources", {})
        iam_resources = []

        for name, resource in resources.items():
            if resource.get("Type", "").startswith("AWS::IAM"):
                iam_resources.append({
                    "name": name,
                    "type": resource.get("Type"),
                    "properties": resource.get("Properties", {}),
                })

        return iam_resources


class GitHubActionsGenerator:
    """Generator for GitHub Actions workflows."""

    @staticmethod
    def generate_scan_workflow(
        name: str = "PathShield Security Scan",
        on_push_branches: Optional[List[str]] = None,
        schedule: Optional[str] = None,
        region: str = "us-east-1",
    ) -> Dict[str, Any]:
        """Generate GitHub Actions workflow for PathShield.

        Args:
            name: Workflow name.
            on_push_branches: Branches to trigger on push.
            schedule: Cron schedule for periodic scans.
            region: AWS region to scan.

        Returns:
            GitHub Actions workflow dictionary.
        """
        workflow: Dict[str, Any] = {
            "name": name,
            "on": {
                "pull_request": {
                    "branches": on_push_branches or ["main", "develop"],
                },
            },
            "jobs": {
                "security-scan": {
                    "runs-on": "ubuntu-latest",
                    "steps": [
                        {"uses": "actions/checkout@v4"},
                        {
                            "name": "Set up Python",
                            "uses": "actions/setup-python@v5",
                            "with": {"python-version": "3.11"},
                        },
                        {
                            "name": "Install PathShield",
                            "run": "pip install pathshield",
                        },
                        {
                            "name": "Run PathShield",
                            "run": f"pathshield scan --region {region} --format sarif --output results.sarif",
                        },
                        {
                            "name": "Upload SARIF",
                            "uses": "github/sarif-upload@v1",
                            "with": {"sarif_file": "results.sarif"},
                        },
                    ],
                }
            },
        }

        if schedule:
            workflow["on"]["schedule"] = [{"cron": schedule}]

        return workflow

    @staticmethod
    def generate_terraform_scan_workflow(
        name: str = "Terraform Security Scan",
        on_push_paths: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Generate GitHub Actions workflow for Terraform scanning.

        Args:
            name: Workflow name.
            on_push_paths: File paths to trigger on change.

        Returns:
            GitHub Actions workflow dictionary.
        """
        workflow: Dict[str, Any] = {
            "name": name,
            "on": {
                "pull_request": {
                    "branches": ["main", "develop"],
                    "paths": on_push_paths or ["**/*.tf", "**/*.tfvars"],
                },
            },
            "permissions": {
                "contents": "read",
                "security-events": "write",
            },
            "jobs": {
                "terraform-scan": {
                    "runs-on": "ubuntu-latest",
                    "steps": [
                        {"uses": "actions/checkout@v4"},
                        {
                            "name": "Set up Terraform",
                            "uses": "hashicorp/setup-terraform@v3",
                        },
                        {
                            "name": "Terraform Init",
                            "run": "terraform init",
                        },
                        {
                            "name": "Terraform Plan",
                            "run": "terraform plan -out=tfplan",
                        },
                        {
                            "name": "Convert Plan to JSON",
                            "run": "terraform show -json tfplan > tfplan.json",
                        },
                        {
                            "name": "Run PathShield",
                            "run": "pathshield scan --terraform tfplan.json --format sarif --output results.sarif",
                        },
                        {
                            "name": "Upload SARIF",
                            "uses": "github/sarif-upload@v1",
                            "with": {"sarif_file": "results.sarif"},
                        },
                    ],
                }
            },
        }

        return workflow


class LocalStackIntegration:
    """Integration with LocalStack for local testing."""

    @staticmethod
    def get_endpoint_mapping() -> Dict[str, str]:
        """Get endpoint mapping for LocalStack."""
        return {
            "ec2": "http://localhost:4566",
            "iam": "http://localhost:4566",
            "lambda": "http://localhost:4566",
            "s3": "http://localhost:4566",
            "kms": "http://localhost:4566",
            "rds": "http://localhost:4566",
        }

    @staticmethod
    def is_available() -> bool:
        """Check if LocalStack is available."""
        import requests

        try:
            response = requests.get("http://localhost:4566/health", timeout=2)
            return response.status_code == 200
        except Exception:
            return False

