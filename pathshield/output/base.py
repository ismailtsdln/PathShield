"""Output formatters for PathShield."""

import json
from abc import ABC, abstractmethod
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text


class BaseOutputFormatter(ABC):
    """Base class for output formatters."""

    @abstractmethod
    def format(
        self,
        graph: Any,
        escalation_paths: List[Any],
        metadata: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Format the scan results.

        Args:
            graph: IAMGraph instance.
            escalation_paths: List of EscalationPath instances.
            metadata: Additional metadata.

        Returns:
            Formatted output as string.
        """
        pass


class CLIOutputFormatter(BaseOutputFormatter):
    """CLI output formatter using Rich."""

    def __init__(self, verbose: bool = False):
        """Initialize CLI formatter.

        Args:
            verbose: Enable verbose output.
        """
        self.verbose = verbose
        self.console = Console()

    def format(
        self,
        graph: Any,
        escalation_paths: List[Any],
        metadata: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Format output for CLI display."""
        output_lines = []

        # Header
        output_lines.append("\n" + "=" * 70)
        output_lines.append("PathShield - AWS Privilege Escalation Scanner")
        output_lines.append("=" * 70 + "\n")

        # Graph summary
        summary = graph.summary()
        output_lines.append(f"IAM Graph Summary:")
        output_lines.append(f"  Total Principals: {summary['total_principals']}")
        output_lines.append(f"  Users: {summary['users']}")
        output_lines.append(f"  Roles: {summary['roles']}")
        output_lines.append(f"  Groups: {summary['groups']}")
        output_lines.append(f"  Trust Relationships: {summary['trust_relationships']}\n")

        # Escalation paths
        if not escalation_paths:
            output_lines.append("[+] No privilege escalation paths detected!\n")
            return "\n".join(output_lines)

        output_lines.append(f"[!] Found {len(escalation_paths)} potential escalation paths:\n")

        for idx, path in enumerate(escalation_paths, 1):
            severity_color = self._get_severity_color(path.severity)
            output_lines.append(f"\n[{idx}] {severity_color}[{path.severity.upper()}]{severity_color}")
            output_lines.append(f"    Source: {path.source.name} ({path.source.principal_type.value})")
            output_lines.append(f"    Target: {path.target.name} ({path.target.principal_type.value})")
            output_lines.append(f"    Technique: {path.technique}")
            output_lines.append(f"    Description: {path.description}")
            output_lines.append(f"    Path Length: {len(path.path)} hops")

            if self.verbose and path.path:
                output_lines.append(f"    Path Details:")
                for step_idx, step in enumerate(path.path, 1):
                    output_lines.append(
                        f"      {step_idx}. {step.source.name} --[{step.action}]--> {step.target.name}"
                    )

        output_lines.append("\n" + "=" * 70 + "\n")
        return "\n".join(output_lines)

    def _get_severity_color(self, severity: str) -> str:
        """Get color code for severity level."""
        colors = {
            "critical": "\033[91m",  # Red
            "high": "\033[93m",  # Yellow
            "medium": "\033[94m",  # Blue
            "low": "\033[92m",  # Green
        }
        return colors.get(severity.lower(), "")

    def format_table(self, escalation_paths: List[Any]) -> Table:
        """Format escalation paths as a Rich table.

        Args:
            escalation_paths: List of EscalationPath instances.

        Returns:
            Rich Table instance.
        """
        table = Table(title="Privilege Escalation Paths")

        table.add_column("ID", justify="right", style="cyan", no_wrap=True)
        table.add_column("Severity", style="magenta")
        table.add_column("Source", style="green")
        table.add_column("Target", style="red")
        table.add_column("Technique", style="yellow")
        table.add_column("Hops", justify="right")

        for idx, path in enumerate(escalation_paths, 1):
            table.add_row(
                str(idx),
                path.severity.upper(),
                path.source.name,
                path.target.name,
                path.technique,
                str(len(path.path)),
            )

        return table


class JSONOutputFormatter(BaseOutputFormatter):
    """JSON output formatter."""

    def __init__(self, pretty: bool = True):
        """Initialize JSON formatter.

        Args:
            pretty: Enable pretty printing.
        """
        self.pretty = pretty

    def format(
        self,
        graph: Any,
        escalation_paths: List[Any],
        metadata: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Format output as JSON."""
        output = {
            "scan_metadata": {
                "timestamp": datetime.utcnow().isoformat() + "Z",
                "version": "0.1.0",
                "tool": "PathShield",
            },
            "graph_summary": graph.summary(),
            "escalation_paths": [],
        }

        if metadata:
            output["scan_metadata"].update(metadata)

        for path in escalation_paths:
            path_data = {
                "source": {
                    "name": path.source.name,
                    "arn": path.source.arn,
                    "type": path.source.principal_type.value,
                },
                "target": {
                    "name": path.target.name,
                    "arn": path.target.arn,
                    "type": path.target.principal_type.value,
                },
                "technique": path.technique,
                "severity": path.severity,
                "description": path.description,
                "path_length": len(path.path),
                "path_details": [
                    {
                        "from": step.source.name,
                        "to": step.target.name,
                        "action": step.action,
                    }
                    for step in path.path
                ],
                "metadata": path.metadata,
            }
            output["escalation_paths"].append(path_data)

        if self.pretty:
            return json.dumps(output, indent=2, sort_keys=True)
        return json.dumps(output)


class SARIFOutputFormatter(BaseOutputFormatter):
    """SARIF 2.1.0 output formatter for CI/CD integration."""

    def format(
        self,
        graph: Any,
        escalation_paths: List[Any],
        metadata: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Format output as SARIF 2.1.0."""
        sarif = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "PathShield",
                            "version": "0.1.0",
                            "informationUri": "https://github.com/pathshield/pathshield",
                            "rules": self._generate_rules(),
                        }
                    },
                    "results": self._generate_results(escalation_paths),
                    "properties": {
                        "graph_summary": graph.summary(),
                    },
                }
            ],
        }

        return json.dumps(sarif, indent=2)

    def _generate_rules(self) -> List[Dict[str, Any]]:
        """Generate SARIF rules."""
        return [
            {
                "id": "PRIV-ESC-001",
                "name": "PrivilegeEscalationPath",
                "shortDescription": {"text": "Privilege escalation path detected"},
                "fullDescription": {
                    "text": "A path that allows privilege escalation from a lower-privileged principal to a higher-privileged one was detected."
                },
                "defaultConfiguration": {"level": "error"},
                "properties": {
                    "tags": ["security", "aws", "iam", "privilege-escalation"],
                    "precision": "high",
                },
            },
            {
                "id": "PRIV-ESC-002",
                "name": "PassRoleEscalation",
                "shortDescription": {"text": "PassRole-based privilege escalation"},
                "fullDescription": {
                    "text": "An IAM principal can pass a privileged role to a service (EC2, Lambda) and then assume it."
                },
                "defaultConfiguration": {"level": "error"},
            },
            {
                "id": "PRIV-ESC-003",
                "name": "TrustChainEscalation",
                "shortDescription": {"text": "Trust relationship chain escalation"},
                "fullDescription": {
                    "text": "A chain of trust relationships that allows escalation to privileged roles."
                },
                "defaultConfiguration": {"level": "warning"},
            },
        ]

    def _generate_results(self, escalation_paths: List[Any]) -> List[Dict[str, Any]]:
        """Generate SARIF results from escalation paths."""
        results = []

        for path in escalation_paths:
            rule_id = self._get_rule_id(path.technique)
            level = self._severity_to_level(path.severity)

            result = {
                "ruleId": rule_id,
                "level": level,
                "message": {
                    "text": f"Privilege escalation path: {path.source.name} -> {path.target.name} via {path.technique}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f"aws://iam/{path.source.arn}"},
                            "region": {
                                "startLine": 1,
                                "startColumn": 1,
                            },
                        },
                        "logicalLocations": [
                            {
                                "name": path.source.name,
                                "fullyQualifiedName": path.source.arn,
                                "kind": path.source.principal_type.value,
                            }
                        ],
                    }
                ],
                "relatedLocations": [
                    {
                        "id": 0,
                        "physicalLocation": {
                            "artifactLocation": {"uri": f"aws://iam/{path.target.arn}"}
                        },
                        "message": {"text": f"Target: {path.target.name}"},
                    }
                ],
                "properties": {
                    "technique": path.technique,
                    "path_length": len(path.path),
                    "severity": path.severity,
                },
            }

            results.append(result)

        return results

    def _get_rule_id(self, technique: str) -> str:
        """Map technique to rule ID."""
        if "PassRole" in technique:
            return "PRIV-ESC-002"
        elif "Trust Chain" in technique:
            return "PRIV-ESC-003"
        return "PRIV-ESC-001"

    def _severity_to_level(self, severity: str) -> str:
        """Convert severity to SARIF level."""
        mapping = {
            "critical": "error",
            "high": "error",
            "medium": "warning",
            "low": "note",
        }
        return mapping.get(severity.lower(), "warning")


class HTMLOutputFormatter(BaseOutputFormatter):
    """HTML dashboard output formatter."""

    def format(
        self,
        graph: Any,
        escalation_paths: List[Any],
        metadata: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Format output as HTML dashboard."""
        html_template = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>PathShield Security Report</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #f5f5f5; padding: 20px; }
        .container { max-width: 1200px; margin: 0 auto; }
        .header { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 30px; border-radius: 10px; margin-bottom: 20px; }
        .header h1 { font-size: 2.5em; margin-bottom: 10px; }
        .header p { font-size: 1.1em; opacity: 0.9; }
        .summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; margin-bottom: 20px; }
        .summary-card { background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        .summary-card h3 { color: #666; font-size: 0.9em; margin-bottom: 10px; text-transform: uppercase; }
        .summary-card .value { font-size: 2em; font-weight: bold; color: #667eea; }
        .paths-container { background: white; border-radius: 8px; padding: 20px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        .path { border-left: 4px solid #667eea; padding: 15px; margin-bottom: 15px; background: #f9f9f9; border-radius: 4px; }
        .path.critical { border-left-color: #dc3545; }
        .path.high { border-left-color: #fd7e14; }
        .path.medium { border-left-color: #ffc107; }
        .path.low { border-left-color: #28a745; }
        .path h3 { color: #333; margin-bottom: 10px; }
        .path-detail { display: grid; grid-template-columns: 150px 1fr; gap: 10px; margin: 5px 0; }
        .path-detail .label { font-weight: bold; color: #666; }
        .path-detail .value { color: #333; }
        .severity-badge { display: inline-block; padding: 4px 12px; border-radius: 20px; font-size: 0.85em; font-weight: bold; text-transform: uppercase; }
        .severity-badge.critical { background: #dc3545; color: white; }
        .severity-badge.high { background: #fd7e14; color: white; }
        .severity-badge.medium { background: #ffc107; color: #333; }
        .severity-badge.low { background: #28a745; color: white; }
        .footer { text-align: center; margin-top: 30px; color: #666; font-size: 0.9em; }
        .timestamp { color: #999; font-size: 0.9em; margin-top: 10px; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ PathShield Security Report</h1>
            <p>AWS Privilege Escalation Attack Path Analysis</p>
            <div class="timestamp">Generated: {timestamp}</div>
        </div>

        <div class="summary">
            <div class="summary-card">
                <h3>Total Principals</h3>
                <div class="value">{total_principals}</div>
            </div>
            <div class="summary-card">
                <h3>IAM Users</h3>
                <div class="value">{users}</div>
            </div>
            <div class="summary-card">
                <h3>IAM Roles</h3>
                <div class="value">{roles}</div>
            </div>
            <div class="summary-card">
                <h3>IAM Groups</h3>
                <div class="value">{groups}</div>
            </div>
            <div class="summary-card">
                <h3>Trust Relationships</h3>
                <div class="value">{trust_relationships}</div>
            </div>
            <div class="summary-card">
                <h3>Escalation Paths</h3>
                <div class="value" style="color: #dc3545;">{escalation_count}</div>
            </div>
        </div>

        <div class="paths-container">
            <h2 style="margin-bottom: 20px;">🚨 Detected Escalation Paths</h2>
            {paths_html}
        </div>

        <div class="footer">
            <p>Generated by PathShield v0.1.0</p>
            <p>AWS Cloud Privilege Escalation Attack Path Scanner</p>
        </div>
    </div>
</body>
</html>
        """

        summary = graph.summary()
        paths_html = self._generate_paths_html(escalation_paths)

        html = html_template.format(
            timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
            total_principals=summary["total_principals"],
            users=summary["users"],
            roles=summary["roles"],
            groups=summary["groups"],
            trust_relationships=summary["trust_relationships"],
            escalation_count=len(escalation_paths),
            paths_html=paths_html if paths_html else "<p>No escalation paths detected.</p>",
        )

        return html

    def _generate_paths_html(self, escalation_paths: List[Any]) -> str:
        """Generate HTML for escalation paths."""
        if not escalation_paths:
            return ""

        paths_html = []
        for idx, path in enumerate(escalation_paths, 1):
            path_html = f"""
            <div class="path {path.severity}">
                <h3>Path #{idx} <span class="severity-badge {path.severity}">{path.severity}</span></h3>
                <div class="path-detail">
                    <div class="label">Source:</div>
                    <div class="value">{path.source.name} ({path.source.principal_type.value})</div>
                </div>
                <div class="path-detail">
                    <div class="label">Target:</div>
                    <div class="value">{path.target.name} ({path.target.principal_type.value})</div>
                </div>
                <div class="path-detail">
                    <div class="label">Technique:</div>
                    <div class="value">{path.technique}</div>
                </div>
                <div class="path-detail">
                    <div class="label">Description:</div>
                    <div class="value">{path.description}</div>
                </div>
                <div class="path-detail">
                    <div class="label">Path Length:</div>
                    <div class="value">{len(path.path)} hops</div>
                </div>
            </div>
            """
            paths_html.append(path_html)

        return "\n".join(paths_html)


class OutputEngine:
    """Main output engine that manages different formatters."""

    def __init__(self, output_format: str = "cli", verbose: bool = False):
        """Initialize output engine.

        Args:
            output_format: Output format (cli, json, sarif, html).
            verbose: Enable verbose output.
        """
        self.output_format = output_format.lower()
        self.verbose = verbose
        self.formatter = self._get_formatter()

    def _get_formatter(self) -> BaseOutputFormatter:
        """Get appropriate formatter based on output format."""
        formatters = {
            "cli": CLIOutputFormatter(verbose=self.verbose),
            "json": JSONOutputFormatter(pretty=True),
            "sarif": SARIFOutputFormatter(),
            "html": HTMLOutputFormatter(),
        }

        formatter = formatters.get(self.output_format)
        if not formatter:
            raise ValueError(f"Unsupported output format: {self.output_format}")

        return formatter

    def format_scan_result(
        self,
        graph: Any,
        escalation_paths: List[Any],
        output_file: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Format scan results and optionally write to file.

        Args:
            graph: IAMGraph instance.
            escalation_paths: List of EscalationPath instances.
            output_file: Optional path to output file.
            metadata: Additional metadata.

        Returns:
            Formatted output string.
        """
        output = self.formatter.format(graph, escalation_paths, metadata)

        if output_file:
            output_path = Path(output_file)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(output)

        return output
