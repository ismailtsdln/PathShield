"""Output formatters for PathShield."""

import json
from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any, Dict, List, Optional

from pathshield.iam.analyzer import EscalationPath, IAMGraph
from pathshield.logger import get_logger

logger = get_logger(__name__)


class BaseOutputFormatter(ABC):
    """Base class for output formatters."""

    def __init__(self, verbose: bool = False):
        self.verbose = verbose

    @abstractmethod
    def format_graph_summary(self, graph: IAMGraph) -> Any:
        pass

    @abstractmethod
    def format_escalation_paths(self, paths: List[EscalationPath]) -> Any:
        pass


class CLIOutputFormatter(BaseOutputFormatter):
    """CLI output formatter."""

    def format_graph_summary(self, graph: IAMGraph) -> str:
        summary = graph.summary()
        return f"""
IAM Graph Summary
=================
Total Principals: {summary['total_principals']}
  - Users: {summary['users']}
  - Roles: {summary['roles']}
  - Groups: {summary['groups']}
Trust Relationships: {summary['trust_relationships']}
"""

    def format_escalation_paths(self, paths: List[EscalationPath]) -> str:
        if not paths:
            return "\n✓ No privilege escalation paths found."

        print("\nPrivilege Escalation Paths:")
        print("-" * 60)
        for path in sorted(paths, key=self._severity_order):
            print(f"[{path.severity.upper()}] {path.source.name} -> {path.target.name}")
            print(f"  Technique: {path.technique}")
            print(f"  Path Length: {len(path.path)}")
            print()

        return ""

    def _severity_order(self, path: EscalationPath) -> int:
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        return order.get(path.severity, 99)


class JSONOutputFormatter(BaseOutputFormatter):
    """JSON output formatter."""

    def format_graph_summary(self, graph: IAMGraph) -> Dict[str, Any]:
        return graph.summary()

    def format_escalation_paths(self, paths: List[EscalationPath]) -> List[Dict[str, Any]]:
        result = []

        for path in paths:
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
                "path": [
                    {
                        "source": edge.source.name,
                        "target": edge.target.name,
                        "action": edge.action,
                    }
                    for edge in path.path
                ],
                "metadata": path.metadata,
            }
            result.append(path_data)

        return result


class SARIFOutputFormatter(BaseOutputFormatter):
    """SARIF output formatter."""

    def __init__(self, verbose: bool = False):
        super().__init__(verbose)
        self._timestamp = datetime.utcnow().isoformat() + "Z"

    def format_graph_summary(self, graph: IAMGraph) -> Dict[str, Any]:
        return graph.summary()

    def format_escalation_paths(self, paths: List[EscalationPath]) -> Dict[str, Any]:
        results = []

        severity_map = {
            "critical": "error",
            "high": "error",
            "medium": "warning",
            "low": "note",
        }

        for path in paths:
            result = {
                "ruleId": f"PRIV-ESC-{path.metadata.get('technique_code', '001')}",
                "message": {"text": path.description},
                "level": severity_map.get(path.severity, "warning"),
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": path.source.arn,
                                "uriBaseId": "AWS_ARN",
                            },
                        }
                    }
                ],
                "properties": {
                    "severity": path.severity,
                    "technique": path.technique,
                    "target_role": path.target.arn,
                    "path_length": len(path.path),
                },
            }
            results.append(result)

        sarif = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "PathShield",
                            "version": "1.0.0",
                            "fullName": "PathShield - AWS Privilege Escalation Scanner",
                        }
                    },
                    "results": results,
                }
            ],
        }

        return sarif


class HTMLOutputFormatter(BaseOutputFormatter):
    """HTML dashboard output formatter."""

    def __init__(self, verbose: bool = False):
        super().__init__(verbose)
        self._timestamp = datetime.utcnow().isoformat() + "Z"
        self._template = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>PathShield Report</title>
    <style>
        body { font-family: Arial, margin: 20px; background: #f5f5f5; }
        .header { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 20px; }
        .summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin: 20px 0; }
        .card { background: white; padding: 20px; border-radius: 10px; }
        .severity-critical { background: #fee2e2; color: #991b1b; padding: 5px 10px; }
        .severity-high { background: #ffedd5; color: #9a3412; padding: 5px 10px; }
        table { width: 100%; border-collapse: collapse; margin: 20px 0; background: white; }
        th { background: #667eea; color: white; padding: 12px; }
        td { padding: 12px; border-bottom: 1px solid #eee; }
    </style>
</head>
<body>
    <div class="header">
        <h1>PathShield Security Report</h1>
        <p>Generated: {timestamp}</p>
    </div>
    <div class="summary">
        <div class="card">
            <h3>Escalation Paths</h3>
            <div class="value">{escalation_count}</div>
        </div>
        <div class="card">
            <h3>Critical Issues</h3>
            <div class="value">{critical_count}</div>
        </div>
    </div>
    <h2>Privilege Escalation Paths</h2>
    <table>
        <thead>
            <tr><th>Severity</th><th>Source</th><th>Target</th><th>Technique</th></tr>
        </thead>
        <tbody>{paths_table}</tbody>
    </table>
</body>
</html>"""

    def format_escalation_paths(self, paths: List[EscalationPath]) -> str:
        critical_count = sum(1 for p in paths if p.severity == "critical")
        escalation_count = len(paths)

        paths_table = ""
        for path in sorted(paths, key=lambda x: ["critical", "high", "medium", "low"].index(x.severity)):
            paths_table += f"<tr><td class='severity-{path.severity}'>{path.severity.upper()}</td>"
            paths_table += f"<td>{path.source.name}</td><td>{path.target.name}</td><td>{path.technique}</td></tr>"

        html = self._template.format(
            timestamp=self._timestamp,
            escalation_count=escalation_count,
            critical_count=critical_count,
            paths_table=paths_table,
        )

        return html


class OutputEngine:
    """Main output engine."""

    FORMATTERS = {
        "cli": CLIOutputFormatter,
        "json": JSONOutputFormatter,
        "sarif": SARIFOutputFormatter,
        "html": HTMLOutputFormatter,
    }

    def __init__(self, output_format: str = "cli", verbose: bool = False):
        self.output_format = output_format
        self.verbose = verbose
        self.formatter = self.FORMATTERS[output_format](verbose=verbose)

    def format_scan_result(
        self,
        graph: IAMGraph,
        escalation_paths: List[EscalationPath],
        output_file: Optional[str] = None,
    ) -> str:
        """Format complete scan result."""
        if self.output_format == "cli":
            result = self._format_cli(graph, escalation_paths)
        elif self.output_format == "json":
            result = self._format_json(graph, escalation_paths)
        elif self.output_format == "sarif":
            result = self._format_sarif(escalation_paths)
        elif self.output_format == "html":
            result = self._format_html(graph, escalation_paths)
        else:
            raise ValueError(f"Unknown output format: {self.output_format}")

        if output_file:
            with open(output_file, "w") as f:
                f.write(result if isinstance(result, str) else json.dumps(result, indent=2))
            logger.info(f"Output written to: {output_file}")

        return result

    def _format_cli(self, graph: IAMGraph, escalation_paths: List[EscalationPath]) -> str:
        output = []
        output.append("=" * 60)
        output.append("PathShield - AWS Privilege Escalation Scanner")
        output.append("=" * 60)
        output.append(self.formatter.format_graph_summary(graph))
        self.formatter.format_escalation_paths(escalation_paths)
        return "\n".join(output)

    def _format_json(self, graph: IAMGraph, escalation_paths: List[EscalationPath]) -> str:
        result = {
            "scan_timestamp": self._timestamp,
            "graph_summary": self.formatter.format_graph_summary(graph),
            "escalation_paths": self.formatter.format_escalation_paths(escalation_paths),
        }
        return json.dumps(result, indent=2)

    def _format_sarif(self, escalation_paths: List[EscalationPath]) -> str:
        sarif = self.formatter.format_escalation_paths(escalation_paths)
        return json.dumps(sarif, indent=2)

    def _format_html(self, graph: IAMGraph, escalation_paths: List[EscalationPath]) -> str:
        return self.formatter.format_escalation_paths(escalation_paths)

    @property
    def _timestamp(self) -> str:
        return datetime.utcnow().isoformat() + "Z"

