# PathShield - Comprehensive Development Plan

## 1. Project Architecture

```
PathShield/
├── pathshield/                    # Main package
│   ├── __init__.py
│   ├── main.py                    # CLI entry point
│   ├── config.py                  # Configuration management
│   ├── logger.py                  # Logging setup
│   ├── exceptions.py              # Custom exceptions
│   ├── aws/                       # AWS related modules
│   │   ├── __init__.py
│   │   ├── session.py             # AWS session management
│   │   ├── client.py              # Boto3 client wrapper
│   │   ├── throttling.py          # Rate limiting handling
│   │   └── collector.py           # AWS resource collector
│   ├── iam/                       # IAM Analysis
│   │   ├── __init__.py
│   │   ├── analyzer.py            # IAM permission analyzer
│   │   ├── graph.py               # Trust relationship graph
│   │   └── escalation.py          # Privilege escalation paths
│   ├── services/                  # Service plugins
│   │   ├── __init__.py
│   │   ├── base.py                # Base plugin class
│   │   ├── ec2.py                 # EC2 escalation paths
│   │   ├── lambda.py              # Lambda exploitation
│   │   ├── s3.py                  # S3 privilege paths
│   │   ├── kms.py                 # KMS key escalation
│   │   └── rds.py                 # RDS exploitation
│   ├── output/                    # Output formatters
│   │   ├── __init__.py
│   │   ├── cli.py                 # Console output
│   │   ├── json.py                # JSON export
│   │   ├── sarif.py               # SARIF for CI/CD
│   │   └── html.py                # HTML dashboard
│   ├── cicd/                      # CI/CD integration
│   │   ├── __init__.py
│   │   ├── terraform.py           # Terraform plan parser
│   │   ├── cloudformation.py      # CloudFormation analyzer
│   │   └── github.py              # GitHub Actions
│   └── plugins/                   # Plugin system
│       ├── __init__.py
│       ├── loader.py              # Plugin loader
│       └── registry.py            # Plugin registry
├── tests/                         # Test suite
│   ├── __init__.py
│   ├── unit/
│   ├── integration/
│   └── fixtures/
├── config/                        # Configuration files
│   └── config.yaml
├── scripts/                       # Utility scripts
├── docker/                        # Docker configuration
├── docs/                          # Documentation
├── pyproject.toml                 # Project metadata
├── requirements.txt               # Dependencies
├── requirements-dev.txt           # Dev dependencies
├── setup.py                       # Setup configuration
├── Makefile                       # Build commands
├── .github/
│   └── workflows/
│       ├── ci.yml
│       └── release.yml
└── README.md                      # Project documentation
```

## 2. Core Components Specification

### 2.1 Configuration Management
```python
# config/config.yaml
aws:
  profile: "default"
  region: "us-east-1"
  role_arn: null
  mfa_serial: null
  session_duration: 3600

logging:
  level: "INFO"  # DEBUG, INFO, WARNING, ERROR
  format: "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
  file: "pathshield.log"

output:
  format: "cli"  # cli, json, sarif, html
  output_file: null
  verbose: false

analysis:
  services:
    - ec2
    - lambda
    - s3
    - kms
    - rds
    - iam
  depth: 3  # Graph traversal depth
  include_metadata: true
```

### 2.2 Exception Hierarchy
```python
# pathshield/exceptions.py
class PathShieldException(Exception):
    """Base exception for PathShield"""

class AWSException(PathShieldException):
    """AWS API related exceptions"""

class ThrottlingException(AWSException):
    """AWS API throttling/rate limiting"""

class AuthenticationException(AWSException):
    """AWS authentication failures"""

class AuthorizationException(AWSException):
    """AWS authorization/permission denials"""

class ConfigurationException(PathShieldException):
    """Configuration related exceptions"""

class AnalysisException(PathShieldException):
    """Analysis/scanning related exceptions"""
```

### 2.3 IAM Graph Structure
```python
class IAMNode:
    type: str  # "user", "role", "group"
    name: str
    arn: str
    permissions: List[Permission]
    trust_relationships: List[TrustRelationship]
    metadata: Dict

class IAMGraph:
    nodes: Dict[str, IAMNode]
    edges: List[GraphEdge]  # trust relationships
    policies: Dict[str, Policy]
    
    def add_node(self, node: IAMNode)
    def add_edge(self, source: str, target: str, relationship: str)
    def find_paths(self, source: str, target: str) -> List[Path]
    def analyze_privilege_escalation(self) -> List[EscalationPath]
```

### 2.4 Plugin Architecture
```python
# pathshield/services/base.py
from abc import ABC, abstractmethod

class BaseServicePlugin(ABC):
    name: str
    version: str
    description: str
    
    @abstractmethod
    def collect(self, session: AWSSession) -> List[Resource]:
        """Collect resources from AWS"""
    
    @abstractmethod
    def analyze_escalation_paths(
        self, 
        resources: List[Resource],
        iam_graph: IAMGraph
    ) -> List[EscalationPath]:
        """Analyze potential privilege escalation paths"""
    
    @abstractmethod
    def get_dependencies(self) -> List[str]:
        """Return required IAM permissions"""
```

## 3. Escalation Path Detection

### 3.1 Known Attack Vectors
1. **IAM:PassRole + EC2:RunInstances**
   - Attach role to EC2 instance, then assume it
   
2. **IAM:UpdateAssumeRolePolicy**
   - Modify trust policy to assume a privileged role
   
3. **Lambda:CreateFunction + IAM:InvokeFunction**
   - Create function with privileged execution role
   
4. **KMS:Encrypt/Decrypt + S3**
   - Decrypt sensitive data via S3 object access
   
5. **RDS:ModifyDBInstance**
   - Change master password, then access database

### 3.2 Graph Traversal Algorithm
```python
def find_escalation_paths(
    graph: IAMGraph,
    start_node: IAMNode,
    max_depth: int = 5
) -> List[EscalationPath]:
    """
    BFS-based path finding for privilege escalation.
    Returns all paths from start_node to privileged targets.
    """
```

## 4. Output Formats

### 4.1 CLI Output
```
PathShield - AWS Privilege Escalation Scanner
==============================================

Scanning region: us-east-1
Found 3 potential escalation paths:

[CRITICAL] EC2 -> IAM Role Escalation
Path: user:developer -> role:ec2-admin -> role:super-admin
Service: EC2
Vector: RunInstances with PassRole

[HIGH] Lambda Role Chaining
Path: user:lambda-tester -> role:lambda-execution -> role:kms-admin
Service: Lambda
Vector: CreateFunction with existing role

[MEDIUM] S3 Bucket Policy Modification
Path: user:s3-manager -> role:s3-admin -> role:iam-admin
Service: S3
Vector: PutBucketPolicy
```

### 4.2 SARIF Output
```json
{
  "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
  "version": "2.1.0",
  "runs": [{
    "tool": {
      "driver": {
        "name": "PathShield",
        "version": "1.0.0"
      }
    },
    "results": [{
      "ruleId": "PRIV-ESC-001",
      "message": {"text": "Privilege escalation path detected"},
      "level": "error",
      "locations": [{
        "physicalLocation": {
          "artifactLocation": {"uri": "aws://iam/role/ec2-admin"}
        }
      }]
    }]
  }]
}
```

## 5. CI/CD Integration

### 5.1 GitHub Actions
```yaml
name: PathShield Security Scan
on:
  pull_request:
    branches: [main]
  schedule:
    - cron: '0 0 * * 0'

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - name: Run PathShield
        run: |
          pip install pathshield
          pathshield scan --format sarif --output results.sarif
      - name: Upload SARIF
        uses: github/sarif-upload@v1
        with:
          sarif_file: results.sarif
```

### 5.2 Terraform Integration
```bash
# Scan Terraform plan output
terraform plan -out=tfplan
pathshield scan --terraform tfplan --output results.json
```

## 6. Dependencies

### 6.1 Core Dependencies
```
boto3>=1.26.0
botocore>=1.29.0
pyyaml>=6.0
click>=8.0
rich>=12.0
networkx>=2.8
jinja2>=3.1
```

### 6.2 Development Dependencies
```
pytest>=7.0
pytest-cov>=4.0
black>=23.0
flake8>=6.0
mypy>=1.0
pre-commit>=3.0
```

## 7. Implementation Priorities

### Priority 1 (Must Have)
- [ ] Basic IAM graph construction
- [ ] Core exception handling
- [ ] AWS session management with throttling
- [ ] CLI interface
- [ ] JSON output

### Priority 2 (Should Have)
- [ ] EC2/Lambda escalation detection
- [ ] SARIF output
- [ ] Terraform plan scanning
- [ ] Basic logging configuration

### Priority 3 (Nice to Have)
- [ ] HTML dashboard
- [ ] S3/KMS/RDS plugins
- [ ] CloudFormation support
- [ ] GitHub Actions integration
- [ ] Docker support

## 8. Next Steps

1. **Initialize Python project structure**
2. **Set up development environment** (Black, Flake8, pytest)
3. **Implement core components** (config, logger, exceptions)
4. **Build IAM analysis engine**
5. **Create output formatters**
6. **Add service plugins**
7. **Implement CI/CD integrations**
8. **Write comprehensive tests**
9. **Create documentation**

