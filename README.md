# PathShield
# AWS Cloud Privilege Escalation Attack Path Scanner

## Overview

PathShield is an advanced AWS security scanning tool that discovers privilege escalation paths attackers could exploit. It analyzes IAM relationships, cross-service interactions, and identifies potential attack vectors that could lead to privilege escalation.

## Features

- 🔍 **IAM Trust Graph Analysis** - Map and analyze IAM trust relationships
- 🚨 **Cross-Service Escalation Detection** - Identify escalation paths across EC2, Lambda, S3, KMS, RDS
- 🔧 **CI/CD Ready** - Terraform and CloudFormation plan scanning
- 📊 **Multi-Format Reporting** - CLI, JSON, SARIF, and HTML dashboards
- 🐳 **Docker Support** - Containerized deployment
- 📈 **Plugin Architecture** - Extensible design for new services

## Quick Start

### Installation

```bash
# Using pip
pip install pathshield

# Using Docker
docker pull pathshield/pathshield:latest
```

### Basic Usage

```bash
# Scan IAM for privilege escalation paths
pathshield scan --region us-east-1

# Terraform plan scanning
pathshield scan --terraform plan.tfplan --output results.json

# SARIF output for CI/CD
pathshield scan --region us-west-2 --format sarif --output results.sarif
```

## Documentation

See [docs/](docs/) for detailed documentation.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## License

MIT License - see [LICENSE](LICENSE) for details.

