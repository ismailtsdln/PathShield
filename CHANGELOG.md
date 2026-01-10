# Changelog

All notable changes to PathShield will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Lambda service plugin for privilege escalation detection
- S3 service plugin for bucket policy and ACL analysis
- KMS service plugin for encryption key access detection
- Comprehensive HTML dashboard output formatter
- Enhanced SARIF 2.1.0 output for CI/CD integration
- Rich CLI output with colored severity levels
- Detailed logging throughout all components

### Enhanced
- Improved IAM graph analysis with better path detection
- Enhanced permission parsing for complex policies
- Better error handling in AWS session management
- More comprehensive test coverage

## [0.1.0] - 2024-01-15

### Added
- Initial release of PathShield
- Core IAM analysis engine with graph-based relationship mapping
- EC2 service plugin for instance profile escalation detection
- Advanced exception handling with custom exception hierarchy
- Configuration management using Pydantic
- AWS session management with automatic retry and rate limiting
- Multiple output formats:
  - CLI with Rich formatting
  - JSON structured output
  - SARIF for security tools integration
  - HTML dashboard
- CI/CD integration support:
  - Terraform plan scanning
  - CloudFormation template analysis
  - GitHub Actions workflow generation
  - LocalStack testing integration
- Comprehensive test suite with pytest
- Docker support with multi-stage builds
- Command-line interface using Click
- Privilege escalation detection for:
  - PassRole + EC2 RunInstances
  - PassRole + Lambda CreateFunction
  - UpdateAssumeRolePolicy
  - AttachRolePolicy
  - Trust relationship chains

### Security
- IAM trust relationship analysis
- Permission boundary evaluation
- Cross-service privilege escalation detection
- Severity-based risk assessment

### Developer Experience
- Pre-commit hooks configuration
- Black code formatting
- Flake8 linting
- MyPy type checking
- Comprehensive documentation
- Plugin architecture for extensibility

### Infrastructure
- GitHub Actions CI/CD pipeline
- Docker and docker-compose support
- PyPI package distribution
- Multi-Python version support (3.9, 3.10, 3.11)

### Documentation
- Comprehensive README with examples
- API documentation with docstrings
- Contributing guidelines
- Development setup instructions
- Plugin development guide

## [0.0.1] - 2024-01-01

### Added
- Project initialization
- Basic project structure
- Initial dependencies setup

---

## Release Notes

### Version 0.1.0 Highlights

PathShield 0.1.0 is the first major release, providing a comprehensive AWS security scanning solution for detecting privilege escalation paths. Key features include:

**Core Capabilities:**
- Graph-based IAM relationship analysis
- Multi-service privilege escalation detection
- Flexible output formats for various use cases
- CI/CD pipeline integration

**Supported AWS Services:**
- IAM (Users, Roles, Groups, Policies)
- EC2 (Instance Profiles, Security Groups)
- Lambda (Functions, Execution Roles)
- S3 (Buckets, Policies, ACLs)
- KMS (Encryption Keys, Grants, Policies)

**Detection Techniques:**
- PassRole-based escalations
- Policy modification attacks
- Trust relationship exploitation
- Resource policy manipulation
- Encryption key access paths

**Enterprise Features:**
- SARIF output for GitHub Advanced Security
- Terraform and CloudFormation scanning
- Docker containerization
- Multi-region support
- Rate limiting and retry logic

### Upgrade Notes

#### From Pre-release to 0.1.0
- Configuration file format has been standardized
- New service plugins are now available
- Output format has been enhanced with more details
- CLI interface has additional options

### Known Issues

- Large AWS environments (1000+ resources) may take several minutes to scan
- Some IAM policy conditions are not fully evaluated
- Cross-account trust relationships require additional permissions

### Deprecation Notices

None for this release.

### Contributors

Thank you to all contributors who made this release possible!

- Core team members
- Community contributors
- Security researchers who provided feedback

---

## Links

- [GitHub Repository](https://github.com/pathshield/pathshield)
- [Issue Tracker](https://github.com/pathshield/pathshield/issues)
- [Documentation](https://github.com/pathshield/pathshield/blob/main/README.md)
- [PyPI Package](https://pypi.org/project/pathshield/)

---

## Version History

- **0.1.0** (2024-01-15) - First major release
- **0.0.1** (2024-01-01) - Initial project setup

[Unreleased]: https://github.com/pathshield/pathshield/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/pathshield/pathshield/releases/tag/v0.1.0
[0.0.1]: https://github.com/pathshield/pathshield/releases/tag/v0.0.1