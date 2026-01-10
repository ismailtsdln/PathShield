# PathShield Development Roadmap

## Project Overview
**PathShield** - AWS Cloud Privilege Escalation Attack Path Scanner

## Development Phases

### Phase 1: Foundation & Core Architecture
- [ ] 1.1 Project structure setup (Python package layout)
- [ ] 1.2 Configuration management (config.yaml)
- [ ] 1.3 Logger setup with configurable levels
- [ ] 1.4 AWS session and boto3 client management
- [ ] 1.5 Core exceptions and error handling framework

### Phase 2: IAM Analysis Engine
- [ ] 2.1 IAM data collector (users, roles, policies)
- [ ] 2.2 Trust relationship analyzer
- [ ] 2.3 Permission boundary evaluator
- [ ] 2.4 Graph-based relationship mapper

### Phase 3: Cross-Service Escalation Detection
- [ ] 3.1 EC2 instance escalation paths
- [ ] 3.2 Lambda function exploitation paths
- [ ] 3.3 S3 bucket privilege paths
- [ ] 3.4 KMS key escalation detection
- [ ] 3.5 RDS database escalation paths

### Phase 4: Plugin Architecture
- [ ] 4.1 Base plugin interface
- [ ] 4.2 Plugin loader and registry
- [ ] 4.3 Service-specific plugin modules
- [ ] 4.4 Plugin configuration system

### Phase 5: Output Engines
- [ ] 5.1 CLI output formatter
- [ ] 5.2 JSON export
- [ ] 5.3 SARIF format for CI/CD
- [ ] 5.4 HTML dashboard generator

### Phase 6: CI/CD Integration
- [ ] 6.1 Terraform plan parser
- [ ] 6.2 CloudFormation analyzer
- [ ] 6.3 GitHub Actions integration
- [ ] 6.4 Docker containerization

### Phase 7: Testing & Quality
- [ ] 7.1 Unit test framework setup
- [ ] 7.2 Mock AWS environment
- [ ] 7.3 Integration tests
- [ ] 7.4 Code formatting (Black, Flake8)

### Phase 8: Documentation
- [ ] 8.1 Professional README.md
- [ ] 8.2 API documentation
- [ ] 8.3 Contribution guidelines
- [ ] 8.4 Examples and tutorials

## Current Phase
**Phase 1: Foundation & Core Architecture**

## Notes
- Target Python version: 3.9+
- AWS SDK: boto3
- Focus on modular, extensible design
- Prioritize error handling and logging

