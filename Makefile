.PHONY: all clean install install-dev test lint format check docker-build docker-push help

# Default target
all: help

# Installation
install:
	pip install -e .

install-dev:
	pip install -e ".[dev]"

# Testing
test:
	pytest tests/ -v --cov=pathshield --cov-report=term-missing

test-unit:
	pytest tests/unit/ -v

test-integration:
	pytest tests/integration/ -v

# Code quality
lint:
	flake8 pathshield/ tests/ --max-line-length=100 --exclude=.git,__pycache__,build,dist,.tox,*.egg-info

format:
	black pathshield/ tests/ --line-length 100

type-check:
	mypy pathshield/ --python-version 3.9

check: lint format type-check test

# Docker
docker-build:
	docker build -t pathshield/pathshield:latest .

docker-push:
	docker push pathshield/pathshield:latest

# Development
setup: install-dev
	pip install pre-commit
	pre-commit install

# Cleanup
clean:
	rm -rf build/ dist/ *.egg-info
	rm -rf .pytest_cache/ .coverage htmlcov/
	rm -rf pathshield.egg-info/
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete

# Help
help:
	@echo "PathShield Makefile"
	@echo ""
	@echo "Targets:"
	@echo "  install        Install PathShield"
	@echo "  install-dev    Install PathShield with development dependencies"
	@echo "  test           Run all tests with coverage"
	@echo "  test-unit      Run unit tests"
	@echo "  test-integration  Run integration tests"
	@echo "  lint           Run flake8 linter"
	@echo "  format         Format code with Black"
	@echo "  type-check     Run mypy type checker"
	@echo "  check          Run all code quality checks"
	@echo "  docker-build   Build Docker image"
	@echo "  docker-push    Push Docker image to registry"
	@echo "  setup          Set up development environment"
	@echo "  clean          Clean build artifacts"
	@echo "  help           Show this help message"

