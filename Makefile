# Makefile for auth-middleware library development

.PHONY: help install test lint format clean build docs

help:  ## Show this help message
	@echo "Auth Middleware Library - Development Commands"
	@echo "============================================="
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'

install:  ## Install library in development mode
	pip install -e .[dev,test,fastapi]

test:  ## Run test suite
	pytest tests/ -v --cov=auth_middleware --cov-report=html --cov-report=term-missing

test-unit:  ## Run unit tests only
	pytest tests/unit/ -v

test-integration:  ## Run integration tests only  
	pytest tests/integration/ -v -m integration

lint:  ## Run linting checks
	ruff check src/ tests/ examples/
	mypy src/

format:  ## Format code
	black src/ tests/ examples/
	isort src/ tests/ examples/

format-check:  ## Check if code is formatted
	black --check src/ tests/ examples/
	isort --check-only src/ tests/ examples/

clean:  ## Clean build artifacts
	rm -rf build/
	rm -rf dist/
	rm -rf *.egg-info/
	rm -rf htmlcov/
	rm -rf .coverage
	rm -rf .pytest_cache/
	find . -type d -name __pycache__ -delete
	find . -type f -name "*.pyc" -delete

build:  ## Build distribution packages
	python -m build

docs:  ## Generate documentation
	mkdocs build

docs-serve:  ## Serve documentation locally
	mkdocs serve

check-env:  ## Check environment configuration
	@echo "Checking environment configuration..."
	@python -c "from auth_middleware import AuthConfiguration; config = AuthConfiguration.from_environment('AUTH_'); print('Enabled providers:', config.get_enabled_providers())"

example-fastapi:  ## Run FastAPI example
	cd examples && python fastapi_example.py

example-flask:  ## Run Flask example  
	cd examples && python flask_example.py

validate-kerberos:  ## Validate Kerberos configuration
	@echo "Validating Kerberos setup..."
	@python -c "
import asyncio
from auth_middleware import AuthConfiguration
from auth_middleware.providers import KerberosProvider

async def test():
    config = AuthConfiguration.from_environment('AUTH_')
    if config.kerberos:
        provider = KerberosProvider(config, **config.kerberos.__dict__)
        is_valid = await provider.validate_config()
        print(f'Kerberos config valid: {is_valid}')
    else:
        print('Kerberos not configured')

asyncio.run(test())
"
