"""
Setup script for auth-identity-api library.
"""

from setuptools import setup, find_namespace_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

setup(
    name="auth-identity-api",
    version="1.0.0",
    author="rahul.ram@example.com",
    author_email="rahul.ram@example.com",
    description="Framework-agnostic authentication and authorization middleware",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/yourusername/auth-identity-api",
    packages=find_namespace_packages(include=["auth.*"]),
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Topic :: Internet :: WWW/HTTP :: HTTP Servers",
        "Topic :: Security",
        "Topic :: Software Development :: Libraries :: Python Modules",
        "Topic :: System :: Systems Administration :: Authentication/Directory",
    ],
    python_requires=">=3.8",
    install_requires=[
        # Core dependencies
        "typing-extensions>=4.0.0",
        "tomli>=2.0.0,<3.0; python_version < '3.11'",  # TOML parser for Python < 3.11
        # Kerberos authentication
        "python-gssapi>=1.8.0,<2.0",
        # OAuth2/JWT authentication
        "PyJWT>=2.0.0,<3.0",
        "cryptography>=41.0.0,<42.0",
        "requests>=2.31.0,<3.0",
        # Microsoft Authentication Library
        "msal>=1.24.0,<2.0",
    ],
    extras_require={
        # Framework-specific dependencies
        "fastapi": [
            "fastapi>=0.100.0,<1.0",
            "uvicorn[standard]>=0.20.0,<1.0",
        ],
        "flask": [
            "flask>=2.0.0,<3.0",
            "werkzeug>=2.0.0,<3.0",
        ],
        "django": [
            "django>=4.0.0,<5.0",
        ],
        # Development dependencies
        "dev": [
            "pytest>=7.0.0,<8.0",
            "pytest-asyncio>=0.21.0,<1.0",
            "pytest-cov>=4.0.0,<5.0",
            "black>=23.0.0,<24.0",
            "isort>=5.12.0,<6.0",
            "mypy>=1.5.0,<2.0",
            "ruff>=0.0.290,<1.0",
            "pre-commit>=3.0.0,<4.0",
        ],
        # Testing dependencies
        "test": [
            "pytest>=7.0.0,<8.0",
            "pytest-asyncio>=0.21.0,<1.0",
            "pytest-mock>=3.11.0,<4.0",
            "requests-kerberos>=0.14.0,<1.0",
            "httpx>=0.24.0,<1.0",
        ],
        # Documentation dependencies
        "docs": [
            "mkdocs>=1.5.0,<2.0",
            "mkdocs-material>=9.0.0,<10.0",
            "mkdocstrings[python]>=0.23.0,<1.0",
        ],
        # All optional dependencies
        "all": [
            "auth-identity-api[fastapi,flask,django,dev,test,docs]",
        ],
    },
    entry_points={
        "console_scripts": [
            "auth-identity-api=auth.identity.api.cli:main",
        ],
    },
    include_package_data=True,
    zip_safe=False,
    keywords=[
        "authentication",
        "authorization",
        "kerberos",
        "oauth2",
        "jwt",
        "middleware",
        "rbac",
        "permissions",
        "framework-agnostic",
    ],
    project_urls={
        "Bug Reports": "https://github.com/yourusername/auth-identity-api/issues",
        "Source": "https://github.com/yourusername/auth-identity-api",
        "Documentation": "https://github.com/yourusername/auth-identity-api#readme",
    },
)
