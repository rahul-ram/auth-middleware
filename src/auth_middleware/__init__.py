"""
Auth Middleware - Framework-agnostic authentication library

A modern, extensible authentication middleware library supporting:
- Kerberos/SPNEGO authentication
- LDAP/Active Directory integration
- MSAL OAuth2 authentication
- Custom authentication providers

Compatible with FastAPI, Flask, Django, and other Python web frameworks.
"""

__version__ = "1.0.0"

# Core exports
from .core.base import (
    AuthProvider,
    AuthResult,
    UserInfo,
    AuthMiddleware,
    AuthConfig,
)
from .core.exceptions import (
    AuthenticationError,
    ConfigurationError,
    ProviderError,
)

# Provider exports
from .providers.kerberos import KerberosProvider
from .providers.ldap import LDAPProvider
from .providers.msal import MSALProvider

# Utility exports
from .core.config import AuthConfiguration

__all__ = [
    # Core interfaces
    "AuthProvider",
    "AuthResult",
    "UserInfo",
    "AuthMiddleware",
    "AuthConfig",
    # Exceptions
    "AuthenticationError",
    "ConfigurationError",
    "ProviderError",
    # Providers
    "KerberosProvider",
    "LDAPProvider",
    "MSALProvider",
    # Configuration
    "AuthConfiguration",
]
