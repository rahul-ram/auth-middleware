"""Core authentication components."""

from .base import (
    AuthProvider,
    AuthResult,
    UserInfo,
    AuthMiddleware,
    AuthConfig,
)
from .exceptions import (
    AuthenticationError,
    ConfigurationError,
    ProviderError,
)
from .config import AuthConfiguration

__all__ = [
    "AuthProvider",
    "AuthResult",
    "UserInfo",
    "AuthMiddleware",
    "AuthConfig",
    "AuthenticationError",
    "ConfigurationError",
    "ProviderError",
    "AuthConfiguration",
]
