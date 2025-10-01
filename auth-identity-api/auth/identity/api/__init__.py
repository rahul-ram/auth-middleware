"""
API package for authentication.
"""

from auth.identity.api.authentication import (
    AuthenticationProvider,
    AuthenticationResult,
    AuthType,
    UserInfo,
    KerberosAuthProvider,
    OAuth2AuthProvider,
    MSALAuthProvider,
)
from auth.identity.api.factory import AuthProviderFactory
from auth.identity.api.config import AuthConfig
from auth.identity.api.adapters import (
    FastAPIRequestAdapter,
    FastAPIAuthMiddleware,
    FlaskRequestAdapter,
    FlaskAuthMiddleware,
    get_current_user,
)

__all__ = [
    "AuthenticationProvider",
    "AuthenticationResult",
    "AuthType",
    "UserInfo",
    "KerberosAuthProvider",
    "OAuth2AuthProvider",
    "MSALAuthProvider",
    "AuthProviderFactory",
    "AuthConfig",
    "FastAPIRequestAdapter",
    "FastAPIAuthMiddleware",
    "FlaskRequestAdapter",
    "FlaskAuthMiddleware",
    "get_current_user",
]
