"""
Authentication module for handling user authentication.
"""

from .base import AuthenticationProvider, AuthenticationResult, AuthType
from .kerberos import KerberosAuthProvider
from .oauth2 import OAuth2AuthProvider
from .msal import MSALAuthProvider

__all__ = [
    "AuthenticationProvider",
    "AuthenticationResult",
    "AuthType",
    "KerberosAuthProvider",
    "OAuth2AuthProvider",
    "MSALAuthProvider",
]
