"""
Custom exceptions for authentication middleware.
"""

from typing import Optional, Dict, Any


class AuthMiddlewareError(Exception):
    """Base exception for all authentication middleware errors."""

    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None):
        self.message = message
        self.details = details or {}
        super().__init__(self.message)


class AuthenticationError(AuthMiddlewareError):
    """Raised when authentication fails."""

    def __init__(
        self,
        message: str = "Authentication failed",
        provider: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ):
        self.provider = provider
        super().__init__(message, details)


class ConfigurationError(AuthMiddlewareError):
    """Raised when configuration is invalid or missing."""

    pass


class ProviderError(AuthMiddlewareError):
    """Raised when an authentication provider encounters an error."""

    def __init__(
        self,
        message: str,
        provider: str,
        original_error: Optional[Exception] = None,
        details: Optional[Dict[str, Any]] = None,
    ):
        self.provider = provider
        self.original_error = original_error
        super().__init__(message, details)


class KerberosError(ProviderError):
    """Raised for Kerberos-specific authentication errors."""

    def __init__(
        self,
        message: str,
        gssapi_error: Optional[Exception] = None,
        details: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message, "kerberos", gssapi_error, details)


class LDAPError(ProviderError):
    """Raised for LDAP-specific errors."""

    def __init__(
        self,
        message: str,
        ldap_error: Optional[Exception] = None,
        details: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message, "ldap", ldap_error, details)


class MSALError(ProviderError):
    """Raised for MSAL OAuth2-specific errors."""

    def __init__(
        self,
        message: str,
        msal_error: Optional[Exception] = None,
        details: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message, "msal", msal_error, details)
