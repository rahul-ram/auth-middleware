"""
Configuration management for authentication middleware.
"""

import os
from typing import Dict, Any, Optional, List, Union
from dataclasses import dataclass, field
from pathlib import Path

from .exceptions import ConfigurationError


@dataclass
class KerberosConfig:
    """Kerberos authentication configuration."""

    # Core Kerberos settings
    service_principal: str
    keytab_path: str
    krb5_config: Optional[str] = None

    # GSSAPI settings
    name_type: str = "kerberos_principal"  # or "hostbased_service"
    mutual_auth: bool = False

    # Fallback options
    service_account_principal: Optional[str] = None
    service_account_keytab: Optional[str] = None

    def __post_init__(self):
        """Validate Kerberos configuration."""
        if not self.service_principal:
            raise ConfigurationError("service_principal is required for Kerberos auth")

        if not self.keytab_path:
            raise ConfigurationError("keytab_path is required for Kerberos auth")

        if not Path(self.keytab_path).exists():
            raise ConfigurationError(f"Keytab file not found: {self.keytab_path}")


@dataclass
class LDAPConfig:
    """LDAP configuration for user information lookup."""

    # Required fields first
    server: str
    service_principal: str
    service_keytab: str
    base_dn: str
    user_search_base: str

    # Optional fields with defaults
    port: int = 389
    use_ssl: bool = False
    timeout: int = 10
    user_search_filter: str = "(sAMAccountName={username})"

    # Attributes to retrieve
    user_attributes: List[str] = field(
        default_factory=lambda: [
            "sAMAccountName",
            "userPrincipalName",
            "mail",
            "displayName",
            "givenName",
            "sn",
            "department",
            "title",
            "telephoneNumber",
            "memberOf",
        ]
    )

    def __post_init__(self):
        """Validate LDAP configuration."""
        if not self.server:
            raise ConfigurationError("LDAP server is required")

        if not self.service_principal:
            raise ConfigurationError("LDAP service_principal is required")

        if not self.service_keytab:
            raise ConfigurationError("LDAP service_keytab is required")

        if not Path(self.service_keytab).exists():
            raise ConfigurationError(f"LDAP keytab file not found: {self.service_keytab}")


@dataclass
class MSALConfig:
    """MSAL OAuth2 configuration."""

    # Required fields first
    client_id: str

    # Optional fields with defaults
    client_secret: Optional[str] = None
    tenant_id: str = "common"
    authority: Optional[str] = None

    # OAuth2 settings
    scopes: List[str] = field(default_factory=lambda: ["openid", "profile", "email"])
    redirect_uri: Optional[str] = None

    # Token validation
    validate_signature: bool = True
    audience: Optional[str] = None
    issuer: Optional[str] = None

    def __post_init__(self):
        """Validate MSAL configuration."""
        if not self.client_id:
            raise ConfigurationError("client_id is required for MSAL auth")

        if not self.authority:
            self.authority = f"https://login.microsoftonline.com/{self.tenant_id}"


@dataclass
class AuthConfiguration:
    """
    Main configuration class for authentication middleware.

    Supports multiple authentication providers and framework-agnostic settings.
    """

    # General settings
    debug: bool = False
    required: bool = True
    timeout: int = 30
    excluded_paths: List[str] = field(default_factory=lambda: ["/health", "/docs", "/openapi.json", "/favicon.ico"])

    # Provider configurations
    kerberos: Optional[KerberosConfig] = None
    ldap: Optional[LDAPConfig] = None
    msal: Optional[MSALConfig] = None

    # Custom provider configurations
    custom_providers: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    # Provider priority order
    provider_order: List[str] = field(default_factory=lambda: ["kerberos", "msal"])

    @classmethod
    def from_environment(cls, prefix: str = "AUTH_") -> "AuthConfiguration":
        """
        Create configuration from environment variables.

        Args:
            prefix: Environment variable prefix

        Returns:
            AuthConfiguration instance
        """
        config = cls()

        # General settings
        config.debug = os.getenv(f"{prefix}DEBUG", "false").lower() == "true"
        config.required = os.getenv(f"{prefix}REQUIRED", "true").lower() == "true"
        config.timeout = int(os.getenv(f"{prefix}TIMEOUT", "30"))

        # Excluded paths
        excluded_paths = os.getenv(f"{prefix}EXCLUDED_PATHS", "")
        if excluded_paths:
            config.excluded_paths.extend(excluded_paths.split(","))

        # Kerberos configuration
        if os.getenv(f"{prefix}KERBEROS_ENABLED", "false").lower() == "true":
            config.kerberos = KerberosConfig(
                service_principal=os.getenv(f"{prefix}KERBEROS_SERVICE_PRINCIPAL", ""),
                keytab_path=os.getenv(f"{prefix}KERBEROS_KEYTAB_PATH", ""),
                krb5_config=os.getenv(f"{prefix}KERBEROS_KRB5_CONFIG"),
                name_type=os.getenv(f"{prefix}KERBEROS_NAME_TYPE", "kerberos_principal"),
                service_account_principal=os.getenv(f"{prefix}KERBEROS_SERVICE_ACCOUNT_PRINCIPAL"),
                service_account_keytab=os.getenv(f"{prefix}KERBEROS_SERVICE_ACCOUNT_KEYTAB"),
            )

        # LDAP configuration
        if os.getenv(f"{prefix}LDAP_ENABLED", "false").lower() == "true":
            config.ldap = LDAPConfig(
                server=os.getenv(f"{prefix}LDAP_SERVER", ""),
                port=int(os.getenv(f"{prefix}LDAP_PORT", "389")),
                use_ssl=os.getenv(f"{prefix}LDAP_USE_SSL", "false").lower() == "true",
                service_principal=os.getenv(f"{prefix}LDAP_SERVICE_PRINCIPAL", ""),
                service_keytab=os.getenv(f"{prefix}LDAP_SERVICE_KEYTAB", ""),
                base_dn=os.getenv(f"{prefix}LDAP_BASE_DN", ""),
                user_search_base=os.getenv(f"{prefix}LDAP_USER_SEARCH_BASE", ""),
            )

        # MSAL configuration
        if os.getenv(f"{prefix}MSAL_ENABLED", "false").lower() == "true":
            config.msal = MSALConfig(
                client_id=os.getenv(f"{prefix}MSAL_CLIENT_ID", ""),
                client_secret=os.getenv(f"{prefix}MSAL_CLIENT_SECRET"),
                tenant_id=os.getenv(f"{prefix}MSAL_TENANT_ID", "common"),
                authority=os.getenv(f"{prefix}MSAL_AUTHORITY"),
            )

        return config

    def validate(self) -> None:
        """Validate the entire configuration."""
        if not any([self.kerberos, self.ldap, self.msal, self.custom_providers]):
            raise ConfigurationError("At least one authentication provider must be configured")

        # Validate individual provider configs
        if self.kerberos:
            # KerberosConfig will validate itself in __post_init__
            pass

        if self.ldap:
            # LDAPConfig will validate itself in __post_init__
            pass

        if self.msal:
            # MSALConfig will validate itself in __post_init__
            pass

    def get_enabled_providers(self) -> List[str]:
        """Get list of enabled authentication providers."""
        providers = []

        if self.kerberos:
            providers.append("kerberos")
        if self.ldap:
            providers.append("ldap")
        if self.msal:
            providers.append("msal")

        providers.extend(self.custom_providers.keys())

        # Sort by provider_order if specified
        if self.provider_order:
            ordered_providers = []
            for provider in self.provider_order:
                if provider in providers:
                    ordered_providers.append(provider)
            # Add any remaining providers not in order
            for provider in providers:
                if provider not in ordered_providers:
                    ordered_providers.append(provider)
            return ordered_providers

        return providers
