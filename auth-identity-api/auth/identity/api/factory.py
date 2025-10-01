"""
Factory for creating authentication providers.
"""

from typing import Any, Dict, Optional, Type, Union

from auth.identity.api.authentication.base import AuthenticationProvider, AuthType
from auth.identity.api.authentication.kerberos import KerberosAuthProvider
from auth.identity.api.authentication.oauth2 import OAuth2AuthProvider
from auth.identity.api.authentication.msal import MSALAuthProvider
from auth.identity.api.config import AuthConfig


class AuthProviderFactory:
    """Factory for creating authentication providers."""

    # {
    _auth_providers: Dict[AuthType, Type[AuthenticationProvider]] = {
        AuthType.KERBEROS: KerberosAuthProvider,
        AuthType.OAUTH2: OAuth2AuthProvider,
        AuthType.MSAL: MSALAuthProvider,
    }

    @classmethod
    def create_auth_provider(
        cls,
        auth_type: Union[str, AuthType],
        config: Optional[Dict[str, Any]] = None,
        config_file: Optional[str] = None,
    ) -> AuthenticationProvider:
        """
        Create an authentication provider.

        Args:
            auth_type: Type of authentication (KERBEROS, OAUTH2, MSAL)
            config: Optional configuration dictionary
            config_file: Optional path to TOML config file

        Returns:
            Configured AuthenticationProvider instance
        """
        # {
        # Convert string to AuthType enum
        if isinstance(auth_type, str):
            # {
            try:
                auth_type = AuthType(auth_type.lower())
            except ValueError:
                raise ValueError(f"Unknown authentication type: {auth_type}")
            # }

        # Get provider class
        provider_class = cls._auth_providers.get(auth_type)
        if not provider_class:
            # {
            raise ValueError(
                f"No provider available for authentication type: {auth_type}"
            )
            # }

        # Load config if not provided
        if config is None:
            # {
            auth_config = AuthConfig(config_file)
            config = auth_config.get_auth_config(auth_type.value)

            # Fallback to environment variables if no config found
            if not config:
                # {
                config = AuthConfig.from_env(auth_type.value)
                # }
            # }

        # Create and return provider
        return provider_class(config)
        # }

    @classmethod
    def register_auth_provider(
        cls, auth_type: AuthType, provider_class: Type[AuthenticationProvider]
    ):
        """Register a custom authentication provider."""
        # {
        cls._auth_providers[auth_type] = provider_class
        # }

    @classmethod
    def get_available_auth_types(cls) -> list:
        """Get list of available authentication types."""
        # {
        return list(cls._auth_providers.keys())
        # }

    # }
