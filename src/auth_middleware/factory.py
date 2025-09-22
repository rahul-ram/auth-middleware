"""
Provider factory for creating authentication providers.

This module implements the Factory pattern for creating authentication providers
based on configuration, making the library more maintainable and extensible.
"""

import logging
from typing import List, Dict, Any, Type, Optional

from .core.base import AuthProvider, AuthConfig
from .core.config import AuthConfiguration
from .core.exceptions import ConfigurationError

# Import providers
from .providers.kerberos import KerberosProvider
from .providers.ldap import LDAPProvider
from .providers.msal import MSALProvider
from .providers.custom import CustomAuthProvider

logger = logging.getLogger(__name__)


class ProviderRegistry:
    """Registry for authentication providers using the Registry pattern."""

    def __init__(self):
        self._providers: Dict[str, Type[AuthProvider]] = {}
        self._register_builtin_providers()

    def _register_builtin_providers(self):
        """Register built-in authentication providers."""
        self.register("kerberos", KerberosProvider)
        self.register("ldap", LDAPProvider)
        self.register("msal", MSALProvider)

    def register(self, name: str, provider_class: Type[AuthProvider]):
        """
        Register a new authentication provider.

        Args:
            name: Provider name/identifier
            provider_class: Provider class that implements AuthProvider
        """
        if not issubclass(provider_class, AuthProvider):
            raise ValueError(f"Provider class must inherit from AuthProvider: {provider_class}")

        self._providers[name] = provider_class
        logger.debug(f"Registered authentication provider: {name}")

    def unregister(self, name: str):
        """Unregister an authentication provider."""
        if name in self._providers:
            del self._providers[name]
            logger.debug(f"Unregistered authentication provider: {name}")

    def get_provider_class(self, name: str) -> Optional[Type[AuthProvider]]:
        """Get provider class by name."""
        return self._providers.get(name)

    def list_providers(self) -> List[str]:
        """List all registered provider names."""
        return list(self._providers.keys())


class AuthProviderFactory:
    """
    Factory for creating authentication providers.

    Implements the Factory pattern to create providers based on configuration.
    """

    def __init__(self, registry: Optional[ProviderRegistry] = None):
        self.registry = registry or ProviderRegistry()
        self.logger = logging.getLogger(__name__)

    def create_provider(self, provider_name: str, config: AuthConfig, **kwargs: Any) -> AuthProvider:
        """
        Create an authentication provider instance.

        Args:
            provider_name: Name of the provider to create
            config: Authentication configuration
            **kwargs: Provider-specific configuration parameters

        Returns:
            Configured AuthProvider instance

        Raises:
            ConfigurationError: If provider is not registered or creation fails
        """
        provider_class = self.registry.get_provider_class(provider_name)
        if not provider_class:
            available_providers = ", ".join(self.registry.list_providers())
            raise ConfigurationError(f"Unknown provider '{provider_name}'. Available providers: {available_providers}")

        try:
            provider = provider_class(config, **kwargs)
            self.logger.info(f"Created {provider_name} provider: {provider.provider_name}")
            return provider
        except Exception as e:
            raise ConfigurationError(f"Failed to create {provider_name} provider: {e}")

    def create_providers_from_config(self, auth_config: AuthConfiguration) -> List[AuthProvider]:
        """
        Create all enabled providers from configuration.

        Args:
            auth_config: Complete authentication configuration

        Returns:
            List of configured AuthProvider instances
        """
        providers = []

        # Create providers in the specified order
        for provider_name in auth_config.get_enabled_providers():
            try:
                if provider_name == "kerberos" and auth_config.kerberos:
                    provider = self.create_provider("kerberos", auth_config, **auth_config.kerberos.__dict__)
                    providers.append(provider)

                elif provider_name == "ldap" and auth_config.ldap:
                    provider = self.create_provider("ldap", auth_config, **auth_config.ldap.__dict__)
                    providers.append(provider)

                elif provider_name == "msal" and auth_config.msal:
                    provider = self.create_provider("msal", auth_config, **auth_config.msal.__dict__)
                    providers.append(provider)

                elif provider_name in auth_config.custom_providers:
                    custom_config = auth_config.custom_providers[provider_name]
                    provider = self.create_provider(
                        "custom",
                        auth_config,
                        provider_name=provider_name,
                        **custom_config,
                    )
                    providers.append(provider)

                else:
                    self.logger.warning(f"Provider {provider_name} is enabled but not configured")

            except Exception as e:
                self.logger.error(f"Failed to create provider {provider_name}: {e}")
                # Continue with other providers rather than failing completely

        self.logger.info(f"Created {len(providers)} authentication providers")
        return providers

    def register_custom_provider(self, name: str, provider_class: Type[AuthProvider]):
        """Register a custom authentication provider."""
        self.registry.register(name, provider_class)


# Global provider registry and factory instances
_provider_registry = ProviderRegistry()
_provider_factory = AuthProviderFactory(_provider_registry)


def get_provider_factory() -> AuthProviderFactory:
    """Get the global provider factory instance."""
    return _provider_factory


def register_provider(name: str, provider_class: Type[AuthProvider]):
    """
    Register a custom authentication provider globally.

    Args:
        name: Provider name/identifier
        provider_class: Provider class that implements AuthProvider

    Example:
        ```python
        from auth_middleware.factory import register_provider
        from auth_middleware.providers.custom import CustomAuthProvider

        class MyCustomProvider(CustomAuthProvider):
            # ... implementation
            pass

        register_provider("my_custom", MyCustomProvider)
        ```
    """
    _provider_registry.register(name, provider_class)


def create_providers_from_config(auth_config: AuthConfiguration) -> List[AuthProvider]:
    """
    Convenience function to create providers from configuration.

    Args:
        auth_config: Authentication configuration

    Returns:
        List of configured providers
    """
    return _provider_factory.create_providers_from_config(auth_config)
