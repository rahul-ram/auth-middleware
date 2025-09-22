"""
Base classes for custom authentication providers.

Use this module to create your own authentication providers.
"""

from abc import ABC
from typing import Dict, Any

from ..core.base import AuthProvider, AuthType, AuthConfig


class CustomAuthProvider(AuthProvider):
    """
    Base class for custom authentication providers.

    Inherit from this class to create your own authentication providers.
    """

    def __init__(self, config: AuthConfig, provider_name: str, **kwargs):
        super().__init__(config)
        self._provider_name = provider_name
        self.custom_config = kwargs

    @property
    def provider_type(self) -> AuthType:
        return AuthType.CUSTOM

    @property
    def provider_name(self) -> str:
        return self._provider_name


class APIKeyProvider(CustomAuthProvider):
    """Example custom provider for API key authentication."""

    def __init__(self, config: AuthConfig, api_keys: Dict[str, str], **kwargs):
        super().__init__(config, "API Key", **kwargs)
        self.api_keys = api_keys  # {api_key: username}

    async def authenticate(self, request, **kwargs):
        """Authenticate using API key."""
        from ..core.base import AuthResult, AuthStatus, UserInfo

        api_key = request.headers.get("X-API-Key")
        if not api_key:
            return AuthResult(
                status=AuthStatus.CHALLENGE,
                challenge_data={"header_required": "X-API-Key"},
                provider=self.provider_name,
            )

        username = self.api_keys.get(api_key)
        if username:
            user_info = UserInfo(username=username, auth_provider=self.provider_name)
            return AuthResult(
                status=AuthStatus.SUCCESS,
                user_info=user_info,
                provider=self.provider_name,
            )

        return AuthResult(
            status=AuthStatus.FAILED,
            error_message="Invalid API key",
            provider=self.provider_name,
        )

    async def validate_config(self) -> bool:
        return bool(self.api_keys)
