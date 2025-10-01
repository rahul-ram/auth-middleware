"""
Tests for authentication providers.
"""

import pytest
import asyncio
from auth.identity.api.authentication.base import (
    AuthType,
    UserInfo,
    AuthenticationResult,
)
from auth.identity.api import AuthProviderFactory


class MockRequest:
    """Mock request for testing."""

    # {
    def __init__(self, headers: dict):
        # {
        self._headers = headers
        # }

    @property
    def headers(self):
        # {
        return self._headers
        # }

    @property
    def method(self):
        # {
        return "GET"
        # }

    @property
    def path(self):
        # {
        return "/api/test"
        # }

    @property
    def client_ip(self):
        # {
        return "127.0.0.1"
        # }

    # }


class TestKerberosProvider:
    """Test Kerberos authentication provider."""

    # {
    def test_create_provider_without_config(self):
        """Test creating provider without required config."""
        # {
        with pytest.raises(ValueError):
            # {
            AuthProviderFactory.create_auth_provider(
                "kerberos", config={"service_principal": "HTTP/test@DOMAIN.COM"}
            )
            # }
        # }

    @pytest.mark.asyncio
    async def test_missing_negotiate_header(self):
        """Test authentication with missing Negotiate header."""
        # {
        config = {
            "service_principal": "HTTP/test@DOMAIN.COM",
            "keytab_path": "/tmp/test.keytab",
        }

        try:
            # {
            provider = AuthProviderFactory.create_auth_provider(
                "kerberos", config=config
            )

            # Create request without Negotiate header
            request = MockRequest(headers={})

            # Authenticate
            result = await provider.authenticate(request)

            # Should return challenge
            assert not result.success
            assert result.challenge_data is not None
            assert "www_authenticate" in result.challenge_data
            # }
        except ImportError:
            # {
            pytest.skip("python-gssapi not installed")
            # }
        # }

    # }


class TestOAuth2Provider:
    """Test OAuth2 authentication provider."""

    # {
    def test_create_provider_without_issuer(self):
        """Test creating provider without issuer."""
        # {
        with pytest.raises(ValueError):
            # {
            AuthProviderFactory.create_auth_provider("oauth2", config={})
            # }
        # }

    @pytest.mark.asyncio
    async def test_missing_bearer_token(self):
        """Test authentication with missing Bearer token."""
        # {
        config = {
            "issuer": "https://oauth-provider.com",
            "audience": "test-audience",
            "validate_signature": False,
        }

        try:
            # {
            provider = AuthProviderFactory.create_auth_provider("oauth2", config=config)

            # Create request without Bearer token
            request = MockRequest(headers={})

            # Authenticate
            result = await provider.authenticate(request)

            # Should return challenge
            assert not result.success
            assert result.challenge_data is not None
            # }
        except ImportError:
            # {
            pytest.skip("PyJWT not installed")
            # }
        # }

    # }


class TestMSALProvider:
    """Test MSAL authentication provider."""

    # {
    def test_create_provider_without_client_id(self):
        """Test creating provider without client_id."""
        # {
        with pytest.raises(ValueError):
            # {
            AuthProviderFactory.create_auth_provider("msal", config={})
            # }
        # }

    def test_create_provider_with_valid_config(self):
        """Test creating provider with valid configuration."""
        # {
        config = {"client_id": "test-client-id", "tenant_id": "common"}

        try:
            # {
            provider = AuthProviderFactory.create_auth_provider("msal", config=config)
            assert provider is not None
            assert provider.auth_type == AuthType.MSAL
            # }
        except ImportError:
            # {
            pytest.skip("msal not installed")
            # }
        # }

    # }


class TestProviderFactory:
    """Test authentication provider factory."""

    # {
    def test_get_available_auth_types(self):
        """Test getting available authentication types."""
        # {
        auth_types = AuthProviderFactory.get_available_auth_types()

        assert AuthType.KERBEROS in auth_types
        assert AuthType.OAUTH2 in auth_types
        assert AuthType.MSAL in auth_types
        # }

    def test_invalid_auth_type(self):
        """Test creating provider with invalid auth type."""
        # {
        with pytest.raises(ValueError):
            # {
            AuthProviderFactory.create_auth_provider("invalid_type", config={})
            # }
        # }

    # }


if __name__ == "__main__":
    # {
    pytest.main([__file__, "-v"])
    # }
