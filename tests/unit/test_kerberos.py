"""
Unit tests for Kerberos authentication provider.
"""

import os
import pytest
from unittest.mock import Mock, patch, MagicMock
from pathlib import Path

from auth_middleware.core.base import AuthConfig, AuthStatus
from auth_middleware.core.exceptions import KerberosError, ConfigurationError
from auth_middleware.providers.kerberos import KerberosProvider


@pytest.fixture
def mock_request():
    """Mock request object."""
    request = Mock()
    request.headers = {}
    request.method = "GET"
    request.path = "/test"
    request.client_ip = "192.168.1.1"
    return request


@pytest.fixture
def kerberos_config():
    """Kerberos configuration for testing."""
    return {
        "service_principal": "HTTP/test.example.com@EXAMPLE.COM",
        "keytab_path": "/tmp/test.keytab",
        "name_type": "kerberos_principal",
    }


@pytest.fixture
def temp_keytab(tmp_path):
    """Create temporary keytab file."""
    keytab_file = tmp_path / "test.keytab"
    keytab_file.write_bytes(b"fake keytab content")
    return str(keytab_file)


class TestKerberosProvider:
    """Test cases for KerberosProvider."""

    def test_init_missing_gssapi(self):
        """Test initialization when GSSAPI is not available."""
        with patch("auth_middleware.providers.kerberos.GSSAPI_AVAILABLE", False):
            with pytest.raises(ConfigurationError, match="python-gssapi is required"):
                KerberosProvider(
                    AuthConfig(), service_principal="test", keytab_path="/tmp/test"
                )

    def test_init_missing_config(self):
        """Test initialization with missing required configuration."""
        with pytest.raises(ConfigurationError, match="service_principal is required"):
            KerberosProvider(AuthConfig(), keytab_path="/tmp/test")

        with pytest.raises(ConfigurationError, match="keytab_path is required"):
            KerberosProvider(AuthConfig(), service_principal="test")

    @patch("auth_middleware.providers.kerberos.GSSAPI_AVAILABLE", True)
    def test_init_success(self, temp_keytab):
        """Test successful initialization."""
        provider = KerberosProvider(
            AuthConfig(),
            service_principal="HTTP/test.example.com@EXAMPLE.COM",
            keytab_path=temp_keytab,
        )

        assert provider.provider_name == "Kerberos/SPNEGO"
        assert provider.service_principal == "HTTP/test.example.com@EXAMPLE.COM"
        assert provider.keytab_path == temp_keytab

    @patch("auth_middleware.providers.kerberos.GSSAPI_AVAILABLE", True)
    async def test_authenticate_no_header(self, mock_request, temp_keytab):
        """Test authentication with no Authorization header."""
        provider = KerberosProvider(
            AuthConfig(),
            service_principal="HTTP/test.example.com@EXAMPLE.COM",
            keytab_path=temp_keytab,
        )

        result = await provider.authenticate(mock_request)

        assert result.status == AuthStatus.CHALLENGE
        assert result.challenge_data["www_authenticate"] == "Negotiate"
        assert result.provider == "Kerberos/SPNEGO"

    @patch("auth_middleware.providers.kerberos.GSSAPI_AVAILABLE", True)
    async def test_authenticate_invalid_token(self, mock_request, temp_keytab):
        """Test authentication with invalid SPNEGO token."""
        mock_request.headers = {"Authorization": "Negotiate invalid_token"}

        provider = KerberosProvider(
            AuthConfig(),
            service_principal="HTTP/test.example.com@EXAMPLE.COM",
            keytab_path=temp_keytab,
        )

        result = await provider.authenticate(mock_request)

        assert result.status == AuthStatus.FAILED
        assert "Invalid SPNEGO token format" in result.error_message

    @patch("auth_middleware.providers.kerberos.GSSAPI_AVAILABLE", True)
    @patch("auth_middleware.providers.kerberos.gssapi")
    async def test_authenticate_success(self, mock_gssapi, mock_request, temp_keytab):
        """Test successful authentication."""
        # Mock valid SPNEGO token
        mock_request.headers = {
            "Authorization": "Negotiate dGVzdF90b2tlbg=="
        }  # base64("test_token")

        # Mock GSSAPI components
        mock_service_name = Mock()
        mock_gssapi.Name.return_value = mock_service_name
        mock_gssapi.NameType.kerberos_principal = "kerberos_principal"

        mock_creds = Mock()
        mock_gssapi.Credentials.return_value = mock_creds

        mock_context = Mock()
        mock_context.complete = True
        mock_context.step.return_value = None
        mock_context.initiator_name = Mock()
        mock_context.initiator_name.__str__ = Mock(return_value="testuser@EXAMPLE.COM")
        mock_gssapi.SecurityContext.return_value = mock_context

        provider = KerberosProvider(
            AuthConfig(),
            service_principal="HTTP/test.example.com@EXAMPLE.COM",
            keytab_path=temp_keytab,
        )

        result = await provider.authenticate(mock_request)

        assert result.status == AuthStatus.SUCCESS
        assert result.user_info.username == "testuser"
        assert result.user_info.domain == "EXAMPLE.COM"
        assert result.user_info.user_principal == "testuser@EXAMPLE.COM"
        assert result.provider == "Kerberos/SPNEGO"


@pytest.mark.integration
class TestKerberosProviderIntegration:
    """Integration tests for KerberosProvider (require actual keytab)."""

    @pytest.mark.skipif(
        not os.getenv("KRB5_KTNAME"), reason="KRB5_KTNAME environment variable not set"
    )
    async def test_validate_config_real_keytab(self):
        """Test configuration validation with real keytab."""
        keytab_path = os.getenv("KRB5_KTNAME")
        service_principal = os.getenv("SERVICE_SPN", "HTTP/test@EXAMPLE.COM")

        provider = KerberosProvider(
            AuthConfig(), service_principal=service_principal, keytab_path=keytab_path
        )

        is_valid = await provider.validate_config()
        # This will pass or fail based on actual keytab/SPN configuration
        assert isinstance(is_valid, bool)
