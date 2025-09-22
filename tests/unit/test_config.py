"""
Unit tests for configuration management.
"""

import os
import pytest
from pathlib import Path

from auth_middleware.core.config import (
    AuthConfiguration,
    KerberosConfig,
    LDAPConfig,
    MSALConfig,
)
from auth_middleware.core.exceptions import ConfigurationError


class TestKerberosConfig:
    """Test cases for KerberosConfig."""

    def test_init_missing_required_fields(self):
        """Test initialization with missing required fields."""
        with pytest.raises(ConfigurationError, match="service_principal is required"):
            KerberosConfig(service_principal="", keytab_path="/tmp/test")

        with pytest.raises(ConfigurationError, match="keytab_path is required"):
            KerberosConfig(service_principal="test", keytab_path="")

    def test_init_nonexistent_keytab(self):
        """Test initialization with nonexistent keytab file."""
        with pytest.raises(ConfigurationError, match="Keytab file not found"):
            KerberosConfig(
                service_principal="HTTP/test@EXAMPLE.COM",
                keytab_path="/nonexistent/keytab",
            )

    def test_init_success(self, tmp_path):
        """Test successful initialization."""
        keytab_file = tmp_path / "test.keytab"
        keytab_file.write_bytes(b"fake keytab")

        config = KerberosConfig(
            service_principal="HTTP/test.example.com@EXAMPLE.COM",
            keytab_path=str(keytab_file),
        )

        assert config.service_principal == "HTTP/test.example.com@EXAMPLE.COM"
        assert config.keytab_path == str(keytab_file)
        assert config.name_type == "kerberos_principal"  # default


class TestLDAPConfig:
    """Test cases for LDAPConfig."""

    def test_init_missing_required_fields(self):
        """Test initialization with missing required fields."""
        with pytest.raises(ConfigurationError, match="LDAP server is required"):
            LDAPConfig(
                server="",
                service_principal="test@EXAMPLE.COM",
                service_keytab="/tmp/test",
                base_dn="DC=example,DC=com",
                user_search_base="CN=Users,DC=example,DC=com",
            )

    def test_init_success(self, tmp_path):
        """Test successful initialization."""
        keytab_file = tmp_path / "ldap.keytab"
        keytab_file.write_bytes(b"fake keytab")

        config = LDAPConfig(
            server="ldap.example.com",
            service_principal="svc_ldap@EXAMPLE.COM",
            service_keytab=str(keytab_file),
            base_dn="DC=example,DC=com",
            user_search_base="CN=Users,DC=example,DC=com",
        )

        assert config.server == "ldap.example.com"
        assert config.port == 389  # default
        assert config.use_ssl is False  # default


class TestMSALConfig:
    """Test cases for MSALConfig."""

    def test_init_missing_client_id(self):
        """Test initialization with missing client_id."""
        with pytest.raises(ConfigurationError, match="client_id is required"):
            MSALConfig(client_id="")

    def test_init_success(self):
        """Test successful initialization."""
        config = MSALConfig(
            client_id="12345678-1234-1234-1234-123456789012", tenant_id="common"
        )

        assert config.client_id == "12345678-1234-1234-1234-123456789012"
        assert config.authority == "https://login.microsoftonline.com/common"
        assert "openid" in config.scopes


class TestAuthConfiguration:
    """Test cases for AuthConfiguration."""

    def test_from_environment_empty(self):
        """Test creating config from environment with no auth providers."""
        config = AuthConfiguration.from_environment("NONEXISTENT_")

        assert config.kerberos is None
        assert config.ldap is None
        assert config.msal is None

    def test_from_environment_kerberos(self, tmp_path, monkeypatch):
        """Test creating config from environment with Kerberos enabled."""
        keytab_file = tmp_path / "test.keytab"
        keytab_file.write_bytes(b"fake keytab")

        monkeypatch.setenv("AUTH_KERBEROS_ENABLED", "true")
        monkeypatch.setenv("AUTH_KERBEROS_SERVICE_PRINCIPAL", "HTTP/test@EXAMPLE.COM")
        monkeypatch.setenv("AUTH_KERBEROS_KEYTAB_PATH", str(keytab_file))

        config = AuthConfiguration.from_environment("AUTH_")

        assert config.kerberos is not None
        assert config.kerberos.service_principal == "HTTP/test@EXAMPLE.COM"
        assert config.kerberos.keytab_path == str(keytab_file)

    def test_from_environment_msal(self, monkeypatch):
        """Test creating config from environment with MSAL enabled."""
        monkeypatch.setenv("AUTH_MSAL_ENABLED", "true")
        monkeypatch.setenv(
            "AUTH_MSAL_CLIENT_ID", "12345678-1234-1234-1234-123456789012"
        )
        monkeypatch.setenv("AUTH_MSAL_TENANT_ID", "test-tenant")

        config = AuthConfiguration.from_environment("AUTH_")

        assert config.msal is not None
        assert config.msal.client_id == "12345678-1234-1234-1234-123456789012"
        assert config.msal.tenant_id == "test-tenant"

    def test_validate_no_providers(self):
        """Test validation with no providers configured."""
        config = AuthConfiguration()

        with pytest.raises(
            ConfigurationError, match="At least one authentication provider"
        ):
            config.validate()

    def test_get_enabled_providers(self, tmp_path):
        """Test getting enabled providers list."""
        keytab_file = tmp_path / "test.keytab"
        keytab_file.write_bytes(b"fake keytab")

        config = AuthConfiguration()
        config.kerberos = KerberosConfig(
            service_principal="HTTP/test@EXAMPLE.COM", keytab_path=str(keytab_file)
        )
        config.msal = MSALConfig(client_id="test-client-id")

        providers = config.get_enabled_providers()
        assert "kerberos" in providers
        assert "msal" in providers
