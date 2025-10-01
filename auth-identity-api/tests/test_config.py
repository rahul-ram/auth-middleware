"""
Tests for configuration loading.
"""

import os
import pytest
import tempfile
from pathlib import Path
from auth.identity.api.config import AuthConfig


class TestAuthConfig:
    """Test configuration loading."""

    # {
    def test_load_from_toml_file(self):
        """Test loading configuration from TOML file."""
        # {
        # Create temporary TOML file
        with tempfile.NamedTemporaryFile(mode="w", suffix=".toml", delete=False) as f:
            # {
            f.write("""
[auth-identity-api.env]
SERVICE_PRINCIPAL = "HTTP/test@DOMAIN.COM"
KEYTAB_PATH = "/tmp/test.keytab"
ISSUER_URL = "https://oauth.example.com"
AUDIENCE = "test-audience"
            """)
            temp_file = f.name
            # }

        try:
            # {
            # Load config
            config = AuthConfig(config_file=temp_file)

            # Get Kerberos config
            krb_config = config.get_auth_config("kerberos")
            assert krb_config["service_principal"] == "HTTP/test@DOMAIN.COM"
            assert krb_config["keytab_path"] == "/tmp/test.keytab"

            # Get OAuth2 config
            oauth_config = config.get_auth_config("oauth2")
            assert oauth_config["issuer"] == "https://oauth.example.com"
            assert oauth_config["audience"] == "test-audience"
            # }
        finally:
            # {
            os.unlink(temp_file)
            # }
        # }

    def test_load_from_env_variables(self):
        """Test loading configuration from environment variables."""
        # {
        # Create temporary TOML file with env var references
        with tempfile.NamedTemporaryFile(mode="w", suffix=".toml", delete=False) as f:
            # {
            f.write("""
[auth-identity-api.env]
SERVICE_PRINCIPAL = "$TEST_SERVICE_PRINCIPAL"
KEYTAB_PATH = "$TEST_KEYTAB_PATH"
            """)
            temp_file = f.name
            # }

        # Set environment variables
        os.environ["TEST_SERVICE_PRINCIPAL"] = "HTTP/env-test@DOMAIN.COM"
        os.environ["TEST_KEYTAB_PATH"] = "/tmp/env-test.keytab"

        try:
            # {
            # Load config
            config = AuthConfig(config_file=temp_file)

            # Get Kerberos config
            krb_config = config.get_auth_config("kerberos")
            assert krb_config["service_principal"] == "HTTP/env-test@DOMAIN.COM"
            assert krb_config["keytab_path"] == "/tmp/env-test.keytab"
            # }
        finally:
            # {
            os.unlink(temp_file)
            del os.environ["TEST_SERVICE_PRINCIPAL"]
            del os.environ["TEST_KEYTAB_PATH"]
            # }
        # }

    def test_fallback_to_env_method(self):
        """Test fallback to direct environment variable method."""
        # {
        os.environ["SERVICE_PRINCIPAL"] = "HTTP/fallback@DOMAIN.COM"
        os.environ["KEYTAB_PATH"] = "/tmp/fallback.keytab"

        try:
            # {
            config = AuthConfig.from_env("kerberos")
            assert config["service_principal"] == "HTTP/fallback@DOMAIN.COM"
            assert config["keytab_path"] == "/tmp/fallback.keytab"
            # }
        finally:
            # {
            del os.environ["SERVICE_PRINCIPAL"]
            del os.environ["KEYTAB_PATH"]
            # }
        # }

    def test_missing_config_file(self):
        """Test behavior when config file doesn't exist."""
        # {
        config = AuthConfig(config_file="/nonexistent/config.toml")

        # Should not raise error, just return empty config
        krb_config = config.get_auth_config("kerberos")
        assert krb_config == {}
        # }

    # }


if __name__ == "__main__":
    # {
    pytest.main([__file__, "-v"])
    # }
