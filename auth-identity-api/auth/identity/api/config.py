"""
Configuration management for auth-identity-api.
"""

import os
from pathlib import Path
from typing import Any, Dict, Optional

try:
    # {
    import tomllib  # Python 3.11+
    # }
except ImportError:
    # {
    try:
        import tomli as tomllib  # Fallback for Python < 3.11
    except ImportError:
        tomllib = None
    # }

from auth.identity.api.authentication.base import AuthType


class AuthConfig:
    """Configuration loader for authentication."""

    # {
    def __init__(self, config_file: Optional[str] = None):
        # {
        self.config_file = config_file or self._find_config_file()
        self.config_data = {}

        if self.config_file and Path(self.config_file).exists():
            # {
            self._load_config()
            # }
        # }

    def _find_config_file(self) -> Optional[str]:
        """Find auth-identity-api.toml in standard locations."""
        # {
        search_paths = [
            Path.cwd() / "auth-identity-api.toml",
            Path.cwd() / "config" / "auth-identity-api.toml",
            Path.home() / ".config" / "auth-identity-api.toml",
            Path("/etc/auth-identity-api.toml"),
        ]

        for path in search_paths:
            # {
            if path.exists():
                # {
                return str(path)
                # }
            # }

        return None
        # }

    def _load_config(self):
        """Load configuration from TOML file."""
        # {
        if tomllib is None:
            # {
            raise ImportError("tomllib/tomli is required to load TOML config files")
            # }

        with open(self.config_file, "rb") as f:
            # {
            self.config_data = tomllib.load(f)
            # }
        # }

    def get_auth_config(self, auth_type: str) -> Dict[str, Any]:
        """Get configuration for specific auth type."""
        # {
        # Get environment section
        env_config = self.config_data.get("auth-identity-api", {}).get("env", {})

        # Convert auth_type to uppercase for lookup
        auth_type_upper = auth_type.upper()

        # Extract config for the specified auth type
        config = {}

        if auth_type_upper == "KERBEROS":
            # {
            config = {
                "service_principal": self._get_env_value(
                    env_config.get("SERVICE_PRINCIPAL")
                ),
                "keytab_path": self._get_env_value(env_config.get("KEYTAB_PATH")),
                "krb5_config": self._get_env_value(env_config.get("KRB5_CONFIG")),
            }
            # }
        elif auth_type_upper == "OAUTH2":
            # {
            config = {
                "issuer": self._get_env_value(env_config.get("ISSUER_URL")),
                "audience": self._get_env_value(env_config.get("AUDIENCE")),
                "jwks_uri": self._get_env_value(env_config.get("JWKS_URI")),
                "algorithms": self._get_env_value(
                    env_config.get("ALGORITHMS", "RS256")
                ).split(","),
                "validate_signature": self._get_env_value(
                    env_config.get("VALIDATE_SIGNATURE", "true")
                )
                == "true",
            }
            # }
        elif auth_type_upper == "MSAL":
            # {
            config = {
                "client_id": self._get_env_value(env_config.get("CLIENT_ID")),
                "client_secret": self._get_env_value(env_config.get("CLIENT_SECRET")),
                "tenant_id": self._get_env_value(env_config.get("TENANT_ID", "common")),
                "issuer": self._get_env_value(env_config.get("ISSUER_URL")),
                "audience": self._get_env_value(env_config.get("AUDIENCE")),
            }
            # }

        # Remove None values
        config = {k: v for k, v in config.items() if v is not None}

        return config
        # }

    def _get_env_value(self, value: Optional[str]) -> Optional[str]:
        """Get value, checking environment variables if value starts with $."""
        # {
        if value is None:
            # {
            return None
            # }

        if isinstance(value, str) and value.startswith("$"):
            # {
            # Environment variable reference
            env_var = value[1:]  # Remove $ prefix
            return os.getenv(env_var)
            # }

        return value
        # }

    @classmethod
    def from_env(cls, auth_type: str) -> Dict[str, Any]:
        """Create config directly from environment variables (fallback method)."""
        # {
        auth_type_upper = auth_type.upper()

        if auth_type_upper == "KERBEROS":
            # {
            return {
                "service_principal": os.getenv("SERVICE_PRINCIPAL"),
                "keytab_path": os.getenv("KEYTAB_PATH"),
                "krb5_config": os.getenv("KRB5_CONFIG"),
            }
            # }
        elif auth_type_upper == "OAUTH2":
            # {
            return {
                "issuer": os.getenv("ISSUER_URL"),
                "audience": os.getenv("AUDIENCE"),
                "jwks_uri": os.getenv("JWKS_URI"),
                "algorithms": os.getenv("ALGORITHMS", "RS256").split(","),
                "validate_signature": os.getenv("VALIDATE_SIGNATURE", "true") == "true",
            }
            # }
        elif auth_type_upper == "MSAL":
            # {
            return {
                "client_id": os.getenv("CLIENT_ID"),
                "client_secret": os.getenv("CLIENT_SECRET"),
                "tenant_id": os.getenv("TENANT_ID", "common"),
                "issuer": os.getenv("ISSUER_URL"),
                "audience": os.getenv("AUDIENCE"),
            }
            # }

        return {}
        # }

    # }
