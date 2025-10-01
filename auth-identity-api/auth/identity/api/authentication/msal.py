"""
MSAL OAuth2 authentication provider for Microsoft/Azure AD.
"""

import logging
from typing import Any, Dict, Optional

try:
    import msal

    MSAL_AVAILABLE = True
except ImportError:
    MSAL_AVAILABLE = False

from .oauth2 import OAuth2AuthProvider


class MSALAuthProvider(OAuth2AuthProvider):
    """MSAL OAuth2 authentication provider for Microsoft/Azure AD."""

    def __init__(self, config: Dict[str, Any]):
        if not MSAL_AVAILABLE:
            raise ImportError("msal is required for MSAL authentication")

        # Set MSAL-specific defaults
        if "issuer" not in config:
            tenant_id = config.get("tenant_id", "common")
            config["issuer"] = f"https://login.microsoftonline.com/{tenant_id}/v2.0"

        if "jwks_uri" not in config:
            config["jwks_uri"] = f"{config['issuer']}/discovery/v2.0/keys"

        super().__init__(config)

        self.client_id = config.get("client_id")
        self.client_secret = config.get("client_secret")
        self.tenant_id = config.get("tenant_id", "common")

        if not self.client_id:
            raise ValueError("client_id is required for MSAL")

        # Create MSAL application
        try:
            if self.client_secret:
                self.msal_app = msal.ConfidentialClientApplication(
                    client_id=self.client_id, client_credential=self.client_secret, authority=config["issuer"]
                )
            else:
                self.msal_app = msal.PublicClientApplication(client_id=self.client_id, authority=config["issuer"])
        except Exception as e:
            raise ValueError(f"Failed to initialize MSAL application: {e}")

    @property
    def auth_type(self):
        from .base import AuthType

        return AuthType.MSAL

    def _create_user_info_from_claims(self, claims: Dict[str, Any]) -> "UserInfo":
        """Create UserInfo from MSAL token claims."""
        # Extract MSAL-specific claims
        user_id = claims.get("oid") or claims.get("sub")
        username = claims.get("preferred_username") or claims.get("upn") or claims.get("sub")
        email = claims.get("email") or claims.get("mail")

        # Extract roles/groups (MSAL specific)
        roles = claims.get("roles", [])
        groups = claims.get("groups", [])

        # Combine roles and groups
        all_roles = list(set(roles + groups))

        # Extract permissions
        permissions = claims.get("permissions", [])

        return UserInfo(
            user_id=user_id,
            username=username,
            email=email,
            claims=claims,
            roles=all_roles,
            permissions=permissions,
            auth_provider=self.provider_name,
        )
