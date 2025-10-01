"""
Kerberos/SPNEGO authentication provider.
"""

import base64
import logging
import os
from typing import Any, Dict, Optional

try:
    import gssapi

    GSSAPI_AVAILABLE = True
except ImportError:
    GSSAPI_AVAILABLE = False

from .base import AuthenticationProvider, AuthenticationResult, AuthType, RequestProtocol, UserInfo


class KerberosAuthProvider(AuthenticationProvider):
    """Kerberos/SPNEGO authentication provider."""

    def __init__(self, config: Dict[str, Any]):
        super().__init__(config)

        if not GSSAPI_AVAILABLE:
            raise ImportError("python-gssapi is required for Kerberos authentication")

        self.service_principal = config.get("service_principal")
        self.keytab_path = config.get("keytab_path")
        self.krb5_config = config.get("krb5_config")

        if not self.service_principal or not self.keytab_path:
            raise ValueError("service_principal and keytab_path are required for Kerberos")

        # Set up Kerberos environment
        os.environ["KRB5_KTNAME"] = self.keytab_path
        if self.krb5_config:
            os.environ["KRB5_CONFIG"] = self.krb5_config

        self.logger = logging.getLogger(__name__)

    @property
    def auth_type(self) -> AuthType:
        return AuthType.KERBEROS

    async def authenticate(self, request: RequestProtocol) -> AuthenticationResult:
        """Authenticate request using Kerberos SPNEGO."""
        try:
            # Extract Authorization header
            auth_header = request.headers.get("Authorization", "")
            if not auth_header.startswith("Negotiate "):
                return AuthenticationResult(
                    success=False,
                    error_message="No Negotiate token in Authorization header",
                    challenge_data={"www_authenticate": "Negotiate"},
                    provider=self.provider_name,
                )

            # Decode SPNEGO token
            token_b64 = auth_header[10:]  # Remove "Negotiate " prefix
            try:
                token_bytes = base64.b64decode(token_b64)
            except Exception as e:
                return AuthenticationResult(
                    success=False, error_message=f"Invalid SPNEGO token format: {e}", provider=self.provider_name
                )

            # Process SPNEGO token
            return await self._process_spnego_token(token_bytes)

        except Exception as e:
            self.logger.error(f"Kerberos authentication error: {e}")
            return AuthenticationResult(success=False, error_message=str(e), provider=self.provider_name)

    async def _process_spnego_token(self, token_bytes: bytes) -> AuthenticationResult:
        """Process SPNEGO token and extract user principal."""
        try:
            # Create service name for GSSAPI
            service_name = gssapi.Name(self.service_principal, gssapi.NameType.kerberos_principal)

            # Acquire server credentials
            server_creds = gssapi.Credentials(name=service_name, usage="accept")

            # Create security context
            server_ctx = gssapi.SecurityContext(creds=server_creds)

            # Process the SPNEGO token
            response_token = server_ctx.step(token_bytes)

            # Check if authentication is complete
            if not server_ctx.complete:
                continuation_token = base64.b64encode(response_token).decode("ascii") if response_token else None
                return AuthenticationResult(
                    success=False,
                    error_message="SPNEGO authentication incomplete",
                    challenge_data={"www_authenticate": f"Negotiate {continuation_token}" if continuation_token else "Negotiate"},
                    provider=self.provider_name,
                )

            # Extract authenticated user principal
            client_name = server_ctx.initiator_name
            user_principal = str(client_name)

            # Create user info
            user_info = UserInfo(
                user_id=user_principal,
                username=user_principal.split("@")[0] if "@" in user_principal else user_principal,
                email=None,  # Could be enriched from LDAP
                claims={"principal": user_principal},
                auth_provider=self.provider_name,
            )

            return AuthenticationResult(success=True, user_info=user_info, provider=self.provider_name)

        except Exception as e:
            self.logger.error(f"GSSAPI error: {e}")
            return AuthenticationResult(
                success=False, error_message=f"GSSAPI authentication failed: {e}", provider=self.provider_name
            )

    async def validate_config(self) -> bool:
        """Validate Kerberos configuration."""
        try:
            if not os.path.exists(self.keytab_path):
                self.logger.error(f"Keytab file not found: {self.keytab_path}")
                return False

            # Try to create service name
            service_name = gssapi.Name(self.service_principal, gssapi.NameType.kerberos_principal)

            # Try to acquire credentials
            gssapi.Credentials(name=service_name, usage="accept")

            return True

        except Exception as e:
            self.logger.error(f"Kerberos configuration validation failed: {e}")
            return False
