"""
Kerberos/SPNEGO authentication provider.

Framework-agnostic Kerberos authentication using GSSAPI.
"""

import base64
import logging
import os
from typing import Optional, Dict, Any
import time

try:
    import gssapi

    GSSAPI_AVAILABLE = True
    GSSAPIName = gssapi.Name
except ImportError:
    GSSAPI_AVAILABLE = False
    GSSAPIName = Any  # Type placeholder when gssapi not available

from ..core.base import (
    AuthProvider,
    AuthResult,
    AuthStatus,
    AuthType,
    UserInfo,
    RequestProtocol,
    AuthConfig,
)
from ..core.exceptions import KerberosError, ConfigurationError


class KerberosProvider(AuthProvider):
    """
    Kerberos/SPNEGO authentication provider using GSSAPI.

    This provider:
    1. Extracts SPNEGO tokens from Authorization headers
    2. Validates tickets using GSSAPI and keytab
    3. Extracts authenticated user principal
    4. Optionally enriches user info via LDAP
    """

    def __init__(self, config: AuthConfig, **kwargs):
        super().__init__(config)

        if not GSSAPI_AVAILABLE:
            raise ConfigurationError("python-gssapi is required for Kerberos authentication")

        # Kerberos-specific configuration
        self.service_principal = kwargs.get("service_principal")
        self.keytab_path = kwargs.get("keytab_path")
        self.krb5_config = kwargs.get("krb5_config")
        self.name_type = kwargs.get("name_type", "kerberos_principal")
        self.service_account_principal = kwargs.get("service_account_principal")
        self.service_account_keytab = kwargs.get("service_account_keytab")

        if not self.service_principal:
            raise ConfigurationError("service_principal is required for Kerberos")
        if not self.keytab_path:
            raise ConfigurationError("keytab_path is required for Kerberos")

        # Set up Kerberos environment
        os.environ["KRB5_KTNAME"] = self.keytab_path
        if self.krb5_config:
            os.environ["KRB5_CONFIG"] = self.krb5_config

        self.logger.info(f"Kerberos provider initialized")
        self.logger.info(f"Service principal: {self.service_principal}")
        self.logger.info(f"Keytab: {self.keytab_path}")

    @property
    def provider_type(self) -> AuthType:
        return AuthType.KERBEROS

    @property
    def provider_name(self) -> str:
        return "Kerberos/SPNEGO"

    async def authenticate(self, request: RequestProtocol, **kwargs) -> AuthResult:
        """
        Authenticate request using Kerberos SPNEGO.

        Args:
            request: Request object with headers

        Returns:
            AuthResult with authentication status and user info
        """
        try:
            # Extract Authorization header
            auth_header = request.headers.get("Authorization", "")
            if not auth_header.startswith("Negotiate "):
                self.logger.debug("No Negotiate token in Authorization header")
                return AuthResult(
                    status=AuthStatus.CHALLENGE,
                    challenge_data={"www_authenticate": "Negotiate"},
                    provider=self.provider_name,
                )

            # Decode SPNEGO token
            token_b64 = auth_header[10:]  # Remove "Negotiate " prefix
            try:
                token_bytes = base64.b64decode(token_b64)
                self.logger.debug(f"Received SPNEGO token ({len(token_bytes)} bytes)")
            except Exception as e:
                self.logger.error(f"Failed to decode SPNEGO token: {e}")
                return AuthResult(
                    status=AuthStatus.FAILED,
                    error_message="Invalid SPNEGO token format",
                    provider=self.provider_name,
                )

            # Process SPNEGO token
            return await self._process_spnego_token(token_bytes)

        except Exception as e:
            self.logger.error(f"Kerberos authentication error: {e}")
            return AuthResult(
                status=AuthStatus.FAILED,
                error_message=str(e),
                provider=self.provider_name,
            )

    async def _process_spnego_token(self, token_bytes: bytes) -> AuthResult:
        """Process SPNEGO token and extract user principal."""
        try:
            # Create service name for GSSAPI
            service_name = await self._create_service_name()

            # Acquire server credentials
            server_creds = gssapi.Credentials(name=service_name, usage="accept")
            self.logger.debug("Successfully acquired server credentials")

            # Create security context
            server_ctx = gssapi.SecurityContext(creds=server_creds)

            # Process the SPNEGO token
            response_token = server_ctx.step(token_bytes)

            # Check if authentication is complete
            if not server_ctx.complete:
                self.logger.debug("SPNEGO authentication incomplete, sending continuation")
                continuation_token = base64.b64encode(response_token).decode("ascii") if response_token else None
                return AuthResult(
                    status=AuthStatus.INCOMPLETE,
                    continuation_token=continuation_token,
                    challenge_data={"www_authenticate": f"Negotiate {continuation_token}" if continuation_token else "Negotiate"},
                    provider=self.provider_name,
                )

            # Extract authenticated user principal
            client_name = server_ctx.initiator_name
            user_principal = str(client_name)

            self.logger.info(f"Successfully authenticated user: {user_principal}")

            # Create user info
            user_info = self._create_user_info(user_principal)

            # Prepare response
            result = AuthResult(
                status=AuthStatus.SUCCESS,
                user_info=user_info,
                provider=self.provider_name,
            )

            if response_token:
                result.continuation_token = base64.b64encode(response_token).decode("ascii")

            return result

        except gssapi.exceptions.GSSError as e:
            self.logger.error(f"GSSAPI error: {e}")

            # Provide specific error guidance
            error_details = {
                "gssapi_major": getattr(e, "maj_code", None),
                "gssapi_minor": getattr(e, "min_code", None),
            }

            if "Cannot decrypt ticket" in str(e):
                error_message = "Cannot decrypt user ticket - service account keys may be outdated"
                error_details["suggestion"] = "Recreate keytab with current service account password"
            elif "No key table entry found" in str(e):
                error_message = "No matching keytab entry found"
                error_details["suggestion"] = "Verify keytab contains correct principal keys"
            else:
                error_message = f"GSSAPI authentication failed: {e}"

            raise KerberosError(error_message, e, error_details)

    async def _create_service_name(self) -> GSSAPIName:
        """Create GSSAPI service name with fallback options."""
        try:
            # Try primary service principal with specified name type
            name_type = getattr(gssapi.NameType, self.name_type)
            service_name = gssapi.Name(self.service_principal, name_type)
            self.logger.debug(f"Created service name with {self.name_type}: {service_name}")
            return service_name

        except Exception as e:
            self.logger.warning(f"Primary service principal failed: {e}")

            # Try alternative name types
            for alt_name_type in ["kerberos_principal", "hostbased_service"]:
                if alt_name_type != self.name_type:
                    try:
                        name_type = getattr(gssapi.NameType, alt_name_type)
                        service_name = gssapi.Name(self.service_principal, name_type)
                        self.logger.info(f"Using fallback name type {alt_name_type}: {service_name}")
                        return service_name
                    except Exception as e2:
                        self.logger.debug(f"Fallback {alt_name_type} failed: {e2}")

            # Last resort: try service account if configured
            if self.service_account_principal:
                try:
                    service_name = gssapi.Name(self.service_account_principal, gssapi.NameType.user)
                    self.logger.info(f"Using service account fallback: {service_name}")
                    return service_name
                except Exception as e3:
                    self.logger.error(f"Service account fallback failed: {e3}")

            raise KerberosError(f"Failed to create service name: {e}")

    def _create_user_info(self, user_principal: str) -> UserInfo:
        """Create UserInfo from Kerberos principal."""
        # Extract username and domain from principal
        if "@" in user_principal:
            username, domain = user_principal.split("@", 1)
        else:
            username = user_principal
            domain = None

        return UserInfo(
            username=username,
            user_principal=user_principal,
            domain=domain,
            auth_provider=self.provider_name,
            auth_timestamp=time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        )

    async def validate_config(self) -> bool:
        """Validate Kerberos configuration."""
        try:
            # Check if keytab file exists
            if not os.path.exists(self.keytab_path):
                self.logger.error(f"Keytab file not found: {self.keytab_path}")
                return False

            # Try to create service name
            await self._create_service_name()

            # Try to acquire credentials
            service_name = await self._create_service_name()
            gssapi.Credentials(name=service_name, usage="accept")

            self.logger.info("Kerberos configuration validation successful")
            return True

        except Exception as e:
            self.logger.error(f"Kerberos configuration validation failed: {e}")
            return False
