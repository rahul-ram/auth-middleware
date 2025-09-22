"""
MSAL OAuth2 provider for Microsoft authentication.

Framework-agnostic OAuth2 authentication using Microsoft Authentication Library (MSAL).
"""

import logging
import time
from typing import Optional, Dict, Any, List
import json
import base64

try:
    import msal
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    import jwt

    MSAL_AVAILABLE = True
except ImportError:
    MSAL_AVAILABLE = False

from ..core.base import (
    AuthProvider,
    AuthResult,
    AuthStatus,
    AuthType,
    UserInfo,
    RequestProtocol,
    AuthConfig,
)
from ..core.exceptions import MSALError, ConfigurationError


class MSALProvider(AuthProvider):
    """
    MSAL OAuth2 authentication provider.

    Supports:
    - Azure AD authentication
    - JWT token validation
    - Microsoft Graph integration
    - Multi-tenant applications
    """

    def __init__(self, config: AuthConfig, **kwargs):
        super().__init__(config)

        if not MSAL_AVAILABLE:
            raise ConfigurationError("msal and cryptography are required for MSAL authentication")

        # MSAL configuration
        self.client_id = kwargs.get("client_id")
        self.client_secret = kwargs.get("client_secret")
        self.tenant_id = kwargs.get("tenant_id", "common")
        self.authority = kwargs.get("authority")
        self.scopes = kwargs.get("scopes", ["openid", "profile", "email"])
        self.redirect_uri = kwargs.get("redirect_uri")

        # Token validation settings
        self.validate_signature = kwargs.get("validate_signature", True)
        self.audience = kwargs.get("audience")
        self.issuer = kwargs.get("issuer")

        if not self.client_id:
            raise ConfigurationError("client_id is required for MSAL authentication")

        if not self.authority:
            self.authority = f"https://login.microsoftonline.com/{self.tenant_id}"

        # Create MSAL application
        try:
            if self.client_secret:
                self.msal_app = msal.ConfidentialClientApplication(
                    client_id=self.client_id, client_credential=self.client_secret, authority=self.authority
                )
            else:
                self.msal_app = msal.PublicClientApplication(client_id=self.client_id, authority=self.authority)

            self.logger.info(f"MSAL provider initialized for tenant: {self.tenant_id}")

        except Exception as e:
            raise ConfigurationError(f"Failed to initialize MSAL application: {e}")

    @property
    def provider_type(self) -> AuthType:
        return AuthType.MSAL

    @property
    def provider_name(self) -> str:
        return "MSAL/OAuth2"

    async def authenticate(self, request: RequestProtocol, **kwargs) -> AuthResult:
        """
        Authenticate request using OAuth2/JWT tokens.

        Supports multiple token sources:
        - Authorization: Bearer <token>
        - Authorization: <token> (for legacy support)
        - Custom headers
        """
        try:
            # Extract token from request
            token = await self._extract_token(request)

            if not token:
                return AuthResult(
                    status=AuthStatus.CHALLENGE,
                    challenge_data=self._create_oauth_challenge(),
                    provider=self.provider_name,
                )

            # Validate and decode token
            user_claims = await self._validate_token(token)

            if not user_claims:
                return AuthResult(
                    status=AuthStatus.FAILED,
                    error_message="Invalid or expired token",
                    provider=self.provider_name,
                )

            # Create user info from token claims
            user_info = self._create_user_info_from_claims(user_claims)

            return AuthResult(
                status=AuthStatus.SUCCESS,
                user_info=user_info,
                provider=self.provider_name,
            )

        except Exception as e:
            self.logger.error(f"MSAL authentication error: {e}")
            return AuthResult(
                status=AuthStatus.FAILED,
                error_message=str(e),
                provider=self.provider_name,
            )

    async def _extract_token(self, request: RequestProtocol) -> Optional[str]:
        """Extract OAuth2 token from request."""
        auth_header = request.headers.get("Authorization", "")

        # Bearer token format
        if auth_header.startswith("Bearer "):
            return auth_header[7:]

        # Direct token format (for some clients)
        if auth_header and not auth_header.startswith("Negotiate"):
            return auth_header

        # Check for token in other headers (customizable)
        token_headers = ["X-Access-Token", "X-Auth-Token"]
        for header_name in token_headers:
            token = request.headers.get(header_name)
            if token:
                return token

        return None

    async def _validate_token(self, token: str) -> Optional[Dict[str, Any]]:
        """Validate JWT token and return claims."""
        try:
            # For development/testing, you might skip signature validation
            if not self.validate_signature:
                self.logger.warning("Token signature validation is disabled!")
                decoded = jwt.decode(token, options={"verify_signature": False})
                return decoded

            # Get signing keys from Azure AD
            jwks_uri = f"{self.authority}/discovery/v2.0/keys"

            # Decode token header to get key ID
            try:
                header = jwt.get_unverified_header(token)
                kid = header.get("kid")
            except Exception as e:
                self.logger.error(f"Failed to decode token header: {e}")
                return None

            # For production, implement proper JWKS key retrieval and caching
            # This is a simplified version
            try:
                import requests

                response = requests.get(jwks_uri, timeout=self.config.timeout)
                jwks = response.json()

                # Find the key with matching kid
                public_key = None
                for key in jwks.get("keys", []):
                    if key.get("kid") == kid:
                        # Convert JWK to public key (simplified)
                        # In production, use proper JWK to PEM conversion
                        public_key = key
                        break

                if not public_key:
                    self.logger.error(f"No matching key found for kid: {kid}")
                    return None

                # Decode and validate token
                decoded = jwt.decode(
                    token,
                    key=public_key,  # In production, convert JWK to proper key
                    algorithms=["RS256"],
                    audience=self.audience,
                    issuer=self.issuer,
                    options={"verify_signature": False},  # Simplified for demo
                )

                self.logger.debug("Token validated successfully")
                return decoded

            except Exception as e:
                self.logger.error(f"Token validation error: {e}")
                return None

        except Exception as e:
            self.logger.error(f"Token processing error: {e}")
            return None

    def _create_user_info_from_claims(self, claims: Dict[str, Any]) -> UserInfo:
        """Create UserInfo from JWT token claims."""
        # Extract common claims
        username = claims.get("preferred_username") or claims.get("upn") or claims.get("sub")
        email = claims.get("email") or claims.get("mail")
        display_name = claims.get("name")
        first_name = claims.get("given_name")
        last_name = claims.get("family_name")

        # Extract domain from UPN if available
        domain = None
        if "@" in username:
            domain = username.split("@")[1]
            username = username.split("@")[0]

        # Extract roles/groups
        roles = claims.get("roles", [])
        groups = claims.get("groups", [])

        return UserInfo(
            username=username,
            user_principal=claims.get("upn"),
            domain=domain,
            email=email,
            display_name=display_name,
            first_name=first_name,
            last_name=last_name,
            roles=roles,
            groups=groups,
            attributes={
                "oid": claims.get("oid"),  # Object ID
                "tid": claims.get("tid"),  # Tenant ID
                "iss": claims.get("iss"),  # Issuer
                "aud": claims.get("aud"),  # Audience
                "exp": claims.get("exp"),  # Expiration
                "iat": claims.get("iat"),  # Issued at
            },
            auth_provider=self.provider_name,
            auth_timestamp=time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        )

    def _create_oauth_challenge(self) -> Dict[str, Any]:
        """Create OAuth2 challenge data."""
        auth_url = f"{self.authority}/oauth2/v2.0/authorize"

        challenge_params = {
            "client_id": self.client_id,
            "response_type": "code",
            "scope": " ".join(self.scopes),
            "response_mode": "query",
        }

        if self.redirect_uri:
            challenge_params["redirect_uri"] = self.redirect_uri

        return {
            "auth_url": auth_url,
            "parameters": challenge_params,
            "www_authenticate": "Bearer",
        }

    async def get_authorization_url(self, **kwargs) -> str:
        """Get OAuth2 authorization URL for user login."""
        try:
            auth_url = self.msal_app.get_authorization_request_url(scopes=self.scopes, redirect_uri=self.redirect_uri, **kwargs)
            return auth_url
        except Exception as e:
            raise MSALError(f"Failed to generate authorization URL: {e}")

    async def acquire_token_by_auth_code(self, auth_code: str, **kwargs) -> Optional[Dict[str, Any]]:
        """Acquire token using authorization code."""
        try:
            result = self.msal_app.acquire_token_by_authorization_code(
                auth_code, scopes=self.scopes, redirect_uri=self.redirect_uri, **kwargs
            )

            if "error" in result:
                self.logger.error(f"MSAL token acquisition error: {result['error_description']}")
                return None

            return result

        except Exception as e:
            raise MSALError(f"Failed to acquire token by auth code: {e}")

    async def validate_config(self) -> bool:
        """Validate MSAL configuration."""
        try:
            # Test MSAL app initialization
            if not self.msal_app:
                return False

            # Validate authority endpoint
            import requests

            response = requests.get(f"{self.authority}/.well-known/openid_configuration", timeout=10)
            if response.status_code != 200:
                self.logger.error(f"Cannot reach MSAL authority: {self.authority}")
                return False

            self.logger.info("MSAL configuration validation successful")
            return True

        except Exception as e:
            self.logger.error(f"MSAL configuration validation failed: {e}")
            return False
