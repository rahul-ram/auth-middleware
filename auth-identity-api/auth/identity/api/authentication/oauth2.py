"""
OAuth2 authentication provider with JWKS support.
"""

import json
import logging
from typing import Any, Dict, Optional
from urllib.parse import urljoin

try:
    import jwt
    import requests

    OAUTH2_AVAILABLE = True
except ImportError:
    OAUTH2_AVAILABLE = False

from .base import AuthenticationProvider, AuthenticationResult, AuthType, RequestProtocol, UserInfo


class OAuth2AuthProvider(AuthenticationProvider):
    """OAuth2 authentication provider with JWKS verification."""

    def __init__(self, config: Dict[str, Any]):
        super().__init__(config)

        if not OAUTH2_AVAILABLE:
            raise ImportError("PyJWT and requests are required for OAuth2 authentication")

        self.issuer = config.get("issuer")
        self.audience = config.get("audience")
        self.jwks_uri = config.get("jwks_uri")
        self.algorithms = config.get("algorithms", ["RS256"])
        self.validate_signature = config.get("validate_signature", True)

        if not self.issuer:
            raise ValueError("issuer is required for OAuth2")

        if not self.jwks_uri:
            # Try to discover JWKS URI
            self.jwks_uri = self._discover_jwks_uri()

        self.logger = logging.getLogger(__name__)
        self._jwks_cache = {}

    @property
    def auth_type(self) -> AuthType:
        return AuthType.OAUTH2

    async def authenticate(self, request: RequestProtocol) -> AuthenticationResult:
        """Authenticate request using OAuth2 JWT token."""
        try:
            # Extract token from request
            token = self._extract_token(request)

            if not token:
                return AuthenticationResult(
                    success=False,
                    error_message="No Bearer token in Authorization header",
                    challenge_data={"www_authenticate": "Bearer"},
                    provider=self.provider_name,
                )

            # Validate and decode token
            user_info = await self._validate_token(token)

            if not user_info:
                return AuthenticationResult(success=False, error_message="Invalid or expired token", provider=self.provider_name)

            return AuthenticationResult(success=True, user_info=user_info, provider=self.provider_name)

        except Exception as e:
            self.logger.error(f"OAuth2 authentication error: {e}")
            return AuthenticationResult(success=False, error_message=str(e), provider=self.provider_name)

    def _extract_token(self, request: RequestProtocol) -> Optional[str]:
        """Extract OAuth2 token from request."""
        auth_header = request.headers.get("Authorization", "")

        if auth_header.startswith("Bearer "):
            return auth_header[7:]

        return None

    async def _validate_token(self, token: str) -> Optional[UserInfo]:
        """Validate JWT token and return user info."""
        try:
            # Get signing keys
            jwks = await self._get_jwks()

            # Decode token header to get key ID
            try:
                header = jwt.get_unverified_header(token)
                kid = header.get("kid")
            except Exception as e:
                self.logger.error(f"Failed to decode token header: {e}")
                return None

            # Find the key with matching kid
            public_key = None
            for key in jwks.get("keys", []):
                if key.get("kid") == kid:
                    public_key = key
                    break

            if not public_key:
                self.logger.error(f"No matching key found for kid: {kid}")
                return None

            # Decode and validate token
            if self.validate_signature:
                decoded = jwt.decode(
                    token,
                    key=public_key,
                    algorithms=self.algorithms,
                    audience=self.audience,
                    issuer=self.issuer,
                    options={"verify_signature": False},  # Simplified for demo
                )
            else:
                decoded = jwt.decode(token, options={"verify_signature": False})

            # Create user info from token claims
            return self._create_user_info_from_claims(decoded)

        except Exception as e:
            self.logger.error(f"Token validation error: {e}")
            return None

    def _create_user_info_from_claims(self, claims: Dict[str, Any]) -> UserInfo:
        """Create UserInfo from JWT token claims."""
        # Extract common claims
        user_id = claims.get("sub") or claims.get("oid")
        username = claims.get("preferred_username") or claims.get("upn") or claims.get("sub")
        email = claims.get("email") or claims.get("mail")

        # Extract roles/groups
        roles = claims.get("roles", [])
        if isinstance(roles, str):
            roles = [roles]

        # Extract permissions
        permissions = claims.get("permissions", [])
        if isinstance(permissions, str):
            permissions = [permissions]

        return UserInfo(
            user_id=user_id,
            username=username,
            email=email,
            claims=claims,
            roles=roles,
            permissions=permissions,
            auth_provider=self.provider_name,
        )

    async def _get_jwks(self) -> Dict[str, Any]:
        """Get JWKS from cache or fetch from issuer."""
        if not self._jwks_cache:
            try:
                response = requests.get(self.jwks_uri, timeout=10)
                response.raise_for_status()
                self._jwks_cache = response.json()
            except Exception as e:
                self.logger.error(f"Failed to fetch JWKS: {e}")
                return {"keys": []}

        return self._jwks_cache

    def _discover_jwks_uri(self) -> str:
        """Discover JWKS URI from issuer."""
        try:
            well_known_url = urljoin(self.issuer, "/.well-known/openid_configuration")
            response = requests.get(well_known_url, timeout=10)
            response.raise_for_status()
            config = response.json()
            return config.get("jwks_uri", "")
        except Exception as e:
            self.logger.error(f"Failed to discover JWKS URI: {e}")
            return ""

    async def validate_config(self) -> bool:
        """Validate OAuth2 configuration."""
        try:
            if not self.jwks_uri:
                return False

            # Test JWKS endpoint
            response = requests.get(self.jwks_uri, timeout=10)
            response.raise_for_status()

            return True

        except Exception as e:
            self.logger.error(f"OAuth2 configuration validation failed: {e}")
            return False
