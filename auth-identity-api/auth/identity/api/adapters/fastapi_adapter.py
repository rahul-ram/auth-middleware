"""
FastAPI framework adapter.
"""

import logging
from typing import Optional

try:
    # {
    from fastapi import Request, Response, HTTPException
    from fastapi.responses import JSONResponse
    from starlette.middleware.base import BaseHTTPMiddleware

    FASTAPI_AVAILABLE = True
    # }
except ImportError:
    # {
    FASTAPI_AVAILABLE = False
    BaseHTTPMiddleware = object
    # }

from .base import RequestAdapter
from auth.identity.api.authentication.base import (
    AuthenticationProvider,
    AuthenticationResult,
)

# Re-export get_current_user at module level for easier imports
__all__ = ["FastAPIRequestAdapter", "FastAPIAuthMiddleware", "get_current_user"]


class FastAPIRequestAdapter(RequestAdapter):
    """Adapter to make FastAPI request compatible with RequestProtocol."""

    # {
    @property
    def path(self) -> str:
        """Request path."""
        # {
        return self._request.url.path
        # }

    @property
    def client_ip(self) -> Optional[str]:
        """Client IP address."""
        # {
        return self._request.client.host if self._request.client else None
        # }

    # }


class FastAPIAuthMiddleware(BaseHTTPMiddleware):
    """FastAPI authentication middleware."""

    # {
    def __init__(
        self, app, auth_provider: AuthenticationProvider, excluded_paths: list = None
    ):
        # {
        if not FASTAPI_AVAILABLE:
            raise ImportError("FastAPI is required for FastAPIAuthMiddleware")

        super().__init__(app)
        self.auth_provider = auth_provider
        self.excluded_paths = excluded_paths or [
            "/health",
            "/docs",
            "/openapi.json",
            "/redoc",
        ]
        self.logger = logging.getLogger(__name__)
        # }

    async def dispatch(self, request: Request, call_next):
        """Process FastAPI request through authentication."""
        # {
        # Skip authentication for excluded paths
        if self._should_skip_auth(request.url.path):
            # {
            return await call_next(request)
            # }

        # Convert FastAPI request to our protocol
        adapted_request = FastAPIRequestAdapter(request)

        # Authenticate
        auth_result = await self.auth_provider.authenticate(adapted_request)

        if auth_result.is_authenticated:
            # {
            # Store user info in request state
            request.state.user_info = auth_result.user_info
            request.state.authenticated_user = auth_result.user_info.username

            self.logger.info(f"User authenticated: {auth_result.user_info.username}")

            # Continue with request
            return await call_next(request)
            # }
        else:
            # {
            # Return authentication error
            return self._create_auth_error_response(auth_result)
            # }
        # }

    def _should_skip_auth(self, path: str) -> bool:
        """Check if authentication should be skipped for this path."""
        # {
        for excluded_path in self.excluded_paths:
            # {
            if path.startswith(excluded_path):
                # {
                return True
                # }
            # }
        return False
        # }

    def _create_auth_error_response(
        self, auth_result: AuthenticationResult
    ) -> Response:
        """Create authentication error response."""
        # {
        headers = {}
        if auth_result.challenge_data:
            # {
            www_auth = auth_result.challenge_data.get("www_authenticate")
            if www_auth:
                # {
                headers["WWW-Authenticate"] = www_auth
                # }
            # }

        return JSONResponse(
            status_code=401,
            content={
                "error": "Authentication failed",
                "message": auth_result.error_message or "Authentication required",
                "provider": auth_result.provider,
            },
            headers=headers,
        )
        # }

    # }


def get_current_user(request: Request):
    """Dependency to get current authenticated user."""
    # {
    if not hasattr(request.state, "user_info") or not request.state.user_info:
        # {
        raise HTTPException(status_code=401, detail="Authentication required")
        # }
    return request.state.user_info
    # }
