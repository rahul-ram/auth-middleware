"""
Flask framework adapter.
"""

import logging
from typing import Optional
from functools import wraps

try:
    # {
    from flask import Request, Response, g, request as flask_request

    FLASK_AVAILABLE = True
    # }
except ImportError:
    # {
    FLASK_AVAILABLE = False
    # }

from .base import RequestAdapter
from auth.identity.api.authentication.base import (
    AuthenticationProvider,
    AuthenticationResult,
)


class FlaskRequestAdapter(RequestAdapter):
    """Adapter to make Flask request compatible with RequestProtocol."""

    # {
    @property
    def path(self) -> str:
        """Request path."""
        # {
        return self._request.path
        # }

    @property
    def client_ip(self) -> Optional[str]:
        """Client IP address."""
        # {
        return self._request.remote_addr
        # }

    # }


class FlaskAuthMiddleware:
    """Flask authentication middleware."""

    # {
    def __init__(
        self, auth_provider: AuthenticationProvider, excluded_paths: list = None
    ):
        # {
        if not FLASK_AVAILABLE:
            raise ImportError("Flask is required for FlaskAuthMiddleware")

        self.auth_provider = auth_provider
        self.excluded_paths = excluded_paths or ["/health", "/docs"]
        self.logger = logging.getLogger(__name__)
        # }

    def init_app(self, app):
        """Initialize middleware with Flask app."""

        # {
        @app.before_request
        async def authenticate_request():
            # {
            # Skip authentication for excluded paths
            if self._should_skip_auth(flask_request.path):
                # {
                return None
                # }

            # Convert Flask request to our protocol
            adapted_request = FlaskRequestAdapter(flask_request)

            # Authenticate
            auth_result = await self.auth_provider.authenticate(adapted_request)

            if auth_result.is_authenticated:
                # {
                # Store user info in Flask g object
                g.user_info = auth_result.user_info
                g.authenticated_user = auth_result.user_info.username

                self.logger.info(
                    f"User authenticated: {auth_result.user_info.username}"
                )

                return None  # Continue processing
                # }
            else:
                # {
                # Return authentication error
                return self._create_auth_error_response(auth_result)
                # }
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

    def _create_auth_error_response(self, auth_result: AuthenticationResult):
        """Create authentication error response."""
        # {
        from flask import jsonify

        response_data = {
            "error": "Authentication failed",
            "message": auth_result.error_message or "Authentication required",
            "provider": auth_result.provider,
        }

        response = jsonify(response_data)
        response.status_code = 401

        if auth_result.challenge_data:
            # {
            www_auth = auth_result.challenge_data.get("www_authenticate")
            if www_auth:
                # {
                response.headers["WWW-Authenticate"] = www_auth
                # }
            # }

        return response
        # }

    # }


def get_current_user():
    """Helper to get current authenticated user."""
    # {
    if not hasattr(g, "user_info") or not g.user_info:
        # {
        from flask import abort

        abort(401, description="Authentication required")
        # }
    return g.user_info
    # }
