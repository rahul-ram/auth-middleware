"""
Flask adapter for authentication middleware.
"""

import logging
from typing import List, Optional, Callable, Any, Awaitable

try:
    from flask import Request, Response, g, request as flask_request
    from werkzeug.exceptions import Unauthorized

    FLASK_AVAILABLE = True
except ImportError:
    FLASK_AVAILABLE = False

from ..core.base import (
    AuthMiddleware,
    AuthProvider,
    AuthResult,
    AuthConfig,
    RequestProtocol,
    ResponseProtocol,
)
from ..core.exceptions import ConfigurationError

logger = logging.getLogger(__name__)


class FlaskRequest:
    """Adapter to make Flask Request compatible with RequestProtocol."""

    def __init__(self, request: "Request"):
        self._request = request

    @property
    def headers(self) -> dict:
        return dict(self._request.headers)

    @property
    def method(self) -> str:
        return self._request.method

    @property
    def path(self) -> str:
        return self._request.path

    @property
    def client_ip(self) -> Optional[str]:
        return self._request.remote_addr

    @property
    def original(self) -> "Request":
        """Access to original Flask request."""
        return self._request


class FlaskResponse:
    """Adapter to make Flask Response compatible with ResponseProtocol."""

    def __init__(self, response: "Response"):
        self._response = response

    @property
    def status_code(self) -> int:
        return self._response.status_code

    @property
    def headers(self) -> dict:
        return dict(self._response.headers)


class FlaskAuthMiddleware(AuthMiddleware):
    """
    Flask-specific authentication middleware.

    Use this as a Flask before_request handler or as a custom middleware.
    """

    def __init__(self, providers: List[AuthProvider], config: Optional[AuthConfig] = None):
        if not FLASK_AVAILABLE:
            raise ConfigurationError("Flask is required for FlaskAuthMiddleware")

        super().__init__(providers, config)
        self.logger.info(f"Flask auth middleware initialized with {len(providers)} providers")

    def init_app(self, app: "Flask") -> None:
        """Initialize middleware with Flask app."""

        @app.before_request
        async def authenticate_request():
            """Flask before_request handler for authentication."""
            adapted_request = FlaskRequest(flask_request)

            # Skip authentication for excluded paths
            if self.should_skip_authentication(adapted_request):
                return None

            # Authenticate request
            auth_result = await self.authenticate_request(adapted_request)

            if auth_result.is_success:
                # Store user info in Flask g object
                g.authenticated_user = auth_result.user_info.user_principal
                g.user_info = auth_result.user_info
                g.auth_provider = auth_result.provider

                # Individual attributes for compatibility
                if auth_result.user_info:
                    g.user_name = auth_result.user_info.username
                    g.user_domain = auth_result.user_info.domain
                    g.user_email = auth_result.user_info.email
                    g.user_display_name = auth_result.user_info.display_name
                    g.user_department = auth_result.user_info.department
                    g.user_title = auth_result.user_info.title

                self.logger.info(f"User authenticated: {auth_result.user_info.username} via {auth_result.provider}")
                return None  # Continue processing
            else:
                # Create challenge response
                return self.create_challenge_response(auth_result)

    async def process_request(
        self,
        request: RequestProtocol,
        call_next: Callable[[RequestProtocol], Awaitable[ResponseProtocol]],
    ) -> ResponseProtocol:
        """Process request (used internally)."""
        # This is handled by the before_request handler in Flask
        response = await call_next(request)
        return response

    def create_challenge_response(self, auth_result: AuthResult, **kwargs) -> "Response":
        """Create Flask challenge response."""
        if auth_result.needs_challenge or auth_result.is_incomplete:
            headers = {}

            if auth_result.challenge_data:
                www_auth = auth_result.challenge_data.get("www_authenticate")
                if www_auth:
                    headers["WWW-Authenticate"] = www_auth

            response = Response(
                response=f'{{"detail": "Authentication required", "provider": "{auth_result.provider}"}}',
                status=401,
                mimetype="application/json",
                headers=headers,
            )
            return response
        else:
            response = Response(
                response=f'{{"detail": "{auth_result.error_message or "Authentication failed"}", "provider": "{auth_result.provider}"}}',
                status=401,
                mimetype="application/json",
            )
            return response


# Helper functions for Flask compatibility
def get_current_user_info() -> Optional["UserInfo"]:
    """Get current user info from Flask g object."""
    try:
        from flask import g

        return getattr(g, "user_info", None)
    except ImportError:
        return None


def get_current_user() -> Optional[str]:
    """Get current user principal from Flask g object."""
    try:
        from flask import g

        return getattr(g, "authenticated_user", None)
    except ImportError:
        return None


def get_current_username() -> Optional[str]:
    """Get current username from Flask g object."""
    try:
        from flask import g

        return getattr(g, "user_name", None)
    except ImportError:
        return None


def get_current_user_email() -> Optional[str]:
    """Get current user email from Flask g object."""
    try:
        from flask import g

        return getattr(g, "user_email", None)
    except ImportError:
        return None


def get_current_user_display_name() -> Optional[str]:
    """Get current user display name from Flask g object."""
    try:
        from flask import g

        return getattr(g, "user_display_name", None)
    except ImportError:
        return None


def get_current_user_department() -> Optional[str]:
    """Get current user department from Flask g object."""
    try:
        from flask import g

        return getattr(g, "user_department", None)
    except ImportError:
        return None


def get_current_user_title() -> Optional[str]:
    """Get current user title from Flask g object."""
    try:
        from flask import g

        return getattr(g, "user_title", None)
    except ImportError:
        return None
