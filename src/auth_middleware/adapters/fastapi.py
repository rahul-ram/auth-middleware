"""
FastAPI adapter for authentication middleware.

This adapter provides comprehensive FastAPI integration with:
- Automatic provider creation from configuration
- User enrichment orchestration
- Request context tracking
- Performance metrics
- Caching support
"""

import logging
from typing import Callable, Awaitable, List, Optional

try:
    from fastapi import Request, Response
    from fastapi.responses import JSONResponse
    from starlette.middleware.base import BaseHTTPMiddleware
    from starlette.types import ASGIApp

    FASTAPI_AVAILABLE = True
except ImportError:
    FASTAPI_AVAILABLE = False

    class BaseHTTPMiddleware:
        pass

    class ASGIApp:
        pass


from ..core.base import AuthProvider, AuthConfig, RequestProtocol, ResponseProtocol
from ..core.exceptions import ConfigurationError
from ..middleware import EnhancedAuthMiddleware
from ..factory import create_providers_from_config

logger = logging.getLogger(__name__)


class FastAPIRequest:
    """Adapter to make FastAPI Request compatible with RequestProtocol."""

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
        return self._request.url.path

    @property
    def client_ip(self) -> Optional[str]:
        return self._request.client.host if self._request.client else None

    @property
    def original(self) -> "Request":
        """Access to original FastAPI request."""
        return self._request


class FastAPIAuthMiddleware(BaseHTTPMiddleware):
    """
    FastAPI authentication middleware with comprehensive features.

    Features:
    - Multi-provider authentication (Kerberos, LDAP, MSAL, custom)
    - Automatic user enrichment from LDAP/AD
    - Request context tracking and performance metrics
    - User information caching
    - Framework-agnostic provider system
    """

    def __init__(self, app: "ASGIApp", config: AuthConfig, cache_ttl: int = 300):
        if not FASTAPI_AVAILABLE:
            raise ConfigurationError("FastAPI is required for FastAPIAuthMiddleware")

        super().__init__(app)

        # Create providers from configuration
        providers = create_providers_from_config(config)

        # Separate auth and enrichment providers
        auth_providers = [p for p in providers if p.provider_type.value != "ldap"]
        enrichment_providers = [p for p in providers if p.provider_type.value == "ldap"]

        # Initialize enhanced middleware
        self.auth_middleware = EnhancedAuthMiddleware(
            auth_providers=auth_providers,
            enrichment_providers=enrichment_providers,
            config=config,
            cache_ttl=cache_ttl,
        )

        self.logger = logging.getLogger(__name__)
        self.logger.info("FastAPI auth middleware initialized")

    async def dispatch(
        self,
        request: "Request",
        call_next: Callable[["Request"], Awaitable["Response"]],
    ) -> "Response":
        """Process request through authentication middleware."""
        adapted_request = FastAPIRequest(request)

        # Skip authentication for excluded paths
        if self.auth_middleware.config.excluded_paths:
            for excluded_path in self.auth_middleware.config.excluded_paths:
                if adapted_request.path.startswith(excluded_path):
                    return await call_next(request)

        # Authenticate and enrich user information
        auth_context = await self.auth_middleware.authenticate_and_enrich(adapted_request)

        if auth_context.auth_result.is_success:
            # Add comprehensive user info to request state
            user_info = auth_context.auth_result.user_info
            request.state.authenticated_user = user_info.user_principal
            request.state.user_info = user_info
            request.state.auth_provider = auth_context.auth_result.provider
            request.state.auth_context = auth_context

            # Individual attributes for backward compatibility
            if user_info:
                request.state.user_name = user_info.username
                request.state.user_domain = user_info.domain
                request.state.user_email = user_info.email
                request.state.user_display_name = user_info.display_name
                request.state.user_department = user_info.department
                request.state.user_title = user_info.title

            self.logger.info(
                f"User authenticated: {user_info.username} "
                f"via {auth_context.auth_result.provider} "
                f"({auth_context.duration_ms:.1f}ms)"
            )

            # Continue with request processing
            response = await call_next(request)

            # Add authentication headers if needed
            if auth_context.auth_result.continuation_token:
                response.headers["WWW-Authenticate"] = f"Negotiate {auth_context.auth_result.continuation_token}"

            return response

        else:
            # Create challenge/error response
            return self._create_auth_response(auth_context)

    def _create_auth_response(self, auth_context) -> "Response":
        """Create authentication challenge or error response."""
        auth_result = auth_context.auth_result

        if auth_result.needs_challenge or auth_result.is_incomplete:
            headers = {}
            if auth_result.challenge_data:
                www_auth = auth_result.challenge_data.get("www_authenticate")
                if www_auth:
                    headers["WWW-Authenticate"] = www_auth

            return JSONResponse(
                status_code=401,
                content={
                    "detail": "Authentication required",
                    "provider": auth_result.provider,
                    "attempted_providers": auth_context.attempted_providers,
                    "duration_ms": auth_context.duration_ms,
                },
                headers=headers,
            )
        else:
            return JSONResponse(
                status_code=401,
                content={
                    "detail": auth_result.error_message or "Authentication failed",
                    "provider": auth_result.provider,
                    "attempted_providers": auth_context.attempted_providers,
                    "duration_ms": auth_context.duration_ms,
                },
            )


# Helper functions for FastAPI compatibility
def get_current_user_info(request: "Request") -> Optional[object]:
    """Get current user info from FastAPI request state."""
    return getattr(request.state, "user_info", None)


def get_current_user(request: "Request") -> Optional[str]:
    """Get current user principal from FastAPI request state."""
    return getattr(request.state, "authenticated_user", None)


def get_current_username(request: "Request") -> Optional[str]:
    """Get current username from FastAPI request state."""
    return getattr(request.state, "user_name", None)


def get_current_user_email(request: "Request") -> Optional[str]:
    """Get current user email from FastAPI request state."""
    return getattr(request.state, "user_email", None)


def get_current_user_display_name(request: "Request") -> Optional[str]:
    """Get current user display name from FastAPI request state."""
    return getattr(request.state, "user_display_name", None)


def get_current_user_department(request: "Request") -> Optional[str]:
    """Get current user department from FastAPI request state."""
    return getattr(request.state, "user_department", None)


def get_current_user_title(request: "Request") -> Optional[str]:
    """Get current user title from FastAPI request state."""
    return getattr(request.state, "user_title", None)


def get_auth_context(request: "Request"):
    """Get authentication context from request state."""
    return getattr(request.state, "auth_context", None)


def get_auth_metrics(request: "Request") -> dict:
    """Get authentication metrics from request."""
    context = get_auth_context(request)
    if context:
        return {
            "duration_ms": context.duration_ms,
            "attempted_providers": context.attempted_providers,
            "auth_provider": context.auth_result.provider if context.auth_result else None,
            "enrichment_providers": context.enrichment_result.enriched_by if context.enrichment_result else [],
            "enrichment_errors": context.enrichment_result.errors if context.enrichment_result else [],
        }
    return {}
