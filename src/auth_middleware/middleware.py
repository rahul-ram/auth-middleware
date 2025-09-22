"""
Enhanced middleware coordinator with better separation of concerns.

This module provides a more sophisticated middleware implementation with
better error handling, caching, and extensibility.
"""

import logging
import time
from typing import List, Optional, Dict, Any
from dataclasses import dataclass

from .core.base import (
    AuthProvider,
    AuthResult,
    AuthStatus,
    UserInfo,
    RequestProtocol,
    ResponseProtocol,
    AuthConfig,
)
from .enrichment import UserEnrichmentOrchestrator, EnrichmentResult
from .factory import AuthProviderFactory

logger = logging.getLogger(__name__)


@dataclass
class AuthenticationContext:
    """Context object for authentication process."""

    request: RequestProtocol
    start_time: float
    attempted_providers: List[str]
    auth_result: Optional[AuthResult] = None
    enrichment_result: Optional[EnrichmentResult] = None

    @property
    def duration_ms(self) -> float:
        """Get authentication duration in milliseconds."""
        return (time.time() - self.start_time) * 1000


class EnhancedAuthMiddleware:
    """
    Enhanced authentication middleware with better architecture.

    Features:
    - Separation of authentication and enrichment
    - Better error handling and context tracking
    - Optional caching support
    - Metrics collection
    - Extensible plugin system
    """

    def __init__(
        self,
        auth_providers: List[AuthProvider],
        enrichment_providers: Optional[List[AuthProvider]] = None,
        config: Optional[AuthConfig] = None,
        cache_ttl: int = 300,  # 5 minutes default
    ):
        self.auth_providers = auth_providers
        self.enrichment_providers = enrichment_providers or []
        self.config = config or AuthConfig()
        self.cache_ttl = cache_ttl

        # Initialize enrichment orchestrator
        if self.enrichment_providers:
            self.enricher = UserEnrichmentOrchestrator(self.enrichment_providers)
        else:
            self.enricher = None

        # Simple in-memory cache (replace with Redis/Memcached in production)
        self._user_cache: Dict[str, tuple[UserInfo, float]] = {}

        self.logger = logging.getLogger(__name__)
        self.logger.info(
            f"Enhanced middleware initialized: "
            f"{len(auth_providers)} auth providers, "
            f"{len(self.enrichment_providers)} enrichment providers"
        )

    async def authenticate_and_enrich(
        self, request: RequestProtocol
    ) -> AuthenticationContext:
        """
        Authenticate request and enrich user information.

        Args:
            request: Request to authenticate

        Returns:
            AuthenticationContext with results
        """
        context = AuthenticationContext(
            request=request, start_time=time.time(), attempted_providers=[]
        )

        try:
            # Step 1: Authentication
            context.auth_result = await self._authenticate_request(request, context)

            if not context.auth_result.is_success:
                return context

            # Step 2: User enrichment (if enabled and user authenticated)
            if self.enricher and context.auth_result.user_info:
                context.enrichment_result = await self._enrich_user_info(
                    context.auth_result.user_info, context
                )

                # Update user info with enriched data
                if context.enrichment_result:
                    context.auth_result.user_info = context.enrichment_result.user_info

            # Step 3: Cache successful authentication (optional)
            if context.auth_result.is_success and context.auth_result.user_info:
                self._cache_user_info(context.auth_result.user_info)

            return context

        except Exception as e:
            self.logger.error(f"Authentication process error: {e}")
            context.auth_result = AuthResult(
                status=AuthStatus.FAILED, error_message=str(e)
            )
            return context

    async def _authenticate_request(
        self, request: RequestProtocol, context: AuthenticationContext
    ) -> AuthResult:
        """Authenticate request using configured providers."""
        last_result = AuthResult(
            status=AuthStatus.FAILED,
            error_message="No authentication providers available",
        )

        for provider in self.auth_providers:
            context.attempted_providers.append(provider.provider_name)

            try:
                self.logger.debug(
                    f"Attempting authentication with: {provider.provider_name}"
                )
                result = await provider.authenticate(request)

                if result.is_success:
                    self.logger.info(
                        f"Authentication successful: {provider.provider_name}"
                    )
                    return result
                elif result.needs_challenge or result.is_incomplete:
                    self.logger.debug(
                        f"Authentication challenge from: {provider.provider_name}"
                    )
                    return result
                else:
                    self.logger.debug(
                        f"Authentication failed: {provider.provider_name}"
                    )
                    last_result = result

            except Exception as e:
                error_msg = f"Provider {provider.provider_name} error: {e}"
                self.logger.error(error_msg)
                last_result = AuthResult(
                    status=AuthStatus.FAILED,
                    error_message=error_msg,
                    provider=provider.provider_name,
                )

        return last_result

    async def _enrich_user_info(
        self, user_info: UserInfo, context: AuthenticationContext
    ) -> Optional[EnrichmentResult]:
        """Enrich user information."""
        try:
            # Check cache first
            cached_info = self._get_cached_user_info(user_info.username)
            if cached_info:
                self.logger.debug(f"Using cached user info for: {user_info.username}")
                return EnrichmentResult(
                    user_info=cached_info, enriched_by=["cache"], errors=[]
                )

            # Perform enrichment
            result = await self.enricher.enrich_user_info(user_info)

            if result.has_errors:
                self.logger.warning(f"Enrichment errors: {result.errors}")

            return result

        except Exception as e:
            self.logger.error(f"User enrichment error: {e}")
            return None

    def _cache_user_info(self, user_info: UserInfo):
        """Cache user information."""
        if user_info.username:
            cache_key = user_info.username
            self._user_cache[cache_key] = (user_info, time.time())
            self.logger.debug(f"Cached user info for: {user_info.username}")

    def _get_cached_user_info(self, username: str) -> Optional[UserInfo]:
        """Get cached user information if not expired."""
        if username in self._user_cache:
            user_info, cached_time = self._user_cache[username]

            # Check if cache is still valid
            if time.time() - cached_time < self.cache_ttl:
                return user_info
            else:
                # Remove expired cache entry
                del self._user_cache[username]
                self.logger.debug(f"Expired cache entry removed for: {username}")

        return None

    def clear_cache(self):
        """Clear the user information cache."""
        self._user_cache.clear()
        self.logger.debug("User cache cleared")

    def get_cache_stats(self) -> Dict[str, Any]:
        """Get cache statistics."""
        return {
            "cache_size": len(self._user_cache),
            "cache_ttl": self.cache_ttl,
            "cached_users": list(self._user_cache.keys()),
        }
