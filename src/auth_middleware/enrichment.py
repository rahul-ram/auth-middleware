"""
User information enrichment orchestrator.

This module coordinates user information enrichment from multiple sources
using the Chain of Responsibility pattern.
"""

import logging
from typing import List, Optional
from dataclasses import dataclass

from .core.base import AuthProvider, UserInfo
from .core.exceptions import AuthMiddlewareError

logger = logging.getLogger(__name__)


@dataclass
class EnrichmentResult:
    """Result of user information enrichment."""

    user_info: UserInfo
    enriched_by: List[str]
    errors: List[str]

    @property
    def has_errors(self) -> bool:
        """Check if any enrichment errors occurred."""
        return len(self.errors) > 0


class UserEnrichmentOrchestrator:
    """
    Orchestrates user information enrichment from multiple providers.

    Uses the Chain of Responsibility pattern to allow multiple providers
    to enrich user information in sequence.
    """

    def __init__(self, enrichment_providers: List[AuthProvider]):
        self.enrichment_providers = enrichment_providers
        self.logger = logging.getLogger(__name__)

    async def enrich_user_info(self, user_info: UserInfo) -> EnrichmentResult:
        """
        Enrich user information using all configured providers.

        Args:
            user_info: Base user information to enrich

        Returns:
            EnrichmentResult with enriched user info and metadata
        """
        enriched_user_info = user_info
        enriched_by = []
        errors = []

        for provider in self.enrichment_providers:
            try:
                self.logger.debug(f"Enriching user info with {provider.provider_name}")

                # Call enrichment method
                enriched_user_info = await provider.enrich_user_info(enriched_user_info)
                enriched_by.append(provider.provider_name)

                self.logger.debug(f"User info enriched by {provider.provider_name}")

            except Exception as e:
                error_msg = f"Enrichment failed for {provider.provider_name}: {e}"
                self.logger.error(error_msg)
                errors.append(error_msg)
                # Continue with other providers even if one fails

        result = EnrichmentResult(
            user_info=enriched_user_info, enriched_by=enriched_by, errors=errors
        )

        self.logger.info(
            f"User enrichment complete. "
            f"Enriched by: {', '.join(enriched_by) or 'none'}. "
            f"Errors: {len(errors)}"
        )

        return result


class EnrichmentChain:
    """
    Chain of responsibility for user enrichment.

    Alternative to the orchestrator for more fine-grained control.
    """

    def __init__(self):
        self._chain: List[AuthProvider] = []

    def add_enricher(self, provider: AuthProvider) -> "EnrichmentChain":
        """Add an enrichment provider to the chain."""
        self._chain.append(provider)
        return self

    async def process(self, user_info: UserInfo) -> UserInfo:
        """Process user info through the enrichment chain."""
        current_user_info = user_info

        for provider in self._chain:
            try:
                current_user_info = await provider.enrich_user_info(current_user_info)
            except Exception as e:
                logger.error(f"Enrichment error in {provider.provider_name}: {e}")
                # Continue with next provider

        return current_user_info
