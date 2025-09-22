"""
Base interfaces and abstract classes for authentication middleware.

This module defines the core interfaces that all authentication providers
and middleware adapters must implement.
"""

from abc import ABC, abstractmethod
from typing import (
    Any,
    Dict,
    List,
    Optional,
    Union,
    Callable,
    Awaitable,
    Protocol,
    runtime_checkable,
)
from dataclasses import dataclass, field
from enum import Enum
import logging

logger = logging.getLogger(__name__)


class AuthStatus(Enum):
    """Authentication status enumeration."""

    SUCCESS = "success"
    FAILED = "failed"
    INCOMPLETE = "incomplete"
    CHALLENGE = "challenge"


class AuthType(Enum):
    """Supported authentication types."""

    KERBEROS = "kerberos"
    LDAP = "ldap"
    OAUTH2 = "oauth2"
    MSAL = "msal"
    CUSTOM = "custom"


@dataclass
class UserInfo:
    """User information container."""

    # Core identity
    username: str
    user_principal: Optional[str] = None
    domain: Optional[str] = None

    # Contact information
    email: Optional[str] = None
    display_name: Optional[str] = None
    first_name: Optional[str] = None
    last_name: Optional[str] = None

    # Organizational info
    department: Optional[str] = None
    title: Optional[str] = None
    phone: Optional[str] = None

    # Security info
    groups: List[str] = field(default_factory=list)
    roles: List[str] = field(default_factory=list)

    # Additional attributes
    attributes: Dict[str, Any] = field(default_factory=dict)

    # Authentication metadata
    auth_provider: Optional[str] = None
    auth_timestamp: Optional[str] = None


@dataclass
class AuthResult:
    """Result of authentication attempt."""

    status: AuthStatus
    user_info: Optional[UserInfo] = None
    error_message: Optional[str] = None
    challenge_data: Optional[Dict[str, Any]] = None
    continuation_token: Optional[str] = None
    provider: Optional[str] = None

    @property
    def is_success(self) -> bool:
        """Check if authentication was successful."""
        return self.status == AuthStatus.SUCCESS

    @property
    def needs_challenge(self) -> bool:
        """Check if authentication needs a challenge response."""
        return self.status == AuthStatus.CHALLENGE

    @property
    def is_incomplete(self) -> bool:
        """Check if authentication is incomplete and needs continuation."""
        return self.status == AuthStatus.INCOMPLETE


@dataclass
class AuthConfig:
    """Base configuration for authentication."""

    enabled: bool = True
    required: bool = True
    timeout: int = 30
    debug: bool = False
    excluded_paths: List[str] = field(default_factory=list)

    def __post_init__(self):
        """Validate configuration after initialization."""
        if self.timeout <= 0:
            raise ValueError("Timeout must be positive")


@runtime_checkable
class RequestProtocol(Protocol):
    """Protocol for framework-agnostic request objects."""

    @property
    def headers(self) -> Dict[str, str]:
        """Request headers."""
        ...

    @property
    def method(self) -> str:
        """HTTP method."""
        ...

    @property
    def path(self) -> str:
        """Request path."""
        ...

    @property
    def client_ip(self) -> Optional[str]:
        """Client IP address."""
        ...


@runtime_checkable
class ResponseProtocol(Protocol):
    """Protocol for framework-agnostic response objects."""

    @property
    def status_code(self) -> int:
        """HTTP status code."""
        ...

    @property
    def headers(self) -> Dict[str, str]:
        """Response headers."""
        ...


class AuthProvider(ABC):
    """
    Abstract base class for authentication providers.

    All authentication providers (Kerberos, LDAP, OAuth2, etc.)
    must implement this interface.
    """

    def __init__(self, config: AuthConfig):
        self.config = config
        self.logger = logging.getLogger(f"{__name__}.{self.__class__.__name__}")

    @property
    @abstractmethod
    def provider_type(self) -> AuthType:
        """Return the authentication provider type."""
        pass

    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Return a human-readable provider name."""
        pass

    @abstractmethod
    async def authenticate(self, request: RequestProtocol, **kwargs: Any) -> AuthResult:
        """
        Authenticate a request.

        Args:
            request: Framework-agnostic request object
            **kwargs: Additional provider-specific parameters

        Returns:
            AuthResult with authentication status and user info
        """
        pass

    @abstractmethod
    async def validate_config(self) -> bool:
        """
        Validate provider configuration.

        Returns:
            True if configuration is valid, False otherwise
        """
        pass

    async def enrich_user_info(self, user_info: UserInfo) -> UserInfo:
        """
        Enrich user information with additional data.

        Override this method to add provider-specific user enrichment.

        Args:
            user_info: Basic user information

        Returns:
            Enriched user information
        """
        return user_info

    async def cleanup(self) -> None:
        """
        Cleanup provider resources.

        Override this method to perform cleanup (close connections, etc.)
        """
        pass


class AuthMiddleware(ABC):
    """
    Abstract base class for framework-specific middleware adapters.

    This class provides the interface between the authentication providers
    and specific web frameworks (FastAPI, Flask, Django, etc.).
    """

    def __init__(self, providers: List[AuthProvider], config: Optional[AuthConfig] = None):
        self.providers = providers
        self.config = config or AuthConfig()
        self.logger = logging.getLogger(f"{__name__}.{self.__class__.__name__}")

    @abstractmethod
    async def process_request(
        self,
        request: RequestProtocol,
        call_next: Callable[[RequestProtocol], Awaitable[ResponseProtocol]],
    ) -> ResponseProtocol:
        """
        Process an incoming request through authentication providers.

        Args:
            request: Framework-agnostic request object
            call_next: Next middleware/handler in the chain

        Returns:
            Framework-agnostic response object
        """
        pass

    @abstractmethod
    def create_challenge_response(self, auth_result: AuthResult, **kwargs: Any) -> ResponseProtocol:
        """
        Create a challenge response for failed authentication.

        Args:
            auth_result: Authentication result requiring challenge
            **kwargs: Framework-specific parameters

        Returns:
            Challenge response object
        """
        pass

    async def authenticate_request(self, request: RequestProtocol) -> AuthResult:
        """
        Authenticate request using configured providers.

        Tries providers in order until one succeeds or all fail.

        Args:
            request: Request to authenticate

        Returns:
            Combined authentication result
        """
        last_result = AuthResult(status=AuthStatus.FAILED, error_message="No providers configured")

        for provider in self.providers:
            try:
                self.logger.debug(f"Trying authentication with provider: {provider.provider_name}")
                result = await provider.authenticate(request)

                if result.is_success:
                    self.logger.info(f"Authentication successful with provider: {provider.provider_name}")
                    return result
                elif result.needs_challenge:
                    self.logger.debug(f"Provider {provider.provider_name} requests challenge")
                    return result
                elif result.is_incomplete:
                    self.logger.debug(f"Provider {provider.provider_name} needs continuation")
                    return result
                else:
                    self.logger.debug(f"Provider {provider.provider_name} failed: {result.error_message}")
                    last_result = result

            except Exception as e:
                self.logger.error(f"Provider {provider.provider_name} error: {e}")
                last_result = AuthResult(
                    status=AuthStatus.FAILED,
                    error_message=str(e),
                    provider=provider.provider_name,
                )

        return last_result

    def should_skip_authentication(self, request: RequestProtocol) -> bool:
        """
        Check if authentication should be skipped for this request.

        Args:
            request: Request to check

        Returns:
            True if authentication should be skipped
        """
        if not self.config.required:
            return True

        # Check excluded paths
        for excluded_path in self.config.excluded_paths:
            if request.path.startswith(excluded_path):
                return True

        return False
