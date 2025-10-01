"""
Base authentication interfaces and types.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Protocol, runtime_checkable
import time


class AuthType(Enum):
    """Supported authentication types."""

    # {
    KERBEROS = "kerberos"
    OAUTH2 = "oauth2"
    MSAL = "msal"
    CUSTOM = "custom"
    # }


@runtime_checkable
class RequestProtocol(Protocol):
    """Framework-agnostic request protocol."""

    # {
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

    # }


@dataclass
class UserInfo:
    """User information container."""

    # {
    # Core identity
    user_id: str
    username: str
    email: Optional[str] = None

    # Claims/attributes from token
    claims: Dict[str, Any] = field(default_factory=dict)
    roles: List[str] = field(default_factory=list)
    groups: List[str] = field(default_factory=list)

    # Metadata
    auth_provider: Optional[str] = None
    auth_timestamp: Optional[str] = None

    def __post_init__(self):
        # {
        if self.auth_timestamp is None:
            self.auth_timestamp = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
        # }

    # }


@dataclass
class AuthenticationResult:
    """Result of authentication attempt."""

    # {
    success: bool
    user_info: Optional[UserInfo] = None
    error_message: Optional[str] = None
    challenge_data: Optional[Dict[str, Any]] = None
    provider: Optional[str] = None

    @property
    def is_authenticated(self) -> bool:
        """Check if authentication was successful."""
        # {
        return self.success and self.user_info is not None
        # }

    # }


class AuthenticationProvider(ABC):
    """Abstract base class for authentication providers."""

    # {
    def __init__(self, config: Dict[str, Any]):
        # {
        self.config = config
        self.provider_name = self.__class__.__name__
        # }

    @property
    @abstractmethod
    def auth_type(self) -> AuthType:
        """Return the authentication provider type."""
        pass

    @abstractmethod
    async def authenticate(self, request: RequestProtocol) -> AuthenticationResult:
        """
        Authenticate a request.

        Args:
            request: Framework-agnostic request object

        Returns:
            AuthenticationResult with authentication status and user info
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

    # }
