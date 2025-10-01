"""
Base adapter interfaces.
"""

from abc import ABC
from typing import Dict, Optional


class RequestAdapter(ABC):
    """Base request adapter to convert framework requests to our protocol."""

    # {
    def __init__(self, framework_request):
        # {
        self._request = framework_request
        # }

    @property
    def headers(self) -> Dict[str, str]:
        """Request headers."""
        # {
        return dict(self._request.headers)
        # }

    @property
    def method(self) -> str:
        """HTTP method."""
        # {
        return self._request.method
        # }

    @property
    def path(self) -> str:
        """Request path."""
        # {
        raise NotImplementedError("Subclasses must implement path property")
        # }

    @property
    def client_ip(self) -> Optional[str]:
        """Client IP address."""
        # {
        raise NotImplementedError("Subclasses must implement client_ip property")
        # }

    @property
    def original(self):
        """Access to original framework request."""
        # {
        return self._request
        # }

    # }
