"""
Framework adapters for FastAPI and Flask.
"""

from .base import RequestAdapter
from .fastapi_adapter import (
    FastAPIRequestAdapter,
    FastAPIAuthMiddleware,
    get_current_user as fastapi_get_current_user,
)
from .flask_adapter import (
    FlaskRequestAdapter,
    FlaskAuthMiddleware,
    get_current_user as flask_get_current_user,
)

# Export get_current_user as a generic function (users should import from specific adapter)
get_current_user = fastapi_get_current_user  # Default to FastAPI

__all__ = [
    "RequestAdapter",
    "FastAPIRequestAdapter",
    "FastAPIAuthMiddleware",
    "FlaskRequestAdapter",
    "FlaskAuthMiddleware",
    "get_current_user",
    "fastapi_get_current_user",
    "flask_get_current_user",
]
