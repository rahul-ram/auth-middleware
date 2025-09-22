"""Framework-specific adapters package."""

# Import adapters only when their frameworks are available
__all__ = []

try:
    from .fastapi import FastAPIAuthMiddleware

    __all__.append("FastAPIAuthMiddleware")
except ImportError:
    pass

try:
    from .flask import FlaskAuthMiddleware

    __all__.append("FlaskAuthMiddleware")
except ImportError:
    pass

try:
    from .django import DjangoAuthMiddleware

    __all__.append("DjangoAuthMiddleware")
except ImportError:
    pass
