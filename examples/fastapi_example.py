#!/usr/bin/env python3
"""
FastAPI example using the auth-middleware library.

This example demonstrates how to use the framework-agnostic
authentication middleware with FastAPI.
"""

import os
import logging
from typing import Dict, Any

from fastapi import FastAPI, Request, HTTPException, Depends
from fastapi.responses import JSONResponse

# Import the authentication middleware library
from auth_middleware import (
    AuthConfiguration,
    create_providers_from_config,
)
from auth_middleware.adapters.fastapi import (
    FastAPIAuthMiddleware,
    get_current_user_info,
    get_current_user_email,
    get_current_user_display_name,
)

# Set up logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Create FastAPI app
app = FastAPI(
    title="GT Reports API with Multi-Auth Support",
    description="Example FastAPI app using auth-middleware library with enhanced features",
    version="2.0.0",
)

# Configure authentication from environment
config = AuthConfiguration.from_environment()

# Create authentication providers using factory (cleaner approach)
providers = create_providers_from_config(config)

# Add authentication middleware with enhanced features
app.add_middleware(
    FastAPIAuthMiddleware,
    config=config,
    cache_ttl=600,  # 10 minutes cache
)
logger.info("FastAPI auth middleware configured with enhanced features")


# Helper functions for compatibility
def get_current_user_info(request: Request):
    """Get current user info from request state."""
    return getattr(request.state, "user_info", None)


def get_authenticated_user(request: Request):
    """Dependency to get authenticated user or raise 401."""
    user_info = get_current_user_info(request)
    if not user_info:
        raise HTTPException(status_code=401, detail="Authentication required")
    return user_info


# API Endpoints
@app.get("/health")
async def health_check():
    """Health check with provider status."""
    providers = create_providers_from_config(config)

    provider_status = {}
    for provider in providers:
        try:
            is_valid = await provider.validate_config()
            provider_status[provider.provider_name] = (
                "✅ Ready" if is_valid else "❌ Invalid"
            )
        except Exception as e:
            provider_status[provider.provider_name] = f"❌ Error: {e}"

    return {
        "status": "healthy",
        "service": "GT Reports API",
        "providers": provider_status,
        "features": [
            "Multi-provider authentication",
            "User enrichment",
            "Caching",
            "Metrics",
            "Framework-agnostic design",
        ],
    }


@app.get("/auth/user")
async def get_user_info(request: Request):
    """Get authenticated user information."""
    user_info = get_current_user_info(request)
    if not user_info:
        raise HTTPException(status_code=401, detail="Not authenticated")

    return {
        "authenticated": True,
        "user_principal": user_info.user_principal,
        "username": user_info.username,
        "domain": user_info.domain,
        "email": user_info.email,
        "display_name": user_info.display_name,
        "department": user_info.department,
        "title": user_info.title,
        "groups": user_info.groups,
        "roles": user_info.roles,
        "auth_provider": user_info.auth_provider,
        "auth_timestamp": user_info.auth_timestamp,
        "additional_attributes": user_info.attributes,
    }


@app.get("/api/v1/gt-reports")
async def get_gt_reports(
    request: Request, user_info: Any = Depends(get_authenticated_user)
) -> Dict[str, Any]:
    """Get GT reports for authenticated user."""

    logger.info(
        f"GT reports request from: {user_info.username} ({user_info.email or 'no email'})"
    )

    # Your GT reports logic here
    sample_data = [
        {
            "report_id": f"GT{i:06d}",
            "report_type": "standard",
            "created_date": "2024-01-01",
            "status": "completed",
            "value": f"{1000 + i}.00",
            "currency": "USD",
            "description": f"GT Report {i} for {user_info.username}",
        }
        for i in range(1, 11)
    ]

    return {
        "success": True,
        "user": user_info.username,
        "user_email": user_info.email,
        "user_display_name": user_info.display_name,
        "auth_provider": user_info.auth_provider,
        "user_groups": user_info.groups,
        "data": sample_data,
        "total_records": len(sample_data),
    }


if __name__ == "__main__":
    import uvicorn

    # Load SSL configuration
    ssl_keyfile = os.getenv("SSL_KEYFILE", "./localhost.key")
    ssl_certfile = os.getenv("SSL_CERTFILE", "./localhost.pem")

    uvicorn_config = {
        "app": "fastapi_example:app",
        "host": "0.0.0.0",
        "port": 4173,
        "log_level": "info",
    }

    # Add SSL if certificates exist
    if os.path.exists(ssl_keyfile) and os.path.exists(ssl_certfile):
        uvicorn_config.update(
            {"ssl_keyfile": ssl_keyfile, "ssl_certfile": ssl_certfile}
        )
        logger.info("SSL enabled")
    else:
        logger.warning("Running without SSL - certificates not found")

    logger.info("Starting FastAPI server with auth-middleware library...")
    uvicorn.run(**uvicorn_config)
