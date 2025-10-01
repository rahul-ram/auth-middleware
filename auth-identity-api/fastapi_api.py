"""
FastAPI example demonstrating auth-identity-api usage.
"""

from fastapi import FastAPI, Request, Depends
from auth.identity.api import (
    AuthProviderFactory,
    FastAPIAuthMiddleware,
    get_current_user,
)

# Create FastAPI app
app = FastAPI(title="Auth Identity API Example", version="1.0.0")


def setup_auth_middleware(auth_type: str = "kerberos"):
    """
    Setup authentication middleware.

    Args:
        auth_type: Type of authentication (kerberos, oauth2, msal)
    """
    # {
    # Create auth provider from config file or environment
    # Config will be loaded from auth-identity-api.toml or environment variables
    auth_provider = AuthProviderFactory.create_auth_provider(auth_type)

    # Add middleware to FastAPI app
    app.add_middleware(
        FastAPIAuthMiddleware,
        auth_provider=auth_provider,
        excluded_paths=["/health", "/docs", "/openapi.json", "/redoc"],
    )

    print(f"✅ Authentication middleware configured with {auth_type}")
    # }


@app.get("/health")
async def health_check():
    """Health check endpoint (no auth required)."""
    # {
    return {"status": "healthy"}
    # }


@app.get("/api/v1/user/profile")
async def user_profile(user_info=Depends(get_current_user)):
    """User profile endpoint (requires authentication)."""
    # {
    return {
        "user_id": user_info.user_id,
        "username": user_info.username,
        "email": user_info.email,
        "roles": user_info.roles,
        "groups": user_info.groups,
    }
    # }


@app.get("/api/v1/data")
async def get_data(request: Request):
    """Data endpoint (requires authentication)."""
    # {
    user_info = request.state.user_info
    return {
        "message": "Authenticated data",
        "user": user_info.username,
        "data": {
            "records": [
                {"id": 1, "name": "Record 1"},
                {"id": 2, "name": "Record 2"},
            ]
        },
    }
    # }


@app.post("/api/v1/data")
async def create_data(request: Request):
    """Create data endpoint (requires authentication)."""
    # {
    user_info = request.state.user_info
    data = await request.json()

    return {
        "message": "Data created successfully",
        "created_by": user_info.username,
        "data": data,
    }
    # }


if __name__ == "__main__":
    # {
    import uvicorn
    import sys

    # Get auth type from command line or default to kerberos
    auth_type = sys.argv[1] if len(sys.argv) > 1 else "kerberos"

    # Setup auth middleware
    setup_auth_middleware(auth_type)

    # Run FastAPI app
    print(f"🚀 Starting FastAPI server on http://0.0.0.0:8000")
    print(f"📚 API docs available at http://0.0.0.0:8000/docs")
    uvicorn.run(app, host="0.0.0.0", port=8000)
    # }
