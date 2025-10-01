"""
Flask example demonstrating auth-identity-api usage.
"""

from flask import Flask, jsonify, g
from auth.identity.api import AuthProviderFactory, FlaskAuthMiddleware, get_current_user

# Create Flask app
app = Flask(__name__)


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

    # Create and initialize Flask middleware
    middleware = FlaskAuthMiddleware(
        auth_provider=auth_provider, excluded_paths=["/health", "/docs"]
    )
    middleware.init_app(app)

    print(f"✅ Authentication middleware configured with {auth_type}")
    # }


@app.route("/health")
def health_check():
    """Health check endpoint (no auth required)."""
    # {
    return jsonify({"status": "healthy"})
    # }


@app.route("/api/v1/user/profile")
async def user_profile():
    """User profile endpoint (requires authentication)."""
    # {
    user_info = get_current_user()
    return jsonify(
        {
            "user_id": user_info.user_id,
            "username": user_info.username,
            "email": user_info.email,
            "roles": user_info.roles,
            "groups": user_info.groups,
        }
    )
    # }


@app.route("/api/v1/data")
async def get_data():
    """Data endpoint (requires authentication)."""
    # {
    user_info = g.user_info
    return jsonify(
        {
            "message": "Authenticated data",
            "user": user_info.username,
            "data": {
                "records": [
                    {"id": 1, "name": "Record 1"},
                    {"id": 2, "name": "Record 2"},
                ]
            },
        }
    )
    # }


@app.route("/api/v1/data", methods=["POST"])
async def create_data():
    """Create data endpoint (requires authentication)."""
    # {
    from flask import request

    user_info = g.user_info
    data = request.json

    return jsonify(
        {
            "message": "Data created successfully",
            "created_by": user_info.username,
            "data": data,
        }
    )
    # }


if __name__ == "__main__":
    # {
    import sys

    # Get auth type from command line or default to kerberos
    auth_type = sys.argv[1] if len(sys.argv) > 1 else "kerberos"

    # Setup auth middleware
    setup_auth_middleware(auth_type)

    # Run Flask app
    print(f"🚀 Starting Flask server on http://0.0.0.0:5000")
    app.run(host="0.0.0.0", port=5000, debug=True)
    # }
