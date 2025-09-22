#!/usr/bin/env python3
"""
Flask example using the auth-middleware library.

This example demonstrates how to use the framework-agnostic
authentication middleware with Flask.
"""

import os
import logging
from typing import Dict, Any

from flask import Flask, request, jsonify

# Import the authentication middleware library
from auth_middleware import (
    AuthConfiguration,
    create_providers_from_config,
)
from auth_middleware.adapters.flask import (
    FlaskAuthMiddleware,
    get_current_user_info,
    get_current_user,
    get_current_username,
    get_current_user_email,
)

# Set up logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Create Flask app
app = Flask(__name__)

# Configure authentication from environment
config = AuthConfiguration.from_environment()

# Create authentication providers using factory
providers = create_providers_from_config(config)

# Initialize authentication middleware
if providers:
    auth_middleware = FlaskAuthMiddleware(providers=providers, config=config)
    auth_middleware.init_app(app)
    logger.info(f"Added authentication middleware with {len(providers)} providers")
else:
    logger.warning("No authentication providers configured")


# API Routes
@app.route("/health", methods=["GET"])
def health_check():
    """Health check endpoint (no authentication required)."""
    return jsonify(
        {
            "status": "healthy",
            "service": "GT Reports API",
            "auth_providers": [p.provider_name for p in providers],
        }
    )


@app.route("/auth/user", methods=["GET"])
def get_user_info():
    """Get authenticated user information."""
    user_info = get_current_user_info()
    if not user_info:
        return jsonify({"error": "Not authenticated"}), 401

    return jsonify(
        {
            "authenticated": True,
            "user_principal": user_info.user_principal,
            "username": user_info.username,
            "domain": user_info.domain,
            "email": user_info.email,
            "display_name": user_info.display_name,
            "department": user_info.department,
            "title": user_info.title,
            "auth_provider": user_info.auth_provider,
            "auth_timestamp": user_info.auth_timestamp,
        }
    )


@app.route("/api/v1/gt-reports", methods=["GET"])
def get_gt_reports():
    """Get GT reports for authenticated user."""
    user_info = get_current_user_info()
    if not user_info:
        return jsonify({"error": "Authentication required"}), 401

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

    return jsonify(
        {
            "success": True,
            "user": user_info.username,
            "user_email": user_info.email,
            "user_display_name": user_info.display_name,
            "auth_provider": user_info.auth_provider,
            "data": sample_data,
            "total_records": len(sample_data),
        }
    )


if __name__ == "__main__":
    # Load SSL configuration
    ssl_context = None
    ssl_keyfile = os.getenv("SSL_KEYFILE", "./localhost.key")
    ssl_certfile = os.getenv("SSL_CERTFILE", "./localhost.pem")

    if os.path.exists(ssl_keyfile) and os.path.exists(ssl_certfile):
        ssl_context = (ssl_certfile, ssl_keyfile)
        logger.info("SSL enabled")
    else:
        logger.warning("Running without SSL - certificates not found")

    logger.info("Starting Flask server with auth-middleware library...")
    app.run(host="0.0.0.0", port=4173, ssl_context=ssl_context, debug=config.debug)
