"""
Validation utilities for authentication middleware.
"""

import re
from typing import Optional


def validate_principal(principal: str) -> bool:
    """
    Validate Kerberos principal format.

    Args:
        principal: Principal to validate (e.g., user@REALM.COM or service/host@REALM.COM)

    Returns:
        True if valid principal format
    """
    if not principal:
        return False

    # Basic principal format: name@REALM or service/host@REALM
    principal_pattern = r"^[a-zA-Z0-9._/-]+@[A-Z0-9.-]+\.[A-Z]{2,}$"
    return bool(re.match(principal_pattern, principal, re.IGNORECASE))


def validate_email(email: str) -> bool:
    """
    Validate email address format.

    Args:
        email: Email address to validate

    Returns:
        True if valid email format
    """
    if not email:
        return False

    email_pattern = r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$"
    return bool(re.match(email_pattern, email))


def sanitize_username(username: str) -> str:
    """
    Sanitize username by removing potentially dangerous characters.

    Args:
        username: Username to sanitize

    Returns:
        Sanitized username
    """
    if not username:
        return ""

    # Remove potentially dangerous characters, keep alphanumeric, dots, hyphens, underscores
    sanitized = re.sub(r"[^a-zA-Z0-9._-]", "", username)
    return sanitized[:64]  # Limit length


def extract_domain_from_principal(principal: str) -> Optional[str]:
    """
    Extract domain/realm from Kerberos principal.

    Args:
        principal: Kerberos principal (user@DOMAIN.COM)

    Returns:
        Domain portion or None
    """
    if "@" in principal:
        return principal.split("@", 1)[1]
    return None


def extract_username_from_principal(principal: str) -> str:
    """
    Extract username from Kerberos principal.

    Args:
        principal: Kerberos principal (user@DOMAIN.COM)

    Returns:
        Username portion
    """
    if "@" in principal:
        return principal.split("@", 1)[0]
    return principal
