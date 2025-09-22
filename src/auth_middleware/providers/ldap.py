"""
LDAP provider for user information enrichment.

Framework-agnostic LDAP integration for Active Directory user lookup.
"""

import logging
import os
import subprocess
from typing import Optional, Dict, Any

try:
    from ldap3 import Server, Connection, ALL, SASL, GSSAPI
    from ldap3.core.exceptions import LDAPException

    LDAP3_AVAILABLE = True
except ImportError:
    LDAP3_AVAILABLE = False

from ..core.base import (
    AuthProvider,
    AuthResult,
    AuthStatus,
    AuthType,
    UserInfo,
    RequestProtocol,
    AuthConfig,
)
from ..core.exceptions import LDAPError, ConfigurationError


class LDAPProvider(AuthProvider):
    """
    LDAP provider for user information enrichment.

    This provider connects to Active Directory via LDAP to retrieve
    user profile information like email, display name, department, etc.

    Note: This is typically used as an enrichment provider alongside
    primary authentication providers like Kerberos.
    """

    def __init__(self, config: AuthConfig, **kwargs):
        super().__init__(config)

        if not LDAP3_AVAILABLE:
            raise ConfigurationError("ldap3 is required for LDAP functionality")

        # LDAP configuration
        self.server_host = kwargs.get("server")
        self.server_port = kwargs.get("port", 389)
        self.use_ssl = kwargs.get("use_ssl", False)
        self.timeout = kwargs.get("timeout", 10)

        # Authentication
        self.service_principal = kwargs.get("service_principal")
        self.service_keytab = kwargs.get("service_keytab")

        # Directory structure
        self.base_dn = kwargs.get("base_dn")
        self.user_search_base = kwargs.get("user_search_base")
        self.user_search_filter = kwargs.get("user_search_filter", "(sAMAccountName={username})")

        # Attributes to retrieve
        self.user_attributes = kwargs.get(
            "user_attributes",
            [
                "sAMAccountName",
                "userPrincipalName",
                "mail",
                "displayName",
                "givenName",
                "sn",
                "department",
                "title",
                "telephoneNumber",
                "memberOf",
            ],
        )

        if not all([self.server_host, self.service_principal, self.service_keytab]):
            raise ConfigurationError("LDAP server, service_principal, and service_keytab are required")

        # Connection state
        self.server = None
        self.connection = None
        self._authenticated = False

        self.logger.info(f"LDAP provider initialized for {self.server_host}")

    @property
    def provider_type(self) -> AuthType:
        return AuthType.LDAP

    @property
    def provider_name(self) -> str:
        return "LDAP/Active Directory"

    async def authenticate(self, request: RequestProtocol, **kwargs) -> AuthResult:
        """
        LDAP provider doesn't perform primary authentication.

        This method is used for user information enrichment only.
        To use LDAP for enrichment, call enrich_user_info() directly.
        """
        return AuthResult(
            status=AuthStatus.FAILED,
            error_message="LDAP provider is for user enrichment only, not primary authentication",
            provider=self.provider_name,
        )

    async def enrich_user_info(self, user_info: UserInfo) -> UserInfo:
        """
        Enrich user information from Active Directory.

        Args:
            user_info: Basic user information from primary authentication

        Returns:
            Enriched user information with AD data
        """
        if not user_info.username:
            self.logger.warning("No username provided for LDAP enrichment")
            return user_info

        try:
            # Connect to LDAP if not already connected
            if not await self._ensure_connected():
                self.logger.error("Failed to connect to LDAP server")
                return user_info

            # Search for user
            ad_user_info = await self._search_user(user_info.username)

            if ad_user_info:
                # Merge AD information into user_info
                user_info.email = user_info.email or ad_user_info.get("email")
                user_info.display_name = user_info.display_name or ad_user_info.get("display_name")
                user_info.first_name = user_info.first_name or ad_user_info.get("first_name")
                user_info.last_name = user_info.last_name or ad_user_info.get("last_name")
                user_info.department = user_info.department or ad_user_info.get("department")
                user_info.title = user_info.title or ad_user_info.get("title")
                user_info.phone = user_info.phone or ad_user_info.get("phone")

                # Add groups if not already present
                if ad_user_info.get("groups"):
                    user_info.groups.extend([g for g in ad_user_info["groups"] if g not in user_info.groups])

                # Store additional attributes
                user_info.attributes.update(ad_user_info.get("attributes", {}))

                self.logger.info(f"Enriched user info for {user_info.username} from AD")
            else:
                self.logger.warning(f"User {user_info.username} not found in Active Directory")

            return user_info

        except Exception as e:
            self.logger.error(f"Error enriching user info from LDAP: {e}")
            # Return original user_info on error
            return user_info

    async def _ensure_connected(self) -> bool:
        """Ensure LDAP connection is established."""
        if self._authenticated and self.connection and self.connection.bound:
            return True

        try:
            # Authenticate service account
            if not await self._authenticate_service_account():
                return False

            # Create LDAP server
            self.server = Server(
                self.server_host,
                port=self.server_port,
                use_ssl=self.use_ssl,
                get_info=ALL,
            )

            # Create connection with GSSAPI/Kerberos
            self.connection = Connection(self.server, authentication=SASL, sasl_mechanism=GSSAPI, auto_bind=True)

            if self.connection.bound:
                self.logger.debug("Successfully connected to LDAP server")
                self._authenticated = True
                return True
            else:
                self.logger.error("Failed to bind to LDAP server")
                return False

        except LDAPException as e:
            self.logger.error(f"LDAP connection error: {e}")
            return False
        except Exception as e:
            self.logger.error(f"Unexpected LDAP error: {e}")
            return False

    async def _authenticate_service_account(self) -> bool:
        """Authenticate service account using keytab."""
        try:
            # Set keytab environment
            os.environ["KRB5_KTNAME"] = self.service_keytab

            # Use kinit to get service account ticket
            kinit_cmd = [
                "kinit",
                "-k",
                "-t",
                self.service_keytab,
                self.service_principal,
            ]

            self.logger.debug(f"Authenticating LDAP service account: {' '.join(kinit_cmd)}")

            result = subprocess.run(kinit_cmd, capture_output=True, text=True, timeout=self.timeout)

            if result.returncode == 0:
                self.logger.info("LDAP service account authenticated successfully")
                return True
            else:
                self.logger.error(f"Service account authentication failed: {result.stderr}")
                return False

        except subprocess.TimeoutExpired:
            self.logger.error("Service account authentication timed out")
            return False
        except Exception as e:
            self.logger.error(f"Service account authentication error: {e}")
            return False

    async def _search_user(self, username: str) -> Optional[Dict[str, Any]]:
        """Search for user in Active Directory."""
        try:
            search_filter = self.user_search_filter.format(username=username)

            self.logger.debug(f"Searching LDAP for user: {username}")
            self.logger.debug(f"Search base: {self.user_search_base}")
            self.logger.debug(f"Search filter: {search_filter}")

            self.connection.search(
                search_base=self.user_search_base,
                search_filter=search_filter,
                attributes=self.user_attributes,
            )

            if len(self.connection.entries) == 0:
                self.logger.debug(f"User not found in LDAP: {username}")
                return None

            if len(self.connection.entries) > 1:
                self.logger.warning(f"Multiple LDAP entries found for user: {username}")

            # Extract user information from first entry
            user_entry = self.connection.entries[0]

            user_data = {
                "username": str(user_entry.sAMAccountName) if user_entry.sAMAccountName else username,
                "email": str(user_entry.mail) if user_entry.mail else None,
                "display_name": str(user_entry.displayName) if user_entry.displayName else None,
                "first_name": str(user_entry.givenName) if user_entry.givenName else None,
                "last_name": str(user_entry.sn) if user_entry.sn else None,
                "department": str(user_entry.department) if user_entry.department else None,
                "title": str(user_entry.title) if user_entry.title else None,
                "phone": str(user_entry.telephoneNumber) if user_entry.telephoneNumber else None,
                "user_principal_name": str(user_entry.userPrincipalName) if user_entry.userPrincipalName else None,
                "groups": [str(group) for group in user_entry.memberOf] if user_entry.memberOf else [],
            }

            # Store additional attributes
            user_data["attributes"] = {}
            for attr in self.user_attributes:
                if hasattr(user_entry, attr):
                    value = getattr(user_entry, attr)
                    if value:
                        user_data["attributes"][attr] = str(value)

            self.logger.info(f"Found user in LDAP: {username} (email: {user_data['email']})")
            return user_data

        except LDAPException as e:
            self.logger.error(f"LDAP search error for user {username}: {e}")
            raise LDAPError(f"LDAP search failed for user {username}", e)
        except Exception as e:
            self.logger.error(f"Unexpected error searching for user {username}: {e}")
            return None

    async def validate_config(self) -> bool:
        """Validate LDAP configuration."""
        try:
            # Check keytab file
            if not os.path.exists(self.service_keytab):
                self.logger.error(f"LDAP keytab file not found: {self.service_keytab}")
                return False

            # Test connection
            if await self._ensure_connected():
                self.logger.info("LDAP configuration validation successful")
                await self.cleanup()
                return True
            else:
                self.logger.error("LDAP connection validation failed")
                return False

        except Exception as e:
            self.logger.error(f"LDAP configuration validation error: {e}")
            return False

    async def cleanup(self) -> None:
        """Cleanup LDAP connection."""
        if self.connection:
            try:
                self.connection.unbind()
                self.logger.debug("LDAP connection closed")
            except Exception as e:
                self.logger.error(f"Error closing LDAP connection: {e}")
            finally:
                self.connection = None
                self.server = None
                self._authenticated = False
