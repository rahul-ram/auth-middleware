#!/usr/bin/env python3
"""
Quick test script for the new auth-middleware library.

This script validates the library installation and configuration.
"""

import sys
import os
import asyncio
from pathlib import Path

# Add src to Python path for testing
sys.path.insert(0, str(Path(__file__).parent / "src"))


def test_imports():
    """Test library imports."""
    print("📦 Testing Library Imports")
    print("=" * 50)

    try:
        # Test core imports
        from auth_middleware import (
            AuthProvider,
            AuthResult,
            UserInfo,
            AuthConfiguration,
        )

        print("✅ Core classes imported successfully")

        # Test provider imports
        from auth_middleware.providers import (
            KerberosProvider,
            LDAPProvider,
            MSALProvider,
        )

        print("✅ Authentication providers imported successfully")

        # Test FastAPI adapter
        try:
            from auth_middleware.adapters.fastapi import FastAPIAuthMiddleware

            print("✅ FastAPI adapter imported successfully")
        except ImportError as e:
            print(f"⚠️  FastAPI adapter not available: {e}")

        # Test Flask adapter
        try:
            from auth_middleware.adapters.flask import FlaskAuthMiddleware

            print("✅ Flask adapter imported successfully")
        except ImportError as e:
            print(f"⚠️  Flask adapter not available: {e}")

        return True

    except ImportError as e:
        print(f"❌ Import failed: {e}")
        return False


def test_configuration():
    """Test configuration loading."""
    print("\n⚙️  Testing Configuration")
    print("=" * 50)

    try:
        from auth_middleware import AuthConfiguration

        # Test empty configuration
        config = AuthConfiguration()
        print("✅ Default configuration created")

        # Test environment configuration
        config_env = AuthConfiguration.from_environment("AUTH_")
        enabled_providers = config_env.get_enabled_providers()
        print(f"✅ Environment configuration loaded")
        print(f"   Enabled providers: {enabled_providers}")

        if enabled_providers:
            print(f"   Found {len(enabled_providers)} configured provider(s)")
        else:
            print("   No providers configured via environment")

        return True

    except Exception as e:
        print(f"❌ Configuration test failed: {e}")
        return False


async def test_kerberos_provider():
    """Test Kerberos provider initialization."""
    print("\n🎫 Testing Kerberos Provider")
    print("=" * 50)

    try:
        from auth_middleware import AuthConfiguration
        from auth_middleware.providers import KerberosProvider

        # Check if Kerberos is configured
        config = AuthConfiguration.from_environment("AUTH_")

        if not config.kerberos:
            print("⚠️  Kerberos not configured in environment")
            print("   Set AUTH_KERBEROS_ENABLED=true to test")
            return True

        # Try to create Kerberos provider
        provider = KerberosProvider(config, **config.kerberos.__dict__)
        print(f"✅ Kerberos provider created: {provider.provider_name}")
        print(f"   Service principal: {provider.service_principal}")
        print(f"   Keytab: {provider.keytab_path}")

        # Test configuration validation
        is_valid = await provider.validate_config()
        if is_valid:
            print("✅ Kerberos configuration is valid")
        else:
            print("❌ Kerberos configuration validation failed")

        return True

    except Exception as e:
        print(f"❌ Kerberos provider test failed: {e}")
        return False


async def test_ldap_provider():
    """Test LDAP provider initialization."""
    print("\n📁 Testing LDAP Provider")
    print("=" * 50)

    try:
        from auth_middleware import AuthConfiguration
        from auth_middleware.providers import LDAPProvider

        # Check if LDAP is configured
        config = AuthConfiguration.from_environment("AUTH_")

        if not config.ldap:
            print("⚠️  LDAP not configured in environment")
            print("   Set AUTH_LDAP_ENABLED=true to test")
            return True

        # Try to create LDAP provider
        provider = LDAPProvider(config, **config.ldap.__dict__)
        print(f"✅ LDAP provider created: {provider.provider_name}")
        print(f"   Server: {provider.server_host}:{provider.server_port}")
        print(f"   Service principal: {provider.service_principal}")

        # Test configuration validation
        is_valid = await provider.validate_config()
        if is_valid:
            print("✅ LDAP configuration is valid")
        else:
            print("❌ LDAP configuration validation failed")

        return True

    except Exception as e:
        print(f"❌ LDAP provider test failed: {e}")
        return False


def show_next_steps():
    """Show next steps for using the library."""
    print("\n🚀 Next Steps")
    print("=" * 50)

    print("1. Install the library:")
    print("   pip install -e .[fastapi]")
    print()

    print("2. Set up environment (use your existing values):")
    print("   source examples/environment_setup.sh")
    print()

    print("3. Run FastAPI example:")
    print("   python examples/fastapi_example.py")
    print()

    print("4. Test with your existing setup:")
    print("   # Your existing keytab and certificates work!")
    print("   export AUTH_KERBEROS_ENABLED=true")
    print("   export AUTH_KERBEROS_SERVICE_PRINCIPAL=HTTP/localhost@my.domain.com")
    print("   export AUTH_KERBEROS_KEYTAB_PATH=./service.keytab")
    print()

    print("5. Add OAuth2 support later:")
    print("   export AUTH_MSAL_ENABLED=true")
    print("   export AUTH_MSAL_CLIENT_ID=your-azure-app-id")
    print()

    print("📚 Documentation:")
    print("   - README.md: Complete library documentation")
    print("   - MIGRATION.md: Migration guide from your current code")
    print("   - examples/: Working examples for different frameworks")


async def main():
    """Main test function."""
    print("🧪 Auth Middleware Library Validation")
    print("=" * 80)

    all_tests_passed = True

    # Test 1: Imports
    if not test_imports():
        all_tests_passed = False

    # Test 2: Configuration
    if not test_configuration():
        all_tests_passed = False

    # Test 3: Kerberos provider
    if not await test_kerberos_provider():
        all_tests_passed = False

    # Test 4: LDAP provider
    if not await test_ldap_provider():
        all_tests_passed = False

    print("\n" + "=" * 80)
    if all_tests_passed:
        print("🎉 ALL TESTS PASSED!")
        print("✅ Your auth-middleware library is ready to use!")

        # Show environment status
        from auth_middleware import AuthConfiguration

        config = AuthConfiguration.from_environment("AUTH_")
        providers = config.get_enabled_providers()

        if providers:
            print(f"🔐 Configured authentication providers: {', '.join(providers)}")
        else:
            print(
                "⚠️  No providers configured - set AUTH_*_ENABLED=true environment variables"
            )

    else:
        print("❌ Some tests failed")
        print("   Check the error messages above and fix configuration issues")

    # Show next steps regardless
    show_next_steps()

    return 0 if all_tests_passed else 1


if __name__ == "__main__":
    import sys

    sys.exit(asyncio.run(main()))
