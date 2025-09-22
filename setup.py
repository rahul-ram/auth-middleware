#!/usr/bin/env python3
"""
Development setup script for auth-middleware library.

This script helps set up the library for development and testing.
"""

import subprocess
import sys
import os
from pathlib import Path


def install_library():
    """Install the library in development mode."""
    print("📦 Installing auth-middleware library in development mode...")

    try:
        # Install in editable mode with all dependencies
        result = subprocess.run(
            [sys.executable, "-m", "pip", "install", "-e", ".[dev,test,fastapi]"],
            check=True,
        )

        print("✅ Library installed successfully!")
        return True
    except subprocess.CalledProcessError as e:
        print(f"❌ Installation failed: {e}")
        return False


def run_tests():
    """Run the test suite."""
    print("\n🧪 Running test suite...")

    try:
        result = subprocess.run(
            [sys.executable, "-m", "pytest", "tests/", "-v"], check=True
        )

        print("✅ All tests passed!")
        return True
    except subprocess.CalledProcessError as e:
        print(f"❌ Tests failed: {e}")
        return False


def validate_structure():
    """Validate package structure."""
    print("\n🔍 Validating package structure...")

    required_files = [
        "pyproject.toml",
        "src/auth_middleware/__init__.py",
        "src/auth_middleware/core/base.py",
        "src/auth_middleware/providers/kerberos.py",
        "src/auth_middleware/providers/ldap.py",
        "src/auth_middleware/providers/msal.py",
        "src/auth_middleware/adapters/fastapi.py",
        "examples/fastapi_example.py",
        "tests/unit/test_kerberos.py",
    ]

    missing_files = []
    for file_path in required_files:
        if not Path(file_path).exists():
            missing_files.append(file_path)

    if missing_files:
        print(f"❌ Missing files: {missing_files}")
        return False
    else:
        print("✅ Package structure is complete!")
        return True


def show_usage_examples():
    """Show usage examples."""
    print("\n📖 Usage Examples:")
    print("=" * 50)

    print("1. FastAPI Example:")
    print("   python examples/fastapi_example.py")
    print()

    print("2. Flask Example:")
    print("   python examples/flask_example.py")
    print()

    print("3. Test Your Kerberos Setup:")
    print('   python -c "')
    print("   from auth_middleware import AuthConfiguration")
    print("   from auth_middleware.providers import KerberosProvider")
    print("   config = AuthConfiguration.from_environment('AUTH_')")
    print("   provider = KerberosProvider(config, **config.kerberos.__dict__)")
    print("   print('Kerberos provider created successfully!')")
    print('   "')
    print()

    print("4. Environment Setup (your specific config):")
    print("   export AUTH_KERBEROS_ENABLED=true")
    print(
        "   export AUTH_KERBEROS_SERVICE_PRINCIPAL=HTTP/localhost@my.domain.com"
    )
    print("   export AUTH_KERBEROS_KEYTAB_PATH=./service.keytab")
    print("   export AUTH_LDAP_ENABLED=true")
    print("   export AUTH_LDAP_SERVER=kdc.my.domain.com")
   print("   export AUTH_LDAP_SERVICE_PRINCIPAL=service_account@kdc.my.domain.com")
   print("   export AUTH_LDAP_SERVICE_KEYTAB=./service_account.keytab")


def main():
    """Main setup function."""
    print("🔧 Auth Middleware Library Setup")
    print("=" * 60)

    # Step 1: Validate structure
    if not validate_structure():
        print("\n❌ Setup failed - package structure incomplete")
        return 1

    # Step 2: Install library
    if not install_library():
        print("\n❌ Setup failed - installation error")
        return 1

    # Step 3: Run tests (optional)
    run_tests_prompt = input("\nRun tests? (y/n): ").lower()
    if run_tests_prompt.startswith("y"):
        if not run_tests():
            print("\n⚠️  Tests failed, but library is installed")

    # Step 4: Show usage examples
    show_usage_examples()

    print("\n" + "=" * 60)
    print("🎉 Setup Complete!")
    print("✅ auth-middleware library is ready to use")
    print("📚 Check examples/ directory for usage examples")
    print("🧪 Run 'pytest' to run the test suite")
    print("📖 See README.md and MIGRATION.md for detailed documentation")

    return 0


if __name__ == "__main__":
    exit(main())
