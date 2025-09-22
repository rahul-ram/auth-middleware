#!/bin/bash
# Environment setup script for auth-middleware library
# Sets up environment variables for your specific configuration

echo "🔧 Setting up environment for auth-middleware library..."

# Your specific configuration
export AUTH_DEBUG=false
export AUTH_REQUIRED=true
export AUTH_TIMEOUT=30
export AUTH_EXCLUDED_PATHS="/health,/docs,/debug/kerberos,/debug/headers"

# Kerberos configuration
export AUTH_KERBEROS_ENABLED=true
export AUTH_KERBEROS_SERVICE_PRINCIPAL="HTTP/localhost@my.domain.com"
export AUTH_KERBEROS_KEYTAB_PATH="./service.keytab"
export AUTH_KERBEROS_NAME_TYPE="kerberos_principal"

# LDAP configuration  
export AUTH_LDAP_ENABLED=true
export AUTH_LDAP_SERVER="kdc.my.domain.com"
export AUTH_LDAP_PORT=389
export AUTH_LDAP_USE_SSL=false
export AUTH_LDAP_SERVICE_PRINCIPAL="service_account@kdc.my.domain.com"
export AUTH_LDAP_SERVICE_KEYTAB="./service_account.keytab"
export AUTH_LDAP_BASE_DN="DC=my,DC=domain,DC=com"
export AUTH_LDAP_USER_SEARCH_BASE="CN=Users,DC=my,DC=domain,DC=com"
export AUTH_LDAP_TIMEOUT=10

# Optional: MSAL OAuth2 configuration (for future use)
# export AUTH_MSAL_ENABLED=false
# export AUTH_MSAL_CLIENT_ID="your-azure-app-id"
# export AUTH_MSAL_CLIENT_SECRET="your-azure-app-secret"
# export AUTH_MSAL_TENANT_ID="your-tenant-id"

echo "✅ Environment configured for auth-middleware"
echo "🚀 You can now run: python examples/fastapi_example.py"
