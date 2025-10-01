# Auth Identity API - Framework-Agnostic Authentication Library

A clean, production-ready authentication middleware library for Python web applications. Supports Kerberos/SPNEGO, OAuth2/JWT, and Microsoft Azure AD (MSAL) authentication with truly framework-agnostic design.

## 🎯 Features

- **Framework Agnostic**: Works with FastAPI, Flask, and any Python web framework
- **Multiple Auth Types**: Kerberos, OAuth2, MSAL, and extensible for custom providers
- **TOML Configuration**: Simple configuration via `auth-identity-api.toml`
- **Zero Coupling**: No tight dependencies on specific web frameworks
- **Clean Design**: Uses adapter pattern for framework integration
- **Production Ready**: Proper error handling, logging, and validation

## 📦 Installation

```bash
# For FastAPI
pip install -e .[fastapi]

# For Flask
pip install -e .[flask]

# Development installation
pip install -e .[dev]
```

## 🚀 Quick Start

### 1. Create Configuration File

Create `auth-identity-api.toml` in your project root:

```toml
[auth-identity-api.env]
# Kerberos Configuration
SERVICE_PRINCIPAL = "$SERVICE_PRINCIPAL"
KEYTAB_PATH = "$KEYTAB_PATH"
KRB5_CONFIG = "$KRB5_CONFIG"

# OAuth2 Configuration
ISSUER_URL = "$ISSUER_URL"
AUDIENCE = "$AUDIENCE"
JWKS_URI = "$JWKS_URI"
ALGORITHMS = "RS256"
VALIDATE_SIGNATURE = "true"

# MSAL Configuration
CLIENT_ID = "$CLIENT_ID"
CLIENT_SECRET = "$CLIENT_SECRET"
TENANT_ID = "common"
```

Values starting with `$` are read from environment variables.

### 2. FastAPI Example

```python
from fastapi import FastAPI, Request, Depends
from auth.identity.api import AuthProviderFactory, FastAPIAuthMiddleware, get_current_user

app = FastAPI()

# Create auth provider (loads config automatically)
auth_provider = AuthProviderFactory.create_auth_provider("kerberos")

# Add middleware
app.add_middleware(
    FastAPIAuthMiddleware,
    auth_provider=auth_provider,
    excluded_paths=["/health", "/docs"]
)

@app.get("/api/data")
async def get_data(user_info=Depends(get_current_user)):
    # {
    return {
        "user": user_info.username,
        "email": user_info.email,
        "data": "your data here"
    }
    # }
```

### 3. Flask Example

```python
from flask import Flask, jsonify
from auth.identity.api import AuthProviderFactory, FlaskAuthMiddleware, get_current_user

app = Flask(__name__)

# Create and initialize middleware
auth_provider = AuthProviderFactory.create_auth_provider("kerberos")
middleware = FlaskAuthMiddleware(auth_provider=auth_provider)
middleware.init_app(app)

@app.route("/api/data")
async def get_data():
    # {
    user_info = get_current_user()
    return jsonify({
        "user": user_info.username,
        "email": user_info.email,
        "data": "your data here"
    })
    # }
```

## 🔐 Supported Authentication Types

### Kerberos/SPNEGO

```bash
export SERVICE_PRINCIPAL="HTTP/localhost@MY.DOMAIN.COM"
export KEYTAB_PATH="./service.keytab"
export KRB5_CONFIG="/etc/krb5.conf"
```

```python
auth_provider = AuthProviderFactory.create_auth_provider("kerberos")
```

### OAuth2/JWT

```bash
export ISSUER_URL="https://your-oauth-provider.com"
export AUDIENCE="your-api-audience"
export JWKS_URI="https://your-oauth-provider.com/.well-known/jwks.json"
```

```python
auth_provider = AuthProviderFactory.create_auth_provider("oauth2")
```

### Microsoft Azure AD (MSAL)

```bash
export CLIENT_ID="your-azure-app-id"
export CLIENT_SECRET="your-client-secret"
export TENANT_ID="your-tenant-id"
```

```python
auth_provider = AuthProviderFactory.create_auth_provider("msal")
```

## 📁 Project Structure

```
auth-identity-api/
├── auth/
│   └── identity/
│       └── api/
│           ├── authentication/       # Authentication providers
│           │   ├── base.py           # Base interfaces
│           │   ├── kerberos.py       # Kerberos provider
│           │   ├── oauth2.py         # OAuth2 provider
│           │   └── msal.py           # MSAL provider
│           ├── adapters/             # Framework adapters
│           │   ├── base.py           # Base adapter
│           │   ├── fastapi_adapter.py
│           │   └── flask_adapter.py
│           ├── factory.py            # Provider factory
│           ├── config.py             # Configuration loader
│           └── __init__.py           # Main exports
├── fastapi_api.py                    # FastAPI example
├── flask_api.py                      # Flask example
├── auth-identity-api.toml            # Configuration file
├── setup.py                          # Package setup
└── README.md                         # This file
```

## 🏗️ Architecture

### Design Patterns Used

1. **Factory Pattern**: `AuthProviderFactory` creates authentication providers
2. **Adapter Pattern**: Framework-specific adapters (FastAPI, Flask)
3. **Protocol Pattern**: Framework-agnostic request/response interfaces
4. **Strategy Pattern**: Pluggable authentication strategies

### Key Principles

- **Separation of Concerns**: Authentication logic separate from framework code
- **Single Responsibility**: Each class has one clear purpose
- **Dependency Inversion**: Depend on abstractions, not concrete implementations
- **Open/Closed**: Open for extension (custom providers), closed for modification

## 🧪 Testing

```bash
# Run FastAPI example
python fastapi_api.py kerberos

# Run Flask example
python flask_api.py oauth2

# Run with different auth type
python fastapi_api.py msal
```

## 📝 Configuration Options

### TOML Configuration

Place `auth-identity-api.toml` in:
- Current working directory
- `./config/` directory
- `~/.config/` directory
- `/etc/` directory

### Environment Variables

All configuration can be provided via environment variables:

```bash
# Kerberos
export SERVICE_PRINCIPAL="HTTP/localhost@MY.DOMAIN.COM"
export KEYTAB_PATH="./service.keytab"

# OAuth2
export ISSUER_URL="https://oauth-provider.com"
export AUDIENCE="api-audience"
export JWKS_URI="https://oauth-provider.com/jwks"

# MSAL
export CLIENT_ID="azure-app-id"
export TENANT_ID="azure-tenant-id"
```

### Direct Configuration

```python
config = {
    "service_principal": "HTTP/localhost@MY.DOMAIN.COM",
    "keytab_path": "./service.keytab"
}
auth_provider = AuthProviderFactory.create_auth_provider("kerberos", config=config)
```

## 🔧 Advanced Usage

### Custom Authentication Provider

```python
from auth.identity.api.authentication.base import AuthenticationProvider, AuthType, AuthenticationResult

class CustomAuthProvider(AuthenticationProvider):
    # {
    @property
    def auth_type(self) -> AuthType:
        # {
        return AuthType.CUSTOM
        # }
    
    async def authenticate(self, request):
        # {
        # Your authentication logic
        return AuthenticationResult(
            success=True,
            user_info=UserInfo(user_id="123", username="custom_user")
        )
        # }
    
    async def validate_config(self) -> bool:
        # {
        return True
        # }
    # }

# Register custom provider
from auth.identity.api import AuthProviderFactory, AuthType
AuthProviderFactory.register_auth_provider(AuthType.CUSTOM, CustomAuthProvider)
```

### Access User Information

**FastAPI:**
```python
from fastapi import Request, Depends
from auth.identity.api import get_current_user

# Using dependency injection
@app.get("/api/user")
async def get_user(user_info=Depends(get_current_user)):
    # {
    return {"username": user_info.username}
    # }

# Using request state
@app.get("/api/user")
async def get_user(request: Request):
    # {
    user_info = request.state.user_info
    return {"username": user_info.username}
    # }
```

**Flask:**
```python
from flask import g
from auth.identity.api import get_current_user

# Using helper function
@app.route("/api/user")
async def get_user():
    # {
    user_info = get_current_user()
    return {"username": user_info.username}
    # }

# Using Flask g object
@app.route("/api/user")
async def get_user():
    # {
    user_info = g.user_info
    return {"username": user_info.username}
    # }
```

## 📚 User Info Structure

```python
@dataclass
class UserInfo:
    # {
    user_id: str              # Unique user identifier
    username: str             # Username
    email: Optional[str]      # Email address
    claims: Dict[str, Any]    # Additional claims from token
    roles: List[str]          # User roles
    groups: List[str]         # User groups
    auth_provider: str        # Provider that authenticated
    auth_timestamp: str       # Authentication timestamp
    # }
```

## 🔒 Security Best Practices

1. **Keytab Files**: Protect with `chmod 600`, never commit to version control
2. **Environment Variables**: Use secure secret management (AWS Secrets Manager, Azure Key Vault)
3. **HTTPS**: Always use HTTPS in production
4. **Token Validation**: Keep `VALIDATE_SIGNATURE=true` for OAuth2/MSAL
5. **Excluded Paths**: Minimize paths excluded from authentication

## 🐛 Troubleshooting

### Kerberos Issues

```bash
# Check keytab
klist -kt service.keytab

# Test Kerberos auth
kinit -kt service.keytab SERVICE_PRINCIPAL

# Verify ticket
klist
```

### OAuth2 Issues

```bash
# Test JWKS endpoint
curl https://your-oauth-provider.com/.well-known/jwks.json

# Verify token
echo "YOUR_TOKEN" | jwt decode -
```

### Configuration Issues

```python
# Enable debug logging
import logging
logging.basicConfig(level=logging.DEBUG)

# Check loaded config
from auth.identity.api import AuthConfig
config = AuthConfig()
print(config.get_auth_config("kerberos"))
```

## 📄 License

MIT License

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests
5. Submit a pull request

## 📞 Support

For issues and questions, please open an issue on GitHub.

---

**Built with ❤️ for enterprise authentication needs**
