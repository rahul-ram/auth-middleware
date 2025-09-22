# Auth Middleware - Framework-Agnostic Authentication Library

A modern, production-ready authentication middleware library supporting Kerberos/SPNEGO, LDAP, OAuth2, and custom authentication providers. Works with FastAPI, Flask, Django, and any Python web framework.

## 🚀 Quick Start

### Installation
```bash
# For FastAPI
pip install -e .[fastapi]

# For Flask  
pip install -e .[flask]

# All frameworks + dev tools
pip install -e .[all]
```

### Basic Usage
```python
from auth_middleware import AuthConfiguration, create_providers_from_config
from auth_middleware.adapters.fastapi import FastAPIAuthMiddleware

# Auto-configure from environment
config = AuthConfiguration.from_environment("AUTH_")

# Create providers using factory pattern
providers = create_providers_from_config(config)

# Add to your FastAPI app
app.add_middleware(FastAPIAuthMiddleware, providers=providers, config=config)
```

### Environment Configuration
```bash
# Kerberos Authentication
export AUTH_KERBEROS_ENABLED=true
export AUTH_KERBEROS_SERVICE_PRINCIPAL=HTTP/localhost@my.domain.com
export AUTH_KERBEROS_KEYTAB_PATH=./service.keytab

# LDAP User Enrichment  
export AUTH_LDAP_ENABLED=true
export AUTH_LDAP_SERVER=kdc.my.domain.com
export AUTH_LDAP_SERVICE_PRINCIPAL=service_account@kdc.my.domain.com
export AUTH_LDAP_SERVICE_KEYTAB=./service_account.keytab

# OAuth2/Azure AD (optional)
export AUTH_MSAL_ENABLED=true
export AUTH_MSAL_CLIENT_ID=your-azure-app-id
```

## 🏗️ Architecture

### Design Patterns
- **Factory Pattern** - Provider creation and management
- **Strategy Pattern** - Interchangeable authentication methods  
- **Adapter Pattern** - Framework-specific integrations
- **Chain of Responsibility** - User enrichment pipeline
- **Registry Pattern** - Dynamic provider registration

### Supported Authentication Types

#### 1. Kerberos/SPNEGO - Windows Single Sign-On
```python
providers.append(KerberosProvider(
    config=config,
    service_principal="HTTP/localhost@my.domain.com",
    keytab_path="./service.keytab"
))
```

#### 2. LDAP Integration - User Profile Enrichment
```python
providers.append(LDAPProvider(
    config=config,
    server="kdc.my.domain.com",
    service_principal="service_account@kdc.my.domain.com",
    service_keytab="./service_account.keytab"
))
```

#### 3. MSAL OAuth2 - Azure AD Authentication
```python
providers.append(MSALProvider(
    config=config,
    client_id="your-azure-app-id",
    tenant_id="your-tenant-id"
))
```

#### 4. Custom Providers - Extensible Plugin System
```python
from auth_middleware import register_provider

register_provider("my_auth", MyCustomProvider)
```

## 📦 Package Structure

```
auth_middleware/
├── core/                    # Base interfaces & configuration
│   ├── base.py             # Abstract classes & protocols
│   ├── config.py           # Configuration management
│   └── exceptions.py       # Exception hierarchy
├── providers/              # Authentication providers
│   ├── kerberos.py         # Kerberos/SPNEGO authentication
│   ├── ldap.py             # LDAP user enrichment
│   ├── msal.py             # Microsoft OAuth2/Azure AD
│   └── custom.py           # Custom provider base classes
├── adapters/               # Framework-specific adapters
│   ├── fastapi.py          # FastAPI middleware adapter
│   └── flask.py            # Flask middleware adapter
├── utils/                  # Utility functions
│   ├── logging.py          # Logging utilities
│   └── validation.py       # Validation functions
├── factory.py              # Provider factory & registry
├── enrichment.py           # User enrichment orchestration
└── middleware.py           # Enhanced middleware coordinator
```

## 🔄 Migration from Original Code

### Before (Original FastAPI-specific)
```python
from kerberos_middleware import KerberosAuthMiddleware
app.add_middleware(KerberosAuthMiddleware, keytab_path="...", service_principal="...")
```

### After (New Library)
```python
from auth_middleware import AuthConfiguration, create_providers_from_config
from auth_middleware.adapters.fastapi import FastAPIAuthMiddleware

config = AuthConfiguration.from_environment("AUTH_")
providers = create_providers_from_config(config)
app.add_middleware(FastAPIAuthMiddleware, providers=providers, config=config)
```

### What You Gain
- ✅ **Framework Independence** - Use with FastAPI, Flask, Django
- ✅ **Multiple Auth Types** - Kerberos + OAuth2 + LDAP + Custom
- ✅ **Better Architecture** - Enterprise design patterns
- ✅ **Enhanced Features** - Caching, metrics, enrichment
- ✅ **Maintainability** - Clean code, comprehensive tests

## 🧪 Testing & Validation

```bash
# Test the library
python test_library.py

# Run unit tests
pytest tests/unit/ -v

# Run with your configuration  
source examples/environment_setup.sh
python examples/fastapi_example.py
```

## 🔧 Development

### Prerequisites
```bash
# Install development dependencies
pip install -e .[dev]

# Run tests
pytest tests/ -v

# Format code
black src/ tests/ examples/
isort src/ tests/ examples/

# Lint code
ruff check src/ tests/ examples/
```

### Project Structure
- **`src/auth_middleware/`** - Main library code
- **`examples/`** - Working examples for different frameworks
- **`tests/`** - Unit and integration tests
- **`pyproject.toml`** - Modern Python packaging configuration

## 📚 Examples

### FastAPI Example
```python
from fastapi import FastAPI, Request
from auth_middleware import AuthConfiguration
from auth_middleware.adapters.fastapi import FastAPIAuthMiddleware, get_current_user_info

# Load configuration
config = AuthConfiguration.from_environment("AUTH_")

# Create providers
providers = create_providers_from_config(config)

# Add middleware
app = FastAPI()
app.add_middleware(FastAPIAuthMiddleware, providers=providers, config=config)

@app.get("/api/v1/gt-reports")
async def get_reports(request: Request):
    user_info = get_current_user_info(request)
    return {
        "user": user_info.username,
        "email": user_info.email,  # Automatically fetched from LDAP!
        "department": user_info.department
    }
```

### Flask Example
```python
from flask import Flask, g
from auth_middleware import AuthConfiguration
from auth_middleware.adapters.flask import FlaskAuthMiddleware, get_current_user_info

# Load configuration
config = AuthConfiguration.from_environment("AUTH_")

# Create providers
providers = create_providers_from_config(config)

# Add middleware
app = Flask(__name__)
middleware = FlaskAuthMiddleware(providers, config)
middleware.init_app(app)

@app.route("/api/v1/gt-reports")
def get_reports():
    user_info = get_current_user_info()
    return {
        "user": user_info.username,
        "email": user_info.email,
        "department": user_info.department
    }
```

## 🛠️ Configuration

### Environment Variables
```bash
# General settings
AUTH_DEBUG=false
AUTH_REQUIRED=true
AUTH_EXCLUDED_PATHS=/health,/docs,/openapi.json

# Kerberos
AUTH_KERBEROS_ENABLED=true
AUTH_KERBEROS_SERVICE_PRINCIPAL=HTTP/localhost@my.domain.com
AUTH_KERBEROS_KEYTAB_PATH=./service.keytab

# LDAP
AUTH_LDAP_ENABLED=true
AUTH_LDAP_SERVER=kdc.my.domain.com
AUTH_LDAP_SERVICE_PRINCIPAL=service_account@kdc.my.domain.com
AUTH_LDAP_SERVICE_KEYTAB=./service_account.keytab
AUTH_LDAP_BASE_DN=DC=my,DC=domain,DC=com
AUTH_LDAP_USER_SEARCH_BASE=CN=Users,DC=my,DC=domain,DC=com

# MSAL/OAuth2
AUTH_MSAL_ENABLED=true
AUTH_MSAL_CLIENT_ID=your-azure-app-id
AUTH_MSAL_TENANT_ID=your-tenant-id
```

## 🔒 Security Considerations

- **Keytab Security**: Protect keytab files with restrictive permissions (600)
- **SSL/TLS**: Always use HTTPS in production
- **Logging**: Avoid logging sensitive authentication tokens
- **CORS**: Configure CORS origins appropriately
- **Environment Variables**: Use secure environment variable management

## 📋 Requirements

### Core Dependencies
- Python 3.11+
- `python-gssapi` - Kerberos/GSSAPI authentication
- `ldap3` - LDAP/Active Directory integration
- `msal` - Microsoft Authentication Library
- `cryptography` - Cryptographic operations

### Framework Dependencies (Optional)
- `fastapi` - FastAPI framework support
- `flask` - Flask framework support
- `django` - Django framework support

## 🚀 Production Deployment

### System Service (systemd)
```ini
[Unit]
Description=Auth Middleware Service
After=network.target

[Service]
Type=simple
User=your-service-user
WorkingDirectory=/opt/auth-middleware
Environment=AUTH_KERBEROS_ENABLED=true
Environment=AUTH_KERBEROS_KEYTAB_PATH=/opt/auth-middleware/service.keytab
ExecStart=/opt/auth-middleware/venv/bin/python -m uvicorn main:app --host 0.0.0.0 --port 8000
Restart=always

[Install]
WantedBy=multi-user.target
```

### Docker
```dockerfile
FROM python:3.11-slim

WORKDIR /app
COPY . .
RUN pip install -e .[fastapi]

EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
```

## 📄 License

MIT License - see [LICENSE](LICENSE) file for details.

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests
5. Submit a pull request

## 📞 Support

For issues and questions:
1. Check the examples in the `examples/` directory
2. Review the test suite in `tests/`
3. Open an issue on GitHub

---

**Built with ❤️ for enterprise authentication needs**
