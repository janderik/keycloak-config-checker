# Keycloak Config Checker

Validate Keycloak realm configuration for security misconfigurations.

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## Features

- **SSL/TLS validation** — Check if HTTPS is enforced
- **Password policy** — Verify password complexity requirements
- **Token lifespan** — Check session and token timeouts
- **Brute force protection** — Verify rate limiting is enabled
- **OIDC settings** — Validate client configurations
- **CORS policy** — Check for wildcard origins
- **Session management** — Verify session timeouts
- **Email settings** — Check SMTP and verification settings

## Installation

```bash
git clone https://github.com/janderik/keycloak-config-checker.git
cd keycloak-config-checker
python keycloak_checker.py --help
```

No dependencies required — pure Python 3.10+.

## Usage

### Check a realm export
```bash
python keycloak_checker.py -f realm-export.json
```

### JSON output
```bash
python keycloak_checker.py -f realm-export.json --format json
```

### Save results
```bash
python keycloak_checker.py -f realm-export.json -o results.txt
```

## How to Export Realm Configuration

1. Go to Keycloak Admin Console
2. Select your realm
3. Go to **Realm Settings** → **Actions** → **Export**
4. Download the JSON file

Or use the CLI:
```bash
# Using keycloak config
kc.sh export --dir /tmp/export --realm my-realm
```

## Example Output

```
=== Keycloak Security Configuration Check ===

Security Score: 75/100 (Grade: C)
Issues Found: 4
  Critical: 0
  High: 1
  Medium: 2
  Low: 1
  Info: 0

--- Security Issues ---

[HIGH] authentication: bruteForceProtected
  Issue: Brute force protection is disabled
  Fix: Enable brute force protection to prevent credential stuffing
  Ref: https://www.keycloak.org/docs/latest/server_admin/#_performing_user_actions

[MEDIUM] password: passwordPolicy.length
  Issue: Minimum password length is only 8 characters
  Fix: Set minimum length to at least 12 characters (OWASP recommendation)

[MEDIUM] token: ssoSessionIdleTimeout
  Issue: SSO session idle timeout is 3600s (60min)
  Fix: Consider reducing to 30 minutes or less for sensitive applications

[LOW] email: smtpServer
  Issue: No SMTP server configured
  Fix: Configure SMTP server for email verification and password reset
```

## Security Checks

### Critical Issues
- SSL disabled entirely
- Wildcard CORS origins

### High Issues
- Brute force protection disabled
- No password policy
- Public clients without redirect URIs
- Wildcard CORS

### Medium Issues
- Weak password policy
- Long token lifespans
- Email verification disabled
- Default admin roles

### Low Issues
- No SMTP configured
- Offline session max lifespan not enabled

## Use Cases

- **Security audits** — Quickly assess Keycloak configuration
- **CI/CD integration** — Validate configs before deployment
- **Compliance checks** — Ensure password and session policies
- **Penetration testing** — Identify misconfigurations

## Contributing

Contributions welcome! Please open an issue first to discuss what you'd like to add.

## License

MIT
