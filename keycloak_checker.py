#!/usr/bin/env python3
"""
Keycloak Config Checker - Validate Keycloak realm configuration for security issues.

Features:
- Validate realm JSON export files
- Check for security misconfigurations
- Verify OIDC/OAuth2 settings
- Check password policies
- Validate token lifespan settings
- Detect common vulnerabilities

Usage:
    python keycloak_checker.py -f realm-export.json
    python keycloak_checker.py -f realm-export.json --format json
    python keycloak_checker.py -f realm-export.json --check all
"""

import re
import sys
import json
import argparse
from pathlib import Path
from dataclasses import dataclass, field
from typing import Any
from collections import Counter


@dataclass
class SecurityIssue:
    severity: str  # critical, high, medium, low, info
    category: str
    field: str
    message: str
    recommendation: str
    reference: str = ""


@dataclass
class CheckResult:
    config_file: str
    issues: list[SecurityIssue] = field(default_factory=list)
    score: int = 100

    def add_issue(self, severity: str, category: str, field: str, message: str, recommendation: str, reference: str = ""):
        self.issues.append(SecurityIssue(severity, category, field, message, recommendation, reference))
        penalties = {"critical": 25, "high": 15, "medium": 10, "low": 5, "info": 0}
        self.score = max(0, self.score - penalties.get(severity, 0))

    def summary(self) -> dict:
        counts = Counter(i.severity for i in self.issues)
        return {
            "score": self.score,
            "critical": counts.get("critical", 0),
            "high": counts.get("high", 0),
            "medium": counts.get("medium", 0),
            "low": counts.get("low", 0),
            "info": counts.get("info", 0),
        }


class KeycloakConfigChecker:
    def __init__(self, config_file: str | None = None):
        self.config_file = Path(config_file) if config_file else None
        self.realm_config: dict = {}

    def load_config(self) -> bool:
        if not self.config_file or not self.config_file.exists():
            return False

        try:
            with open(self.config_file, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, list):
                    self.realm_config = data[0] if data else {}
                else:
                    self.realm_config = data
            return True
        except json.JSONDecodeError as e:
            print(f"Error parsing JSON: {e}", file=sys.stderr)
            return False

    def check_all(self) -> CheckResult:
        result = CheckResult(config_file=str(self.config_file))

        self._check_ssl(result)
        self._check_authentication(result)
        self._check_password_policy(result)
        self._check_token_lifespan(result)
        self._check_brute_force(result)
        self._check_session(result)
        self._check_oidc(result)
        self._check_cors(result)
        self._check_email(result)
        self._check_admin(result)

        return result

    def _check_ssl(self, result: CheckResult):
        realm = self.realm_config

        if not realm.get("sslRequired", True):
            result.add_issue(
                "critical", "ssl", "sslRequired",
                "SSL is not required for this realm",
                "Set sslRequired to 'external' or 'all' to enforce HTTPS",
                "https://www.keycloak.org/docs/latest/server_admin/#_ssl"
            )

        if realm.get("sslRequired") == "none":
            result.add_issue(
                "critical", "ssl", "sslRequired",
                "SSL is explicitly disabled (set to 'none')",
                "Change sslRequired to 'external' at minimum",
                "https://www.keycloak.org/docs/latest/server_admin/#_ssl"
            )

    def _check_authentication(self, result: CheckResult):
        realm = self.realm_config
        brute_force = realm.get("bruteForceProtected", False)

        if not brute_force:
            result.add_issue(
                "high", "authentication", "bruteForceProtected",
                "Brute force protection is disabled",
                "Enable brute force protection to prevent credential stuffing",
                "https://www.keycloak.org/docs/latest/server_admin/#_performing_user_actions"
            )

        flows = realm.get("authenticationFlows", [])
        for flow in flows:
            if flow.get("alias", "").lower() == "browser" and not flow.get("authenticationExecutions"):
                result.add_issue(
                    "medium", "authentication", f"authenticationFlows.{flow.get('alias')}",
                    "Browser flow has no authentication executions",
                    "Ensure the browser flow has proper authentication steps"
                )

    def _check_password_policy(self, result: CheckResult):
        realm = self.realm_config
        password_policy = realm.get("passwordPolicy", "")

        if not password_policy:
            result.add_issue(
                "high", "password", "passwordPolicy",
                "No password policy configured",
                "Configure a password policy with minimum length and complexity requirements",
                "https://www.keycloak.org/docs/latest/server_admin/#_password-policies"
            )
            return

        if "length" in password_policy:
            length_match = re.search(r'length\((\d+)\)', password_policy)
            if length_match:
                min_length = int(length_match.group(1))
                if min_length < 8:
                    result.add_issue(
                        "high", "password", "passwordPolicy.length",
                        f"Minimum password length is only {min_length} characters",
                        "Set minimum length to at least 12 characters (OWASP recommendation)",
                        "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html"
                    )
                elif min_length < 12:
                    result.add_issue(
                        "medium", "password", "passwordPolicy.length",
                        f"Minimum password length is {min_length} characters",
                        "Consider increasing to 12+ characters for better security"
                    )

        if "upperCase" not in password_policy:
            result.add_issue(
                "medium", "password", "passwordPolicy.upperCase",
                "No uppercase character requirement in password policy",
                "Add upperCase(1) to password policy"
            )

        if "lowerCase" not in password_policy:
            result.add_issue(
                "medium", "password", "passwordPolicy.lowerCase",
                "No lowercase character requirement in password policy",
                "Add lowerCase(1) to password policy"
            )

        if "digits" not in password_policy:
            result.add_issue(
                "medium", "password", "passwordPolicy.digits",
                "No digit requirement in password policy",
                "Add digits(1) to password policy"
            )

        if "specialChars" not in password_policy:
            result.add_issue(
                "low", "password", "passwordPolicy.specialChars",
                "No special character requirement in password policy",
                "Consider adding specialChars(1) for stronger passwords"
            )

    def _check_token_lifespan(self, result: CheckResult):
        realm = self.realm_config

        sso_session_idle = realm.get("ssoSessionIdleTimeout", 1800)
        sso_session_max = realm.get("ssoSessionMaxLifespan", 36000)

        if sso_session_idle > 1800:
            result.add_issue(
                "medium", "token", "ssoSessionIdleTimeout",
                f"SSO session idle timeout is {sso_session_idle}s ({sso_session_idle//60}min)",
                "Consider reducing to 30 minutes or less for sensitive applications",
                "https://www.keycloak.org/docs/latest/server_admin/#_timeouts"
            )

        if sso_session_max > 86400:
            result.add_issue(
                "medium", "token", "ssoSessionMaxLifespan",
                f"SSO session max lifespan is {sso_session_max}s ({sso_session_max//3600}h)",
                "Consider reducing to 24 hours or less"
            )

        access_code_lifespan = realm.get("accessCodeLifespan", 60)
        if access_code_lifespan > 120:
            result.add_issue(
                "low", "token", "accessCodeLifespan",
                f"Access code lifespan is {access_code_lifespan}s",
                "Consider reducing to 60 seconds or less"
            )

        client_session_idle = realm.get("clientSessionIdleTimeout", 0)
        if client_session_idle == 0:
            result.add_issue(
                "info", "token", "clientSessionIdleTimeout",
                "Client session idle timeout is not set (defaults to SSO session idle)",
                "Consider setting explicit client session idle timeout"
            )

    def _check_brute_force(self, result: CheckResult):
        realm = self.realm_config

        if realm.get("bruteForceProtected"):
            max_login_failures = realm.get("maxLoginFailures", 0)
            wait_increment = realm.get("waitIncrementSeconds", 60)
            quick_login = realm.get("quickLoginCheckMilliSeconds", 1000)
            min_quick_login = realm.get("minimumQuickLoginWaitSeconds", 60)
            max_failure_wait = realm.get("maxFailureWaitSeconds", 900)
            failure_reset = realm.get("failureResetTimeSeconds", 43200)

            if max_login_failures == 0:
                result.add_issue(
                    "high", "bruteForce", "maxLoginFailures",
                    "Max login failures is set to 0 (unlimited attempts)",
                    "Set maxLoginFailures to a reasonable value (e.g., 5-10)"
                )

            if max_login_failures > 20:
                result.add_issue(
                    "medium", "bruteForce", "maxLoginFailures",
                    f"Max login failures is very high ({max_login_failures})",
                    "Consider reducing to 10 or fewer"
                )

    def _check_session(self, result: CheckResult):
        realm = self.realm_config

        offline_session_idle = realm.get("offlineSessionIdleTimeout", 2592000)
        if offline_session_idle > 2592000:
            result.add_issue(
                "medium", "session", "offlineSessionIdleTimeout",
                f"Offline session idle timeout is {offline_session_idle}s ({offline_session_idle//86400}d)",
                "Consider reducing offline session idle timeout for better security"
            )

        offline_session_max = realm.get("offlineSessionMaxLifespanEnabled", False)
        if not offline_session_max:
            result.add_issue(
                "low", "session", "offlineSessionMaxLifespanEnabled",
                "Offline session max lifespan is not enabled",
                "Enable offline session max lifespan to prevent indefinite sessions"
            )

    def _check_oidc(self, result: CheckResult):
        realm = self.realm_config

        clients = realm.get("clients", [])
        for client in clients:
            client_id = client.get("clientId", "unknown")

            if client.get("publicClient") and not client.get("redirectUris"):
                result.add_issue(
                    "high", "oidc", f"clients.{client_id}.redirectUris",
                    f"Public client '{client_id}' has no redirect URIs configured",
                    "Configure redirect URIs to prevent open redirect attacks",
                    "https://datatracker.ietf.org/doc/html/rfc6749#section-10.12"
                )

            if client.get("publicClient"):
                result.add_issue(
                    "medium", "oidc", f"clients.{client_id}.publicClient",
                    f"Client '{client_id}' is a public client (no secret)",
                    "Consider using confidential client with client secret for better security"
                )

            if not client.get("protocol") or client.get("protocol") == "openid-connect":
                if not client.get("standardFlowEnabled"):
                    result.add_issue(
                        "info", "oidc", f"clients.{client_id}.standardFlowEnabled",
                        f"Authorization code flow is not enabled for client '{client_id}'",
                        "Enable standard flow for OIDC authorization code flow"
                    )

    def _check_cors(self, result: CheckResult):
        realm = self.realm_config

        if realm.get("allowedCorsOrigins"):
            origins = realm.get("allowedCorsOrigins", [])
            if "*" in origins:
                result.add_issue(
                    "high", "cors", "allowedCorsOrigins",
                    "CORS allows all origins (*)",
                    "Remove wildcard and specify allowed origins explicitly"
                )

    def _check_email(self, result: CheckResult):
        realm = self.realm_config

        if not realm.get("smtpServer"):
            result.add_issue(
                "low", "email", "smtpServer",
                "No SMTP server configured",
                "Configure SMTP server for email verification and password reset"
            )

        if realm.get("verifyEmail") is False:
            result.add_issue(
                "medium", "email", "verifyEmail",
                "Email verification is not required",
                "Enable verifyEmail to ensure users have valid email addresses"
            )

        if realm.get("resetPasswordAllowed") is False:
            result.add_issue(
                "medium", "email", "resetPasswordAllowed",
                "Password reset is not allowed",
                "Enable resetPasswordAllowed to allow users to reset their passwords"
            )

    def _check_admin(self, result: CheckResult):
        realm = self.realm_config

        roles = realm.get("roles", [])
        admin_roles = [r for r in roles if "admin" in r.get("name", "").lower()]

        if not admin_roles:
            result.add_issue(
                "info", "admin", "roles",
                "No explicit admin roles found",
                "Consider defining explicit admin roles with least privilege"
            )

        for role in admin_roles:
            if role.get("name", "").lower() in ("admin", "realm-admin", "master"):
                result.add_issue(
                    "medium", "admin", f"roles.{role.get('name')}",
                    f"Default admin role '{role.get('name')}' may have excessive privileges",
                    "Create custom admin roles with specific permissions instead"
                )


def format_results(result: CheckResult) -> str:
    lines = []
    lines.append("=== Keycloak Security Configuration Check ===")
    lines.append("")

    summary = result.summary()
    score = summary["score"]

    if score >= 80:
        grade = "A"
    elif score >= 60:
        grade = "B"
    elif score >= 40:
        grade = "C"
    elif score >= 20:
        grade = "D"
    else:
        grade = "F"

    lines.append(f"Security Score: {score}/100 (Grade: {grade})")
    lines.append(f"Issues Found: {len(result.issues)}")
    lines.append(f"  Critical: {summary['critical']}")
    lines.append(f"  High: {summary['high']}")
    lines.append(f"  Medium: {summary['medium']}")
    lines.append(f"  Low: {summary['low']}")
    lines.append(f"  Info: {summary['info']}")
    lines.append("")

    if result.issues:
        lines.append("--- Security Issues ---")
        lines.append("")

        for issue in sorted(result.issues, key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(x.severity, 5)):
            severity_icon = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info": "INFO"}.get(issue.severity, "UNKNOWN")
            lines.append(f"[{severity_icon}] {issue.category}: {issue.field}")
            lines.append(f"  Issue: {issue.message}")
            lines.append(f"  Fix: {issue.recommendation}")
            if issue.reference:
                lines.append(f"  Ref: {issue.reference}")
            lines.append("")

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="Check Keycloak realm configuration for security issues"
    )
    parser.add_argument("-f", "--file", required=True, help="Keycloak realm export JSON file")
    parser.add_argument("-o", "--output", help="Output file path")
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )

    args = parser.parse_args()

    checker = KeycloakConfigChecker(config_file=args.file)

    if not checker.load_config():
        print(f"Error: Could not load config file: {args.file}", file=sys.stderr)
        sys.exit(1)

    result = checker.check_all()

    if args.format == "json":
        output = json.dumps({
            "config_file": result.config_file,
            "summary": result.summary(),
            "issues": [
                {
                    "severity": i.severity,
                    "category": i.category,
                    "field": i.field,
                    "message": i.message,
                    "recommendation": i.recommendation,
                    "reference": i.reference,
                }
                for i in result.issues
            ],
        }, indent=2)
    else:
        output = format_results(result)

    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
        print(f"Results saved to {args.output}", file=sys.stderr)
    else:
        print(output)


if __name__ == "__main__":
    main()
