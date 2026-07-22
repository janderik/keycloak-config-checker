import pytest
import json
import tempfile
from pathlib import Path
from keycloak_checker import KeycloakConfigChecker, CheckResult


@pytest.fixture
def secure_realm():
    return {
        "realm": "test",
        "sslRequired": "all",
        "bruteForceProtected": True,
        "maxLoginFailures": 5,
        "passwordPolicy": "length(12) and upperCase(1) and lowerCase(1) and digits(1)",
        "ssoSessionIdleTimeout": 1800,
        "ssoSessionMaxLifespan": 86400,
        "verifyEmail": True,
        "resetPasswordAllowed": True,
        "smtpServer": {"host": "smtp.example.com"},
        "clients": [
            {
                "clientId": "myapp",
                "publicClient": False,
                "protocol": "openid-connect",
                "standardFlowEnabled": True,
                "redirectUris": ["https://myapp.example.com/callback"],
            }
        ],
        "roles": [{"name": "user"}],
    }


@pytest.fixture
def insecure_realm():
    return {
        "realm": "insecure",
        "sslRequired": "none",
        "bruteForceProtected": False,
        "passwordPolicy": "length(6)",
        "ssoSessionIdleTimeout": 3600,
        "ssoSessionMaxLifespan": 604800,
        "verifyEmail": False,
        "resetPasswordAllowed": False,
        "smtpServer": {},
        "allowedCorsOrigins": ["*"],
        "clients": [
            {
                "clientId": "public-app",
                "publicClient": True,
                "protocol": "openid-connect",
                "standardFlowEnabled": False,
                "redirectUris": [],
            }
        ],
        "roles": [{"name": "admin"}, {"name": "realm-admin"}],
    }


@pytest.fixture
def temp_json_file(tmp_path, secure_realm):
    file = tmp_path / "realm.json"
    file.write_text(json.dumps(secure_realm))
    return str(file)


@pytest.fixture
def temp_insecure_file(tmp_path, insecure_realm):
    file = tmp_path / "insecure.json"
    file.write_text(json.dumps(insecure_realm))
    return str(file)


def test_load_valid_config(temp_json_file):
    checker = KeycloakConfigChecker(config_file=temp_json_file)
    assert checker.load_config() is True
    assert checker.realm_config["realm"] == "test"


def test_load_invalid_config(tmp_path):
    file = tmp_path / "bad.json"
    file.write_text("not valid json {{{")
    checker = KeycloakConfigChecker(config_file=str(file))
    assert checker.load_config() is False


def test_load_nonexistent_file():
    checker = KeycloakConfigChecker(config_file="/nonexistent/file.json")
    assert checker.load_config() is False


def test_secure_config_high_score(temp_json_file):
    checker = KeycloakConfigChecker(config_file=temp_json_file)
    checker.load_config()
    result = checker.check_all()
    assert result.score >= 70


def test_insecure_config_low_score(temp_insecure_file):
    checker = KeycloakConfigChecker(config_file=temp_insecure_file)
    checker.load_config()
    result = checker.check_all()
    assert result.score <= 50


def test_ssl_check_catches_disabled(temp_insecure_file):
    checker = KeycloakConfigChecker(config_file=temp_insecure_file)
    checker.load_config()
    result = checker.check_all()
    ssl_issues = [i for i in result.issues if i.category == "ssl"]
    assert len(ssl_issues) > 0


def test_brute_force_check(temp_insecure_file):
    checker = KeycloakConfigChecker(config_file=temp_insecure_file)
    checker.load_config()
    result = checker.check_all()
    brute_issues = [i for i in result.issues if i.category == "bruteForce" or i.field == "bruteForceProtected"]
    assert len(brute_issues) > 0


def test_password_policy_check(temp_insecure_file):
    checker = KeycloakConfigChecker(config_file=temp_insecure_file)
    checker.load_config()
    result = checker.check_all()
    password_issues = [i for i in result.issues if i.category == "password"]
    assert len(password_issues) > 0


def test_cors_wildcard_check(temp_insecure_file):
    checker = KeycloakConfigChecker(config_file=temp_insecure_file)
    checker.load_config()
    result = checker.check_all()
    cors_issues = [i for i in result.issues if i.category == "cors"]
    assert len(cors_issues) > 0


def test_no_issues_on_perfect_config(tmp_path):
    perfect = {
        "realm": "perfect",
        "sslRequired": "all",
        "bruteForceProtected": True,
        "maxLoginFailures": 5,
        "passwordPolicy": "length(16) and upperCase(1) and lowerCase(1) and digits(1) and specialChars(1)",
        "ssoSessionIdleTimeout": 900,
        "ssoSessionMaxLifespan": 43200,
        "verifyEmail": True,
        "resetPasswordAllowed": True,
        "smtpServer": {"host": "smtp.example.com"},
        "allowedCorsOrigins": ["https://myapp.example.com"],
        "clients": [
            {
                "clientId": "secure-app",
                "publicClient": False,
                "protocol": "openid-connect",
                "standardFlowEnabled": True,
                "redirectUris": ["https://myapp.example.com/callback"],
            }
        ],
        "roles": [{"name": "user"}],
    }
    file = tmp_path / "perfect.json"
    file.write_text(json.dumps(perfect))
    checker = KeycloakConfigChecker(config_file=str(file))
    checker.load_config()
    result = checker.check_all()
    critical_high = [i for i in result.issues if i.severity in ("critical", "high")]
    assert len(critical_high) == 0


def test_score_starts_at_100(temp_json_file):
    checker = KeycloakConfigChecker(config_file=temp_json_file)
    checker.load_config()
    result = CheckResult(config_file="test")
    assert result.score == 100


def test_severity_penalties():
    result = CheckResult(config_file="test")
    result.add_issue("critical", "test", "field", "msg", "rec")
    assert result.score == 75
    result.add_issue("high", "test", "field", "msg", "rec")
    assert result.score == 60
    result.add_issue("medium", "test", "field", "msg", "rec")
    assert result.score == 50
    result.add_issue("low", "test", "field", "msg", "rec")
    assert result.score == 45


def test_summary_counts():
    result = CheckResult(config_file="test")
    result.add_issue("critical", "test", "field", "msg", "rec")
    result.add_issue("high", "test", "field", "msg", "rec")
    result.add_issue("medium", "test", "field", "msg", "rec")
    summary = result.summary()
    assert summary["critical"] == 1
    assert summary["high"] == 1
    assert summary["medium"] == 1


def test_list_config(tmp_path):
    data = [{"realm": "test", "sslRequired": "all"}]
    file = tmp_path / "list.json"
    file.write_text(json.dumps(data))
    checker = KeycloakConfigChecker(config_file=str(file))
    assert checker.load_config() is True
    assert checker.realm_config["realm"] == "test"


def test_empty_config(tmp_path):
    file = tmp_path / "empty.json"
    file.write_text("{}")
    checker = KeycloakConfigChecker(config_file=str(file))
    assert checker.load_config() is True
    result = checker.check_all()
    assert len(result.issues) > 0


def test_format_results(temp_insecure_file):
    from keycloak_checker import format_results
    checker = KeycloakConfigChecker(config_file=temp_insecure_file)
    checker.load_config()
    result = checker.check_all()
    output = format_results(result)
    assert "Security Score" in output
    assert "Issues Found" in output
