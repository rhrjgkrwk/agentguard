import pytest

from agentguard import GuardEngine, mask_value, shannon_entropy
from agentguard.validators import kr_rrn, luhn


def scan(engine, text):
    return engine.scan_text(text)


SECRET_CASES = [
    ("AWS access key", "aws_key = AKIAIOSFODNN7EXAMPLE", "secret.aws_access_key_id"),
    ("OpenAI key", "OPENAI_API_KEY=sk-proj-AbCdEfGhIjKlMnOpQrStUv1234", "secret.openai_api_key"),
    ("Anthropic key", "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWx", "secret.anthropic_api_key"),
    ("GitHub token", "token: ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789", "secret.github_token"),
    ("GitHub fine-grained", "github_pat_11ABCDEFG0123456789_abcdefghijklmnop", "secret.github_token"),
    ("GitLab token", "glpat-AbCdEfGhIjKlMnOpQrSt", "secret.gitlab_token"),
    ("Slack token", "xoxb-123456789012-AbCdEfGhIjKl", "secret.slack_token"),
    ("Google API key", "key=AIzaSyA1234567890abcdefghijklmnopqrstuv", "secret.google_api_key"),
    ("Stripe key", "sk_live_\u0041bCdEfGhIjKlMnOpQrStUvWx", "secret.stripe_key"),
    ("Private key", "-----BEGIN OPENSSH PRIVATE KEY-----\nabc", "secret.private_key_block"),
    ("npm token", "npm_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789", "secret.npm_token"),
    ("Hugging Face", "hf_AbCdEfGhIjKlMnOpQrStUvWxYz0123", "secret.huggingface_token"),
    ("SendGrid", "SG.\u0041bCdEfGhIjKlMnOpQrStUv.AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg", "secret.sendgrid_key"),
    ("Twilio", "SK\u0030123456789abcdef0123456789abcdef", "secret.twilio_key"),
    (
        "Database URL",
        "DATABASE_URL=postgres://admin:hunter2secret@db.internal:5432/app",
        "secret.database_url",
    ),
    ("Azure key", "AccountKey=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGh==", "secret.azure_account_key"),
    (
        "Bearer token",
        "Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345",
        "secret.bearer_header",
    ),
    ("JWT", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "secret.jwt"),
]


@pytest.mark.parametrize("label,payload,rule_id", SECRET_CASES, ids=[case[0] for case in SECRET_CASES])
def test_secret_rules_fire(engine, label, payload, rule_id):
    result = scan(engine, payload)
    assert rule_id in result.rule_ids, (label, result.rule_ids)


def test_all_known_secrets_block(engine):
    for label, payload, _ in SECRET_CASES:
        result = scan(engine, payload)
        if label in ("JWT",):
            assert result.decision == "warn"
            continue
        assert result.decision == "block", (label, result.rule_ids)


def test_generic_credential_assignment_warns(engine):
    result = scan(engine, 'password = "hunter2hunter2"')
    assert "secret.generic_assignment" in result.rule_ids
    assert result.decision == "warn"


def test_placeholder_credentials_are_ignored(engine):
    for payload in (
        'password = "your_password_here"',
        'api_key = "sk-test-your-key"',
        'secret = "${VAULT_SECRET}"',
        'token = "<REDACTED>"',
    ):
        result = scan(engine, payload)
        assert result.decision == "allow", (payload, result.rule_ids)


def test_env_plaintext_assignment_warns(engine):
    result = scan(engine, "STRIPE_TOKEN=abcd1234efgh5678")
    assert "secret.env_plaintext" in result.rule_ids


def test_high_entropy_string_warns(engine):
    result = scan(engine, "blob = dGhpc0lzQVZlcnlMb25nUmFuZG9tU3RyaW5nMTIzNDU2")
    assert "secret.high_entropy" in result.rule_ids


def test_low_entropy_long_text_is_not_flagged(engine):
    result = scan(engine, "the quick brown fox jumps over the lazy dog every morning at nine")
    assert "secret.high_entropy" not in result.rule_ids


def test_entropy_helper_is_stable():
    assert shannon_entropy("aaaa") == 0.0
    assert round(shannon_entropy("abcd"), 2) == 2.0


def valid_rrn(birth="900101", gender="1", body="23456"):
    digits = birth + gender + body
    weights = (2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5)
    total = sum(int(digit) * weight for digit, weight in zip(digits, weights))
    check = (11 - (total % 11)) % 10
    return digits + str(check)


def test_korean_rrn_with_separator_blocks(engine):
    value = valid_rrn()
    assert kr_rrn(value) is True or kr_rrn(f"{value[:6]}-{value[6:]}")
    result = scan(engine, f"수령인 주민번호 {value[:6]}-{value[6:]}")
    assert "pii.kr_rrn" in result.rule_ids
    assert result.decision == "block"


def test_korean_rrn_checksum_validates():
    value = valid_rrn()
    assert kr_rrn(value) is True
    broken = value[:-1] + str((int(value[-1]) + 1) % 10)
    assert kr_rrn(broken) is False


def test_invalid_rrn_without_separator_is_ignored(engine):
    value = "2401011234567"
    if kr_rrn(value):
        pytest.skip("fixture happens to pass the checksum")
    result = scan(engine, f"order id {value}")
    assert "pii.kr_rrn" not in result.rule_ids


def test_credit_card_luhn(engine):
    assert luhn("4111111111111111") is True
    assert luhn("4111111111111112") is False
    result = scan(engine, "pay with 4111 1111 1111 1111 please")
    assert "pii.credit_card" in result.rule_ids
    assert result.decision == "block"


def test_invalid_card_number_is_ignored(engine):
    result = scan(engine, "reference 4111111111111112 for the invoice")
    assert "pii.credit_card" not in result.rule_ids


def test_amex_and_mastercard(engine):
    assert "pii.credit_card" in scan(engine, "378282246310005").rule_ids
    assert "pii.credit_card" in scan(engine, "5555555555554444").rule_ids


@pytest.mark.parametrize(
    "payload,rule_id",
    [
        ("010-1234-5678", "pii.kr_phone"),
        ("01012345678", "pii.kr_phone"),
        ("dev@company.io", "pii.email"),
        ("사업자번호 123-45-67890", "pii.kr_business_no"),
        ("SSN 123-45-6789", "pii.us_ssn"),
        ("IBAN DE89370400440532013000", "pii.iban"),
    ],
)
def test_pii_rules_fire(engine, payload, rule_id):
    result = scan(engine, payload)
    assert rule_id in result.rule_ids, result.rule_ids


def test_clean_text_is_allowed(engine):
    for payload in (
        "Reviewed the migration plan and scheduled the cutover for Friday.",
        "const total = items.length * 3;",
        "https://api.github.com/repos/rhrjgkrwk/agentguard/issues",
        "SELECT id, email FROM users WHERE id = 42;",
    ):
        result = scan(engine, payload)
        assert result.decision == "allow", (payload, result.rule_ids)


def test_masking_never_leaks_the_value(engine):
    secret = "AKIAIOSFODNN7EXAMPLE"
    result = scan(engine, f"key={secret}")
    assert secret not in result.redacted_text
    assert secret not in result.to_json()
    assert "\u2026" in result.redacted_text


def test_mask_value_modes():
    assert mask_value("short", "full") == "*****"
    assert mask_value("abcdefghij", "partial").endswith("ghij")
    assert mask_value("abcdef", "none") == "abcdef"


def test_severity_and_exit_code_follow_the_strongest_finding(engine):
    result = scan(engine, "contact dev@company.io and use AKIAIOSFODNN7EXAMPLE")
    assert result.decision == "block"
    assert result.exit_code == 2
    assert result.severity == "critical"
    assert "secret.aws_access_key_id" in result.rule_ids
    assert "pii.email" in result.rule_ids


def test_warn_only_keeps_exit_code_zero(engine):
    result = scan(engine, "010-1234-5678")
    assert result.decision == "warn"
    assert result.exit_code == 0


def test_max_findings_cap():
    engine = GuardEngine(max_findings=2)
    result = scan(engine, "AKIAIOSFODNN7EXAMPLE dev@company.io 4111111111111111")
    assert len(result.findings) == 2


def test_policy_override_can_allow_a_rule():
    from agentguard.policy import Policy

    policy = Policy.load()
    policy.data["overrides"] = {"pii.email": {"action": "allow"}}
    engine = GuardEngine(policy.ruleset(Policy.load().ruleset()))
    result = scan(engine, "dev@company.io")
    assert result.decision == "allow"


def test_policy_allowlist_suppresses_value():
    from agentguard.policy import Policy

    policy = Policy.load()
    policy.data["allowlist"] = [r"@company\.io"]
    engine = GuardEngine(policy.ruleset(Policy.load().ruleset()))
    assert scan(engine, "dev@company.io").decision == "allow"


def test_auto_context_detection(engine):
    assert engine.scan("DROP TABLE users;").context == "sql"
    assert engine.scan("rm -rf /").context == "command"
    assert engine.scan("hello there, a normal sentence").context == "text"


def test_result_serializes_to_json(engine):
    import json

    payload = json.loads(scan(engine, "AKIAIOSFODNN7EXAMPLE").to_json())
    assert payload["decision"] == "block"
    assert payload["exit_code"] == 2
    assert payload["findings"][0]["rule_id"] == "secret.aws_access_key_id"
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(payload)
