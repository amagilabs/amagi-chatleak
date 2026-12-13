import pytest

from amagi_chatleak.patterns import scan_text
from amagi_chatleak.util import is_placeholder, mask, shannon_entropy
from helpers import KINDS, embed, fake, rs, rule_of


@pytest.mark.parametrize("kind", KINDS)
def test_positive_each_pattern(kind):
    secret = fake(kind, 7)
    hits = scan_text("note: " + embed(kind, secret) + " end")
    assert [h.rule for h in hits] == [rule_of(kind)]
    assert hits[0].secret == secret


@pytest.mark.parametrize("kind", ["aws-access-key", "github-token", "github-pat", "stripe-key",
                                  "openai-key", "anthropic-key", "slack-token", "google-api-key"])
def test_negative_truncated_prefix_only(kind):
    secret = fake(kind, 3)
    assert scan_text("prefix only: " + secret[:6]) == []


def test_negative_plain_prose():
    assert scan_text("The password field is required and the token expires soon.") == []


def test_private_key_header_alone_is_not_a_finding():
    assert scan_text("grep for -----BEGIN " + "RSA PRIVATE KEY----- in files") == []


def test_private_key_jsonl_escaped_form_matches():
    k = fake("private-key", 2)
    escaped = k.replace("\n", "\\n")
    assert [h.rule for h in scan_text("raw " + escaped)] == ["private-key"]


def test_anthropic_not_reported_as_openai():
    hits = scan_text(fake("anthropic-key", 4))
    assert [h.rule for h in hits] == ["anthropic-key"]


def test_db_url_not_double_reported_as_password():
    pw = fake("db-url-password", 5)
    hits = scan_text("mysql://root:" + pw + "@host/db?password=" + pw)
    assert hits[0].rule == "db-url-password"
    assert hits[0].secret == pw


@pytest.mark.parametrize("scheme", ["postgres", "postgresql", "mysql", "mongodb", "mongodb+srv", "redis", "amqp"])
def test_db_schemes(scheme):
    pw = rs(9, 12)
    hits = scan_text(scheme + "://u:" + pw + "@h:1/x")
    assert len(hits) == 1 and hits[0].secret == pw


def test_db_url_without_password_ignored():
    assert scan_text("postgres://localhost:5432/mydb") == []


def test_password_assign_ignores_code_references():
    assert scan_text("password = os.environ['DB_PASS']") == []
    assert scan_text("password=getpass.getpass()") == []
    assert scan_text("password: ${DB_PASSWORD_VALUE}") == []


def test_password_assign_json_style():
    pw = rs(11, 14)
    hits = scan_text('{"password": "' + pw + '"}')
    assert [h.secret for h in hits] == [pw]


# --- entropy guard and placeholders ---------------------------------------

def test_entropy_values():
    assert shannon_entropy("") == 0
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("abcd") == pytest.approx(2.0)


def test_entropy_guard_drops_low_entropy_token():
    low = "sk" + "-" + "abcd" * 12
    assert scan_text(low) == []
    assert len(scan_text(low, min_entropy=None)) == 1


def test_min_entropy_threshold_adjustable():
    low = "sk" + "-" + "abcd" * 12
    assert len(scan_text(low, min_entropy=1.5)) == 1


@pytest.mark.parametrize("s", [
    "AK" + "IAIOSFODNN7EXAMPLE", "sk" + "-" + "x" * 40, "your_api_key_here_12345",
    "ghp_" + "*" * 36, "<token-goes-here>", "${API_TOKEN}", "changeme123", "REDACTED-value",
    "aaaaaaaaaaaa",
])
def test_placeholders_detected(s):
    assert is_placeholder(s)


def test_placeholder_secrets_not_flagged():
    assert scan_text("AK" + "IAIOSFODNN7EXAMPLE") == []
    assert scan_text("password=your_password_here") == []
    assert scan_text("password=xxxxxxxxxx") == []
    assert scan_text("OPENAI_API_KEY=sk" + "-" + "x" * 40) == []
    assert scan_text("[REDACTED:github-token]") == []


def test_real_looking_not_placeholder():
    assert not is_placeholder(fake("github-token", 1))


# --- masking ---------------------------------------------------------------

def test_mask_long_hides_middle():
    s = fake("github-token", 1)
    m = mask(s)
    assert s not in m and m.startswith(s[:4]) and "len %d" % len(s) in m


def test_mask_short_shows_nothing():
    m = mask("hunter2xyz")
    assert "hunter" not in m and "len 10" in m
