from localvulnai.cli import _parse_headers
from localvulnai.utils.exitcode import should_fail
from localvulnai.models.finding import Finding, Severity


def test_parse_headers_and_cookie():
    result = _parse_headers(
        ["Authorization: Bearer example-token", "X-Test: value:with:colons"],
        "session=example",
    )

    assert result == {
        "Authorization": "Bearer example-token",
        "X-Test": "value:with:colons",
        "Cookie": "session=example",
    }


def test_parse_headers_without_values():
    assert _parse_headers(None, None) == {}


def test_should_fail_only_at_or_above_threshold():
    low = Finding(
        title="Informational",
        severity=Severity.LOW,
        description="Test",
        location="fixture.py",
    )
    high = Finding(
        title="High severity",
        severity=Severity.HIGH,
        description="Test",
        location="fixture.py",
    )

    assert should_fail([low], "high") is False
    assert should_fail([high], "high") is True
    assert should_fail([high], None) is False
