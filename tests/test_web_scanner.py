from unittest.mock import MagicMock

from localvulnai.scanners.web_scanner import WebScanner


def test_web_scanner_passes_auth_headers(monkeypatch):
    response = MagicMock()
    response.headers = {
        "content-security-policy": "default-src 'self'",
        "x-frame-options": "DENY",
        "strict-transport-security": "max-age=31536000",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
        "permissions-policy": "camera=()",
    }

    client = MagicMock()
    client.__enter__.return_value.get.return_value = response
    client_factory = MagicMock(return_value=client)
    monkeypatch.setattr("localvulnai.scanners.web_scanner.httpx.Client", client_factory)

    scanner = WebScanner(
        "https://example.test/",
        headers={"Authorization": "Bearer test-token"},
    )
    findings = scanner.scan()

    client_factory.assert_called_once_with(timeout=15.0, follow_redirects=True)
    client.__enter__.return_value.get.assert_called_once_with(
        "https://example.test",
        headers={"Authorization": "Bearer test-token"},
    )
    assert findings == []


def test_web_scanner_reports_missing_security_headers(monkeypatch):
    response = MagicMock()
    response.headers = {}
    client = MagicMock()
    client.__enter__.return_value.get.return_value = response
    monkeypatch.setattr(
        "localvulnai.scanners.web_scanner.httpx.Client",
        MagicMock(return_value=client),
    )

    findings = WebScanner("https://example.test").scan()
    titles = {finding.title for finding in findings}

    assert "Missing Content-Security-Policy header" in titles
    assert "Missing HSTS header" in titles
