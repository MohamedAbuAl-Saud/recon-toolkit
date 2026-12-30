import pytest

from recon import headers as headers_module
from recon.headers import audit_headers, audit_url, fetch_headers, parse_cookie


class FakeHeaders:
    def __init__(self, mapping, cookies=None):
        self._mapping = mapping
        self._cookies = cookies or []

    def items(self):
        return self._mapping.items()

    def get_all(self, key):
        if key.lower() == "set-cookie":
            return self._cookies
        return None


class FakeResponse:
    def __init__(self, url, status, mapping, cookies=None):
        self._url = url
        self.status = status
        self.headers = FakeHeaders(mapping, cookies)

    def geturl(self):
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


HARDENED = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=()",
}


def record_for(mapping, url="https://example.com", status=200, cookies=None):
    return {
        "requested_url": url,
        "final_url": url,
        "status": status,
        "headers": {key.lower(): value for key, value in mapping.items()},
        "set_cookie": cookies or [],
        "https": url.startswith("https://"),
        "upgraded_to_https": False,
    }


def test_hardened_site_produces_no_high_or_medium_findings():
    findings = audit_headers(record_for(HARDENED))
    severities = {item["severity"] for item in findings}
    assert "high" not in severities
    assert "medium" not in severities


def test_missing_headers_are_reported():
    findings = audit_headers(record_for({"Server": "nginx/1.18.0"}))
    ids = {item["id"] for item in findings}
    assert "missing-content-security-policy" in ids
    assert "missing-strict-transport-security" in ids
    assert "missing-referrer-policy" in ids
    assert "banner-server" in ids


def test_weak_csp_and_short_hsts():
    mapping = dict(HARDENED)
    mapping["Content-Security-Policy"] = "default-src *; script-src 'unsafe-inline'"
    mapping["Strict-Transport-Security"] = "max-age=300"
    ids = {item["id"] for item in audit_headers(record_for(mapping))}
    assert "weak-csp" in ids
    assert "short-hsts" in ids


def test_cors_wildcard_with_credentials_is_high():
    mapping = dict(HARDENED)
    mapping["Access-Control-Allow-Origin"] = "*"
    mapping["Access-Control-Allow-Credentials"] = "true"
    findings = audit_headers(record_for(mapping))
    cors = [item for item in findings if item["id"] == "cors-wildcard-credentials"]
    assert cors and cors[0]["severity"] == "high"


def test_plain_http_without_redirect_is_high():
    mapping = dict(HARDENED)
    findings = audit_headers(record_for(mapping, url="http://example.com"))
    assert any(item["id"] == "no-https-redirect" and item["severity"] == "high" for item in findings)


def test_cookie_flags_are_checked():
    findings = audit_headers(record_for(HARDENED, cookies=["session=abc123; Path=/; HttpOnly"]))
    cookies = [item for item in findings if item["id"] == "cookie-flags"]
    assert cookies and "Secure" in cookies[0]["title"]


def test_parse_cookie_attributes():
    parsed = parse_cookie("sid=xyz; Secure; HttpOnly; SameSite=Lax")
    assert parsed["name"] == "sid"
    assert parsed["attributes"]["secure"] is True
    assert parsed["attributes"]["samesite"] == "Lax"


def test_fetch_headers_builds_record(monkeypatch):
    monkeypatch.setattr(
        headers_module, "urlopen",
        lambda request, timeout=15: FakeResponse("https://example.com/", 200, HARDENED),
    )
    record = fetch_headers("example.com")
    assert record["status"] == 200
    assert record["https"] is True
    assert record["headers"]["strict-transport-security"].startswith("max-age")


def test_fetch_headers_wraps_connection_errors(monkeypatch):
    def boom(request, timeout=15):
        raise OSError("connection refused")

    monkeypatch.setattr(headers_module, "urlopen", boom)
    with pytest.raises(Exception):
        fetch_headers("https://example.com")


def test_audit_url_returns_record_and_findings(monkeypatch):
    monkeypatch.setattr(
        headers_module, "urlopen",
        lambda request, timeout=15: FakeResponse("https://example.com/", 200, HARDENED),
    )
    result = audit_url("example.com")
    assert result["record"]["final_url"] == "https://example.com/"
    assert isinstance(result["findings"], list)
