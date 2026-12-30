from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .utils import ReconError

USER_AGENT = "recon-toolkit/1.0 (+https://github.com/MohamedAbu-Al-Saud/recon-toolkit)"

EXPECTED_HEADERS = [
    ("content-security-policy", "medium", "Content-Security-Policy", "Mitigates cross-site scripting and data injection."),
    ("strict-transport-security", "medium", "Strict-Transport-Security", "Forces browsers to use HTTPS for future requests."),
    ("x-frame-options", "medium", "X-Frame-Options", "Blocks framing by third party origins."),
    ("x-content-type-options", "low", "X-Content-Type-Options", "Stops MIME type sniffing."),
    ("referrer-policy", "low", "Referrer-Policy", "Limits referrer data leaked to other origins."),
    ("permissions-policy", "low", "Permissions-Policy", "Restricts access to browser features."),
]

DISCLOSURE_HEADERS = ["server", "x-powered-by", "x-aspnet-version", "x-generator", "via"]


def fetch_headers(url, timeout=15):
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    request = Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urlopen(request, timeout=timeout) as response:
            raw = response.headers
            record = {
                "requested_url": url,
                "final_url": response.geturl(),
                "status": response.status,
                "headers": {key.lower(): value for key, value in raw.items()},
                "set_cookie": raw.get_all("Set-Cookie") or [],
            }
    except HTTPError as exc:
        raw = exc.headers
        record = {
            "requested_url": url,
            "final_url": exc.geturl() if hasattr(exc, "geturl") else url,
            "status": exc.code,
            "headers": {key.lower(): value for key, value in raw.items()} if raw else {},
            "set_cookie": raw.get_all("Set-Cookie") or [] if raw else [],
        }
    except (URLError, OSError) as exc:
        raise ReconError("cannot fetch {}: {}".format(url, exc)) from exc
    record["https"] = record["final_url"].startswith("https://")
    record["upgraded_to_https"] = record["https"] and record["requested_url"].startswith("http://")
    return record


def parse_cookie(raw_cookie):
    parts = [part.strip() for part in raw_cookie.split(";")]
    name = parts[0].split("=", 1)[0] if parts and parts[0] else "unnamed"
    attributes = {}
    for part in parts[1:]:
        if "=" in part:
            key, value = part.split("=", 1)
            attributes[key.strip().lower()] = value.strip()
        else:
            attributes[part.strip().lower()] = True
    return {"name": name, "attributes": attributes}


def audit_cookies(record):
    findings = []
    for raw in record["set_cookie"]:
        cookie = parse_cookie(raw)
        attributes = cookie["attributes"]
        missing = []
        if "secure" not in attributes:
            missing.append("Secure")
        if "httponly" not in attributes:
            missing.append("HttpOnly")
        if "samesite" not in attributes:
            missing.append("SameSite")
        if missing:
            findings.append({
                "id": "cookie-flags",
                "severity": "medium" if "Secure" in missing else "low",
                "title": "Cookie without {} flag".format(" / ".join(missing)),
                "detail": "Session cookies without Secure, HttpOnly or SameSite can be read by scripts or sent over plain HTTP.",
                "evidence": "cookie={} missing={}".format(cookie["name"], ",".join(missing)),
            })
    return findings


def audit_headers(record):
    findings = []
    headers = record["headers"]
    for key, severity, title, detail in EXPECTED_HEADERS:
        if key == "x-frame-options" and "content-security-policy" in headers:
            if "frame-ancestors" in headers["content-security-policy"]:
                continue
        if key not in headers:
            findings.append({
                "id": "missing-" + key,
                "severity": severity,
                "title": "Missing {} header".format(title),
                "detail": detail,
                "evidence": "response {} has no {} header".format(record["status"], title),
            })
    csp = headers.get("content-security-policy", "")
    if csp:
        weak = [token for token in ("unsafe-inline", "unsafe-eval", "*") if token in csp]
        if weak:
            findings.append({
                "id": "weak-csp",
                "severity": "medium",
                "title": "Content-Security-Policy allows unsafe sources",
                "detail": "A CSP containing unsafe-inline, unsafe-eval or a wildcard source does not stop injected script.",
                "evidence": "directives contain: " + ", ".join(weak),
            })
    hsts = headers.get("strict-transport-security", "")
    if hsts:
        max_age = 0
        for part in hsts.split(";"):
            part = part.strip().lower()
            if part.startswith("max-age="):
                try:
                    max_age = int(part.split("=", 1)[1])
                except ValueError:
                    max_age = 0
        if max_age and max_age < 15552000:
            findings.append({
                "id": "short-hsts",
                "severity": "low",
                "title": "Strict-Transport-Security max-age is short",
                "detail": "Six months or more is recommended so browsers keep enforcing HTTPS.",
                "evidence": "max-age={}".format(max_age),
            })
    acao = headers.get("access-control-allow-origin", "")
    acac = headers.get("access-control-allow-credentials", "").lower()
    if acao == "*" and acac == "true":
        findings.append({
            "id": "cors-wildcard-credentials",
            "severity": "high",
            "title": "CORS allows any origin with credentials",
            "detail": "Combining a wildcard origin with credentials lets any site read authenticated responses.",
            "evidence": "Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true",
        })
    if record["requested_url"].startswith("http://") and not record["https"]:
        findings.append({
            "id": "no-https-redirect",
            "severity": "high",
            "title": "Plain HTTP is served without redirect to HTTPS",
            "detail": "Traffic stays unencrypted and can be read or modified in transit.",
            "evidence": "final URL {} is not HTTPS".format(record["final_url"]),
        })
    for key in DISCLOSURE_HEADERS:
        if key in headers:
            findings.append({
                "id": "banner-" + key,
                "severity": "info",
                "title": "Technology disclosure through {} header".format(key),
                "detail": "Version banners help an attacker match exploits to the stack.",
                "evidence": "{}: {}".format(key, headers[key][:120]),
            })
    findings.extend(audit_cookies(record))
    return findings


def audit_url(url, timeout=15):
    record = fetch_headers(url, timeout=timeout)
    findings = audit_headers(record)
    return {"record": record, "findings": findings}
