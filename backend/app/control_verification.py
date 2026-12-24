"""Versioned configuration checks over saved evidence only."""
import re


EXPECTED = {
    "hsts": ("HSTS max-age of at least one year on sampled HTTPS responses.", "Set max-age to at least 31536000 and review subdomain policy."),
    "csp": ("An enforcing CSP on sampled HTML responses.", "Set an enforcing policy and review its directives separately."),
    "mime": ("X-Content-Type-Options set to nosniff.", "Serve the appropriate Content-Type and set nosniff."),
    "cookie-secure": ("Secure flag on sampled HTTPS cookies.", "Set Secure on applicable cookies and review cookie prefixes."),
    "cookie-httponly": ("HttpOnly where cookies should be inaccessible to scripts.", "Identify sensitive cookies and set HttpOnly where appropriate."),
    "cookie-samesite": ("SameSite appropriate for each cookie's purpose.", "Choose and verify the appropriate SameSite value."),
    "cors-wildcard": ("Fixed or allowlisted origins, or public-only content for wildcard access.", "Review replay-free policy evidence and data sensitivity."),
    "cleartext": ("Encrypted transport for the sampled request.", "Serve the sampled resource over HTTPS."),
    "tls-verification": ("A publicly trusted certificate for external-facing services.", "Review the saved hostname and obtain public trust-chain evidence."),
}

COOKIE_FLAGS = ("secure", "httponly", "samesite")


def cookie_signal(response, attribute):
    counts = response.get("cookie_policy")
    total = response.get("cookies")
    if attribute == "secure" and not response.get("url", "").startswith("https://"):
        return None
    count = counts.get(attribute) if isinstance(counts, dict) else None
    if type(total) is not int or total <= 0 or type(count) is not int or not 0 <= count <= total:
        return None
    return count == total


def hsts_age(value):
    if not isinstance(value, str):
        return None
    ages = re.findall(r"(?:^|;)\s*max-age\s*=\s*([0-9]{1,350})\s*(?=;|$)", value, re.I)
    return int(ages[0]) if len(ages) == 1 else None


def evaluate(rule, response, profile, local_lab=False):
    headers = response.get("headers")
    if not isinstance(headers, dict):
        return "inconclusive", "Header metadata unavailable.", None
    if rule.startswith("cookie-"):
        attribute = rule.split("-", 1)[1]
        if attribute == "secure" and not response.get("url", "").startswith("https://"):
            return "not-tested", "Sampled response was outside the HTTPS cookie check.", None
        if response.get("cookies") == 0:
            return "not-tested", "No cookies were recorded.", None
        signal = cookie_signal(response, attribute)
        if signal is None:
            return "inconclusive", "Applicable cookie flags were unavailable.", None
        if attribute == "secure":
            return ("inconclusive" if signal else "fail"), (
                "Every sampled cookie had Secure. Prefixes were not recorded." if signal else "At least one sampled cookie omitted Secure."
            ), "/cookie_policy/secure"
        return "inconclusive", ("The flag was present on all sampled cookies." if signal else
                                  "At least one sampled cookie omitted the flag. Intended cookie use was not recorded."), f"/cookie_policy/{attribute}"
    if rule == "hsts":
        if not response.get("url", "").startswith("https://"):
            return "not-tested", "No HTTPS response for this sample.", None
        key = "strict-transport-security"
        value = headers.get(key)
        if value is None:
            return "fail", "HSTS header was absent from the saved HTTPS response.", "/headers"
        age = hsts_age(value)
        if age is None:
            return "inconclusive", "A single numeric max-age could not be established.", f"/headers/{key}"
        return ("pass" if age >= 31536000 else "fail"), f"Saved max-age was {age} seconds.", f"/headers/{key}"
    if rule == "mime":
        key = "x-content-type-options"
        valid = str(headers.get(key, "")).strip().lower() == "nosniff"
        return ("pass" if valid else "fail"), ("Saved value was nosniff." if valid else "Expected value was absent."), (
            f"/headers/{key}" if key in headers else "/headers")
    if rule == "csp":
        if "text/html" not in str(headers.get("content-type", "")).lower():
            return "not-tested", "Saved media type was outside the HTML policy check.", None
        key = "content-security-policy"
        if key not in headers:
            return "fail", "Enforcing CSP header was absent.", "/headers"
        return "inconclusive", "Header was present. Saved metadata does not establish directive quality.", f"/headers/{key}"
    if rule == "cors-wildcard":
        key = "access-control-allow-origin"
        if key not in headers:
            return "not-tested", "No CORS origin header was saved.", None
        return "inconclusive", "An origin header was saved. Allowlist and data sensitivity were untested.", f"/headers/{key}"
    if profile in {"capture", "demo", "private"} or local_lab:
        return "not-tested", "External transport verification is outside this evidence source.", None
    if rule == "cleartext":
        if response.get("duration") is None:
            return "not-tested", "No connection timing was recorded.", None
        encrypted = response.get("url", "").startswith("https://")
        return ("pass" if encrypted else "fail"), ("HTTPS sampled." if encrypted else "Unencrypted connection sampled."), "/url"
    cert = response.get("certificate")
    verified = cert.get("hostname_verified") if isinstance(cert, dict) else None
    if type(verified) is not bool:
        return "not-tested", "Saved TLS hostname verification was unavailable.", None
    return ("inconclusive" if verified else "fail"), (
        "Hostname verified with the local trust store. Public trust was not established."
        if verified else "Hostname verification failed in the saved connection."
    ), "/certificate/hostname_verified"


def control_result(job, rule, available):
    priority = ("fail", "inconclusive", "pass", "not-tested")
    records = []
    for index, response in enumerate(job.get("responses", []) if available else ()):
        state, observed, pointer = evaluate(rule, response, job["profile"], job.get("local_lab", False))
        if state != "not-tested":
            records.append({"state": state, "observed": observed, "evidence_ref": f"/responses/{index}{pointer}" if pointer else None})
    statuses = {row["state"] for row in records}
    status = next((item for item in priority if item in statuses), "not-tested")
    expected, remediation = EXPECTED[rule]
    return {"state": status, "expected": expected, "observations": records, "remediation": remediation}
