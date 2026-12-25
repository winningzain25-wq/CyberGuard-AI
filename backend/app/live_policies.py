"""Read-only policy signals for a single received HTTP response."""
from collections import defaultdict
import re


REFERRER_PROTECTED = {"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"}
REFERRER_KNOWN = REFERRER_PROTECTED | {"no-referrer-when-downgrade", "origin", "origin-when-cross-origin", "unsafe-url"}
POLICIES = {
    "referrer-policy": ("Referrer policy", "Use a Referrer-Policy that limits cross-origin request metadata."),
    "permissions-policy": ("Permissions policy", "Declare a site-specific Permissions-Policy for browser capabilities."),
    "csp-directives": ("CSP baseline directives", "Review object-src and base-uri in the enforcing Content Security Policy."),
}


def summarize(headers, html):
    values = defaultdict(list)
    for key, value in headers:
        if key.lower() in {"referrer-policy", "permissions-policy", "content-security-policy"}:
            values[key.lower()].append(value)
    def single(key):
        options = values[key]
        return options[0] if len(options) == 1 and len(options[0]) <= 8192 else None

    result = {}
    referrer = single("referrer-policy")
    if referrer is None:
        result["referrer-policy"] = ("inconclusive", "Policy was absent or multiple or oversized values were returned.")
    else:
        tokens = [part.strip().lower() for part in referrer.split(",")]
        known = [token for token in tokens if token in REFERRER_KNOWN]
        chosen = known[-1] if known else None
        state = "pass" if chosen in REFERRER_PROTECTED else "fail" if chosen else "inconclusive"
        result["referrer-policy"] = state, f"Effective recognized token: {chosen or 'unrecognized'}."

    permissions = single("permissions-policy")
    if not values["permissions-policy"]:
        result["permissions-policy"] = ("inconclusive", "The response did not declare a Permissions-Policy.")
    elif permissions is None:
        result["permissions-policy"] = ("inconclusive", "Multiple or oversized values prevented a bounded review.")
    else:
        restrictions = re.findall(r"(?:^|,)\s*(camera|microphone|geolocation)\s*=\s*\(\s*\)\s*(?=,|$)", permissions)
        text = "Recognized explicit deny directives: " + (", ".join(sorted(set(restrictions))) or "none") + "."
        result["permissions-policy"] = ("inconclusive", text + " Full policy and feature applicability require review.")

    csp = single("content-security-policy")
    if not html:
        result["csp-directives"] = ("not-tested", "This response was outside the HTML policy check.")
    elif not values["content-security-policy"]:
        result["csp-directives"] = ("fail", "Enforcing CSP header was absent.")
    elif csp is None or "," in csp:
        result["csp-directives"] = ("inconclusive", "Multiple or oversized policies require separate review.")
    else:
        directives = {}
        for clause in csp.split(";"):
            parts = clause.split()
            if parts:
                directives.setdefault(parts[0].lower(), parts[1:])
        matched = [key for key in ("object-src", "base-uri") if directives.get(key) == ["'none'"]]
        state = "pass" if len(matched) == 2 else "inconclusive"
        text = "Recognized restrictions: " + (", ".join(matched) or "none") + "."
        result["csp-directives"] = state, text
    return {key: {"state": state, "observed": observed, "expected": POLICIES[key][0], "remediation": POLICIES[key][1]}
            for key, (state, observed) in result.items()}
