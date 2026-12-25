"""Security header checks (SRS 3.1.2, FR-07 to FR-10).

Each of the five headers gets one Finding with a status: "ok", "missing",
"weak" or "skipped". Severity comes later, from classifier.py.
"""
import re

from ..models import Finding

HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
]

PURPOSE = {
    "Content-Security-Policy": "limits where scripts and other content may load from, which reduces cross-site scripting",
    "Strict-Transport-Security": "tells browsers to use HTTPS only for this site",
    "X-Content-Type-Options": "stops browsers from guessing a file's type",
    "X-Frame-Options": "stops other sites from showing this page in a frame (clickjacking)",
    "Referrer-Policy": "controls how much of the page address is shared with other sites",
}

HSTS_MIN_AGE = 15768000          # about six months, in seconds
REFERRER_VALID = {"", "no-referrer", "no-referrer-when-downgrade", "origin",
                  "origin-when-cross-origin", "same-origin", "strict-origin",
                  "strict-origin-when-cross-origin", "unsafe-url"}
REFERRER_WEAK = {"unsafe-url", "no-referrer-when-downgrade"}


def _short(value):
    """Header values come from the target, so keep what we echo short."""
    return value if len(value) <= 80 else value[:77] + "..."


def _csp_directives(value):
    directives = {}
    for part in value.split(";"):
        tokens = part.split()
        if tokens:
            directives.setdefault(tokens[0].lower(), [t.lower() for t in tokens[1:]])
    return directives


def _check_csp(value):
    scripts = _csp_directives(value)
    sources = scripts.get("script-src", scripts.get("default-src"))
    if sources is None:
        return "weak", ("The policy has neither script-src nor default-src, "
                        "so it does not restrict where scripts load from.")
    # A nonce, a hash or 'strict-dynamic' makes browsers ignore 'unsafe-inline'.
    protected = any(t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-"))
                    or t == "'strict-dynamic'" for t in sources)
    problems = []
    if "'unsafe-inline'" in sources and not protected:
        problems.append("allows inline scripts ('unsafe-inline')")
    if "'unsafe-eval'" in sources:
        problems.append("allows eval() ('unsafe-eval')")
    if "*" in sources:
        problems.append("allows scripts from any site (*)")
    if problems:
        return "weak", "The policy " + "; ".join(problems) + "."
    return "ok", "A policy that restricts where scripts load from is set."


def _check_hsts(value):
    match = re.search(r'max-age\s*=\s*"?(\d+)"?', value, re.IGNORECASE)
    if not match:
        return "weak", "The header has no valid max-age, so browsers ignore it."
    age = int(match.group(1))
    if age < HSTS_MIN_AGE:
        return "weak", ("max-age is " + str(age) + " seconds; use at least "
                        + str(HSTS_MIN_AGE) + " (about six months).")
    return "ok", "Browsers are told to use HTTPS only for " + str(age) + " seconds."


def _check_nosniff(value):
    if value.split(",")[0].strip().lower() == "nosniff":
        return "ok", "Set to nosniff."
    return "weak", 'The value is "' + _short(value) + '"; the only valid value is nosniff.'


def _check_frame_options(value):
    cleaned = value.strip().upper()
    if cleaned in ("DENY", "SAMEORIGIN"):
        return "ok", "Set to " + cleaned + "."
    if cleaned.startswith("ALLOW-FROM"):
        return "weak", "ALLOW-FROM is obsolete and modern browsers ignore it. Use DENY or SAMEORIGIN."
    return "weak", 'The value "' + _short(value) + '" is not valid. Use DENY or SAMEORIGIN.'


def _check_referrer(value):
    policies = [p.strip().lower() for p in value.split(",")]
    known = [p for p in policies if p in REFERRER_VALID]
    if not known:
        return "weak", 'The value "' + _short(value) + '" is not a valid policy.'
    policy = known[-1]                      # browsers use the last one they understand
    if policy in REFERRER_WEAK:
        return "weak", ("The policy " + policy + " sends the full page address "
                        "to other sites. Use strict-origin-when-cross-origin or stricter.")
    return "ok", "Set to " + (policy or "an empty value (the browser default)") + "."


RULES = {
    "Content-Security-Policy": _check_csp,
    "Strict-Transport-Security": _check_hsts,
    "X-Content-Type-Options": _check_nosniff,
    "X-Frame-Options": _check_frame_options,
    "Referrer-Policy": _check_referrer,
}


def check_headers(page, timeout=None):
    findings = []
    on_https = page.final_url.lower().startswith("https://")
    csp = page.headers.get("Content-Security-Policy")

    for name in HEADERS:
        value = page.headers.get(name)
        if name == "Strict-Transport-Security" and not on_https:
            # Browsers ignore HSTS sent over plain HTTP, so there is nothing to assess.
            status = "skipped"
            detail = "HSTS only applies to HTTPS responses, so it was not assessed for this HTTP address."
        elif value is None:
            status = "missing"
            detail = "Not set. This header " + PURPOSE[name] + "."
            if name == "X-Frame-Options" and csp and "frame-ancestors" in _csp_directives(csp):
                status = "ok"
                detail = "Not set, but the Content-Security-Policy frame-ancestors directive covers framing."
        else:
            status, detail = RULES[name](value)
        findings.append(Finding(check="header:" + name, title=name, detail=detail, status=status))
    return findings