"""The scan pipeline. Routes call run_scan(); run_scan calls the modules."""
from .classifier import classify
from .fetcher import FetchError, fetch_page
from .models import ScanResult
from .remediation import attach_remediation
from .scanner.cookies import check_cookies
from .scanner.headers import check_headers
from .scanner.tls import check_tls
from .validator import validate_url

SCANNERS = [
    ("security headers", check_headers),
    ("cookies", check_cookies),
    ("HTTPS and certificate", check_tls),
]


def run_scan(url, lab_mode, timeout):
    result = ScanResult(url=url)

    check = validate_url(url, lab_mode)
    if not check.ok:
        result.status = "error"
        result.error = check.message
        return result

    # The target is contacted once, here. fetch_page validates the address
    # again, follows redirects one at a time and checks each one.
    try:
        page = fetch_page(check.url, lab_mode, timeout)
    except FetchError as exc:
        result.status = "error"
        result.error = str(exc)
        return result
    result.final_url = page.final_url

    findings = []
    for name, scanner in SCANNERS:
        try:
            findings.extend(scanner(page, timeout))
        except Exception:
            # NFR-16: one module failing must not stop the others.
            # The user sees a plain message, never the raw exception.
            result.notes.append("The " + name + " check could not run.")

    result.findings = attach_remediation(classify(findings))
    result.status = "completed"
    return result