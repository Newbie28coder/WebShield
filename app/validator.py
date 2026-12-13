"""URL validation module (SRS 3.1.1, FR-01 to FR-05).

Placeholder: Step 3 replaces this with the real checks. Until then this
program makes NO network requests, so do not add any before Step 3.
"""
from dataclasses import dataclass


@dataclass
class ValidationResult:
    ok: bool
    message: str = ""


def validate_url(url, lab_mode=False):
    if not url.strip():
        return ValidationResult(False, "Please enter a URL.")
    return ValidationResult(True)