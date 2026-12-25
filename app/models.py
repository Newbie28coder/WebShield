"""Shared data shapes. Every module passes these around, nothing else."""
from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum


class Severity(IntEnum):  # FR-22
    INFORMATIONAL = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass
class Finding:
    check: str                 # a stable id, e.g. "header:Content-Security-Policy"
    title: str                 # short name shown to the user
    detail: str                # what was found
    severity: Severity = Severity.INFORMATIONAL   # set by classifier.py
    remediation: str = ""      # set by remediation.py
    status: str = ""           # "ok", "missing", "weak" or "skipped" (FR-10)


@dataclass
class ScanResult:
    url: str
    started_at: datetime = field(default_factory=datetime.now)
    status: str = "pending"    # "completed" or "error"  (FR-36)
    error: str = ""            # message for the user when status is "error"
    notes: list = field(default_factory=list)      # modules that could not run
    findings: list = field(default_factory=list)   # list of Finding
    final_url: str = "" # where redirects ended; set once the page is fetched 