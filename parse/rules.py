"""
Deterministic Rule Patterns for Keyword Categorization and Generic Log Extraction.

Provides pre-compiled regex rules (`CATEGORY_RULES`, `SEVERITY_PATTERN`,
`TIMESTAMP_PATTERN`) for rule-based categorization (`auth_failure`, `network_failure`,
`storage_failure`, `resource_exhaustion`), severity extraction, and timestamp extraction.
Note: The main HDFS / NASA-HTTP pipeline in `parse/parser.py` defines source-specific
regexes (`HDFS_REGEX` and `NASA_HTTP_REGEX`) directly; this module provides generic
standalone rule helpers.
"""

import re

# Ordered deterministic keyword-to-category rules checked on message text (case-insensitive).
CATEGORY_RULES = [
    (re.compile(r"failed login|authentication failed", re.I), "auth_failure"),
    (re.compile(r"connection refused|timeout|unreachable", re.I), "network_failure"),
    (re.compile(r"disk full|no space left", re.I), "storage_failure"),
    (re.compile(r"outofmemory|heap space", re.I), "resource_exhaustion"),
]

# Matches bracketed severity tokens such as [INFO], [WARN], [ERROR], or [FATAL].
SEVERITY_PATTERN = re.compile(r"\[(INFO|WARN|WARNING|ERROR|FATAL)\]", re.I)
# Matches leading standard ISO-like timestamp YYYY-MM-DD HH:MM:SS.
TIMESTAMP_PATTERN = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})")


def categorize(message: str) -> str:
    """Return the first matching deterministic incident category, or 'uncategorized'."""
    for pattern, category in CATEGORY_RULES:
        if pattern.search(message):
            return category
    return "uncategorized"


def extract_severity(line: str) -> str:
    """Extract uppercase bracketed severity tag from `line`, defaulting to 'INFO'."""
    match = SEVERITY_PATTERN.search(line)
    return match.group(1).upper() if match else "INFO"


def extract_timestamp(line: str) -> str:
    """Extract leading YYYY-MM-DD HH:MM:SS timestamp from `line`, or empty string if absent."""
    match = TIMESTAMP_PATTERN.search(line)
    return match.group(1) if match else ""
