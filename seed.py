"""
LogSentry Seed Script — Populates initial database with sample logs.

Role in Architecture:
- Offline helper script used during setup/demo preparation to pre-populate E3 VAULT.
- Initializes SQLite via `db.init_db()`, loads rule thresholds into E2 PARSE, and
  replays `data/sample.log` directly through `parser.parse_line(..., declared_source="hdfs")`.
"""

import os
import sys

# Ensure UTF-8 console output on Windows so log characters or status output never raise UnicodeEncodeError.
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

# Add repository root to sys.path so `vault` and `parse` resolve when run as `python seed.py`.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from vault import db
from parse import parser


def seed():
    """Initialize SQLite schema and replay non-comment lines from data/sample.log as HDFS events."""
    print("Initializing database schema...")
    db.init_db()
    parser.refresh_config_cache()

    sample_log = os.path.join(os.path.dirname(__file__), "data", "sample.log")
    if not os.path.exists(sample_log):
        print(f"Sample log file not found at {sample_log}")
        return

    print(f"Seeding sample log from {sample_log}...")
    count = 0
    # Use errors="replace" so an unexpected byte in sample logs does not abort seeding.
    with open(sample_log, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line_str = line.strip()
            # Skip blank lines and `#` comment headers before feeding E2 PARSE directly.
            if line_str and not line_str.startswith("#"):
                res = parser.parse_line(line_str, declared_source="hdfs")
                if res:
                    count += 1

    print(f"Seeded {count} valid events successfully.")


if __name__ == "__main__":
    seed()
