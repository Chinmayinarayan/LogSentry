"""
E2 PARSE Package — Deterministic Validation, Classification, and Burst Detection.

Public entry point for Engine 2 (E2 PARSE):
- Receives raw log lines from E1 WATCH (via E4 SIGNAL's queue consumer) or direct replay.
- Validates format using pre-compiled regex rules, classifies severity levels, persists
  valid events and quarantined records into E3 VAULT (`vault.db`), and triggers
  sliding-window anomaly burst alerts when threshold `T` is reached within `W` seconds.
"""

from parse.parser import (
    HDFS_REGEX,
    NASA_HTTP_REGEX,
    parse_line,
    parse_to_model,
    refresh_config_cache,
    get_config_cache,
    set_config_value,
    get_sliding_window_stats,
    reset_sliding_windows,
)

__all__ = [
    "HDFS_REGEX",
    "NASA_HTTP_REGEX",
    "parse_line",
    "parse_to_model",
    "refresh_config_cache",
    "get_config_cache",
    "set_config_value",
    "get_sliding_window_stats",
    "reset_sliding_windows",
]
