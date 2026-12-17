"""
Engine 2: E2 PARSE — Deterministic Log Parsing, Quarantine, and Sliding-Window Burst Detection.

Role in the 4-Engine Pipeline:
- Input: Receives `(declared_source, raw_line)` records either from E4 SIGNAL's queue consumer
  (which drains E1 WATCH's `log_queue`) or directly from `watch/tailer.py` when quarantining
  oversized/binary/malicious ZIP payloads.
- Output to E3 VAULT (`vault.db`):
  - Valid lines -> `db.save_event(...)` (stored in `events` table).
  - Invalid / binary / wrong-source lines -> `db.save_rejected_line(...)` (`rejected_lines` table).
  - Burst threshold crossings -> `db.save_alert(...)` via `_persist_alert_with_retry(...)` (`alerts` table).

Note: LogSentry is 100% deterministic and rule-based (no ML models). Classification uses
compiled regular expressions and HTTP status codes; anomaly bursts use a time-bounded deque.
"""

import queue
import re
import threading
import time
from collections import deque
from datetime import datetime
from typing import Optional
from vault import db
from src.common.models import LogEvent

# Pre-compiled Regex Patterns (compiled once at init)
# Supports standard Loghub HDFS (081109 203518 143 WARN dfs.FSNamesystem: ...)
# AND ISO HDFS style (2026-09-12 12:00:01 [INFO] namenode: ...)
HDFS_REGEX = re.compile(
    r"^\s*(?:(?P<date>\d{6})\s+(?P<time>\d{6})\s+(?P<pid>\d+)|(?P<iso_datetime>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}))\s+"
    r"\[?(?P<level>INFO|WARN|WARNING|ERROR|FATAL)\]?\s+"
    r"(?P<component>[\w\.\$\/\-]+):\s+(?P<msg>.*)$",
    re.I,
)

# NASA-HTTP Common Log Format: 199.72.81.55 - - [01/Jul/1995:00:00:01 -0400] "GET /history/apollo/ HTTP/1.0" 200 6245
NASA_HTTP_REGEX = re.compile(
    r"^\s*(?P<host>\S+)\s+(?P<ident>\S+)\s+(?P<user>\S+)\s+"
    r"\[(?P<time>[^\]]+)\]\s+"
    r"\"(?P<request>[^\"]*)\"\s+"
    r"(?P<status>\d{3})\s+"
    r"(?P<bytes>\d+|-)(?:\s+.*)?$"
)

# Synchronization lock for config cache access & global state
_window_lock = threading.Lock()

# Independent per-source locks to prevent HDFS and NASA from blocking each other
_source_window_locks = {
    "hdfs": threading.Lock(),
    "nasa_http": threading.Lock(),
}

# In-memory dynamic config cache (loaded from DB, editable by ADMIN at runtime)
_config_cache = {
    "hdfs_window": 60,
    "hdfs_threshold": 5,
    "nasa_http_window": 60,
    "nasa_http_threshold": 5,
}

# Sliding window deques for anomaly timestamps per source category
_sliding_windows = {
    "hdfs": deque(),
    "nasa_http": deque(),
}

# Bounded in-memory fallback buffers for failed alerts awaiting database persistence.
#
# Persistence Guarantees & Constraints:
# - Resilient against transient SQLite write contention ("database is locked") via bounded retries.
# - Unpersisted alerts are held in a bounded FIFO queue (capacity 1,000 per source).
# - Thread-safe synchronization is provided via per-source threading.Lock primitives (not lock-free).
# - LIMITATION: In-memory buffers are volatile; an ungraceful process termination or system crash
#   will result in loss of any uncommitted buffered alerts.
# - LIMITATION: If the database is unreachable and the buffer reaches capacity (1,000 alerts),
#   subsequent alerts are dropped, and the observable dropped_alerts counter is incremented.
PENDING_ALERT_BUFFER_CAPACITY = 1000

_pending_alert_buffers = {
    "hdfs": deque(),
    "nasa_http": deque(),
}
_pending_alert_locks = {
    "hdfs": threading.Lock(),
    "nasa_http": threading.Lock(),
}
# Per-source persistence locks serialize alert writes to database
# Guarantees strict FIFO ordering under concurrent alert arrivals without cross-source blocking.
_source_persistence_locks = {
    "hdfs": threading.Lock(),
    "nasa_http": threading.Lock(),
}

_dropped_alerts_count = {
    "hdfs": 0,
    "nasa_http": 0,
}
_dropped_lock = threading.Lock()


def _buffer_failed_alert(cat: str, alert_payload: dict) -> bool:
    """
    Buffer an unpersisted alert payload into the bounded pending deque.
    If capacity is reached, increments the dropped alerts counter and logs an explicit warning.
    Returns True if buffered, False if dropped.
    """
    with _pending_alert_locks[cat]:
        dq = _pending_alert_buffers[cat]
        if len(dq) < PENDING_ALERT_BUFFER_CAPACITY:
            dq.append(alert_payload)
            return True

    with _dropped_lock:
        _dropped_alerts_count[cat] += 1
        total_dropped = _dropped_alerts_count[cat]

    print(
        f"[_buffer_failed_alert] WARNING: Pending alert buffer capacity ({PENDING_ALERT_BUFFER_CAPACITY}) "
        f"reached for '{cat}'. Alert dropped. Total dropped for source: {total_dropped}"
    )
    return False


def _flush_pending_alerts_for_source(cat: str, max_batch: int = 50, max_retries: int = 1, backoff_base: float = 0.02) -> int:
    """
    Attempt to persist previously buffered failed alerts for source category in strict FIFO order.
    Thread-safety & Concurrency:
    - Serialized per source via _source_persistence_locks[cat].
    - Concurrent flushes or arrivals for the same source queue up cleanly on _source_persistence_locks[cat].
    - Peeks at dq[0] under _pending_alert_locks[cat], attempts db.save_alert outside buffer lock.
    - If a write fails, retries up to max_retries with backoff outside the buffer lock.
    - If all retries fail, dq[0] remains at the head of the deque, and the flush terminates.
    - Only pops dq[0] after confirmed successful database write.
    """
    with _source_persistence_locks[cat]:
        flushed = 0
        for _ in range(max_batch):
            with _pending_alert_locks[cat]:
                dq = _pending_alert_buffers[cat]
                if not dq:
                    break
                payload = dq[0]  # Peek without popping

            write_success = False
            for attempt in range(max_retries):
                try:
                    db.save_alert(
                        source=payload["source"],
                        alert_type=payload["alert_type"],
                        event_count=payload["event_count"],
                        window_duration_sec=payload["window_duration_sec"],
                    )
                    write_success = True
                    break
                except Exception as exc:
                    if attempt < max_retries - 1:
                        time.sleep(backoff_base * (2 ** attempt))
                    else:
                        print(f"[_flush_pending_alerts_for_source] Write failed after {max_retries} attempts: {exc}")

            if not write_success:
                # DB write failed: alert remains at dq[0], stop flush attempt
                break

            with _pending_alert_locks[cat]:
                dq = _pending_alert_buffers[cat]
                if dq and dq[0] is payload:
                    dq.popleft()
                    flushed += 1

        return flushed


def flush_pending_alerts(source_category: Optional[str] = None) -> int:
    """
    Public API to flush buffered alerts to E3 Vault.
    Triggered on-demand, during test cleanup, or via administrative/monitoring actions.
    If source_category is None, flushes both HDFS and NASA-HTTP.
    """
    total = 0
    if source_category:
        cat = "hdfs" if "hdfs" in source_category.lower() else "nasa_http"
        total += _flush_pending_alerts_for_source(cat)
    else:
        for cat in ("hdfs", "nasa_http"):
            total += _flush_pending_alerts_for_source(cat)
    return total


def get_pending_alerts_count(source_category: Optional[str] = None) -> int:
    """Return count of buffered alerts currently waiting for persistence."""
    if source_category:
        cat = "hdfs" if "hdfs" in source_category.lower() else "nasa_http"
        with _pending_alert_locks[cat]:
            return len(_pending_alert_buffers[cat])
    total = 0
    for cat in ("hdfs", "nasa_http"):
        with _pending_alert_locks[cat]:
            total += len(_pending_alert_buffers[cat])
    return total


def get_dropped_alerts_count(source_category: Optional[str] = None) -> int:
    """Return count of alerts dropped due to pending buffer overflow."""
    with _dropped_lock:
        if source_category:
            cat = "hdfs" if "hdfs" in source_category.lower() else "nasa_http"
            return _dropped_alerts_count.get(cat, 0)
        return sum(_dropped_alerts_count.values())


def get_alert_buffer_metrics() -> dict:
    """
    Return comprehensive operational metrics for pending and dropped alerts.
    Exposed for monitoring, dashboard health checks, and test assertions.
    """
    with _dropped_lock:
        dropped_copy = dict(_dropped_alerts_count)

    metrics = {}
    for cat in ("hdfs", "nasa_http"):
        with _pending_alert_locks[cat]:
            pending_count = len(_pending_alert_buffers[cat])
        metrics[cat] = {
            "pending_count": pending_count,
            "buffer_capacity": PENDING_ALERT_BUFFER_CAPACITY,
            "buffer_utilization_pct": round((pending_count / PENDING_ALERT_BUFFER_CAPACITY) * 100, 2),
            "dropped_count": dropped_copy.get(cat, 0),
            "has_pending_alerts": pending_count > 0,
            "has_dropped_alerts": dropped_copy.get(cat, 0) > 0,
        }
    return metrics


def reset_pending_alerts():
    """Clear buffered failed alerts and reset dropped counters for test isolation."""
    for cat in ("hdfs", "nasa_http"):
        with _pending_alert_locks[cat]:
            _pending_alert_buffers[cat].clear()
    with _dropped_lock:
        _dropped_alerts_count["hdfs"] = 0
        _dropped_alerts_count["nasa_http"] = 0


def _persist_alert_with_retry(cat: str, alert_payload: dict, max_retries: int = 3, backoff_base: float = 0.02) -> bool:
    """
    Persist an alert payload with strict FIFO ordering per source.
    1. Buffers alert_payload into _pending_alert_buffers[cat] under _pending_alert_locks[cat].
       (If buffer is at capacity, it is dropped and _dropped_alerts_count is incremented).
    2. Calls _flush_pending_alerts_for_source(cat) which holds _source_persistence_locks[cat].
    3. Guarantees that any alerts buffered earlier are written BEFORE this alert.
    4. Guarantees that concurrent arrivals cannot reorder writes.
    """
    buffered = _buffer_failed_alert(cat, alert_payload)
    if not buffered:
        return False

    _flush_pending_alerts_for_source(cat, max_retries=max_retries, backoff_base=backoff_base)

    # Return True if and only if alert_payload itself was successfully persisted to database
    with _pending_alert_locks[cat]:
        is_still_pending = any(item is alert_payload for item in _pending_alert_buffers[cat])

    return not is_still_pending


def refresh_config_cache():
    """Reload sliding window settings W and T from E3 Vault."""
    try:
        cfg = db.get_all_configs()
        with _window_lock:
            if "hdfs_window" in cfg:
                _config_cache["hdfs_window"] = int(cfg["hdfs_window"])
            if "hdfs_threshold" in cfg:
                _config_cache["hdfs_threshold"] = int(cfg["hdfs_threshold"])
            if "nasa_http_window" in cfg:
                _config_cache["nasa_http_window"] = int(cfg["nasa_http_window"])
            if "nasa_http_threshold" in cfg:
                _config_cache["nasa_http_threshold"] = int(cfg["nasa_http_threshold"])
    except Exception as exc:
        print(f"[refresh_config_cache] warning: {exc}")


def get_config_cache():
    with _window_lock:
        return dict(_config_cache)


def set_config_value(key, value):
    with _window_lock:
        _config_cache[key] = int(value)


def get_sliding_window_stats():
    """Return current window occupancy and configuration for monitoring."""
    with _window_lock:
        return {
            k: {
                "current_count": len(dq),
                "window_seconds": _config_cache.get(f"{k}_window", 60),
                "threshold": _config_cache.get(f"{k}_threshold", 5),
                "oldest_ts": dq[0] if dq else None,
                "newest_ts": dq[-1] if dq else None,
            }
            for k, dq in _sliding_windows.items()
        }


def parse_hdfs_timestamp(gd):
    """Convert HDFS YYMMDD HHMMSS or ISO timestamp to standard YYYY-MM-DD HH:MM:SS."""
    try:
        if gd.get("iso_datetime"):
            dt = datetime.strptime(gd["iso_datetime"], "%Y-%m-%d %H:%M:%S")
            return dt.strftime("%Y-%m-%d %H:%M:%S"), dt.timestamp()
        if gd.get("date") and gd.get("time"):
            dt = datetime.strptime(f"{gd['date']} {gd['time']}", "%y%m%d %H%M%S")
            return dt.strftime("%Y-%m-%d %H:%M:%S"), dt.timestamp()
    except Exception:
        pass
    now = datetime.now()
    return now.strftime("%Y-%m-%d %H:%M:%S"), now.timestamp()


def parse_nasa_timestamp(time_str):
    """Convert NASA CLF timestamp '01/Jul/1995:00:00:01 -0400' to standard YYYY-MM-DD HH:MM:SS."""
    try:
        parts = time_str.split()[0]
        dt = datetime.strptime(parts, "%d/%b/%Y:%H:%M:%S")
        return dt.strftime("%Y-%m-%d %H:%M:%S"), dt.timestamp()
    except Exception:
        now = datetime.now()
        return now.strftime("%Y-%m-%d %H:%M:%S"), now.timestamp()


def _check_sliding_window(source_category, epoch_timestamp, raw_message):
    """
    Time-based sliding window anomaly detection using collections.deque.

    Step-by-Step Algorithm (Important for Viva):
    1. Snapshot current `W` (window_sec) and `T` (threshold) for `cat` from `_config_cache`.
    2. Acquire the per-source lock (`_source_window_locks[cat]`) so HDFS and NASA-HTTP
       detection run concurrently without blocking each other.
    3. Anchor the window to event time (`T_max = window_deque[-1]`):
       - If incoming `now_ts < T_max - W`, the event is older than the active window
         (stale/already expired relative to newer events already processed) and is ignored.
       - Otherwise insert `now_ts` (O(1) append when monotonic, `bisect.insort` if slightly out-of-order).
    4. Evict expired timestamps from the left while `(T_max - oldest) > W`.
    5. If remaining count reaches `T`, build `alert_payload`, clear the window so the
       same burst does not fire repeatedly on subsequent lines, release the lock, and
       persist the alert outside the critical section via `_persist_alert_with_retry()`.
    """
    cat = "hdfs" if "hdfs" in source_category.lower() else "nasa_http"
    lock = _source_window_locks.get(cat, _window_lock)

    with _window_lock:
        window_sec = _config_cache.get(f"{cat}_window", 60)
        threshold = _config_cache.get(f"{cat}_threshold", 5)

    should_fire = False
    alert_payload = None

    with lock:
        if cat not in _sliding_windows:
            _sliding_windows[cat] = deque()

        window_deque = _sliding_windows[cat]
        now_ts = epoch_timestamp if epoch_timestamp else time.time()

        # Check if incoming out-of-order event is stale (older than T_max - W)
        if window_deque:
            t_max = window_deque[-1]
            if now_ts < (t_max - window_sec):
                # Stale event: already expired relative to current active window
                return False

        # In-order events (monotonic, 99%+ of logs) append in O(1).
        # Out-of-order events insert in sorted order via bisect.insort (O(N) in collections.deque).
        if not window_deque or now_ts >= window_deque[-1]:
            window_deque.append(now_ts)
        else:
            import bisect
            bisect.insort(window_deque, now_ts)

        # Evict timestamps older than active window [T_max - W, T_max]
        # Because window_deque is kept strictly sorted, window_deque[-1] is always T_max.
        current_t_max = window_deque[-1]
        while window_deque and (current_t_max - window_deque[0]) > window_sec:
            window_deque.popleft()

        # Trigger alert if threshold reached
        if len(window_deque) >= threshold:
            # Trigger alert if threshold reached; clear deque so the next arrival starts a fresh burst window.
            should_fire = True
            alert_payload = {
                "source": "HDFS" if cat == "hdfs" else "NASA-HTTP",
                "alert_type": f"{cat.upper()}_ANOMALY_BURST",
                "event_count": len(window_deque),
                "window_duration_sec": window_sec,
            }
            window_deque.clear()

    # Move DB write OUTSIDE the critical section with bounded retry and buffering
    if should_fire and alert_payload:
        _persist_alert_with_retry(cat, alert_payload)
        return True
    return False


def parse_line(line, declared_source="hdfs"):
    """
    Strictly parse and validate an ingested log line (main E2 PARSE pipeline entry).

    Pipeline Steps:
    1. **Forbidden / Corrupt Input Screening (Quarantine First):**
       Rejects None input, 64KB+ `OVERSIZED_RECORD` markers, Zip-Slip `SECURITY_VIOLATION`
       markers, and binary null-byte (`\\x00`) payloads into `db.save_rejected_line()`.
    2. **Ignore Harmless Non-Data Lines:** Skips blank lines and `#` comment lines.
    3. **Source-Matched Deterministic Regex Validation:**
       - HDFS (`"hdfs"` in source): validates against `HDFS_REGEX`; classifies anomalous if
         level is WARN/WARNING/ERROR/FATAL or text mentions `"got exception"` / `"failed"`.
       - NASA-HTTP: validates against `NASA_HTTP_REGEX`; maps HTTP 200 -> INFO, 302/304/404 ->
         WARN, >=500 -> ERROR, other non-200 -> WARN; feeds any status != 200 into sliding window.
       - Unknown declared source: tries HDFS then NASA regex before quarantining.
    4. **Persistence:** Valid lines go to `db.save_event()`; format mismatches are quarantined
       in `rejected_lines` with raw bytes preserved so no data is silently lost.
    """
    if line is None:
        db.save_rejected_line(declared_source, "Null line input", b"")
        return None

    raw_bytes = line if isinstance(line, bytes) else line.encode("utf-8", errors="replace")

    if b"OVERSIZED_RECORD" in raw_bytes:
        db.save_rejected_line(declared_source, "Oversized record: Line exceeds 64KB limit", raw_bytes)
        return None

    if b"SECURITY_VIOLATION" in raw_bytes:
        db.save_rejected_line(declared_source, "Security violation: Directory traversal detected in path", raw_bytes)
        return None

    if b"\x00" in raw_bytes:
        db.save_rejected_line(declared_source, "Binary or null-byte data detected", raw_bytes)
        return None

    str_line = line if isinstance(line, str) else line.decode("utf-8", errors="replace")
    clean_line = str_line.strip()
    if not clean_line or clean_line.startswith("#"):
        return None

    source_clean = str(declared_source).lower()

    is_hdfs_source = "hdfs" in source_clean
    is_nasa_source = any(k in source_clean for k in ("nasa", "http", "clf", "access", "apache", "nginx"))

    if is_hdfs_source:
        match = HDFS_REGEX.match(clean_line)
        if not match:
            db.save_rejected_line(declared_source, "Format violation: Does not match HDFS format", raw_bytes)
            return None

        gd = match.groupdict()
        ts_str, ts_epoch = parse_hdfs_timestamp(gd)
        level = gd["level"].upper()
        component = gd["component"]
        message = clean_line

        db.save_event(
            source="HDFS",
            log_level=level,
            component_host=component,
            raw_message=message,
            timestamp=ts_str,
        )

        is_anomaly = (level in ("WARN", "WARNING", "ERROR", "FATAL")) or (
            "got exception" in message.lower() or "failed" in message.lower()
        )
        if is_anomaly:
            _check_sliding_window("hdfs", ts_epoch, message)

        return {
            "source": "HDFS",
            "log_level": level,
            "component_host": component,
            "raw_message": message,
            "timestamp": ts_str,
        }

    elif is_nasa_source:
        match = NASA_HTTP_REGEX.match(clean_line)
        if not match:
            db.save_rejected_line(declared_source, "Format violation: Does not match NASA-HTTP CLF format", raw_bytes)
            return None

        gd = match.groupdict()
        ts_str, ts_epoch = parse_nasa_timestamp(gd["time"])
        host = gd["host"]
        status_code = int(gd["status"])
        message = clean_line

        # Deterministic HTTP status-to-severity classification (no ML).
        if status_code == 200:
            level = "INFO"
        elif status_code in (302, 304):
            level = "WARN"
        elif status_code == 404:
            level = "WARN"
        elif status_code >= 500:
            level = "ERROR"
        else:
            level = "WARN"

        db.save_event(
            source="NASA-HTTP",
            log_level=level,
            component_host=host,
            raw_message=message,
            timestamp=ts_str,
        )

        # Every non-200 HTTP response contributes to the NASA-HTTP anomaly burst window.
        if status_code != 200:
            _check_sliding_window("nasa_http", ts_epoch, message)

        return {
            "source": "NASA-HTTP",
            "log_level": level,
            "component_host": host,
            "raw_message": message,
            "timestamp": ts_str,
        }

    else:
        hdfs_match = HDFS_REGEX.match(clean_line)
        if hdfs_match:
            return parse_line(clean_line, declared_source="hdfs")
        nasa_match = NASA_HTTP_REGEX.match(clean_line)
        if nasa_match:
            return parse_line(clean_line, declared_source="nasa_http")

        db.save_rejected_line(declared_source, "Format violation: Line does not match any recognized format", raw_bytes)
        return None


def reset_sliding_windows():
    """Reset in-memory sliding window deques and pending alert buffers for test isolation."""
    with _window_lock:
        for k, deque_obj in _sliding_windows.items():
            lock = _source_window_locks.get(k, _window_lock)
            with lock:
                deque_obj.clear()
        reset_pending_alerts()


def parse_to_model(line, declared_source="hdfs"):
    """
    Parse an ingested line and return a typed LogEvent dataclass on success.
    Returns None if line was malformed, binary, or wrong-source (quarantined).
    """
    res = parse_line(line, declared_source=declared_source)
    if res:
        return LogEvent.from_dict(res)
    return None
