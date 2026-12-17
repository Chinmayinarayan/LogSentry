"""
Engine 1: E1 WATCH — Concurrent Log Ingestion and Monitoring Engine.

Role in the 4-Engine Pipeline:
- E1 WATCH is the producer side of LogSentry. It reads log lines from disk (live tailing,
  uploaded files, or ZIP archives) and places `(source_name, clean_line)` tuples onto a
  bounded thread-safe queue (`log_queue`).
- E4 SIGNAL runs a background consumer thread (`signal_app.process_queue`) that pops items
  from `log_queue` and passes them into E2 PARSE (`parse.parser.parse_line`).

Responsibilities (FR-01, FR-02, FR-13, NFR-01, NFR-02):
- Bounded shared queue (`maxsize=10,000`) with blocking backpressure so fast producers
  cannot exhaust application RAM.
- Thread-per-watcher concurrent live file tailing (`tail -f` equivalent) supporting
  multiple independent files even under the same source name.
- Windows-safe atomic replacement (`os.replace()`), truncation, and editor Ctrl+S detection
  using file identity `(st_dev, st_ino)`, byte offsets, and SHA-256 prefix digests.
- Memory-efficient streaming ingestion for large log files (e.g. 205 MB NASA HTTP log).
- ZIP archive container validation, Zip-Slip/zip-bomb protection, and quarantine forwarding.
- Thread-safe ingestion statistics and live watcher status reporting.
"""

import hashlib
import io
import os
import queue
import threading
import time
import zipfile
from typing import Dict, Any, Union, Optional

from parse import parser

# Windows-specific shared file-open bindings:
# By default, Python's `open()` on Windows omits FILE_SHARE_DELETE, which can block
# editors/log-rotators from renaming or replacing (`os.replace`) a tailed file.
# Calling `CreateFileW` with READ | WRITE | DELETE sharing allows external writers
# and atomic saves to proceed safely while E1 WATCH checks the file.
if os.name == "nt":
    import ctypes
    import msvcrt
    from ctypes import wintypes

    _GENERIC_READ = 0x80000000
    _FILE_SHARE_READ = 0x00000001
    _FILE_SHARE_WRITE = 0x00000002
    _FILE_SHARE_DELETE = 0x00000004
    _OPEN_EXISTING = 3
    _INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _CreateFileW = _kernel32.CreateFileW
    _CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    _CreateFileW.restype = wintypes.HANDLE

# FR-02, NFR-01: Shared bounded queue (maxsize=10,000 records)
QUEUE_MAXSIZE = 10000
log_queue: queue.Queue = queue.Queue(maxsize=QUEUE_MAXSIZE)

# Memory Bound Constraint: Max individual record size (64 KB).
# With QUEUE_MAXSIZE=10,000, worst-case memory ceiling for the queue buffer is <= 640 MB.
MAX_RECORD_SIZE = 65536


def is_safe_zip_path(path: str) -> bool:
    r"""
    Verify whether a ZIP member path is a safe relative path.
    Rejects:
    - Directory traversal ('..' components, e.g. '../../etc/passwd', r'..\..\file')
    - Absolute Unix paths (starts with '/')
    - Windows drive letters (e.g. 'C:', 'D:\...')
    - UNC network share paths (e.g. r'\\server\share\file' or '//server/share/file')
    - Null bytes or control characters in path
    Permits:
    - Safe relative filenames (e.g. 'hdfs.log')
    - Safe nested relative paths (e.g. 'logs/hdfs.log', 'nested/dir/app.log')
    """
    if not path or not isinstance(path, str):
        return False
    if "\x00" in path:
        return False
    # Check for UNC network share prefix
    if path.startswith("\\\\") or path.startswith("//"):
        return False
    # Check Windows drive letter (e.g. C:, D:)
    if len(path) >= 2 and path[1] == ":" and path[0].isalpha():
        return False
    # Normalize slashes
    norm = path.replace("\\", "/")
    if norm.startswith("/"):
        return False
    if ":" in norm:
        return False
    # Check path components
    parts = [p for p in norm.split("/") if p]
    if ".." in parts:
        return False
    return True


def _safe_readline(stream: Any, max_size: int = MAX_RECORD_SIZE):
    """
    Safely reads a single line up to max_size characters/bytes.

    If the line exceeds max_size without a terminating newline, discards the remainder
    in 8KB chunks until a newline ('\\n' or '\\r') or EOF is encountered.
    This prevents memory exhaustion from giant lines and ensures the remainder is not
    accidentally parsed as a subsequent log line.

    Returns:
        (line_str_or_bytes, is_oversized)
        - If EOF: ("", False) or (b"", False)
        - If valid line: (line_content, False)
        - If oversized line: (preview, True)
    """
    line = stream.readline(max_size + 1)
    if not line:
        return ("", False)

    is_binary = isinstance(line, bytes)
    newline_chars = (b"\n", b"\r") if is_binary else ("\n", "\r")

    if len(line) > max_size:
        # Line exceeds max_size. Discard remaining chunks until next newline or EOF.
        while True:
            chunk = stream.readline(8192)
            if not chunk:
                break
            if any(nc in chunk for nc in newline_chars):
                break
        return (line[:512], True)

    return (line, False)

# Thread synchronization primitives (NFR-02):
# `_events_lock` protects `_events_processed`; `_watchers_lock` protects `_watchers`.
# Keying `_watchers` by `(source_name, norm_path)` lets multiple files run simultaneously
# even for the same log format (e.g., two different `"hdfs"` files) without overwriting each other.
_events_processed = 0
_events_lock = threading.Lock()
_active_watchers: Dict[str, Any] = {}  # backward-compatible view -> (Thread, Event, file_path)
_watchers: Dict[Any, Dict[str, Any]] = {}  # (source_name, norm_path) -> watcher metadata
_watcher_seq = 0
_watchers_lock = threading.Lock()


def _normalize_watcher_path(file_path: str) -> str:
    """Return a canonical path key for deduplicating watchers on the same file."""
    return os.path.normcase(os.path.abspath(file_path))


def _make_watcher_id(source_name: str, file_path: str) -> str:
    """Return a stable identifier for a (source_name, file_path) watcher."""
    return f"{source_name}::{_normalize_watcher_path(file_path)}"


def _sync_active_watchers_view_locked():
    """Rebuild backward-compatible `_active_watchers` view while holding `_watchers_lock`."""
    _active_watchers.clear()
    counts_by_source: Dict[str, int] = {}
    for (src, _), entry in _watchers.items():
        counts_by_source[src] = counts_by_source.get(src, 0) + 1
    for (src, _), entry in _watchers.items():
        val = (entry["thread"], entry["stop_event"], entry["file_path"])
        if counts_by_source[src] == 1 or src not in _active_watchers:
            _active_watchers[src] = val
        else:
            _active_watchers[entry["watcher_id"]] = val


def _set_watcher_state(
    source_name: str,
    status: str,
    last_error: Optional[str] = None,
    file_path: Optional[str] = None,
):
    """Update tracked runtime state for a specific watcher without altering tailing logic."""
    with _watchers_lock:
        if file_path is not None:
            key = (source_name, _normalize_watcher_path(file_path))
            entry = _watchers.get(key)
            if entry is not None:
                entry["status"] = status
                entry["last_error"] = last_error
                return
        for (src, _), entry in _watchers.items():
            if src == source_name:
                entry["status"] = status
                entry["last_error"] = last_error


def _increment_processed(count: int = 1):
    """Thread-safe increment of ingested lines counter."""
    global _events_processed
    with _events_lock:
        _events_processed += count


def reset_metrics():
    """Reset ingestion metrics for test isolation."""
    global _events_processed
    with _events_lock:
        _events_processed = 0


def get_metrics() -> Dict[str, Any]:
    """
    Expose queue size, active watcher thread count, events queued/processed, and queue capacity.
    Called by E4 SIGNAL /api/stats endpoint.
    """
    with _watchers_lock:
        active = sum(1 for entry in _watchers.values() if entry["thread"].is_alive())
    with _events_lock:
        processed = _events_processed
    return {
        "queue_size": log_queue.qsize(),
        "queue_capacity": QUEUE_MAXSIZE,
        "active_threads": active,
        "events_queued": processed,
        "events_processed": processed,  # Backward compatibility alias
    }


def get_active_watchers() -> Dict[str, Dict[str, Any]]:
    """Return status metadata for all active watcher threads."""
    with _watchers_lock:
        result = {}
        counts_by_source: Dict[str, int] = {}
        for (src, _), _ in _watchers.items():
            counts_by_source[src] = counts_by_source.get(src, 0) + 1

        for (src, _), entry in _watchers.items():
            key = src if counts_by_source[src] == 1 else entry["watcher_id"]
            result[key] = {
                "watcher_id": entry["watcher_id"],
                "source": src,
                "file_path": entry["file_path"],
                "is_alive": entry["thread"].is_alive(),
                "stopped": entry["stop_event"].is_set(),
            }
        return result


def get_live_tail_status() -> Dict[str, Any]:
    """Return live tailing status (`ACTIVE`, `STOPPED`, `ERROR`) and per-watcher details."""
    with _watchers_lock:
        watchers = []
        for (src, _), entry in _watchers.items():
            thread = entry["thread"]
            stop_event = entry["stop_event"]
            alive = thread.is_alive()
            err = entry.get("last_error")

            if not alive and not stop_event.is_set():
                w_status = "ERROR"
                err = err or "Watcher thread terminated unexpectedly."
            elif err:
                w_status = "ERROR"
            elif alive:
                w_status = "ACTIVE"
            else:
                w_status = "STOPPED"

            watchers.append({
                "watcher_id": entry["watcher_id"],
                "source": src,
                "file_path": entry["file_path"],
                "status": w_status,
                "is_alive": alive,
                "error": err,
            })

    if any(w["status"] == "ERROR" for w in watchers):
        overall_status = "ERROR"
    elif any(w["status"] == "ACTIVE" for w in watchers):
        overall_status = "ACTIVE"
    else:
        overall_status = "STOPPED"

    return {
        "status": overall_status,
        "active_count": sum(1 for w in watchers if w["status"] == "ACTIVE"),
        "error_count": sum(1 for w in watchers if w["status"] == "ERROR"),
        "watchers": watchers,
    }




def _get_file_id(path: str):
    """Return a tuple (device, inode) identifying the file, or None if unavailable."""
    try:
        st = os.stat(path)
        return (st.st_dev, st.st_ino)
    except OSError:
        return None


def _open_binary_shared(path: str):
    """Open `path` in binary read mode with Windows delete/write/read sharing flags.

    Algorithm on Windows (`os.name == "nt"`):
    1. Open a native Win32 HANDLE via `CreateFileW` allowing concurrent READ, WRITE, DELETE.
    2. Convert that Win32 HANDLE into a C file descriptor using `msvcrt.open_osfhandle`.
    3. Wrap the descriptor in a standard Python binary file object (`os.fdopen(..., "rb")`).
    """
    if os.name == "nt":
        handle = _CreateFileW(
            path,
            _GENERIC_READ,
            _FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE,
            None,
            _OPEN_EXISTING,
            0,
            None,
        )
        if handle == _INVALID_HANDLE_VALUE:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
        except Exception:
            _kernel32.CloseHandle(handle)
            raise
        return os.fdopen(fd, "rb")
    return open(path, "rb")


def _compute_prefix_digest(bf: Any, length: int) -> Optional[bytes]:
    """Stream-compute SHA-256 digest of the first `length` bytes from `bf`.

    Why streaming (64 KB chunks)?
    Using fixed 64 KB reads keeps memory usage O(1) even when validating a large
    multi-megabyte log file after `os.replace()`. Returns None if the file now
    has fewer than `length` bytes (indicating truncation or incomplete rewrite).
    """
    if length == 0:
        return hashlib.sha256().digest()
    bf.seek(0)
    hasher = hashlib.sha256()
    remaining = length
    while remaining > 0:
        chunk = bf.read(min(65536, remaining))
        if not chunk:
            return None
        hasher.update(chunk)
        remaining -= len(chunk)
    return hasher.digest()


def _normalize_line_for_hash(raw_line: bytes, is_first_line: bool) -> bytes:
    """Normalize line endings and optional leading UTF-8 BOM for editor-save prefix comparison."""
    norm = raw_line.rstrip(b"\r\n")
    if is_first_line and norm.startswith(b"\xef\xbb\xbf"):
        norm = norm[3:]
    return norm + b"\n"


def _match_normalized_prefix(
    bf: Any,
    committed_line_count: int,
    expected_norm_digest: bytes,
):
    """Verify whether the first `committed_line_count` logical lines in `bf` match.

    Distinguishes editor Ctrl+S saves that normalize CRLF/LF or add a UTF-8 BOM
    from genuine file replacement/truncation.
    Returns `(matched, new_offset, raw_hasher, tail_anchor)` or `(False, None, None, None)`.
    """
    if committed_line_count <= 0:
        return (False, None, None, None)

    bf.seek(0)
    norm_hasher = hashlib.sha256()
    raw_hasher = hashlib.sha256()
    tail_anchor = b""

    for idx in range(committed_line_count):
        raw_line = bf.readline(MAX_RECORD_SIZE + 1)
        if not raw_line or not raw_line.endswith(b"\n"):
            return (False, None, None, None)
        if len(raw_line) > MAX_RECORD_SIZE:
            return (False, None, None, None)
        norm_hasher.update(_normalize_line_for_hash(raw_line, is_first_line=(idx == 0)))
        raw_hasher.update(raw_line)
        tail_anchor = (tail_anchor + raw_line)[-256:]

    if norm_hasher.digest() == expected_norm_digest:
        return (True, bf.tell(), raw_hasher, tail_anchor)
    return (False, None, None, None)


def _check_tail_anchor(bf: Any, offset: int, tail_anchor: bytes) -> bool:
    """Verify the last <=256 bytes ending at `offset` match `tail_anchor` in O(1)."""
    if offset == 0 or not tail_anchor:
        return True
    anchor_len = min(offset, len(tail_anchor))
    bf.seek(offset - anchor_len)
    return bf.read(anchor_len) == tail_anchor[-anchor_len:]


def worker_thread(
    source_name: str,
    file_path: str,
    stop_event: threading.Event,
    ready_event: Optional[threading.Event] = None,
):
    """Tail a file reliably without holding a persistent Windows handle.

    How Live File Tailing Works (Step-by-Step Algorithm for Viva):
    1. **Startup at EOF (No Replay):** Opens the existing file, hashes its existing bytes
       into `_digest` (raw SHA-256) and `_norm_digest` (line-ending/BOM-normalized SHA-256),
       records the last <=256 bytes in `tail_anchor`, and sets `offset = st_size`. Historical
       lines are NOT re-emitted. Signals `ready_event` so callers know startup completed.
    2. **Polling Loop (short open -> inspect -> read -> close):** Each cycle briefly opens
       the file with shared access (`_open_binary_shared`) and checks:
       - Shrink (`cur_size < offset`): Wait `_TRUNCATE_GRACE_SEC` (0.25s) in case an editor
         just ran `truncate(0)` right before rewriting the file on Ctrl+S; if content matches
         normalized prefix, preserve offset; otherwise reset `offset = 0` (genuine truncation).
       - Replacement (`cur_id != prev_id` or `was_missing`): Common with atomic `os.replace()`.
         Verify whether the previously read prefix still matches (raw or normalized SHA-256);
         if preserved, keep tailing from `offset` without duplicating old lines, else reset to 0.
       - In-place same-inode rewrite: Check `tail_anchor` (last 256 bytes at `offset`) in O(1)
         time to detect overwritten content even when file size only grew.
    3. **Partial-Line Buffering & Handle-Closed Queue Delivery:** Reads up to `READ_BATCH_LIMIT`
       (256) chunks into `pending_actions`, closes the OS handle, and THEN pushes complete lines
       into bounded `log_queue` (`timeout=0.2` retry loop for backpressure). Incomplete lines
       without `\\n` stay in `partial_bytes` until completed in a later cycle.
    """
    try:
        directory = os.path.dirname(file_path)
        if directory and not os.path.exists(directory):
            os.makedirs(directory, exist_ok=True)
        if not os.path.exists(file_path):
            open(file_path, "a", encoding="utf-8").close()
    except OSError as exc:
        _set_watcher_state(source_name, "ERROR", str(exc), file_path=file_path)
        if ready_event is not None:
            ready_event.set()
        return

    # Initial state: position at EOF and hash existing prefix in O(1) memory.
    # Why keep BOTH raw `_digest` and normalized `_norm_digest`?
    # - `_digest` validates byte-for-byte prefix preservation (fast & exact for binary append/replace).
    # - `_norm_digest` strips `\r` and a leading UTF-8 BOM so an editor converting LF <-> CRLF or
    #   adding a BOM on Ctrl+S does NOT reprocess thousands of historical log lines.
    prev_id = None
    offset = 0
    partial_bytes = b""
    was_missing = False
    pending_shrink_since: Optional[float] = None
    _TRUNCATE_GRACE_SEC = 0.25  # Grace window to distinguish editor truncate+rewrite from true truncation.

    _digest = hashlib.sha256()
    _digest_valid = True
    tail_anchor = b""
    _norm_digest = hashlib.sha256()
    _norm_line_count = 0
    _norm_valid = True

    try:
        with _open_binary_shared(file_path) as bf:
            st = os.fstat(bf.fileno())
            prev_id = (st.st_dev, st.st_ino)
            offset = st.st_size
            if offset > 0:
                bf.seek(0)
                while bf.tell() < offset:
                    raw_line = bf.readline(MAX_RECORD_SIZE + 1)
                    if not raw_line:
                        break
                    pos = bf.tell()
                    if pos > offset:
                        # File grew during initial scan; clamp initial digest to `offset`.
                        overflow = pos - offset
                        raw_line = raw_line[:-overflow]
                        _digest.update(raw_line)
                        tail_anchor = (tail_anchor + raw_line)[-256:]
                        _norm_valid = False
                        break
                    _digest.update(raw_line)
                    tail_anchor = (tail_anchor + raw_line)[-256:]
                    if _norm_valid and raw_line.endswith(b"\n") and len(raw_line) <= MAX_RECORD_SIZE:
                        _norm_digest.update(
                            _normalize_line_for_hash(raw_line, is_first_line=(_norm_line_count == 0))
                        )
                        _norm_line_count += 1
                    else:
                        _norm_valid = False
    except OSError:
        prev_id = _get_file_id(file_path)
        try:
            offset = os.path.getsize(file_path)
        except OSError:
            offset = 0
        _digest_valid = offset == 0
        _norm_valid = offset == 0

    _set_watcher_state(source_name, "ACTIVE", None, file_path=file_path)
    if ready_event is not None:
        ready_event.set()

    READ_BATCH_LIMIT = 256

    while not stop_event.is_set():
        pending_actions = []
        hit_eof = True

        try:
            with _open_binary_shared(file_path) as bf:
                st = os.fstat(bf.fileno())
                cur_id = (st.st_dev, st.st_ino)
                cur_size = st.st_size

                def _reset_to_start():
                    nonlocal offset, partial_bytes, _digest, _digest_valid, tail_anchor
                    nonlocal _norm_digest, _norm_line_count, _norm_valid, prev_id, was_missing, pending_shrink_since
                    offset = 0
                    partial_bytes = b""
                    _digest = hashlib.sha256()
                    _digest_valid = True
                    tail_anchor = b""
                    _norm_digest = hashlib.sha256()
                    _norm_line_count = 0
                    _norm_valid = True
                    prev_id = cur_id
                    was_missing = False
                    pending_shrink_since = None

                def _try_preserve_prefix(allow_norm: bool) -> bool:
                    """Attempt raw SHA-256 match, then normalized-line match. Returns True if prefix preserved."""
                    nonlocal offset, partial_bytes, _digest, _digest_valid, tail_anchor
                    nonlocal prev_id, was_missing, pending_shrink_since
                    if offset == 0:
                        prev_id = cur_id
                        was_missing = False
                        pending_shrink_since = None
                        return True
                    if _digest_valid and cur_size >= offset:
                        new_digest = _compute_prefix_digest(bf, offset)
                        if new_digest is not None and new_digest == _digest.digest():
                            prev_id = cur_id
                            was_missing = False
                            pending_shrink_since = None
                            return True
                    if allow_norm and _norm_valid and _norm_line_count > 0:
                        matched, new_offset, new_raw_hasher, new_tail = _match_normalized_prefix(
                            bf, _norm_line_count, _norm_digest.digest()
                        )
                        if matched:
                            offset = new_offset
                            partial_bytes = b""
                            _digest = new_raw_hasher
                            _digest_valid = True
                            tail_anchor = new_tail
                            prev_id = cur_id
                            was_missing = False
                            pending_shrink_since = None
                            return True
                    return False

                # 1. Shrink detection (with brief grace for editor truncate-and-rewrite saves).
                if cur_size < offset:
                    # Check immediately if normalized lines already match (e.g., CRLF -> LF conversion).
                    if cur_size > 0 and _norm_valid and _norm_line_count > 0 and _try_preserve_prefix(allow_norm=True):
                        pass
                    else:
                        now_mono = time.monotonic()
                        if pending_shrink_since is None:
                            pending_shrink_since = now_mono
                        if (now_mono - pending_shrink_since) < _TRUNCATE_GRACE_SEC:
                            # Wait briefly before resetting offset in case an editor is mid-rewrite.
                            pass
                        else:
                            _reset_to_start()

                # 2. Replacement / deletion-recreation detection.
                elif cur_id != prev_id or was_missing:
                    pending_shrink_since = None
                    if not _try_preserve_prefix(allow_norm=True):
                        _reset_to_start()

                # 3. Same-inode in-place rewrite detection (via O(1) tail anchor or <=64KB digest).
                elif cur_size >= offset and offset > 0:
                    pending_shrink_since = None
                    anchor_ok = _check_tail_anchor(bf, offset, tail_anchor)
                    if not anchor_ok or (cur_size > offset and offset <= 65536 and _digest_valid):
                        if not anchor_ok:
                            if not _try_preserve_prefix(allow_norm=True):
                                _reset_to_start()
                        elif not _try_preserve_prefix(allow_norm=True):
                            _reset_to_start()
                else:
                    pending_shrink_since = None

                # 4. Read newly appended bytes up to batch limit, then release handle.
                if pending_shrink_since is None and cur_size > offset:
                    bf.seek(offset)
                    sim_partial = partial_bytes
                    while len(pending_actions) < READ_BATCH_LIMIT and not stop_event.is_set():
                        raw_line, is_oversized = _safe_readline(bf, MAX_RECORD_SIZE)
                        if not raw_line:
                            break

                        if not is_oversized and len(sim_partial) + len(raw_line) > MAX_RECORD_SIZE:
                            # Combined partial + chunk exceeded 64KB; discard until newline/EOF.
                            if not raw_line.endswith(b"\n"):
                                while True:
                                    discard = bf.readline(8192)
                                    if not discard or b"\n" in discard or b"\r" in discard:
                                        break
                            is_oversized = True

                        end_pos = bf.tell()
                        if is_oversized:
                            # Discard partial buffer and report oversized line straight to E2 quarantine.
                            sim_partial = b""
                            pending_actions.append(("oversized", b"", end_pos))
                        elif raw_line.endswith(b"\n"):
                            # Terminating newline arrived: combine any buffered partial prefix + new chunk.
                            full_bytes = sim_partial + raw_line
                            sim_partial = b""
                            pending_actions.append(("line", raw_line, end_pos, full_bytes))
                        else:
                            # Incomplete line (no `\n` yet): buffer bytes and wait for next write.
                            sim_partial += raw_line
                            pending_actions.append(("partial", raw_line, end_pos, sim_partial))

                    if len(pending_actions) >= READ_BATCH_LIMIT:
                        hit_eof = False

            _set_watcher_state(source_name, "ACTIVE", None, file_path=file_path)

        except FileNotFoundError as exc:
            was_missing = True
            _set_watcher_state(source_name, "ERROR", str(exc), file_path=file_path)
            stop_event.wait(0.1)
            continue
        except OSError as exc:
            # Handles Windows sharing violations (WinError 32), access denied during
            # atomic replacement (WinError 5), and other transient I/O errors safely.
            _set_watcher_state(source_name, "ERROR", str(exc), file_path=file_path)
            stop_event.wait(0.1)
            continue
        except Exception as exc:
            _set_watcher_state(source_name, "ERROR", str(exc), file_path=file_path)
            print(f"[worker_thread] Watcher '{source_name}' unexpected error on '{file_path}': {exc}")
            stop_event.wait(0.1)
            continue

        # 5. Deliver queued records with handle closed (prevents locking file during backpressure).
        for action in pending_actions:
            if stop_event.is_set():
                return
            kind = action[0]
            if kind == "oversized":
                _, _, end_pos = action
                parser.parse_line(b"OVERSIZED_RECORD: Line exceeds 64KB limit", declared_source=source_name)
                partial_bytes = b""
                offset = end_pos
                _digest_valid = False
                _norm_valid = False
            elif kind == "line":
                _, raw_chunk, end_pos, full_bytes = action
                clean_line = full_bytes.decode("utf-8", errors="replace").rstrip("\r\n")
                # Backpressure loop: if `log_queue` is full (10,000 items), wait briefly
                # and retry until either space frees up or `stop_event` requests shutdown.
                # Only update `offset` and digests AFTER `put()` succeeds so no line is lost.
                while not stop_event.is_set():
                    try:
                        log_queue.put((source_name, clean_line), timeout=0.2)
                        _increment_processed(1)
                        break
                    except queue.Full:
                        continue
                if stop_event.is_set():
                    return
                partial_bytes = b""
                offset = end_pos
                tail_anchor = (tail_anchor + raw_chunk)[-256:]
                if _digest_valid:
                    _digest.update(raw_chunk)
                if _norm_valid:
                    _norm_digest.update(
                        _normalize_line_for_hash(full_bytes, is_first_line=(_norm_line_count == 0))
                    )
                    _norm_line_count += 1
            elif kind == "partial":
                _, raw_chunk, end_pos, new_partial = action
                partial_bytes = new_partial
                offset = end_pos
                tail_anchor = (tail_anchor + raw_chunk)[-256:]
                if _digest_valid:
                    _digest.update(raw_chunk)

        if hit_eof:
            stop_event.wait(0.1)


def start_watcher_entry(source_name: str, file_path: str) -> Dict[str, Any]:
    """
    Spawn a dedicated daemon thread for `(source_name, file_path)` if not already active.
    Returns metadata including `thread`, `watcher_id`, and `already_running`.

    How duplicate prevention & synchronization work:
    - Key is `(source_name, normalized_abspath)` so two different files with the same
      source (e.g., two `"hdfs"` files) run independently, while starting the same
      `(source, file)` twice returns `already_running=True` without spawning a 2nd thread.
    - Waits on `ready_event` (up to 2s) so the initial EOF offset scan finishes before
      returning to the caller (prevents race conditions if caller writes immediately).
    """
    global _watcher_seq
    norm_path = _normalize_watcher_path(file_path)
    key = (source_name, norm_path)
    watcher_id = _make_watcher_id(source_name, file_path)
    ready_event = threading.Event()

    with _watchers_lock:
        existing = _watchers.get(key)
        if existing and existing["thread"].is_alive():
            print(f"[start_watcher] Watcher '{watcher_id}' already active.")
            return {
                "thread": existing["thread"],
                "watcher_id": existing["watcher_id"],
                "source": source_name,
                "file_path": existing["file_path"],
                "already_running": True,
            }

        _watcher_seq += 1
        stop_event = threading.Event()
        t = threading.Thread(
            target=worker_thread,
            args=(source_name, file_path, stop_event, ready_event),
            name=f"tailer-{source_name}-{_watcher_seq}",
            daemon=True,
        )
        _watchers[key] = {
            "watcher_id": watcher_id,
            "source": source_name,
            "file_path": file_path,
            "norm_path": norm_path,
            "thread": t,
            "stop_event": stop_event,
            "status": "ACTIVE",
            "last_error": None,
        }
        _sync_active_watchers_view_locked()
        t.start()

    ready_event.wait(timeout=2.0)
    return {
        "thread": t,
        "watcher_id": watcher_id,
        "source": source_name,
        "file_path": file_path,
        "already_running": False,
    }


def start_watcher(source_name: str, file_path: str) -> threading.Thread:
    """
    Spawn a dedicated daemon thread that continuously tails file_path for source_name.
    Re-uses existing thread only if the same `(source_name, file_path)` is already active.
    """
    return start_watcher_entry(source_name, file_path)["thread"]


def stop_watcher(source_name: str, file_path: Optional[str] = None) -> bool:
    """Stop matching watcher thread(s) gracefully and wait for clean exit.

    - If `file_path` is provided: stops ONLY that `(source_name, file_path)` watcher
      so other files under the same `source_name` continue tailing uninterrupted.
    - If `file_path` is None: stops all active watchers matching `source_name`.
    - Sets `stop_event` under lock and joins the thread outside the lock to prevent deadlocks.
    """
    threads_to_join = []
    norm_path = _normalize_watcher_path(file_path) if file_path else None

    with _watchers_lock:
        if norm_path is not None:
            key = (source_name, norm_path)
            entry = _watchers.pop(key, None)
            if entry is not None:
                entry["stop_event"].set()
                threads_to_join.append(entry["thread"])
        else:
            matching_keys = [k for k in _watchers if k[0] == source_name]
            for key in matching_keys:
                entry = _watchers.pop(key)
                entry["stop_event"].set()
                threads_to_join.append(entry["thread"])
        if threads_to_join:
            _sync_active_watchers_view_locked()

    current = threading.current_thread()
    for thread in threads_to_join:
        if thread is not current:
            thread.join(timeout=2.0)
    return len(threads_to_join) > 0


def stop_all_watchers():
    """Stop all running watcher threads and wait for clean exit."""
    threads_to_join = []
    with _watchers_lock:
        for entry in list(_watchers.values()):
            entry["stop_event"].set()
            threads_to_join.append(entry["thread"])
        _watchers.clear()
        _active_watchers.clear()
    current = threading.current_thread()
    for thread in threads_to_join:
        if thread is not current:
            thread.join(timeout=2.0)


def ingest_file_stream(source_name: str, file_stream_or_bytes: Union[bytes, io.BytesIO, Any], filename: str = "") -> Dict[str, Any]:
    """
    Ingest a log file stream or raw bytes into the bounded queue.
    FR-01, FR-13:
    - Auto-detects and extracts ZIP containers.
    - Streams lines into log_queue with backpressure.
    - Quarantines invalid ZIP files or binary records via E2 PARSE.
    - Retains full backward compatibility with existing tests and API callers.
    """
    # 1. Determine if input is ZIP archive by extension or PK magic number
    is_zip = False
    raw_head = b""

    if isinstance(file_stream_or_bytes, bytes):
        raw_bytes = file_stream_or_bytes
        raw_head = raw_bytes[:4]
        is_zip = filename.lower().endswith(".zip") or raw_head.startswith(b"PK\x03\x04")
        bio = io.BytesIO(raw_bytes)
    elif hasattr(file_stream_or_bytes, "read"):
        stream = file_stream_or_bytes
        # Read small sample to probe for ZIP header without buffering entire file in memory
        raw_head = stream.read(4)
        stream.seek(0)
        is_zip = filename.lower().endswith(".zip") or raw_head.startswith(b"PK\x03\x04")
        bio = stream
    else:
        return {"status": "error", "message": "Invalid file input type"}

    # 2. Handle ZIP Archives (FR-13)
    if is_zip:
        return _ingest_zip_container(source_name, bio, filename=filename)

    # 3. Handle Standard Text / Log Stream with Streaming (Memory-Efficient)
    return _ingest_text_stream(source_name, bio)


def _ingest_zip_container(source_name: str, stream: Any, filename: str = "") -> Dict[str, Any]:
    """Extract and enqueue log members from a ZIP container. Quarantines invalid archives.

    Security & Resource Guardrails:
    - Corrupt ZIPs are forwarded to `parser.parse_line()` so E3 VAULT records them in `rejected_lines`.
    - Every archive member path is validated by `is_safe_zip_path()` BEFORE opening (prevents Zip-Slip).
    - Member count (>100) and total uncompressed size (>100 MB) caps prevent Zip Bomb DoS.
    - Never extracts files to disk; streams entries directly in memory into `log_queue`.
    """
    try:
        if not zipfile.is_zipfile(stream):
            # Probe failed — invalid or corrupt ZIP
            stream.seek(0)
            corrupt_bytes = stream.read(512)
            parser.parse_line(corrupt_bytes, declared_source=source_name)
            return {"status": "error", "message": "Invalid ZIP container: Corrupted or not a valid archive"}

        stream.seek(0)
        with zipfile.ZipFile(stream) as zf:
            members = [m for m in zf.namelist() if not m.endswith("/")]

            # Security: Path traversal protection
            for m in members:
                if not is_safe_zip_path(m):
                    parser.parse_line(f"SECURITY_VIOLATION: Directory traversal path in ZIP: {m}".encode("utf-8"), declared_source=source_name)
                    return {"status": "error", "message": f"Security restriction: Directory traversal detected in ZIP member '{m}'"}

            # Resource exhaustion protections (zip bomb mitigation)
            if len(members) > 100:
                return {"status": "error", "message": f"Security restriction: ZIP archive contains {len(members)} files (max limit 100)"}

            total_uncompressed = sum(zf.getinfo(m).file_size for m in members)
            if total_uncompressed > 100 * 1024 * 1024:
                return {"status": "error", "message": f"Security restriction: ZIP uncompressed size {total_uncompressed / (1024*1024):.1f}MB exceeds limit of 100MB"}

            log_members = [m for m in members if m.lower().endswith((".log", ".txt", ".csv"))]
            if not log_members and members:
                log_members = [members[0]]  # Fallback to first non-directory member

            if not log_members:
                return {"status": "error", "message": "ZIP archive contains no readable log files"}

            processed_count = 0
            for member in log_members:
                with zf.open(member, "r") as member_file:
                    text_stream = io.TextIOWrapper(member_file, encoding="utf-8", errors="replace")
                    while True:
                        line, is_oversized = _safe_readline(text_stream, MAX_RECORD_SIZE)
                        if is_oversized:
                            parser.parse_line(b"OVERSIZED_RECORD: Line in ZIP exceeds 64KB limit", declared_source=source_name)
                            continue
                        if not line:
                            break
                        clean_line = line.rstrip("\r\n")
                        if clean_line:
                            log_queue.put((source_name, clean_line))
                            _increment_processed(1)
                            processed_count += 1

            return {"status": "success", "lines_queued": processed_count}

    except Exception as exc:
        # Quarantine invalid zip data via E2 Parser
        try:
            stream.seek(0)
            corrupt_bytes = stream.read(512)
        except Exception:
            corrupt_bytes = b"CORRUPTED_ZIP_STREAM"
        parser.parse_line(corrupt_bytes, declared_source=source_name)
        return {"status": "error", "message": f"Invalid zip file: {exc}"}


def _ingest_text_stream(source_name: str, stream: Any) -> Dict[str, Any]:
    """Stream text lines line-by-line into the queue without loading whole file into memory."""
    try:
        # Wrap stream in TextIOWrapper if binary
        if isinstance(stream, io.BytesIO):
            # Check for binary null-byte probe
            stream.seek(0)
            probe = stream.read(1024)
            if b"\x00" in probe:
                stream.seek(0)
                parser.parse_line(stream.read(), declared_source=source_name)
                return {"status": "rejected", "lines": 1}
            stream.seek(0)
            text_stream = io.TextIOWrapper(stream, encoding="utf-8", errors="replace")
        elif hasattr(stream, "read"):
            text_stream = io.TextIOWrapper(stream, encoding="utf-8", errors="replace")
        else:
            text_stream = stream

        processed_count = 0
        while True:
            line, is_oversized = _safe_readline(text_stream, MAX_RECORD_SIZE)
            if is_oversized:
                parser.parse_line(b"OVERSIZED_RECORD: Line exceeds 64KB limit", declared_source=source_name)
                continue
            if not line:
                break
            clean_line = line.rstrip("\r\n")
            if clean_line and not clean_line.startswith("#"):
                log_queue.put((source_name, clean_line))
                _increment_processed(1)
                processed_count += 1

        return {"status": "success", "lines_queued": processed_count}

    except Exception as exc:
        return {"status": "error", "message": f"Text stream ingestion error: {exc}"}


def ingest_file_path(source_name: str, file_path: str) -> Dict[str, Any]:
    """
    Ingest a file from disk line-by-line (e.g. 205 MB NASA HTTP log or HDFS_2k.log).
    Guarantees $O(1)$ memory usage via line-by-line streaming generator.
    """
    if not os.path.exists(file_path):
        return {"status": "error", "message": f"File not found: {file_path}"}

    # If ZIP, use ingest_file_stream
    if file_path.lower().endswith(".zip"):
        with open(file_path, "rb") as f:
            return ingest_file_stream(source_name, f, filename=os.path.basename(file_path))

    processed_count = 0
    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            while True:
                line, is_oversized = _safe_readline(f, MAX_RECORD_SIZE)
                if is_oversized:
                    parser.parse_line(b"OVERSIZED_RECORD: Line exceeds 64KB limit", declared_source=source_name)
                    continue
                if not line:
                    break
                clean_line = line.rstrip("\r\n")
                if clean_line and not clean_line.startswith("#"):
                    log_queue.put((source_name, clean_line))
                    _increment_processed(1)
                    processed_count += 1
        return {"status": "success", "lines_queued": processed_count}
    except Exception as exc:
        return {"status": "error", "message": f"Disk ingestion error: {exc}"}
