"""
Engine 1: E1 WATCH — Concurrent Log Ingestion and Monitoring Engine.

Responsibilities (FR-01, FR-02, FR-13, NFR-01, NFR-02):
- Bounded shared queue (maxsize=10,000) with blocking backpressure.
- Thread-per-source concurrent live file tailing (`tail -f` equivalent).
- Memory-efficient streaming ingestion for large log files (e.g. 205 MB NASA HTTP log).
- ZIP archive container validation, safe member extraction, and invalid container quarantine.
- Thread-safe ingestion statistics and active watcher registry.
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

# Thread synchronization primitives (NFR-02)
_events_processed = 0
_events_lock = threading.Lock()
_active_watchers: Dict[str, Any] = {}  # source_name -> (Thread, threading.Event, file_path)
_watchers_lock = threading.Lock()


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
        active = len(_active_watchers)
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
        for name, (thread, stop_event, path) in _active_watchers.items():
            result[name] = {
                "source": name,
                "file_path": path,
                "is_alive": thread.is_alive(),
                "stopped": stop_event.is_set(),
            }
        return result




def _get_file_id(path: str):
    """Return a tuple (device, inode) identifying the file, or None if unavailable."""
    try:
        st = os.stat(path)
        return (st.st_dev, st.st_ino)
    except OSError:
        return None


def _open_binary_shared(path: str):
    """Open `path` in binary read mode with Windows delete/write/read sharing flags."""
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
    """Stream-compute SHA-256 digest of the first `length` bytes from `bf`."""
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


def worker_thread(
    source_name: str,
    file_path: str,
    stop_event: threading.Event,
    ready_event: Optional[threading.Event] = None,
):
    """Tail a file reliably without holding a persistent Windows handle.

    Tracks file identity `(st_dev, st_ino)`, byte offset, buffered incomplete
    bytes, and a SHA-256 prefix digest to distinguish normal appending and
    same-prefix atomic replacements (`os.replace`) from truncation or full
    content replacement. File handles are opened briefly in shared binary mode
    and closed before pushing records into the bounded queue.
    """
    directory = os.path.dirname(file_path)
    if directory and not os.path.exists(directory):
        os.makedirs(directory, exist_ok=True)
    if not os.path.exists(file_path):
        open(file_path, "a", encoding="utf-8").close()

    # Initial state: position at EOF and hash existing prefix in O(1) memory.
    prev_id = None
    offset = 0
    partial_bytes = b""
    was_missing = False
    _digest = hashlib.sha256()
    _digest_valid = True

    try:
        with _open_binary_shared(file_path) as bf:
            st = os.fstat(bf.fileno())
            prev_id = (st.st_dev, st.st_ino)
            offset = st.st_size
            if offset > 0:
                bf.seek(0)
                remaining = offset
                while remaining > 0:
                    chunk = bf.read(min(65536, remaining))
                    if not chunk:
                        _digest_valid = False
                        break
                    _digest.update(chunk)
                    remaining -= len(chunk)
    except OSError:
        prev_id = _get_file_id(file_path)
        try:
            offset = os.path.getsize(file_path)
        except OSError:
            offset = 0
        _digest_valid = offset == 0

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

                # 1. Truncation detection (file shrank below current offset).
                if cur_size < offset:
                    offset = 0
                    partial_bytes = b""
                    _digest = hashlib.sha256()
                    _digest_valid = True
                    prev_id = cur_id
                    was_missing = False

                # 2. Replacement / deletion-recreation detection.
                elif cur_id != prev_id or was_missing:
                    prefix_matches = False
                    if offset == 0:
                        prefix_matches = True
                    elif _digest_valid and cur_size >= offset:
                        new_digest = _compute_prefix_digest(bf, offset)
                        if new_digest is not None and new_digest == _digest.digest():
                            prefix_matches = True

                    prev_id = cur_id
                    was_missing = False
                    if not prefix_matches:
                        offset = 0
                        partial_bytes = b""
                        _digest = hashlib.sha256()
                        _digest_valid = True

                # 3. Same-inode rewrite detection for smaller offsets (e.g., "w" mode).
                elif cur_size > offset and offset > 0 and offset <= 65536 and _digest_valid:
                    new_digest = _compute_prefix_digest(bf, offset)
                    if new_digest is not None and new_digest != _digest.digest():
                        offset = 0
                        partial_bytes = b""
                        _digest = hashlib.sha256()
                        _digest_valid = True

                # 4. Read newly appended bytes up to batch limit, then release handle.
                if cur_size > offset:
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
                            sim_partial = b""
                            pending_actions.append(("oversized", b"", end_pos))
                        elif raw_line.endswith(b"\n"):
                            full_bytes = sim_partial + raw_line
                            sim_partial = b""
                            pending_actions.append(("line", raw_line, end_pos, full_bytes))
                        else:
                            sim_partial += raw_line
                            pending_actions.append(("partial", raw_line, end_pos, sim_partial))

                    if len(pending_actions) >= READ_BATCH_LIMIT:
                        hit_eof = False

        except FileNotFoundError:
            was_missing = True
            stop_event.wait(0.1)
            continue
        except OSError:
            # Handles Windows sharing violations (WinError 32), access denied during
            # atomic replacement (WinError 5), and other transient I/O errors safely.
            stop_event.wait(0.1)
            continue
        except Exception as exc:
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
            elif kind == "line":
                _, raw_chunk, end_pos, full_bytes = action
                clean_line = full_bytes.decode("utf-8", errors="replace").rstrip("\r\n")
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
                if _digest_valid:
                    _digest.update(raw_chunk)
            elif kind == "partial":
                _, raw_chunk, end_pos, new_partial = action
                partial_bytes = new_partial
                offset = end_pos
                if _digest_valid:
                    _digest.update(raw_chunk)

        if hit_eof:
            stop_event.wait(0.1)


def start_watcher(source_name: str, file_path: str) -> threading.Thread:
    """
    Spawn a dedicated daemon thread that continuously tails file_path for source_name.
    Re-uses existing thread if source_name is already active.
    """
    ready_event = threading.Event()
    with _watchers_lock:
        if source_name in _active_watchers:
            t, stop_event, existing_path = _active_watchers[source_name]
            if t.is_alive():
                print(f"[start_watcher] Watcher for '{source_name}' already active.")
                return t

        stop_event = threading.Event()
        t = threading.Thread(
            target=worker_thread,
            args=(source_name, file_path, stop_event, ready_event),
            name=f"tailer-{source_name}",
            daemon=True,
        )
        _active_watchers[source_name] = (t, stop_event, file_path)
        t.start()

    ready_event.wait(timeout=2.0)
    return t


def stop_watcher(source_name: str) -> bool:
    """Stop an active tailer thread gracefully and wait for clean exit."""
    thread_to_join = None
    with _watchers_lock:
        if source_name in _active_watchers:
            t, stop_event, _ = _active_watchers[source_name]
            stop_event.set()
            del _active_watchers[source_name]
            thread_to_join = t
    if thread_to_join is not None and thread_to_join is not threading.current_thread():
        thread_to_join.join(timeout=2.0)
    return thread_to_join is not None


def stop_all_watchers():
    """Stop all running watcher threads and wait for clean exit."""
    threads_to_join = []
    with _watchers_lock:
        for _, (thread, stop_event, _) in list(_active_watchers.items()):
            stop_event.set()
            threads_to_join.append(thread)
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
    """Extract and enqueue log members from a ZIP container. Quarantines invalid archives."""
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
