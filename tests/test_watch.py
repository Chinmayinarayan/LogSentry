"""
Phase 3 Verification Test Suite — Engine 1 (E1 WATCH).

Covers FR-01, FR-02, FR-13, NFR-01, NFR-02:
- Bounded queue capacity (maxsize=10,000) & backpressure blocking
- Thread-per-source concurrent live file tailing
- Memory-efficient streaming ingestion
- Valid ZIP container extraction
- Corrupted / invalid ZIP quarantine handling
- Ingestion metrics thread safety & accuracy
"""

import io
import os
import queue
import tempfile
import threading
import time
import zipfile
import pytest

from watch import tailer
from vault import db
from parse import parser


@pytest.fixture(autouse=True)
def clean_watch_state():
    """Ensure a clean queue and metrics state for each test."""
    # Drain queue
    while not tailer.log_queue.empty():
        try:
            tailer.log_queue.get_nowait()
        except queue.Empty:
            break
    tailer.reset_metrics()
    tailer.stop_all_watchers()
    yield
    while not tailer.log_queue.empty():
        try:
            tailer.log_queue.get_nowait()
        except queue.Empty:
            break
    tailer.stop_all_watchers()
    tailer.reset_metrics()


def test_bounded_queue_capacity():
    """FR-02, NFR-01: Shared bounded queue must be configured with maxsize=10,000."""
    assert tailer.log_queue.maxsize == 10000
    metrics = tailer.get_metrics()
    assert metrics["queue_capacity"] == 10000


def test_queue_backpressure_producer_blocks():
    """
    NFR-01: When the queue is full, producer.put() blocks rather than dropping lines or overflowing.
    """
    test_q = queue.Queue(maxsize=3)
    test_q.put(("src", "line 1"))
    test_q.put(("src", "line 2"))
    test_q.put(("src", "line 3"))
    assert test_q.full()

    blocked = threading.Event()
    unblocked = threading.Event()

    def producer():
        blocked.set()
        test_q.put(("src", "line 4"))  # Blocks here because capacity is 3
        unblocked.set()

    t = threading.Thread(target=producer, daemon=True)
    t.start()

    # Verify producer is currently blocked
    assert blocked.wait(timeout=1.0)
    time.sleep(0.2)
    assert not unblocked.is_set(), "Producer should be blocked on full queue"

    # Consume 1 item -> producer unblocks immediately
    item = test_q.get()
    assert item == ("src", "line 1")
    assert unblocked.wait(timeout=1.0), "Producer must unblock after queue space is freed"
    t.join(timeout=1.0)


def test_concurrent_watchers_thread_per_source():
    """
    FR-01, FR-02: Support concurrent source monitoring with dedicated watcher thread per source.
    """
    fd_hdfs, path_hdfs = tempfile.mkstemp(suffix=".log")
    fd_nasa, path_nasa = tempfile.mkstemp(suffix=".log")
    os.close(fd_hdfs)
    os.close(fd_nasa)

    try:
        t_hdfs = tailer.start_watcher("hdfs_live", path_hdfs)
        t_nasa = tailer.start_watcher("nasa_live", path_nasa)

        assert t_hdfs.is_alive()
        assert t_nasa.is_alive()
        assert t_hdfs != t_nasa

        watchers = tailer.get_active_watchers()
        assert "hdfs_live" in watchers
        assert "nasa_live" in watchers
        assert watchers["hdfs_live"]["is_alive"] is True
        assert watchers["nasa_live"]["is_alive"] is True

        time.sleep(0.15)

        # Write lines to both files concurrently
        with open(path_hdfs, "a", encoding="utf-8") as f:
            f.write("081109 203518 143 INFO dfs.DataNode: HDFS record 1\n")
            f.write("081109 203518 144 INFO dfs.DataNode: HDFS record 2\n")
            f.flush()

        with open(path_nasa, "a", encoding="utf-8") as f:
            f.write('199.72.81.55 - - [01/Jul/1995:00:00:01 -0400] "GET /test HTTP/1.0" 200 1234\n')
            f.flush()

        time.sleep(0.3)

        # Confirm both sources' items were enqueued in the shared bounded queue
        queued_items = []
        while not tailer.log_queue.empty():
            queued_items.append(tailer.log_queue.get_nowait())

        sources = [item[0] for item in queued_items]
        assert "hdfs_live" in sources
        assert "nasa_live" in sources
        assert len(queued_items) == 3

        # Stop watchers gracefully
        assert tailer.stop_watcher("hdfs_live") is True
        assert tailer.stop_watcher("nasa_live") is True
        assert len(tailer.get_active_watchers()) == 0

    finally:
        for p in (path_hdfs, path_nasa):
            try:
                if os.path.exists(p):
                    os.remove(p)
            except OSError:
                pass


def test_zip_extraction_and_ingestion():
    """
    FR-13: Process valid ZIP uploads by extracting supported log files into queue.
    """
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("cluster_hdfs.log", "081109 203518 143 INFO dfs.DataNode: Line A\n081109 203518 144 INFO dfs.DataNode: Line B\n")
        zf.writestr("access.txt", "081109 203518 145 INFO dfs.DataNode: Line C\n")
        zf.writestr("ignored.bin", b"\x00\x01\x02")  # ignored member because .log and .txt exist

    zip_bytes = buf.getvalue()
    res = tailer.ingest_file_stream("hdfs", zip_bytes, filename="archive.zip")

    assert res["status"] == "success"
    assert res["lines_queued"] == 3
    assert tailer.log_queue.qsize() == 3


def test_invalid_zip_container_quarantined():
    """
    FR-13: Corrupted or invalid ZIP container must be reported and quarantined safely.
    """
    corrupt_zip_bytes = b"PK\x03\x04\x00\x00\x00\x00CORRUPT_NON_ZIP_DATA"

    db.init_db()
    res = tailer.ingest_file_stream("hdfs", corrupt_zip_bytes, filename="bad_archive.zip")

    assert res["status"] == "error"
    assert "Invalid" in res["message"] or "ZIP" in res["message"]

    # Verify invalid container was quarantined into rejected_lines table
    rejected = db.get_rejected_lines()
    assert len(rejected) >= 1
    assert any("PK" in str(r.get("raw_bytes_preview", "")) or "Binary" in r["reason"] or "Format" in r["reason"] for r in rejected)


def test_large_file_streaming_incremental():
    """
    FR-01: Stream large file line-by-line without loading entire file into memory.
    """
    fd, path = tempfile.mkstemp(suffix=".log")
    os.close(fd)

    try:
        # Create a file with 1,500 lines
        line_template = "081109 203518 143 INFO dfs.DataNode: Line number {i}\n"
        with open(path, "w", encoding="utf-8") as f:
            for i in range(1500):
                f.write(line_template.format(i=i))

        res = tailer.ingest_file_path("hdfs", path)
        assert res["status"] == "success"
        assert res["lines_queued"] == 1500

        metrics = tailer.get_metrics()
        assert metrics["events_processed"] == 1500
        assert tailer.log_queue.qsize() == 1500

    finally:
        if os.path.exists(path):
            os.remove(path)


# ---------------------------------------------------------------------------
# Comprehensive E1 WATCH Live Tailing Verification (Scenarios A - N)
# ---------------------------------------------------------------------------

def _collect_queue_items(expected_count: int, timeout: float = 3.0):
    """Deterministically collect `expected_count` items from `tailer.log_queue`."""
    items = []
    deadline = time.monotonic() + timeout
    while len(items) < expected_count:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            items.append(tailer.log_queue.get(timeout=min(0.1, remaining)))
        except queue.Empty:
            continue
    return items


def test_live_tail_initial_and_single_and_multi_line_append():
    """Scenarios A, B, C: Initial EOF positioning, single-line append, and multi-line append."""
    fd, path = tempfile.mkstemp(suffix=".log")
    os.close(fd)
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write("pre-existing-line-1\npre-existing-line-2\n")

        t = tailer.start_watcher("src_abc", path)
        assert t.is_alive()

        # Append one complete line (Scenario B)
        with open(path, "a", encoding="utf-8") as f:
            f.write("single-line-1\n")
            f.flush()

        first = _collect_queue_items(1, timeout=2.0)
        assert first == [("src_abc", "single-line-1")]

        # Append several lines (Scenario C)
        expected_batch = [f"batch-line-{i}" for i in range(4)]
        with open(path, "a", encoding="utf-8") as f:
            for line in expected_batch:
                f.write(line + "\n")
            f.flush()

        batch = _collect_queue_items(4, timeout=2.0)
        assert batch == [("src_abc", line) for line in expected_batch]
        assert tailer.get_metrics()["events_queued"] == 5
    finally:
        tailer.stop_watcher("src_abc")
        if os.path.exists(path):
            os.remove(path)


def test_live_tail_multi_chunk_and_partial_line_completion():
    """Scenarios D, E, F: Multi-chunk line assembly and partial final line buffering."""
    fd, path = tempfile.mkstemp(suffix=".log")
    os.close(fd)
    try:
        tailer.start_watcher("src_chunks", path)

        # Write a complete line followed by an incomplete final line (Scenario E)
        with open(path, "a", encoding="utf-8") as f:
            f.write("complete-before-partial\nchunk1-")
            f.flush()

        items = _collect_queue_items(1, timeout=2.0)
        assert items == [("src_chunks", "complete-before-partial")]

        # Append two more incomplete chunks (Scenario D)
        for part in ("chunk2-", "chunk3-"):
            with open(path, "a", encoding="utf-8") as f:
                f.write(part)
                f.flush()
            time.sleep(0.15)
            assert tailer.log_queue.empty(), "Incomplete line must stay buffered until newline"

        # Complete the partial line with trailing newline (Scenario F)
        with open(path, "a", encoding="utf-8") as f:
            f.write("end\n")
            f.flush()

        completed = _collect_queue_items(1, timeout=2.0)
        assert completed == [("src_chunks", "chunk1-chunk2-chunk3-end")]
    finally:
        tailer.stop_watcher("src_chunks")
        if os.path.exists(path):
            os.remove(path)


def test_live_tail_delete_and_recreate():
    """Scenario I: Handle file deletion and subsequent recreation safely without duplicates."""
    fd, path = tempfile.mkstemp(suffix=".log")
    os.close(fd)
    try:
        t = tailer.start_watcher("src_del_recreate", path)

        with open(path, "a", encoding="utf-8") as f:
            f.write("before-delete-1\n")
            f.flush()

        assert _collect_queue_items(1, timeout=2.0) == [("src_del_recreate", "before-delete-1")]

        # Delete the file and let watcher observe its absence
        os.unlink(path)
        time.sleep(0.25)
        assert t.is_alive(), "Watcher must remain alive when tailed file is deleted"

        # Recreate the file with new records
        with open(path, "w", encoding="utf-8") as f:
            f.write("after-recreate-1\nafter-recreate-2\n")
            f.flush()

        recreated = _collect_queue_items(2, timeout=3.0)
        assert recreated == [
            ("src_del_recreate", "after-recreate-1"),
            ("src_del_recreate", "after-recreate-2"),
        ]
    finally:
        tailer.stop_watcher("src_del_recreate")
        if os.path.exists(path):
            os.remove(path)


def test_live_tail_survives_temporary_windows_sharing_errors(monkeypatch):
    """Scenario J: Transient PermissionError / sharing violations must not crash or lose lines."""
    fd, path = tempfile.mkstemp(suffix=".log")
    os.close(fd)
    try:
        real_open = tailer._open_binary_shared
        transient_failures = {"remaining": 0}
        lock_triggered = threading.Event()

        def flaky_open(p):
            if p == path and transient_failures["remaining"] > 0:
                transient_failures["remaining"] -= 1
                lock_triggered.set()
                raise PermissionError(32, "The process cannot access the file because it is being used by another process")
            return real_open(p)

        monkeypatch.setattr(tailer, "_open_binary_shared", flaky_open)

        t = tailer.start_watcher("src_sharing", path)
        assert t.is_alive()

        # Inject 3 consecutive Windows sharing violations, then append lines
        transient_failures["remaining"] = 3
        with open(path, "a", encoding="utf-8") as f:
            f.write("after-lock-1\nafter-lock-2\n")
            f.flush()

        assert lock_triggered.wait(timeout=2.0), "Transient sharing error should be exercised"
        assert t.is_alive(), "Watcher must survive transient PermissionError"

        items = _collect_queue_items(2, timeout=3.0)
        assert items == [
            ("src_sharing", "after-lock-1"),
            ("src_sharing", "after-lock-2"),
        ]
    finally:
        tailer.stop_watcher("src_sharing")
        if os.path.exists(path):
            os.remove(path)


def test_start_watcher_prevents_duplicate_threads_for_same_source():
    """Scenario L: Starting the same source twice reuses the active thread without duplicates."""
    fd, path = tempfile.mkstemp(suffix=".log")
    os.close(fd)
    try:
        t1 = tailer.start_watcher("dup_source", path)
        t2 = tailer.start_watcher("dup_source", path)

        assert t1 is t2
        assert t1.is_alive()
        assert tailer.get_metrics()["active_threads"] == 1

        with open(path, "a", encoding="utf-8") as f:
            f.write("only-once-record\n")
            f.flush()

        items = _collect_queue_items(1, timeout=2.0)
        assert items == [("dup_source", "only-once-record")]
        time.sleep(0.2)
        assert tailer.log_queue.empty(), "Duplicate thread must not emit duplicate records"
    finally:
        tailer.stop_watcher("dup_source")
        if os.path.exists(path):
            os.remove(path)


def test_live_tail_queue_backpressure_without_losing_records():
    """Scenario N: Watcher blocks when log_queue (10,000) is full and delivers all records once drained."""
    fd, path = tempfile.mkstemp(suffix=".log")
    os.close(fd)
    try:
        # Fill shared bounded queue to full capacity (10,000)
        for i in range(tailer.QUEUE_MAXSIZE):
            tailer.log_queue.put_nowait(("sentinel", f"s-{i}"))
        assert tailer.log_queue.full()

        t = tailer.start_watcher("src_bp", path)
        expected = [f"bp-record-{i}" for i in range(5)]
        with open(path, "a", encoding="utf-8") as f:
            for line in expected:
                f.write(line + "\n")
            f.flush()

        # Give watcher a moment to read and block on full queue
        time.sleep(0.25)
        assert t.is_alive()
        assert tailer.get_metrics()["events_queued"] == 0

        # Drain sentinel items to relieve backpressure
        for _ in range(tailer.QUEUE_MAXSIZE):
            tailer.log_queue.get_nowait()

        delivered = _collect_queue_items(5, timeout=3.0)
        assert delivered == [("src_bp", line) for line in expected]
        assert tailer.get_metrics()["events_queued"] == 5
    finally:
        tailer.stop_watcher("src_bp")
        if os.path.exists(path):
            os.remove(path)


def test_live_tail_status_stopped_active_error_and_multi_source():
    """Verify get_live_tail_status reports STOPPED, ACTIVE (multi-source), ERROR, and recovery accurately."""
    initial = tailer.get_live_tail_status()
    assert initial["status"] == "STOPPED"
    assert initial["active_count"] == 0
    assert initial["watchers"] == []

    fd1, p1 = tempfile.mkstemp(suffix=".log")
    fd2, p2 = tempfile.mkstemp(suffix=".log")
    os.close(fd1)
    os.close(fd2)
    try:
        tailer.start_watcher("src_one", p1)
        tailer.start_watcher("src_two", p2)

        active_status = tailer.get_live_tail_status()
        assert active_status["status"] == "ACTIVE"
        assert active_status["active_count"] == 2
        assert active_status["error_count"] == 0
        by_src = {w["source"]: w for w in active_status["watchers"]}
        assert by_src["src_one"]["file_path"] == p1
        assert by_src["src_one"]["status"] == "ACTIVE"
        assert by_src["src_two"]["file_path"] == p2
        assert by_src["src_two"]["status"] == "ACTIVE"

        # Delete p1 while watcher runs -> backend detects FileNotFoundError and reports ERROR
        os.unlink(p1)
        deadline = time.monotonic() + 2.0
        err_status = None
        while time.monotonic() < deadline:
            st = tailer.get_live_tail_status()
            if st["status"] == "ERROR":
                err_status = st
                break
            time.sleep(0.05)
        assert err_status is not None
        assert err_status["error_count"] == 1
        err_by_src = {w["source"]: w for w in err_status["watchers"]}
        assert err_by_src["src_one"]["status"] == "ERROR"
        assert err_by_src["src_one"]["error"]
        assert err_by_src["src_two"]["status"] == "ACTIVE"

        # Recreate p1 -> watcher recovers back to ACTIVE automatically
        with open(p1, "w", encoding="utf-8") as f:
            f.write("recovered\n")
        deadline = time.monotonic() + 2.0
        recovered = False
        while time.monotonic() < deadline:
            st = tailer.get_live_tail_status()
            if st["status"] == "ACTIVE" and st["active_count"] == 2:
                recovered = True
                break
            time.sleep(0.05)
        assert recovered is True

        tailer.stop_all_watchers()
        stopped_status = tailer.get_live_tail_status()
        assert stopped_status["status"] == "STOPPED"
        assert stopped_status["active_count"] == 0
        assert stopped_status["watchers"] == []
    finally:
        tailer.stop_all_watchers()
        for p in (p1, p2):
            if os.path.exists(p):
                os.remove(p)


def test_editor_ctrl_s_atomic_save_1000_lines_only_processes_new_lines():
    """Editor Ctrl+S via os.replace() on 1,000-line file must process ONLY newly appended lines."""
    fd, path = tempfile.mkstemp(suffix=".log")
    os.close(fd)
    repl_path = tempfile.mktemp(suffix=".log")
    try:
        historical = [f"081109 203518 {1000+i} INFO dfs.DataNode: Historical line {i}" for i in range(1000)]
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(historical) + "\n")

        tailer.start_watcher("editor_atomic", path)
        time.sleep(0.15)
        assert tailer.log_queue.empty(), "Existing 1,000 lines must NOT be processed on startup"

        # Save 1: Append 3 new lines and save via temp file + os.replace()
        save1_new = [
            "081109 203519 2001 INFO dfs.DataNode: Save1 line 1",
            "081109 203520 2002 WARN dfs.DataNode: Save1 line 2",
            "081109 203521 2003 ERROR dfs.DataNode: Save1 line 3",
        ]
        all_lines = historical + save1_new
        with open(repl_path, "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(all_lines) + "\n")
        os.replace(repl_path, path)

        got1 = _collect_queue_items(3, timeout=3.0)
        assert got1 == [("editor_atomic", line) for line in save1_new]
        time.sleep(0.15)
        assert tailer.log_queue.empty()

        # Save 2: Append another 2 lines and save again via os.replace()
        save2_new = [
            "081109 203522 2004 INFO dfs.DataNode: Save2 line 1",
            "081109 203523 2005 INFO dfs.DataNode: Save2 line 2",
        ]
        all_lines.extend(save2_new)
        with open(repl_path, "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(all_lines) + "\n")
        os.replace(repl_path, path)

        got2 = _collect_queue_items(2, timeout=3.0)
        assert got2 == [("editor_atomic", line) for line in save2_new]

        # Save 3: Press Ctrl+S without adding anything -> 0 lines processed
        with open(repl_path, "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(all_lines) + "\n")
        os.replace(repl_path, path)
        time.sleep(0.3)
        assert tailer.log_queue.empty(), "Saving without modifications must emit zero lines"
        assert tailer.get_metrics()["events_queued"] == 5
    finally:
        tailer.stop_watcher("editor_atomic")
        for p in (path, repl_path):
            if os.path.exists(p):
                os.remove(p)


def test_editor_ctrl_s_inplace_truncate_rewrite_and_crlf_normalization():
    """Editor Ctrl+S via in-place truncate+rewrite (including LF->CRLF & BOM) must not reprocess old lines."""
    fd, path = tempfile.mkstemp(suffix=".log")
    os.close(fd)
    try:
        # 1,000 lines (>64 KB) initially stored with Unix LF
        historical = [f"081109 203518 {1000+i} INFO dfs.DataNode: Inplace historical line {i} payload" for i in range(1000)]
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(historical) + "\n")

        tailer.start_watcher("editor_inplace", path)
        time.sleep(0.15)
        assert tailer.log_queue.empty()

        # Simulate Windows editor in-place save: truncate to 0, pause briefly (< grace),
        # then rewrite all 1,000 lines with CRLF + UTF-8 BOM + 3 new lines.
        save1_new = [
            "081109 203519 2001 INFO dfs.DataNode: Inplace new 1",
            "081109 203520 2002 WARN dfs.DataNode: Inplace new 2",
            "081109 203521 2003 ERROR dfs.DataNode: Inplace new 3",
        ]
        all_lines = historical + save1_new
        with open(path, "wb") as f:
            f.truncate(0)
            f.flush()
            time.sleep(0.06)  # Allow watcher a chance to observe transient size=0 mid-save
            content_bytes = ("\r\n".join(all_lines) + "\r\n").encode("utf-8-sig")
            f.write(content_bytes)
            f.flush()

        got1 = _collect_queue_items(3, timeout=3.0)
        assert got1 == [("editor_inplace", line) for line in save1_new]
        time.sleep(0.2)
        assert tailer.log_queue.empty()

        # Save again in-place with CRLF->LF conversion and 2 more lines -> only 2 new lines
        save2_new = [
            "081109 203522 2004 INFO dfs.DataNode: Inplace new 4",
            "081109 203523 2005 INFO dfs.DataNode: Inplace new 5",
        ]
        all_lines.extend(save2_new)
        with open(path, "wb") as f:
            f.truncate(0)
            f.write(("\n".join(all_lines) + "\n").encode("utf-8"))
            f.flush()

        got2 = _collect_queue_items(2, timeout=3.0)
        assert got2 == [("editor_inplace", line) for line in save2_new]

        # Press Ctrl+S in-place with no changes -> 0 new lines
        with open(path, "wb") as f:
            f.truncate(0)
            f.write(("\n".join(all_lines) + "\n").encode("utf-8"))
            f.flush()
        time.sleep(0.3)
        assert tailer.log_queue.empty()
        assert tailer.get_metrics()["events_queued"] == 5
    finally:
        tailer.stop_watcher("editor_inplace")
        if os.path.exists(path):
            os.remove(path)


def test_multiple_simultaneous_watchers_same_source_independent_lifecycle():
    """Multiple watchers on the same source ('hdfs') tail independently, isolate errors, and stop/restart cleanly."""
    fd1, p1 = tempfile.mkstemp(prefix="multi_1_", suffix=".log")
    fd2, p2 = tempfile.mkstemp(prefix="multi_2_", suffix=".txt")
    os.close(fd1)
    os.close(fd2)
    try:
        # 1. Start two watchers simultaneously for the SAME source on two different files
        t1 = tailer.start_watcher("hdfs", p1)
        t2 = tailer.start_watcher("hdfs", p2)
        assert t1 is not t2
        assert t1.is_alive() and t2.is_alive()

        # Prevent duplicate watcher creation for the same file (even via non-normalized path)
        t1_dup = tailer.start_watcher("hdfs", os.path.join(os.path.dirname(p1), ".", os.path.basename(p1)))
        assert t1_dup is t1
        assert tailer.get_metrics()["active_threads"] == 2

        st = tailer.get_live_tail_status()
        assert st["status"] == "ACTIVE"
        assert st["active_count"] == 2
        assert len(st["watchers"]) == 2
        assert {w["file_path"] for w in st["watchers"]} == {p1, p2}

        # 2 & 3. Append to file 1 and file 2 -> each processed once
        rec1 = "081109 203518 101 INFO dfs.DataNode: From file one"
        rec2 = "081109 203519 102 WARN dfs.DataNode: From file two"
        with open(p1, "a", encoding="utf-8") as f:
            f.write(rec1 + "\n")
            f.flush()
        with open(p2, "a", encoding="utf-8") as f:
            f.write(rec2 + "\n")
            f.flush()

        got = _collect_queue_items(2, timeout=3.0)
        assert sorted(got) == sorted([("hdfs", rec1), ("hdfs", rec2)])
        time.sleep(0.15)
        assert tailer.log_queue.empty()

        # 4. Both watchers remain active
        assert t1.is_alive() and t2.is_alive()

        # 9. Error in watcher 1 (file deleted) does NOT affect watcher 2
        os.unlink(p1)
        deadline = time.monotonic() + 2.0
        err_found = False
        while time.monotonic() < deadline:
            by_path = {w["file_path"]: w for w in tailer.get_live_tail_status()["watchers"]}
            if by_path[p1]["status"] == "ERROR" and by_path[p2]["status"] == "ACTIVE":
                err_found = True
                break
            time.sleep(0.05)
        assert err_found is True

        rec2_during_err = "081109 203520 103 INFO dfs.DataNode: File two while file one errored"
        with open(p2, "a", encoding="utf-8") as f:
            f.write(rec2_during_err + "\n")
            f.flush()
        assert _collect_queue_items(1, timeout=2.0) == [("hdfs", rec2_during_err)]

        # Recreate p1 so watcher 1 recovers, then stop ONLY watcher 1 -> watcher 2 continues
        with open(p1, "w", encoding="utf-8") as f:
            f.flush()
        assert tailer.stop_watcher("hdfs", file_path=p1) is True
        assert not t1.is_alive()
        assert t2.is_alive()

        rec2_after_stop1 = "081109 203521 104 INFO dfs.DataNode: File two after watcher 1 stopped"
        with open(p2, "a", encoding="utf-8") as f:
            f.write(rec2_after_stop1 + "\n")
            f.flush()
        assert _collect_queue_items(1, timeout=2.0) == [("hdfs", rec2_after_stop1)]

        # 7. Restart stopped watcher 1, then stop watcher 2 while watcher 1 continues
        t1_restarted = tailer.start_watcher("hdfs", p1)
        assert t1_restarted.is_alive() and t1_restarted is not t1
        assert tailer.stop_watcher("hdfs", file_path=p2) is True
        assert not t2.is_alive()
        assert t1_restarted.is_alive()

        rec1_after_stop2 = "081109 203522 105 INFO dfs.DataNode: File one after watcher 2 stopped"
        with open(p1, "a", encoding="utf-8") as f:
            f.write(rec1_after_stop2 + "\n")
            f.flush()
        assert _collect_queue_items(1, timeout=2.0) == [("hdfs", rec1_after_stop2)]
    finally:
        tailer.stop_all_watchers()
        for p in (p1, p2):
            if os.path.exists(p):
                os.remove(p)
