"""
E1 WATCH Package — Ingestion, Live Monitoring, and Bounded Queue Buffering.

Public entry point for Engine 1 (E1 WATCH):
- Exposes the shared bounded `log_queue` consumed by E4 SIGNAL's background worker
  (`signal_app.process_queue`), which forwards records to Engine 2 (`parse.parser`).
- Re-exports file-tailing lifecycle functions (`start_watcher`, `stop_watcher`, etc.)
  and batch/ZIP ingestion functions (`ingest_file_stream`, `ingest_file_path`).
"""

from watch.tailer import (
    log_queue,
    QUEUE_MAXSIZE,
    worker_thread,
    start_watcher,
    stop_watcher,
    stop_all_watchers,
    ingest_file_stream,
    ingest_file_path,
    get_metrics,
    get_active_watchers,
    reset_metrics,
)

__all__ = [
    "log_queue",
    "QUEUE_MAXSIZE",
    "worker_thread",
    "start_watcher",
    "stop_watcher",
    "stop_all_watchers",
    "ingest_file_stream",
    "ingest_file_path",
    "get_metrics",
    "get_active_watchers",
    "reset_metrics",
]
