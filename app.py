"""
Top-level entrypoint for starting the complete LogSentry web server.

Startup Sequence (VIVA Overview):
1. E3 VAULT (`db.init_db`): Ensures SQLite tables, WAL mode, indexes, default config
   (window W, threshold T), and default RBAC users exist before traffic arrives.
2. E2 PARSE (`parser.refresh_config_cache`): Loads persisted threshold values from
   SQLite into memory so parsing/burst detection never queries the DB per line.
3. E1 WATCH -> E2 PARSE bridge (`start_consumer`): Starts the background queue-consumer
   thread that drains `(source, raw_line)` tuples from `tailer.log_queue` and passes
   them into `parser.parse_line()`.
4. E4 SIGNAL (`app.run`): Starts the Flask HTTP server on port 5050 to serve the
   dashboard UI, REST APIs, and authentication/RBAC endpoints.
"""

from signal_app import app, start_consumer
from vault import db
from parse import parser

if __name__ == "__main__":
    # Step 1: Initialize E3 VAULT SQLite schema and default seed records (users & thresholds).
    db.init_db()
    # Step 2: Synchronize E2 PARSE's in-memory threshold cache with the database.
    parser.refresh_config_cache()
    # Step 3: Start background consumer thread linking E1 WATCH's bounded queue to E2 PARSE.
    start_consumer()

    print("LogSentry server starting on http://localhost:5050 ...")
    # Step 4: Launch E4 SIGNAL Flask server.
    # `use_reloader=False` prevents Flask from spawning a second process that would
    # duplicate background consumer/watcher threads.
    app.run(
        host="0.0.0.0",
        port=5050,
        debug=False,
        use_reloader=False
    )