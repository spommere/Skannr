"""Resumable one-time importer for a previous Skannr JSONL runtime."""

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import time

from ..log_utils import event_time_epoch, sanitize_json_line, timestamp_epoch
from .sqlite import SQLitePersistence


IMPORT_KEY_PREFIX = "legacy_jsonl_import:"


def _source_key(path):
    return IMPORT_KEY_PREFIX + str(Path(path).resolve())


def _event_from_line(raw_line, source_path):
    """Decode a stored event, normalizing the legacy LLM usage format."""
    try:
        decoded = raw_line.decode("utf-8", errors="replace")
        event = json.loads(sanitize_json_line(decoded))
    except (TypeError, ValueError):
        return None
    if not isinstance(event, dict):
        return None
    if not event.get("collector") or not event.get("type"):
        if Path(source_path).parent.name != "llm" or not event.get("ts"):
            return None
        epoch = timestamp_epoch(event.get("ts"))
        event = {
            "collector": "llm",
            "type": "analysis_usage",
            "timestamp": event.get("ts"),
            "timestamp_epoch": epoch,
            "data": event,
        }
    epoch = event_time_epoch(event)
    if epoch is None:
        try:
            day = datetime.datetime.strptime(
                Path(source_path).stem, "%Y-%m-%d"
            )
            epoch = day.timestamp()
        except ValueError:
            epoch = time.time()
        event["timestamp_epoch"] = float(epoch)
    return event


def _save_cursor(connection, key, state):
    connection.execute(
        """INSERT INTO state_documents
           (document_key, payload_json, updated_at_epoch) VALUES (?, ?, ?)
           ON CONFLICT(document_key) DO UPDATE SET
             payload_json = excluded.payload_json,
             updated_at_epoch = excluded.updated_at_epoch""",
        (
            key,
            json.dumps(state, sort_keys=True, separators=(",", ":")),
            float(time.time()),
        ),
    )


def _commit_batch(persistence, key, state, batch):
    """Commit imported events and their byte cursor in one transaction."""
    imported = 0
    skipped = 0
    connection = persistence.connect()
    try:
        with connection:
            for byte_offset, event in batch:
                if event is None:
                    skipped += 1
                    continue
                event_json = json.dumps(
                    event, sort_keys=True, separators=(",", ":")
                )
                timestamp = event_time_epoch(event)
                if timestamp is None:
                    timestamp = time.time()
                timestamp = float(timestamp)
                cursor = connection.execute(
                    """INSERT INTO events
                       (collector, event_type, severity, timestamp_epoch, event_json)
                       VALUES (?, ?, ?, ?, ?)""",
                    (
                        str(event.get("collector") or "system"),
                        str(event.get("type") or "unknown"),
                        event.get("severity"),
                        timestamp,
                        event_json,
                    ),
                )
                persistence._insert_evidence(connection, cursor.lastrowid, event)
                imported += 1
            state["byte_offset"] = batch[-1][0]
            state["imported_records"] = int(state.get("imported_records") or 0) + imported
            state["skipped_records"] = int(state.get("skipped_records") or 0) + skipped
            state["updated_at_epoch"] = int(time.time())
            _save_cursor(connection, key, state)
    finally:
        connection.close()
    return imported, skipped


def import_jsonl_tree(persistence, source_root, batch_size=500, progress=None):
    """Import all JSONL files below *source_root*, resuming committed offsets."""
    root = Path(source_root).resolve()
    if not root.is_dir():
        raise FileNotFoundError("Source log directory does not exist: {}".format(root))
    files = sorted(root.rglob("*.jsonl"))
    totals = {"files": 0, "imported": 0, "skipped": 0, "resumed": 0}
    connection = persistence.connect()
    try:
        known_event_hashes = {
            hashlib.sha256(str(row[0]).encode("utf-8")).digest()
            for row in connection.execute("SELECT event_json FROM events")
        }
    finally:
        connection.close()
    for source in files:
        stat = source.stat()
        key = _source_key(source)
        previous = persistence.read_document(key) or {}
        offset = int(previous.get("byte_offset") or 0)
        if offset > stat.st_size:
            raise RuntimeError(
                "Source file became shorter after import began: {}".format(source)
            )
        old_inode = previous.get("inode")
        if old_inode is not None and int(old_inode) != int(stat.st_ino):
            raise RuntimeError(
                "Source file was replaced after import began: {}".format(source)
            )
        state = {
            "source_path": str(source),
            "inode": int(stat.st_ino),
            "byte_offset": offset,
            "source_size_at_start": int(stat.st_size),
            "imported_records": int(previous.get("imported_records") or 0),
            "skipped_records": int(previous.get("skipped_records") or 0),
            "updated_at_epoch": int(time.time()),
        }
        if offset:
            totals["resumed"] += 1
        imported_before = state["imported_records"]
        skipped_before = state["skipped_records"]
        with source.open("rb") as stream:
            stream.seek(offset)
            batch = []
            while True:
                raw_line = stream.readline()
                if not raw_line:
                    break
                byte_offset = stream.tell()
                event = _event_from_line(raw_line, source)
                if event is not None:
                    encoded = json.dumps(
                        event, sort_keys=True, separators=(",", ":")
                    )
                    if hashlib.sha256(encoded.encode("utf-8")).digest() in known_event_hashes:
                        event = None
                batch.append((byte_offset, event))
                if len(batch) >= batch_size:
                    added, rejected = _commit_batch(persistence, key, state, batch)
                    totals["imported"] += added
                    totals["skipped"] += rejected
                    batch = []
            if batch:
                added, rejected = _commit_batch(persistence, key, state, batch)
                totals["imported"] += added
                totals["skipped"] += rejected
        totals["files"] += 1
        if progress:
            progress(
                source.relative_to(root).as_posix(),
                state["imported_records"] - imported_before,
                state["skipped_records"] - skipped_before,
                state["imported_records"],
            )
    return totals


def _target_document_key(target_log_dir, relative_path):
    return os.path.abspath(os.path.join(target_log_dir, relative_path))


def _insert_document_if_absent(persistence, key, payload):
    """Preserve any document already stored under the destination key."""
    connection = persistence.connect()
    try:
        with connection:
            cursor = connection.execute(
                """INSERT OR IGNORE INTO state_documents
                   (document_key, payload_json, updated_at_epoch)
                   VALUES (?, ?, ?)""",
                (
                    key,
                    json.dumps(payload, sort_keys=True, separators=(",", ":")),
                    float(time.time()),
                ),
            )
            return cursor.rowcount > 0
    finally:
        connection.close()


def import_operator_documents(persistence, source_root, target_log_dir):
    """Preserve annotations, alert state, SKIR archives, and hourly snapshots."""
    source_root = Path(source_root).resolve()
    migrated = {
        "documents": 0,
        "snapshots": 0,
        "skirs": 0,
        "existing_nextgen_documents_preserved": 0,
    }
    source_files = [
        source_root / "alerts_state.json",
        source_root / "device_history" / "subject_annotations.json",
    ]
    source_files.extend(sorted((source_root / "skir").glob("*.json")))
    for source in source_files:
        if not source.is_file():
            continue
        try:
            payload = json.loads(source.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        relative = source.relative_to(source_root)
        key = _target_document_key(target_log_dir, relative)
        if _insert_document_if_absent(persistence, key, payload):
            migrated["documents"] += 1
        else:
            migrated["existing_nextgen_documents_preserved"] += 1
        if relative.parts[0] == "skir":
            migrated["skirs"] += 1

    snapshot_dir = source_root / "sh_snapshots"
    target_snapshot_dir = os.path.abspath(
        os.path.join(target_log_dir, "sh_snapshots")
    )
    for source in sorted(snapshot_dir.glob("snapshot_*.json")):
        try:
            snapshot = json.loads(source.read_text(encoding="utf-8"))
            hour_epoch = int(snapshot["hour_start_epoch"])
        except (OSError, ValueError, KeyError, TypeError):
            continue
        key = "snapshot:{}:{}".format(target_snapshot_dir, hour_epoch)
        if _insert_document_if_absent(persistence, key, snapshot):
            migrated["snapshots"] += 1
        else:
            migrated["existing_nextgen_documents_preserved"] += 1
    return migrated


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Import retained Skannr JSONL history into a SQLite database."
    )
    parser.add_argument("--source", required=True, help="Old runtime/logs directory")
    parser.add_argument("--database", required=True, help="Skannr SQLite database")
    parser.add_argument(
        "--target-log-dir",
        required=True,
        help="Destination runtime/logs path, normally ~/.config/skannr/runtime/logs",
    )
    parser.add_argument("--batch-size", type=int, default=500)
    args = parser.parse_args(argv)
    if args.batch_size < 1:
        parser.error("--batch-size must be positive")

    persistence = SQLitePersistence(
        {
            "db_path": args.database,
            "busy_timeout_sec": 30,
            "retention_days": 30,
            "collector_retention_days": {
                "ble": 8,
                "wifi": 8,
                "wifi_monitor": 8,
                "lan": 8,
            },
        }
    )

    def report_file(relative_path, imported, skipped, cumulative):
        print(
            "{}: imported={} skipped={} cumulative_file_total={}".format(
                relative_path, imported, skipped, cumulative
            ),
            flush=True,
        )

    event_totals = import_jsonl_tree(
        persistence, args.source, batch_size=args.batch_size, progress=report_file
    )
    document_totals = import_operator_documents(
        persistence, args.source, args.target_log_dir
    )
    persistence.rotate()
    print("events={}".format(event_totals))
    print("operator_documents={}".format(document_totals))


if __name__ == "__main__":
    main()
