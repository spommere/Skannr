"""Filesystem JSON Lines persistence backend.

Events are appended under ~/.config/skannr/runtime/logs/<collector>/<date>.jsonl
by default. Derived summaries live under the same runtime/logs tree and are
intentionally separate from the raw audit logs.
"""

import json
import os

from ..log_utils import (
    format_epoch,
    normalize_retention_days,
    now_epoch,
    sanitize_json_line,
)
from ..paths import RUNTIME_LOG_DIR, ensure_owner
from .base import BasePersistence


class FilesystemPersistence(BasePersistence):
    """Append events as JSON Lines files grouped by collector and day."""

    name = "filesystem"

    def __init__(self, config):
        super().__init__(config)
        self.log_dir = config.get("log_dir") or RUNTIME_LOG_DIR
        self.retention_days = normalize_retention_days(config.get("retention_days", 30))
        raw_collector_retention = config.get("collector_retention_days") or {}
        if not isinstance(raw_collector_retention, dict):
            raise ValueError("collector_retention_days must be a mapping")
        self.collector_retention_days = {
            str(collector): normalize_retention_days(days, self.retention_days)
            for collector, days in raw_collector_retention.items()
        }
        # Preserve the global zero-retention behavior as an explicit purge-all
        # operation, even when the default collector overrides are present.
        if self.retention_days == 0:
            self.collector_retention_days = {}
        os.makedirs(self.log_dir, exist_ok=True)
        ensure_owner(self.log_dir)
        self.rotate()

    def write(self, event):
        """Append one event to the selected runtime logs directory."""
        collector = event.get("collector", "system")
        date = format_epoch(event.get("timestamp_epoch") or now_epoch())[:10]
        directory = os.path.join(self.log_dir, collector)
        os.makedirs(directory, exist_ok=True)
        ensure_owner(directory)
        path = os.path.join(directory, "{}.jsonl".format(date))
        existed = os.path.exists(path)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(event, sort_keys=True) + "\n")
        if not existed:
            ensure_owner(path)

    def query(self, collector=None, since=None, until=None, limit=100, event_type=None):
        """Read recent JSONL events.

        Read a bounded tail and apply optional event-time and type filters.
        """
        if limit <= 0:
            return []
        try:
            since = float(since) if since is not None else None
            until = float(until) if until is not None else None
        except (TypeError, ValueError):
            return []
        events = []
        roots = (
            [os.path.join(self.log_dir, collector)]
            if collector
            else [os.path.join(self.log_dir, name) for name in os.listdir(self.log_dir)]
        )
        for root in roots:
            if not os.path.isdir(root):
                continue
            for filename in sorted(os.listdir(root), reverse=True):
                if not filename.endswith(".jsonl"):
                    continue
                path = os.path.join(root, filename)
                for line in reversed(self.read_lines(path)):
                    try:
                        event = json.loads(sanitize_json_line(line))
                    except ValueError:
                        # Ignore partial/corrupt lines so one bad write does
                        # not make the whole history unreadable.
                        continue
                    if event_type and event.get("type") != event_type:
                        continue
                    try:
                        timestamp = float(event.get("timestamp_epoch"))
                    except (TypeError, ValueError):
                        timestamp = None
                    if since is not None and (timestamp is None or timestamp < since):
                        continue
                    if until is not None and (timestamp is None or timestamp > until):
                        continue
                    events.append(event)
                    if len(events) >= limit:
                        break
                if len(events) >= limit:
                    break
        return list(reversed(events[-limit:]))

    def read_lines(self, path):
        """Read one JSONL file, returning an empty list when it disappears."""
        try:
            with open(path, "r", encoding="utf-8") as fh:
                return fh.readlines()
        except OSError:
            return []

    def rotate(self):
        """Delete old JSONL files using global or per-collector retention."""
        now = now_epoch()
        for root, _dirs, files in os.walk(self.log_dir):
            relative = os.path.relpath(root, self.log_dir)
            collector = relative.split(os.sep, 1)[0] if relative != "." else None
            retention_days = self.collector_retention_days.get(
                collector, self.retention_days
            )
            cutoff = now - (retention_days * 86400)
            for filename in files:
                path = os.path.join(root, filename)
                if filename.endswith(".jsonl") and os.path.getmtime(path) < cutoff:
                    # Only raw/event JSONL files are retention-managed here.
                    # Materialized JSON summaries are rebuilt/overwritten by
                    # their own refresh paths.
                    os.remove(path)

    def stats(self):
        """Summarize persistence storage for diagnostics."""
        file_count = 0
        total_size = 0
        for root, _dirs, files in os.walk(self.log_dir):
            for filename in files:
                path = os.path.join(root, filename)
                file_count += 1
                total_size += os.path.getsize(path)
        return {
            "backend": self.name,
            "log_dir": self.log_dir,
            "file_count": file_count,
            "total_size": total_size,
        }
