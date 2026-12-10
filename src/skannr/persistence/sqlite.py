"""SQLite event storage for Skannr History.

The database is the durable observation store. Collector-specific payloads are
kept as JSON while common envelope fields are indexed for time-window queries.
"""

import json
import os
import sqlite3
import threading

from ..log_utils import normalize_retention_days, now_epoch
from ..paths import RUNTIME_DIR, ensure_owner
from .base import BasePersistence
from .projection import project_identifiers, project_locations


SCHEMA_VERSION = 4
DEFAULT_RETENTION_DAYS = 30
DEFAULT_COLLECTOR_RETENTION_DAYS = {
    "ble": 8,
    "wifi": 8,
    "wifi_monitor": 8,
    "lan": 8,
}


def ble_history_event_clause(alias="e"):
    """Select normalized BLE observations without double-counting new scans.

    Older Skannr versions stored first/change events as ``device_seen`` and
    ``device_updated``. Treat those as History sightings when no new per-scan
    ``device_sighting`` for the same MAC was recorded at nearly the same time.
    This keeps the imported evidence visible while avoiding duplicate counts
    for the paired live events emitted by the current collector.
    """
    return """(
        {alias}.collector != 'ble'
        OR {alias}.event_type = 'device_sighting'
        OR (
            {alias}.event_type IN ('device_seen', 'device_updated')
            AND NOT EXISTS (
                SELECT 1
                FROM event_identifiers AS old_identifier
                JOIN event_identifiers AS sighting_identifier
                  ON sighting_identifier.namespace = old_identifier.namespace
                 AND sighting_identifier.value = old_identifier.value
                 AND sighting_identifier.role = 'primary'
                JOIN events AS sighting
                  ON sighting.event_id = sighting_identifier.event_id
                WHERE old_identifier.event_id = {alias}.event_id
                  AND old_identifier.namespace = 'mac'
                  AND old_identifier.role = 'primary'
                  AND sighting.collector = 'ble'
                  AND sighting.event_type = 'device_sighting'
                  AND sighting.timestamp_epoch BETWEEN
                      {alias}.timestamp_epoch - 1.0 AND
                      {alias}.timestamp_epoch + 1.0
            )
        )
    )""".format(alias=alias)


class SQLitePersistence(BasePersistence):
    """Persist normalized collector events in one local SQLite database."""

    name = "sqlite"

    def __init__(self, config):
        super().__init__(config)
        self.db_path = os.path.abspath(
            config.get("db_path") or os.path.join(RUNTIME_DIR, "skannr.sqlite3")
        )
        self.busy_timeout_sec = max(
            0.1, float(config.get("busy_timeout_sec", 5.0))
        )
        self.ble_sightings_enabled = bool(
            config.get("ble_sightings_enabled", True)
        )
        self.retention_days = normalize_retention_days(
            config.get("retention_days", DEFAULT_RETENTION_DAYS),
            DEFAULT_RETENTION_DAYS,
        )
        overrides = (
            config.get("collector_retention_days")
            or DEFAULT_COLLECTOR_RETENTION_DAYS
        )
        if not isinstance(overrides, dict):
            raise ValueError("collector_retention_days must be a mapping")
        self.collector_retention_days = {
            str(collector): normalize_retention_days(days, self.retention_days)
            for collector, days in overrides.items()
        }
        if self.retention_days == 0:
            # Keep the filesystem backend's global zero-retention purge rule.
            self.collector_retention_days = {}
        self._write_lock = threading.Lock()
        directory = os.path.dirname(self.db_path)
        os.makedirs(directory, exist_ok=True)
        ensure_owner(directory)
        self.initialize()
        ensure_owner(self.db_path)
        self.rotate()

    def connect(self):
        """Open a short-lived connection with a bounded lock wait."""
        connection = sqlite3.connect(
            self.db_path,
            timeout=self.busy_timeout_sec,
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute(
            "PRAGMA busy_timeout = {}".format(
                int(self.busy_timeout_sec * 1000)
            )
        )
        return connection

    def initialize(self):
        """Create or validate the versioned event schema."""
        connection = self.connect()
        try:
            connection.execute("PRAGMA journal_mode = WAL")
            version = int(connection.execute("PRAGMA user_version").fetchone()[0])
            if version > SCHEMA_VERSION:
                raise RuntimeError(
                    "SQLite database schema {} is newer than supported schema {}".format(
                        version, SCHEMA_VERSION
                    )
                )
            with connection:
                if version < 1:
                    self._create_events_table(connection)
                    connection.execute("PRAGMA user_version = 1")
                if version < 2:
                    self._create_evidence_tables(connection)
                    self._backfill_evidence(connection)
                    connection.execute("PRAGMA user_version = 2")
                if version < 3:
                    self._create_documents_table(connection)
                    connection.execute("PRAGMA user_version = 3")
                if version < 4:
                    self._create_collector_event_index(connection)
                    connection.execute("PRAGMA user_version = 4")
        finally:
            connection.close()

    @staticmethod
    def _create_events_table(connection):
        """Create the durable event table and its time-window indexes."""
        connection.execute(
            """CREATE TABLE events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                collector TEXT NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT,
                timestamp_epoch REAL NOT NULL,
                event_json TEXT NOT NULL
            )"""
        )
        connection.execute(
            "CREATE INDEX events_time_id_idx "
            "ON events(timestamp_epoch, event_id)"
        )
        connection.execute(
            "CREATE INDEX events_collector_time_idx "
            "ON events(collector, timestamp_epoch, event_id)"
        )
        SQLitePersistence._create_collector_event_index(connection)
        connection.execute(
            "CREATE INDEX events_type_time_idx "
            "ON events(event_type, timestamp_epoch, event_id)"
        )

    @staticmethod
    def _create_collector_event_index(connection):
        """Index incremental collector reads and cursor-based delta counts."""
        connection.execute(
            "CREATE INDEX IF NOT EXISTS events_collector_event_idx "
            "ON events(collector, event_id)"
        )

    @staticmethod
    def _create_evidence_tables(connection):
        """Create exact identifier and role-preserving location indexes."""
        connection.execute(
            """CREATE TABLE event_identifiers (
                event_id INTEGER NOT NULL REFERENCES events(event_id) ON DELETE CASCADE,
                namespace TEXT NOT NULL,
                value TEXT NOT NULL,
                role TEXT NOT NULL,
                PRIMARY KEY (event_id, namespace, value, role)
            )"""
        )
        connection.execute(
            "CREATE INDEX identifiers_value_event_idx "
            "ON event_identifiers(namespace, value, event_id)"
        )
        connection.execute(
            "CREATE INDEX identifiers_role_value_event_idx "
            "ON event_identifiers(role, namespace, value, event_id)"
        )
        connection.execute(
            """CREATE TABLE event_locations (
                event_id INTEGER NOT NULL REFERENCES events(event_id) ON DELETE CASCADE,
                role TEXT NOT NULL,
                latitude REAL NOT NULL,
                longitude REAL NOT NULL,
                accuracy_m REAL,
                timestamp_epoch REAL NOT NULL,
                PRIMARY KEY (event_id, role)
            )"""
        )
        connection.execute(
            "CREATE INDEX locations_time_role_idx "
            "ON event_locations(timestamp_epoch, role, event_id)"
        )
        connection.execute(
            "CREATE INDEX locations_lat_lon_idx "
            "ON event_locations(latitude, longitude, event_id)"
        )

    @staticmethod
    def _create_documents_table(connection):
        """Create SQLite storage for materialized views and small state docs."""
        connection.execute(
            """CREATE TABLE state_documents (
                document_key TEXT PRIMARY KEY,
                payload_json TEXT NOT NULL,
                updated_at_epoch REAL NOT NULL
            )"""
        )
        connection.execute(
            "CREATE INDEX state_documents_updated_idx "
            "ON state_documents(updated_at_epoch)"
        )

    def write_document(self, document_key, payload):
        """Atomically replace one materialized view or runtime state document."""
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        with self._write_lock:
            connection = self.connect()
            try:
                connection.execute(
                    """INSERT INTO state_documents
                       (document_key, payload_json, updated_at_epoch)
                       VALUES (?, ?, ?)
                       ON CONFLICT(document_key) DO UPDATE SET
                         payload_json = excluded.payload_json,
                         updated_at_epoch = excluded.updated_at_epoch""",
                    (str(document_key), encoded, float(now_epoch())),
                )
                connection.commit()
            finally:
                connection.close()

    def read_document(self, document_key):
        """Read one materialized view or runtime state document."""
        connection = self.connect()
        try:
            row = connection.execute(
                "SELECT payload_json FROM state_documents WHERE document_key = ?",
                (str(document_key),),
            ).fetchone()
        finally:
            connection.close()
        if row is None:
            return None
        try:
            return json.loads(row["payload_json"])
        except (TypeError, ValueError):
            return None

    def list_documents(self, prefix):
        """List state documents under a stable key prefix, in key order."""
        connection = self.connect()
        try:
            rows = connection.execute(
                "SELECT document_key, payload_json FROM state_documents "
                "WHERE substr(document_key, 1, ?) = ? ORDER BY document_key",
                (len(str(prefix)), str(prefix)),
            ).fetchall()
        finally:
            connection.close()
        documents = []
        for row in rows:
            try:
                payload = json.loads(row["payload_json"])
            except (TypeError, ValueError):
                continue
            documents.append((row["document_key"], payload))
        return documents

    def delete_document(self, document_key):
        """Delete one state document, returning whether a row was removed."""
        connection = self.connect()
        try:
            cursor = connection.execute(
                "DELETE FROM state_documents WHERE document_key = ?",
                (str(document_key),),
            )
            connection.commit()
            return cursor.rowcount > 0
        finally:
            connection.close()

    @staticmethod
    def _insert_evidence(connection, event_id, event):
        """Store searchable projections in the same transaction as the event."""
        connection.executemany(
            """INSERT OR IGNORE INTO event_identifiers
               (event_id, namespace, value, role) VALUES (?, ?, ?, ?)""",
            [
                (event_id, item["namespace"], item["value"], item["role"])
                for item in project_identifiers(event)
            ],
        )
        connection.executemany(
            """INSERT OR REPLACE INTO event_locations
               (event_id, role, latitude, longitude, accuracy_m, timestamp_epoch)
               VALUES (?, ?, ?, ?, ?, ?)""",
            [
                (
                    event_id,
                    item["role"],
                    item["latitude"],
                    item["longitude"],
                    item["accuracy_m"],
                    item["timestamp_epoch"],
                )
                for item in project_locations(event)
            ],
        )

    @classmethod
    def _backfill_evidence(cls, connection):
        """Build evidence indexes for events written by an earlier schema."""
        cursor = connection.execute(
            "SELECT event_id, event_json FROM events ORDER BY event_id"
        )
        try:
            while True:
                rows = cursor.fetchmany(500)
                if not rows:
                    break
                for row in rows:
                    try:
                        event = json.loads(row["event_json"])
                    except (TypeError, ValueError):
                        continue
                    cls._insert_evidence(connection, int(row["event_id"]), event)
        finally:
            cursor.close()

    def write(self, event):
        """Commit one complete normalized event and return its event ID."""
        event = event if isinstance(event, dict) else {}
        collector = str(event.get("collector") or "system")
        event_type = str(event.get("type") or "unknown")
        severity = event.get("severity")
        try:
            timestamp = float(event.get("timestamp_epoch") or now_epoch())
        except (TypeError, ValueError):
            timestamp = float(now_epoch())
        event_json = json.dumps(event, sort_keys=True, separators=(",", ":"))
        with self._write_lock:
            connection = self.connect()
            try:
                cursor = connection.execute(
                    """INSERT INTO events
                       (collector, event_type, severity, timestamp_epoch, event_json)
                       VALUES (?, ?, ?, ?, ?)""",
                    (collector, event_type, severity, timestamp, event_json),
                )
                self._insert_evidence(connection, cursor.lastrowid, event)
                connection.commit()
                return cursor.lastrowid
            finally:
                connection.close()

    def query(self, collector=None, since=None, until=None, limit=100, event_type=None):
        """Return recent events in chronological order for the requested range."""
        records = self.query_records(
            collector=collector,
            since=since,
            until=until,
            limit=limit,
            event_type=event_type,
        )
        return [record["event"] for record in records]

    def query_records(
        self,
        collector=None,
        since=None,
        until=None,
        limit=100,
        event_type=None,
        exclude_ble_sightings=False,
    ):
        """Return event IDs and envelopes, newest bounded range in time order."""
        try:
            limit = int(limit)
        except (TypeError, ValueError):
            limit = 100
        if limit <= 0:
            return []
        clauses = []
        parameters = []
        if collector:
            clauses.append("collector = ?")
            parameters.append(str(collector))
        if event_type:
            clauses.append("event_type = ?")
            parameters.append(str(event_type))
        if exclude_ble_sightings:
            clauses.append("(collector != 'ble' OR event_type != 'device_sighting')")
        if since is not None:
            clauses.append("timestamp_epoch >= ?")
            parameters.append(float(since))
        if until is not None:
            clauses.append("timestamp_epoch <= ?")
            parameters.append(float(until))
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        parameters.append(limit)
        sql = """SELECT event_id, collector, event_type, severity,
                         timestamp_epoch, event_json
                  FROM events{where}
                  ORDER BY timestamp_epoch DESC, event_id DESC
                  LIMIT ?""".format(where=where)
        connection = self.connect()
        try:
            rows = connection.execute(sql, parameters).fetchall()
        finally:
            connection.close()
        records = []
        for row in reversed(rows):
            try:
                event = json.loads(row["event_json"])
            except (TypeError, ValueError):
                continue
            records.append(
                {
                    "event_id": int(row["event_id"]),
                    "collector": row["collector"],
                    "type": row["event_type"],
                    "severity": row["severity"],
                    "timestamp_epoch": row["timestamp_epoch"],
                    "event": event,
                }
            )
        return records

    def query_json_field(self, collector, field, value, limit=10):
        """Query recent events by a field inside the event's data object."""
        try:
            limit = max(1, min(int(limit), 1000))
        except (TypeError, ValueError):
            limit = 10
        path = "$.data.{}".format(str(field))
        connection = self.connect()
        try:
            rows = connection.execute(
                """SELECT event_id, collector, event_type, severity,
                          timestamp_epoch, event_json
                   FROM events
                   WHERE collector = ?
                     AND CAST(json_extract(event_json, ?) AS TEXT) = ?
                   ORDER BY timestamp_epoch DESC, event_id DESC
                   LIMIT ?""",
                (str(collector), path, str(value), limit),
            ).fetchall()
        finally:
            connection.close()
        records = []
        for row in reversed(rows):
            try:
                event = json.loads(row["event_json"])
            except (TypeError, ValueError):
                continue
            records.append(event)
        return records

    def iter_events(
        self,
        collector=None,
        since=None,
        until=None,
        after_event_id=None,
        batch_size=1000,
    ):
        """Stream stored event envelopes in timestamp or insertion order."""
        clauses = []
        parameters = []
        if collector:
            clauses.append("collector = ?")
            parameters.append(str(collector))
        if since is not None:
            clauses.append("timestamp_epoch >= ?")
            parameters.append(float(since))
        if until is not None:
            clauses.append("timestamp_epoch <= ?")
            parameters.append(float(until))
        if after_event_id is not None:
            clauses.append("event_id > ?")
            parameters.append(int(after_event_id))
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        order = (
            "event_id ASC"
            if after_event_id is not None
            else "timestamp_epoch ASC, event_id ASC"
        )
        try:
            batch_size = max(1, min(int(batch_size), 10000))
        except (TypeError, ValueError):
            batch_size = 1000
        connection = self.connect()
        cursor = connection.execute(
            "SELECT event_id, collector, event_type, severity, timestamp_epoch, "
            "event_json FROM events{} ORDER BY {}".format(where, order),
            parameters,
        )
        try:
            while True:
                rows = cursor.fetchmany(batch_size)
                if not rows:
                    break
                for row in rows:
                    try:
                        event = json.loads(row["event_json"])
                    except (TypeError, ValueError):
                        continue
                    yield {
                        "event_id": int(row["event_id"]),
                        "collector": row["collector"],
                        "type": row["event_type"],
                        "severity": row["severity"],
                        "timestamp_epoch": row["timestamp_epoch"],
                        "event": event,
                    }
        finally:
            cursor.close()
            connection.close()

    def current_event_cursors(self, collectors):
        """Return the highest stored event ID for each requested collector."""
        names = [str(value) for value in collectors if str(value)]
        if not names:
            return {}
        connection = self.connect()
        try:
            rows = connection.execute(
                "SELECT collector, MAX(event_id) AS event_id FROM events "
                "WHERE collector IN ({}) GROUP BY collector".format(
                    ", ".join("?" for _ in names)
                ),
                names,
            ).fetchall()
        finally:
            connection.close()
        cursors = {name: 0 for name in names}
        cursors.update(
            {row["collector"]: int(row["event_id"] or 0) for row in rows}
        )
        return cursors

    def count_events(self, collector=None):
        """Return the number of retained events, optionally by collector."""
        connection = self.connect()
        try:
            if collector:
                row = connection.execute(
                    "SELECT COUNT(*) AS count FROM events WHERE collector = ?",
                    (str(collector),),
                ).fetchone()
            else:
                row = connection.execute(
                    "SELECT COUNT(*) AS count FROM events"
                ).fetchone()
        finally:
            connection.close()
        return int(row["count"] or 0)

    def event_delta_stats(self, collector, after_event_id=0):
        """Return pending event count and encoded payload bytes after a cursor."""
        connection = self.connect()
        try:
            row = connection.execute(
                """SELECT COUNT(*) AS event_count,
                          COALESCE(SUM(LENGTH(event_json)), 0) AS payload_bytes
                   FROM events WHERE collector = ? AND event_id > ?""",
                (str(collector), int(after_event_id or 0)),
            ).fetchone()
        finally:
            connection.close()
        return {
            "events": int(row["event_count"] or 0),
            "bytes": int(row["payload_bytes"] or 0),
        }

    def event_delta_stats_many(self, cursors):
        """Return pending counts for several collector cursors in one query."""
        requests = sorted(
            {
                (str(collector), int(event_id or 0))
                for collector, event_id in cursors
                if str(collector)
            }
        )
        if not requests:
            return {}
        select = (
            "SELECT ? AS collector, ? AS after_event_id, "
            "COUNT(*) AS event_count, "
            "COALESCE(SUM(LENGTH(event_json)), 0) AS payload_bytes "
            "FROM events WHERE collector = ? AND event_id > ?"
        )
        sql = " UNION ALL ".join(select for _request in requests)
        parameters = []
        for collector, event_id in requests:
            parameters.extend((collector, event_id, collector, event_id))
        connection = self.connect()
        try:
            rows = connection.execute(sql, parameters).fetchall()
        finally:
            connection.close()
        return {
            (row["collector"], int(row["after_event_id"])): {
                "events": int(row["event_count"] or 0),
                "bytes": int(row["payload_bytes"] or 0),
            }
            for row in rows
        }

    def query_collector_summaries(self, since=None, until=None, limit=500):
        """Return bounded event-count summaries grouped by collector and type."""
        clauses = []
        parameters = []
        if self.ble_sightings_enabled:
            clauses.append(ble_history_event_clause("e"))
        if since is not None:
            clauses.append("timestamp_epoch >= ?")
            parameters.append(float(since))
        if until is not None:
            clauses.append("timestamp_epoch <= ?")
            parameters.append(float(until))
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        try:
            limit = max(1, min(int(limit), 1000))
        except (TypeError, ValueError):
            limit = 500
        parameters.append(limit)
        sql = """SELECT e.collector,
                         CASE
                           WHEN e.collector = 'ble'
                            AND e.event_type IN ('device_seen', 'device_updated')
                           THEN 'device_sighting'
                           ELSE e.event_type
                         END AS event_type,
                         COUNT(*) AS event_count,
                         MIN(e.timestamp_epoch) AS first_seen_epoch,
                         MAX(e.timestamp_epoch) AS last_seen_epoch
                  FROM events AS e{where}
                  GROUP BY e.collector,
                           CASE
                             WHEN e.collector = 'ble'
                              AND e.event_type IN ('device_seen', 'device_updated')
                             THEN 'device_sighting'
                             ELSE e.event_type
                           END
                  ORDER BY event_count DESC, collector, event_type
                  LIMIT ?""".format(where=where)
        connection = self.connect()
        try:
            rows = connection.execute(sql, parameters).fetchall()
        finally:
            connection.close()
        return [dict(row) for row in rows]

    def query_subject_collector_summaries(
        self, since=None, until=None, collectors=None, limit=10000
    ):
        """Return per-identifier summaries split by collector for History/SKIR."""
        clauses = ["i.role = 'primary'"]
        parameters = []
        if self.ble_sightings_enabled:
            clauses.append(ble_history_event_clause("e"))
        if since is not None:
            clauses.append("e.timestamp_epoch >= ?")
            parameters.append(float(since))
        if until is not None:
            clauses.append("e.timestamp_epoch <= ?")
            parameters.append(float(until))
        if collectors:
            names = [str(value) for value in collectors if str(value)]
            if not names:
                return []
            clauses.append("e.collector IN ({})".format(", ".join("?" for _ in names)))
            parameters.extend(names)
        try:
            limit = max(1, min(int(limit), 20000))
        except (TypeError, ValueError):
            limit = 10000
        parameters.append(limit)
        sql = """SELECT i.namespace, i.value, e.collector,
                         MIN(e.timestamp_epoch) AS first_seen_epoch,
                         MAX(e.timestamp_epoch) AS last_seen_epoch,
                         COUNT(DISTINCT e.event_id) AS observation_count
                  FROM event_identifiers i
                  JOIN events e ON e.event_id = i.event_id
                  WHERE {where}
                  GROUP BY i.namespace, i.value, e.collector
                  ORDER BY last_seen_epoch DESC, e.collector, i.namespace, i.value
                  LIMIT ?""".format(where=" AND ".join(clauses))
        connection = self.connect()
        try:
            rows = connection.execute(sql, parameters).fetchall()
        finally:
            connection.close()
        return [dict(row) for row in rows]

    def query_hourly_subject_presence(self, since=None, until=None, limit=50000):
        """Return distinct primary identifiers observed in each UTC hour bucket."""
        clauses = ["i.role = 'primary'"]
        parameters = []
        if self.ble_sightings_enabled:
            clauses.append(ble_history_event_clause("e"))
        if since is not None:
            clauses.append("e.timestamp_epoch >= ?")
            parameters.append(float(since))
        if until is not None:
            clauses.append("e.timestamp_epoch <= ?")
            parameters.append(float(until))
        try:
            limit = max(1, min(int(limit), 100000))
        except (TypeError, ValueError):
            limit = 50000
        parameters.append(limit)
        sql = """SELECT CAST(e.timestamp_epoch / 3600 AS INTEGER) * 3600 AS hour_epoch,
                         e.collector, i.namespace, i.value,
                         COUNT(DISTINCT e.event_id) AS observation_count,
                         MAX(e.timestamp_epoch) AS last_seen_epoch
                  FROM event_identifiers i
                  JOIN events e ON e.event_id = i.event_id
                  WHERE {where}
                  GROUP BY hour_epoch, e.collector, i.namespace, i.value
                  ORDER BY hour_epoch, e.collector, i.namespace, i.value
                  LIMIT ?""".format(where=" AND ".join(clauses))
        connection = self.connect()
        try:
            rows = connection.execute(sql, parameters).fetchall()
        finally:
            connection.close()
        return [dict(row) for row in rows]

    def query_subject_summaries(
        self, since=None, until=None, collectors=None, limit=1000
    ):
        """Return per-identifier counts and the latest compact event payload."""
        try:
            limit = max(1, min(int(limit), 10000))
        except (TypeError, ValueError):
            limit = 1000
        clauses = ["i.role = 'primary'"]
        if self.ble_sightings_enabled:
            clauses.append(ble_history_event_clause("e"))
        parameters = []
        if since is not None:
            clauses.append("e.timestamp_epoch >= ?")
            parameters.append(float(since))
        if until is not None:
            clauses.append("e.timestamp_epoch <= ?")
            parameters.append(float(until))
        if collectors:
            names = [str(value) for value in collectors if str(value)]
            if not names:
                return []
            clauses.append(
                "e.collector IN ({})".format(", ".join("?" for _ in names))
            )
            parameters.extend(names)
        parameters.append(limit)
        sql = """WITH matching AS (
                     SELECT i.namespace, i.value, e.event_id, e.collector,
                            e.event_type, e.timestamp_epoch, e.event_json
                     FROM event_identifiers i
                     JOIN events e ON e.event_id = i.event_id
                     WHERE {where}
                 ), summaries AS (
                     SELECT namespace, value,
                            MIN(timestamp_epoch) AS first_seen_epoch,
                            MAX(timestamp_epoch) AS last_seen_epoch,
                            COUNT(DISTINCT event_id) AS observation_count,
                            GROUP_CONCAT(DISTINCT collector) AS collectors
                     FROM matching
                     GROUP BY namespace, value
                 ), ranked AS (
                     SELECT namespace, value, collector, event_type, event_json,
                            ROW_NUMBER() OVER (
                                PARTITION BY namespace, value
                                ORDER BY timestamp_epoch DESC, event_id DESC
                            ) AS row_num
                     FROM matching
                 )
                 SELECT summaries.*, ranked.collector AS latest_collector,
                        ranked.event_type AS latest_event_type,
                        ranked.event_json AS latest_event_json
                 FROM summaries
                 JOIN ranked USING (namespace, value)
                 WHERE ranked.row_num = 1
                 ORDER BY summaries.last_seen_epoch DESC,
                          summaries.namespace, summaries.value
                 LIMIT ?""".format(where=" AND ".join(clauses))
        connection = self.connect()
        try:
            rows = connection.execute(sql, parameters).fetchall()
        finally:
            connection.close()
        return [dict(row) for row in rows]

    def query_identifier_correlations(self, since=None, until=None, limit=1000):
        """Return exact identifiers shared by collectors, including related IDs."""
        try:
            limit = max(1, min(int(limit), 10000))
        except (TypeError, ValueError):
            limit = 1000
        clauses = ["1 = 1"]
        if self.ble_sightings_enabled:
            clauses.append(ble_history_event_clause("e"))
        parameters = []
        if since is not None:
            clauses.append("e.timestamp_epoch >= ?")
            parameters.append(float(since))
        if until is not None:
            clauses.append("e.timestamp_epoch <= ?")
            parameters.append(float(until))
        parameters.append(limit)
        sql = """SELECT i.namespace, i.value,
                         MIN(e.timestamp_epoch) AS first_seen_epoch,
                         MAX(e.timestamp_epoch) AS last_seen_epoch,
                         COUNT(DISTINCT e.event_id) AS observation_count,
                         GROUP_CONCAT(DISTINCT e.collector) AS collectors
                  FROM event_identifiers i
                  JOIN events e ON e.event_id = i.event_id
                  WHERE {where}
                  GROUP BY i.namespace, i.value
                  HAVING COUNT(DISTINCT e.collector) > 1
                  ORDER BY last_seen_epoch DESC, i.namespace, i.value
                  LIMIT ?""".format(where=" AND ".join(clauses))
        connection = self.connect()
        try:
            rows = connection.execute(sql, parameters).fetchall()
        finally:
            connection.close()
        return [
            {
                "namespace": row["namespace"],
                "value": row["value"],
                "first_seen_epoch": row["first_seen_epoch"],
                "last_seen_epoch": row["last_seen_epoch"],
                "observation_count": row["observation_count"],
                "collectors": sorted(
                    item for item in (row["collectors"] or "").split(",") if item
                ),
            }
            for row in rows
        ]

    def query_identifier_evidence(
        self,
        namespace,
        value,
        since=None,
        until=None,
        limit=500,
        before_timestamp_epoch=None,
        before_event_id=None,
    ):
        """Return bounded event evidence for one exact namespaced identifier."""
        clauses = ["i.namespace = ?", "i.value = ?"]
        parameters = [str(namespace), str(value)]
        if since is not None:
            clauses.append("e.timestamp_epoch >= ?")
            parameters.append(float(since))
        if until is not None:
            clauses.append("e.timestamp_epoch <= ?")
            parameters.append(float(until))
        if before_timestamp_epoch is not None and before_event_id is not None:
            clauses.append(
                "(e.timestamp_epoch < ? OR "
                "(e.timestamp_epoch = ? AND e.event_id < ?))"
            )
            parameters.extend(
                [
                    float(before_timestamp_epoch),
                    float(before_timestamp_epoch),
                    int(before_event_id),
                ]
            )
        try:
            limit = max(1, min(int(limit), 2000))
        except (TypeError, ValueError):
            limit = 500
        parameters.append(limit)
        sql = """SELECT e.event_id, e.collector, e.event_type, e.timestamp_epoch,
                         GROUP_CONCAT(DISTINCT i.role) AS identifier_roles,
                         e.event_json
                  FROM event_identifiers i
                  JOIN events e ON e.event_id = i.event_id
                  WHERE {where}
                  GROUP BY e.event_id
                  ORDER BY e.timestamp_epoch DESC, e.event_id DESC
                  LIMIT ?""".format(where=" AND ".join(clauses))
        connection = self.connect()
        try:
            rows = connection.execute(sql, parameters).fetchall()
        finally:
            connection.close()
        evidence = []
        for row in rows:
            try:
                event = json.loads(row["event_json"])
            except (TypeError, ValueError):
                continue
            evidence.append(
                {
                    "event_id": int(row["event_id"]),
                    "collector": row["collector"],
                    "type": row["event_type"],
                    "timestamp_epoch": row["timestamp_epoch"],
                    "identifier_roles": sorted(
                        item
                        for item in (row["identifier_roles"] or "").split(",")
                        if item
                    ),
                    "event": event,
                }
            )
        return evidence

    def query_event_evidence(self, event_id):
        """Return one stored event for an explicit map/correlation drilldown."""
        connection = self.connect()
        try:
            row = connection.execute(
                """SELECT event_id, collector, event_type, severity,
                          timestamp_epoch, event_json
                   FROM events WHERE event_id = ?""",
                (int(event_id),),
            ).fetchone()
        finally:
            connection.close()
        if not row:
            return None
        try:
            event = json.loads(row["event_json"])
        except (TypeError, ValueError):
            return None
        return {
            "event_id": int(row["event_id"]),
            "collector": row["collector"],
            "type": row["event_type"],
            "severity": row["severity"],
            "timestamp_epoch": row["timestamp_epoch"],
            "event": event,
        }

    def query_event_payloads(self, event_ids):
        """Return a bounded mapping of event IDs to decoded payloads."""
        ids = []
        for event_id in event_ids or ():
            try:
                value = int(event_id)
            except (TypeError, ValueError):
                continue
            if 1 <= value <= 2**63 - 1 and value not in ids:
                ids.append(value)
            if len(ids) >= 200:
                break
        if not ids:
            return {}
        placeholders = ", ".join("?" for _ in ids)
        connection = self.connect()
        try:
            rows = connection.execute(
                "SELECT event_id, event_json FROM events WHERE event_id IN ({})".format(
                    placeholders
                ),
                ids,
            ).fetchall()
        finally:
            connection.close()
        payloads = {}
        for row in rows:
            try:
                payloads[int(row["event_id"])] = json.loads(row["event_json"])
            except (TypeError, ValueError):
                continue
        return payloads

    def query_location_evidence(
        self, since=None, until=None, roles=None, limit=5000
    ):
        """Return bounded location rows with coordinate meaning retained."""
        clauses = []
        parameters = []
        if since is not None:
            clauses.append("l.timestamp_epoch >= ?")
            parameters.append(float(since))
        if until is not None:
            clauses.append("l.timestamp_epoch <= ?")
            parameters.append(float(until))
        if roles:
            names = [str(value) for value in roles if str(value)]
            if not names:
                return []
            clauses.append(
                "l.role IN ({})".format(", ".join("?" for _ in names))
            )
            parameters.extend(names)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        try:
            limit = max(1, min(int(limit), 10000))
        except (TypeError, ValueError):
            limit = 5000
        parameters.append(limit)
        sql = """SELECT e.event_id, e.collector, e.event_type,
                         l.role, l.latitude, l.longitude, l.accuracy_m,
                         l.timestamp_epoch
                  FROM event_locations l
                  JOIN events e ON e.event_id = l.event_id
                  {where}
                  ORDER BY l.timestamp_epoch DESC, e.event_id DESC
                  LIMIT ?""".format(where=where)
        connection = self.connect()
        try:
            rows = connection.execute(sql, parameters).fetchall()
        finally:
            connection.close()
        return [dict(row) for row in rows]

    def rotate(self):
        """Apply age retention globally and per collector."""
        now = float(now_epoch())
        connection = self.connect()
        try:
            with connection:
                if self.retention_days == 0:
                    connection.execute("DELETE FROM events")
                else:
                    collectors = [
                        row[0]
                        for row in connection.execute(
                            "SELECT DISTINCT collector FROM events"
                        ).fetchall()
                    ]
                    for collector in collectors:
                        days = self.collector_retention_days.get(
                            collector, self.retention_days
                        )
                        if days == 0:
                            connection.execute(
                                "DELETE FROM events WHERE collector = ?",
                                (collector,),
                            )
                        else:
                            cutoff = now - (days * 86400)
                            connection.execute(
                                "DELETE FROM events "
                                "WHERE collector = ? AND timestamp_epoch < ?",
                                (collector, cutoff),
                            )
        finally:
            connection.close()

    def stats(self):
        """Return concise database size and event-count diagnostics."""
        connection = self.connect()
        try:
            event_count = int(
                connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            )
        finally:
            connection.close()
        paths = [self.db_path, self.db_path + "-wal", self.db_path + "-shm"]
        present = [path for path in paths if os.path.exists(path)]
        return {
            "backend": self.name,
            "db_path": self.db_path,
            "log_dir": os.path.dirname(self.db_path),
            "file_count": len(present),
            "total_size": sum(os.path.getsize(path) for path in present),
            "event_count": event_count,
        }
