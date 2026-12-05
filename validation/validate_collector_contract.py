#!/usr/bin/env python3
"""Validate Skannr collector acquisition and identity contracts."""

import os
import sys
import glob
import json
import sqlite3
import tempfile
import logging
import time
import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from skannr.alerts import AlertEngine
from skannr.history_query import HistoryQueryService
from skannr.collectors import subject_history_event_contract_by_key
from skannr.collectors.metadata import (
    ACQUISITION_LISTEN,
    ACQUISITION_POLL,
    ACQUISITION_SCAN,
    acquisition_mode,
    all_source_definitions,
    collector_definitions,
)
from skannr.collectors.ble import BLECollector
from skannr.collectors.noaa import stable_noaa_event_key
from skannr.collectors.pws import PWSCollector
from skannr.collectors.rtl433 import (
    fixed_plan_frequency_mhz,
    parse_frequency_plan,
    rtl433_event_data,
)
from skannr.collectors.swpc import SWPCCollector, clean_swpc_data
from skannr.collectors.usgs import USGSCollector
from skannr.wifi_ble_postprocessor import WiFiBLEPostprocessor
from skannr.identity_policy import (
    generated_bluetooth_group_label,
    meaningful_bluetooth_names,
)
from skannr.log_utils import format_epoch
from skannr.main import (
    apply_report_annotations,
    apply_subject_annotations,
    compact_device_history_for_browser,
    compact_subject_history_for_browser,
    pending_stats_have_direct_collector_work,
    runtime,
    subject_annotation_key,
    subject_history_pending_jsonl_stats,
)
from skannr.reports import ReportsBuilder
from skannr.subject_history import SubjectHistoryBuilder
from skannr.persistence.legacy_import import import_jsonl_tree
from skannr.persistence.sqlite import SQLitePersistence


def assert_equal(actual, expected, label):
    if actual != expected:
        raise AssertionError(
            "{}: expected {!r}, got {!r}".format(label, expected, actual)
        )


def assert_not_equal(left, right, label):
    if left == right:
        raise AssertionError("{}: both values were {!r}".format(label, left))


def test_ble_findmy_payload_detection():
    class Advertisement:
        manufacturer_data = {0x004C: b"\x12\x19\xab" + (b"\x00" * 23) + b"\xcd"}

    fields = BLECollector({}, None).findmy_accessory_fields(Advertisement())
    assert_equal(fields.get("findmy_accessory"), True, "BLE Find My marker")
    assert_equal(
        fields.get("findmy_payload_type"),
        "0x12",
        "BLE Find My payload type",
    )
    assert_equal(fields.get("findmy_status"), "0xAB", "BLE Find My status")
    assert_equal(fields.get("findmy_hint"), "0xCD", "BLE Find My hint")

    alert = AlertEngine({}).process(
        {
            "collector": "ble",
            "type": "device_seen",
            "data": {
                "mac": "AA:BB:CC:DD:EE:FF",
                "rssi": -55,
                "manufacturer": "Apple, Inc. (0x004C)",
                **fields,
            },
        },
        emit=True,
    )
    assert_equal(len(alert), 1, "BLE Find My tracker alert emits")
    assert_equal(
        alert[0]["data"]["evidence"].get("findmy_accessory"),
        True,
        "BLE Find My alert evidence",
    )


def test_sqlite_history_normalizes_legacy_ble_events():
    with tempfile.TemporaryDirectory() as tmpdir:
        store = SQLitePersistence(
            {
                "db_path": os.path.join(tmpdir, "skannr.sqlite3"),
                "retention_days": 30,
                "collector_retention_days": {"ble": 30, "wifi": 30},
            }
        )
        now = int(time.time())
        mac = "AA:BB:CC:DD:EE:FF"

        def event(collector, event_type, epoch, data):
            return {
                "collector": collector,
                "type": event_type,
                "timestamp_epoch": epoch,
                "data": data,
            }

        store.write(event("ble", "device_seen", now - 30, {"mac": mac, "name": "tag"}))
        store.write(event("ble", "device_updated", now - 20, {"mac": mac, "name": "tag"}))
        store.write(event("ble", "device_updated", now - 1.2, {"mac": mac, "name": "tag"}))
        store.write(event("ble", "device_sighting", now - 1.1, {"mac": mac, "name": "tag"}))
        store.write(event("wifi", "ap_beacon", now, {"bssid": mac, "ssid": "test"}))

        subjects = store.query_subject_summaries(since=now - 60)
        assert_equal(len(subjects), 1, "SQLite exact MAC summary row")
        assert_equal(
            subjects[0]["observation_count"],
            4,
            "SQLite History counts legacy BLE events and de-duplicates paired scan event",
        )
        summaries = store.query_collector_summaries(since=now - 60)
        ble = next(item for item in summaries if item["collector"] == "ble")
        assert_equal(ble["event_type"], "device_sighting", "SQLite normalized BLE summary type")
        assert_equal(ble["event_count"], 3, "SQLite normalized BLE observation count")
        correlations = HistoryQueryService(store).same_identifier(
            since=now - 60, until=now + 1
        )
        assert_equal(len(correlations), 1, "SQLite cross-collector MAC match")
        assert_equal(
            correlations[0]["observation_count"],
            4,
            "SQLite cross-collector match retains normalized evidence count",
        )
        evidence = store.query_identifier_evidence("mac", mac.lower(), since=now - 60)
        assert_equal(
            {item["type"] for item in evidence},
            {"device_seen", "device_updated", "device_sighting", "ap_beacon"},
            "SQLite source event types remain available for evidence",
        )
        store.write_document("validation:history", {"ok": True})
        assert_equal(
            store.read_document("validation:history"),
            {"ok": True},
            "SQLite state document round-trip",
        )


def test_sqlite_legacy_jsonl_import():
    with tempfile.TemporaryDirectory() as tmpdir:
        source = os.path.join(tmpdir, "source")
        os.makedirs(os.path.join(source, "ble"))
        now = int(time.time())
        event = {
            "collector": "ble",
            "type": "device_seen",
            "timestamp_epoch": now,
            "data": {"mac": "AA:BB:CC:DD:EE:01"},
        }
        source_path = os.path.join(source, "ble", "2026-12-04.jsonl")
        with open(source_path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(event) + "\n")
        store = SQLitePersistence(
            {
                "db_path": os.path.join(tmpdir, "target.sqlite3"),
                "retention_days": 30,
            }
        )
        result = import_jsonl_tree(store, source)
        assert_equal(result["imported"], 1, "SQLite legacy JSONL import count")
        assert_equal(store.count_events("ble"), 1, "SQLite imported BLE event count")


def test_sqlite_v1_database_upgrade_backfills_evidence():
    with tempfile.TemporaryDirectory() as tmpdir:
        database = os.path.join(tmpdir, "v1.sqlite3")
        connection = sqlite3.connect(database)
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
        now = int(time.time())
        event = {
            "collector": "ble",
            "type": "device_seen",
            "timestamp_epoch": now,
            "data": {"mac": "AA:BB:CC:DD:EE:02"},
        }
        connection.execute(
            "INSERT INTO events (collector, event_type, timestamp_epoch, event_json) "
            "VALUES (?, ?, ?, ?)",
            ("ble", "device_seen", now, json.dumps(event)),
        )
        connection.execute("PRAGMA user_version = 1")
        connection.commit()
        connection.close()

        store = SQLitePersistence({"db_path": database, "retention_days": 30})
        connection = store.connect()
        try:
            version = connection.execute("PRAGMA user_version").fetchone()[0]
        finally:
            connection.close()
        assert_equal(version, 3, "SQLite schema upgrade version")
        evidence = store.query_identifier_evidence(
            "mac", "aa:bb:cc:dd:ee:02", since=now - 1
        )
        assert_equal(len(evidence), 1, "SQLite schema upgrade evidence backfill")


def test_acquisition_modes():
    expected = {
        "wifi": ACQUISITION_SCAN,
        "wifi_monitor": ACQUISITION_LISTEN,
        "ble": ACQUISITION_SCAN,
        "bt_classic": ACQUISITION_SCAN,
        "rtl433": ACQUISITION_LISTEN,
        "adsb": ACQUISITION_LISTEN,
        "rayhunter": ACQUISITION_POLL,
        "aprsis": ACQUISITION_LISTEN,
        "noaa": ACQUISITION_POLL,
        "usgs": ACQUISITION_POLL,
        "swpc": ACQUISITION_POLL,
        "pws": ACQUISITION_SCAN,
        "lan": ACQUISITION_SCAN,
    }
    actual = {
        item["key"]: item["acquisition_mode"]
        for item in collector_definitions({}, include_system=False)
    }
    for key, mode in expected.items():
        assert_equal(
            actual.get(key), mode, "collector acquisition mode {}".format(key)
        )
    sources = {
        item["key"]: item
        for item in all_source_definitions({}, include_system=False)
    }
    assert_equal(
        sources["ble_identify"]["acquisition_mode"],
        ACQUISITION_SCAN,
        "BLE Identify action acquisition mode",
    )
    assert_equal(
        sources["ble_identify"]["source_group"],
        "bluetooth",
        "BLE Identify action source group",
    )
    assert_equal(
        acquisition_mode("unexpected", ACQUISITION_POLL),
        ACQUISITION_POLL,
        "invalid mode fallback",
    )


def test_browser_tab_coverage():
    """Ensure every standalone history collector has a visible browser tab."""
    with open(
        os.path.join(ROOT, "src", "skannr", "static", "index.html"),
        "r",
        encoding="utf-8",
    ) as handle:
        html = handle.read()
    grouped = {"ble", "bt_classic"}
    for item in collector_definitions({}, include_system=False):
        if not item.get("has_subject_history"):
            continue
        key = item["key"]
        if key in grouped:
            continue
        if item.get("source_group") and item.get("source_group") != key:
            continue
        if 'data-tab="{}"'.format(key) not in html:
            raise AssertionError(
                "{} collector is missing a top-level browser tab".format(key)
            )
        if 'id="tab-{}"'.format(key) not in html:
            raise AssertionError(
                "{} collector is missing a browser panel".format(key)
            )
    if 'data-tab="bluetooth"' not in html or 'id="tab-bluetooth"' not in html:
        raise AssertionError(
            "Bluetooth source group is missing its browser tab/panel"
        )


def test_config_templates_do_not_expose_subject_history_flag():
    for path in glob.glob(
        os.path.join(ROOT, "config.example", "collectors", "*.yaml")
    ):
        with open(path, "r", encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, 1):
                if line.strip().startswith("has_subject_history:"):
                    raise AssertionError(
                        "{}:{}: has_subject_history is internal metadata".format(
                            os.path.relpath(path, ROOT), line_number
                        )
                    )


def test_subject_history_event_contracts():
    expected = {
        "aprsis": (
            ("collector_online", "collector_offline", "collector_retrying"),
            ("aprs_",),
        ),
        "rayhunter": (
            ("rayhunter_status", "collector_offline", "collector_retrying"),
            (),
        ),
        "rtl433": (
            (
                "rtl433_event",
                "scanner_started",
                "collector_offline",
                "collector_retrying",
            ),
            (),
        ),
        "adsb": (
            (
                "adsb_aircraft",
                "collector_online",
                "collector_offline",
                "collector_retrying",
            ),
            (),
        ),
        "noaa": (
            (
                "noaa_weather_alert",
                "noaa_tropical_advisory",
                "noaa_forecast_summary",
                "noaa_tsunami_alert",
                "collector_offline",
                "collector_retrying",
            ),
            (),
        ),
        "usgs": (
            ("usgs_earthquake", "collector_offline", "collector_retrying"),
            (),
        ),
        "swpc": (("swpc_event", "collector_offline", "collector_retrying"), ()),
        "pws": (("pws_weather", "collector_offline", "collector_retrying"), ()),
        "lan": (
            (
                "lan_device_seen",
                "lan_device_changed",
                "lan_gateway_seen",
                "lan_gateway_changed",
                "collector_offline",
                "collector_retrying",
            ),
            (),
        ),
        "lan_identify": (("identify_result",), ()),
    }
    contracts = subject_history_event_contract_by_key()
    builder = SubjectHistoryBuilder("/tmp")
    for key, (event_types, prefixes) in expected.items():
        contract = contracts.get(key) or {}
        assert_equal(
            contract.get("types"),
            event_types,
            "Subject History event types {}".format(key),
        )
        assert_equal(
            contract.get("prefixes"),
            prefixes,
            "Subject History event prefixes {}".format(key),
        )
        for event_type in event_types:
            if not builder.supported_direct_event_type(key, event_type):
                raise AssertionError(
                    "{} did not accept {} from collector contract".format(
                        key, event_type
                    )
                )
    if not builder.supported_direct_event_type("aprsis", "aprs_position"):
        raise AssertionError(
            "APRS prefix contract did not accept aprs_position"
        )
    if builder.supported_direct_event_type("rtl433", "scanner_frequency"):
        raise AssertionError(
            "high-rate RTL-433 scanner_frequency should not feed Subject History"
        )


def test_adsb_direct_history_keys_use_icao():
    builder = SubjectHistoryBuilder("/tmp")
    events = [
        {
            "collector": "adsb",
            "type": "adsb_aircraft_summary",
            "timestamp": "2026-06-12 22:55:47",
            "timestamp_epoch": 1781330147,
            "data": {"icao": "ACA22E", "last_seen_epoch": 1781330147},
        },
        {
            "collector": "adsb",
            "type": "adsb_aircraft_summary",
            "timestamp": "2026-06-12 22:55:52",
            "timestamp_epoch": 1781330152,
            "data": {"icao": "A5A10A", "last_seen_epoch": 1781330152},
        },
    ]
    merged = builder.merge_direct_compact_history("adsb", [], events)
    assert_equal(
        len(merged), 2, "ADS-B direct merge keeps distinct ICAO aircraft"
    )
    icaos = sorted((item.get("data") or {}).get("icao") for item in merged)
    assert_equal(icaos, ["A5A10A", "ACA22E"], "ADS-B direct merge ICAO keys")


def test_adsb_empty_checkpoint_recovers_latest_daily_file():
    with tempfile.TemporaryDirectory() as tmpdir:
        adsb_dir = os.path.join(tmpdir, "adsb")
        state_dir = os.path.join(tmpdir, "device_history")
        os.makedirs(adsb_dir)
        os.makedirs(state_dir)
        log_path = os.path.join(adsb_dir, "2026-06-12.jsonl")
        rows = [
            {
                "collector": "adsb",
                "type": "adsb_aircraft",
                "timestamp": "2026-06-12 22:55:46",
                "timestamp_epoch": 1781330146,
                "data": {"icao": "ACA22E"},
            },
            {
                "collector": "adsb",
                "type": "adsb_aircraft",
                "timestamp": "2026-06-12 22:55:51",
                "timestamp_epoch": 1781330151,
                "data": {"icao": "A5A10A", "lat": 37.5, "lon": -122.1},
            },
        ]
        with open(log_path, "w", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(row) + "\n")
        size = os.path.getsize(log_path)
        direct_state = os.path.join(
            state_dir, "subject_history_direct_state.json"
        )
        with open(direct_state, "w", encoding="utf-8") as handle:
            json.dump(
                {
                    "direct_observation_version": SubjectHistoryBuilder.DIRECT_OBSERVATION_VERSION,
                    "records_read": {"adsb": 0},
                    "checkpoint": {
                        "version": 1,
                        "collectors": {
                            "adsb": {
                                "2026-06-12.jsonl": {
                                    "offset": size,
                                    "size": size,
                                }
                            }
                        },
                    },
                },
                handle,
            )
        builder = SubjectHistoryBuilder(
            tmpdir,
            direct_state_path=direct_state,
            enabled_collectors={"adsb"},
        )
        observations, checkpoint, records, incremental, read_stats = (
            builder.build_direct_observations()
        )
        assert_equal(
            len(observations.get("adsb") or []),
            2,
            "ADS-B checkpoint recovery observations",
        )
        assert_equal(
            incremental.get("adsb"),
            2,
            "ADS-B checkpoint recovery incremental count",
        )
        assert_equal(
            records.get("adsb"), 2, "ADS-B checkpoint recovery total count"
        )
        assert_equal(
            checkpoint.get("collectors", {})
            .get("adsb", {})
            .get("2026-06-12.jsonl", {})
            .get("offset"),
            size,
            "ADS-B checkpoint recovery advances after reread",
        )
        events, event_count = builder.build_adsb_history(
            observations.get("adsb") or [], None
        )
        assert_equal(event_count, 2, "ADS-B checkpoint recovery build count")
        assert_equal(len(events), 2, "ADS-B checkpoint recovery summary rows")


def test_adsb_pending_events_survive_collector_switch_before_refresh():
    with tempfile.TemporaryDirectory() as tmpdir:
        adsb_dir = os.path.join(tmpdir, "adsb")
        state_dir = os.path.join(tmpdir, "device_history")
        os.makedirs(adsb_dir)
        os.makedirs(state_dir)
        log_path = os.path.join(adsb_dir, "2026-06-12.jsonl")
        old_row = {
            "collector": "adsb",
            "type": "adsb_aircraft",
            "timestamp": "2026-06-12 22:55:46",
            "timestamp_epoch": 1781330146,
            "data": {"icao": "ACA22E"},
        }
        with open(log_path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(old_row) + "\n")
        old_offset = os.path.getsize(log_path)
        new_rows = [
            {
                "collector": "adsb",
                "type": "adsb_aircraft",
                "timestamp": "2026-06-12 23:20:{:02d}".format(index),
                "timestamp_epoch": 1781331600 + index,
                "data": {"icao": "NEW{:03d}".format(index)},
            }
            for index in range(6)
        ]
        with open(log_path, "a", encoding="utf-8") as handle:
            for row in new_rows:
                handle.write(json.dumps(row) + "\n")
        new_size = os.path.getsize(log_path)
        direct_state = os.path.join(
            state_dir, "subject_history_direct_state.json"
        )
        with open(direct_state, "w", encoding="utf-8") as handle:
            json.dump(
                {
                    "direct_observation_version": SubjectHistoryBuilder.DIRECT_OBSERVATION_VERSION,
                    "records_read": {"adsb": 1},
                    "checkpoint": {
                        "version": 1,
                        "collectors": {
                            "adsb": {
                                "2026-06-12.jsonl": {
                                    "offset": old_offset,
                                    "size": old_offset,
                                }
                            }
                        },
                    },
                    "adsb": [
                        {
                            "collector": "adsb",
                            "type": "adsb_aircraft_summary",
                            "timestamp": "2026-06-12 22:55:46",
                            "timestamp_epoch": 1781330146,
                            "data": {
                                "icao": "ACA22E",
                                "last_seen_epoch": 1781330146,
                            },
                        }
                    ],
                },
                handle,
            )
        builder = SubjectHistoryBuilder(
            tmpdir,
            direct_state_path=direct_state,
            enabled_collectors={"rtl433"},
        )
        observations, checkpoint, records, incremental, read_stats = (
            builder.build_direct_observations()
        )
        assert_equal(
            len(observations.get("adsb") or []),
            6,
            "ADS-B pending observations after collector switch",
        )
        assert_equal(
            incremental.get("adsb"),
            6,
            "ADS-B pending incremental count after collector switch",
        )
        assert_equal(
            records.get("adsb"), 7, "ADS-B total records after collector switch"
        )
        assert_equal(
            checkpoint.get("collectors", {})
            .get("adsb", {})
            .get("2026-06-12.jsonl", {})
            .get("offset"),
            new_size,
            "ADS-B pending checkpoint advances after collector switch",
        )

        previous = {
            "adsb": json.loads(
                open(direct_state, "r", encoding="utf-8").read()
            ).get("adsb")
        }
        events, event_count = builder.build_or_keep_direct_history(
            previous,
            "adsb",
            builder.build_adsb_history,
            observations.get("adsb") or [],
            None,
        )
        assert_equal(event_count, 6, "ADS-B disabled pending build count")
        icaos = sorted((item.get("data") or {}).get("icao") for item in events)
        assert_equal(
            icaos,
            ["ACA22E"] + ["NEW{:03d}".format(index) for index in range(6)],
            "ADS-B pending merge after collector switch",
        )


def test_adsb_recovers_when_collector_switch_already_advanced_checkpoint():
    with tempfile.TemporaryDirectory() as tmpdir:
        adsb_dir = os.path.join(tmpdir, "adsb")
        state_dir = os.path.join(tmpdir, "device_history")
        os.makedirs(adsb_dir)
        os.makedirs(state_dir)
        log_path = os.path.join(adsb_dir, "2026-06-12.jsonl")
        rows = [
            {
                "collector": "adsb",
                "type": "adsb_aircraft",
                "timestamp": "2026-06-12 22:55:46",
                "timestamp_epoch": 1781330146,
                "data": {"icao": "ACA22E"},
            }
        ] + [
            {
                "collector": "adsb",
                "type": "adsb_aircraft",
                "timestamp": "2026-06-12 23:30:{:02d}".format(index),
                "timestamp_epoch": 1781332200 + index,
                "data": {"icao": "BAD{:03d}".format(index)},
            }
            for index in range(6)
        ]
        with open(log_path, "w", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(row) + "\n")
        size = os.path.getsize(log_path)
        direct_state = os.path.join(
            state_dir, "subject_history_direct_state.json"
        )
        previous_adsb = [
            {
                "collector": "adsb",
                "type": "adsb_aircraft_summary",
                "timestamp": "2026-06-12 22:55:46",
                "timestamp_epoch": 1781330146,
                "data": {"icao": "ACA22E", "last_seen_epoch": 1781330146},
            }
        ]
        with open(direct_state, "w", encoding="utf-8") as handle:
            json.dump(
                {
                    "direct_observation_version": SubjectHistoryBuilder.DIRECT_OBSERVATION_VERSION,
                    "records_read": {"adsb": 1},
                    "checkpoint": {
                        "version": 1,
                        "collectors": {
                            "adsb": {
                                "2026-06-12.jsonl": {
                                    "offset": size,
                                    "size": size,
                                }
                            }
                        },
                    },
                    "adsb": previous_adsb,
                },
                handle,
            )
        builder = SubjectHistoryBuilder(
            tmpdir,
            direct_state_path=direct_state,
            enabled_collectors={"rtl433"},
        )
        observations, checkpoint, records, incremental, read_stats = (
            builder.build_direct_observations()
        )
        assert_equal(
            len(observations.get("adsb") or []),
            7,
            "ADS-B advanced checkpoint recovery observations",
        )
        events, event_count = builder.build_or_keep_direct_history(
            {"adsb": previous_adsb},
            "adsb",
            builder.build_adsb_history,
            observations.get("adsb") or [],
            None,
        )
        assert_equal(
            event_count, 7, "ADS-B advanced checkpoint recovery build count"
        )
        icaos = sorted((item.get("data") or {}).get("icao") for item in events)
        assert_equal(
            icaos,
            ["ACA22E"] + ["BAD{:03d}".format(index) for index in range(6)],
            "ADS-B advanced checkpoint recovery merge",
        )


def test_small_delta_reuse_does_not_skip_direct_collectors():
    direct_stats = {
        "pending": True,
        "pending_bytes": 512,
        "pending_files": 1,
        "pending_by_collector": {"adsb": {"bytes": 512, "files": 1}},
    }
    if not pending_stats_have_direct_collector_work(direct_stats):
        raise AssertionError(
            "direct collector pending bytes should bypass small-delta reuse"
        )
    device_stats = {
        "pending": True,
        "pending_bytes": 512,
        "pending_files": 1,
        "pending_by_collector": {"wifi": {"bytes": 512, "files": 1}},
    }
    if pending_stats_have_direct_collector_work(device_stats):
        raise AssertionError(
            "device-history pending bytes should still allow small-delta policy"
        )


def test_pending_stats_include_disabled_direct_collectors():
    with tempfile.TemporaryDirectory() as tmpdir:
        adsb_dir = os.path.join(tmpdir, "adsb")
        device_dir = os.path.join(tmpdir, "device_history")
        os.makedirs(adsb_dir)
        os.makedirs(device_dir)
        log_path = os.path.join(adsb_dir, "2026-06-12.jsonl")
        rows = [
            {
                "collector": "adsb",
                "type": "adsb_aircraft",
                "timestamp": "2026-06-12 23:40:00",
                "timestamp_epoch": 1781332800,
                "data": {"icao": "PEND01"},
            }
        ]
        with open(log_path, "w", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(row) + "\n")
        old_config = runtime.get("config")
        try:
            runtime["config"] = {
                "_project_dir": tmpdir,
                "persistence": {"filesystem": {"log_dir": tmpdir}},
                "collectors": {
                    "rtl433": {"enabled": True},
                    "adsb": {"enabled": False},
                },
            }
            stats = subject_history_pending_jsonl_stats(
                {
                    "schema": "subject_history.v1",
                    "checkpoint": {"version": 1, "collectors": {}},
                }
            )
        finally:
            runtime["config"] = old_config
        by_collector = stats.get("pending_by_collector") or {}
        if not by_collector.get("adsb"):
            raise AssertionError(
                "disabled ADS-B direct collector was hidden from pending refresh stats"
            )
        if not stats.get("pending"):
            raise AssertionError(
                "disabled ADS-B pending bytes did not trigger refresh"
            )


def test_subject_annotations_overlay_preserves_subject_identity():
    summary = {
        "subjects": [
            {
                "collector": "wifi",
                "subject_type": "wifi_bssid",
                "subject_id": "00:BB:CC:00:00:01",
                "subject": "Home - AA:BB:CC:00:00:01",
            },
            {
                "collector": "wifi",
                "subject_type": "wifi_client",
                "subject_id": "00:BB:CC:00:00:02",
                "subject": "00:BB:CC:00:00:02",
            },
            {
                "collector": "bluetooth",
                "subject_type": "bluetooth_device",
                "subject_id": "00:BB:CC:00:00:03",
                "subject": "00:BB:CC:00:00:03",
            },
            {
                "collector": "lan",
                "subject_type": "lan_device",
                "subject_id": "lan|AA:BB:CC:00:00:04",
                "subject": "LAN AA:BB:CC:00:00:04",
            },
        ],
        "wifi": {
            "access_points": [{"ssid": "Home", "bssid": "00:BB:CC:00:00:01"}],
            "clients": [{"mac": "00:BB:CC:00:00:02"}],
        },
        "bluetooth": {"devices": [{"mac": "00:BB:CC:00:00:03"}]},
        "lan": [
            {
                "type": "lan_device_summary",
                "data": {
                    "subject_key": "lan|AA:BB:CC:00:00:04",
                    "mac": "00:BB:CC:00:00:04",
                },
            }
        ],
    }
    annotations = {
        subject_annotation_key("wifi", "wifi_bssid", "00:BB:CC:00:00:01"): {
            "custom_name": "front AP"
        },
        subject_annotation_key("wifi", "wifi_client", "00:BB:CC:00:00:02"): {
            "custom_name": "phone"
        },
        subject_annotation_key(
            "bluetooth", "bluetooth_device", "00:BB:CC:00:00:03"
        ): {"custom_name": "airtag"},
        subject_annotation_key("lan", "lan_device", "lan|AA:BB:CC:00:00:04"): {
            "custom_name": "printer"
        },
    }
    annotated = apply_subject_annotations(summary, annotations)
    subjects = annotated.get("subjects") or []
    by_id = {
        (
            item.get("collector"),
            item.get("subject_type"),
            item.get("subject_id"),
        ): item
        for item in subjects
    }
    wifi_ap = by_id[("wifi", "wifi_bssid", "00:BB:CC:00:00:01")]
    assert_equal(wifi_ap.get("custom_name"), "front AP", "Wi-Fi AP annotation")
    assert_equal(
        wifi_ap.get("subject"),
        "Home - AA:BB:CC:00:00:01",
        "Wi-Fi AP subject unchanged",
    )
    wifi_client = by_id[("wifi", "wifi_client", "00:BB:CC:00:00:02")]
    assert_equal(
        wifi_client.get("custom_name"), "phone", "Wi-Fi client annotation"
    )
    bluetooth = by_id[("bluetooth", "bluetooth_device", "00:BB:CC:00:00:03")]
    assert_equal(bluetooth.get("custom_name"), "airtag", "Bluetooth annotation")
    lan = by_id[("lan", "lan_device", "lan|AA:BB:CC:00:00:04")]
    assert_equal(lan.get("custom_name"), "printer", "LAN annotation")
    assert_equal(
        lan.get("subject"), "LAN AA:BB:CC:00:00:04", "LAN subject unchanged"
    )
    assert_equal(
        ((annotated.get("wifi") or {}).get("clients") or [{}])[0].get(
            "custom_name"
        ),
        "phone",
        "Wi-Fi client materialized annotation",
    )
    assert_equal(
        (
            ((annotated.get("lan") or [{}])[0].get("data") or {}).get(
                "custom_name"
            )
        ),
        "printer",
        "LAN materialized annotation",
    )


def test_cached_reports_apply_subject_annotations():
    reports = {
        "reports": [
            {
                "source": "bluetooth",
                "type": "ble_device_profile",
                "subject": "Garmin - 00:11:22:33:44:55 - Garmin International, Inc. (0x0087)",
                "evidence": {
                    "mac": "00:11:22:33:44:55",
                    "names": ["Garmin"],
                    "manufacturer": "Garmin International, Inc. (0x0087)",
                },
            },
            {
                "source": "wifi_monitor",
                "type": "wifi_client_profile",
                "subject": "00:11:22:33:44:66",
                "evidence": {"mac": "00:11:22:33:44:66"},
            },
            {
                "source": "lan",
                "type": "lan_device_profile",
                "subject": "LAN printer",
                "evidence": {
                    "subject_key": "lan|00:11:22:33:44:77",
                    "mac": "00:11:22:33:44:77",
                },
            },
        ]
    }
    annotations = {
        subject_annotation_key(
            "bluetooth", "bluetooth_device", "00:11:22:33:44:55"
        ): {"custom_name": "Garmin watch"},
        subject_annotation_key("wifi", "wifi_client", "00:11:22:33:44:66"): {
            "custom_name": "phone"
        },
        subject_annotation_key("lan", "lan_device", "lan|00:11:22:33:44:77"): {
            "custom_name": "printer"
        },
    }
    annotated = apply_report_annotations(reports, annotations)
    bluetooth = annotated["reports"][0]
    assert_equal(
        bluetooth.get("custom_name"),
        "Garmin watch",
        "Bluetooth report custom name",
    )
    assert_equal(
        bluetooth["evidence"].get("custom_name"),
        "Garmin watch",
        "Bluetooth report evidence custom name",
    )
    assert_equal(
        bluetooth.get("subject"),
        "Garmin watch (Garmin - 00:11:22:33:44:55 - Garmin International, Inc. (0x0087))",
        "Bluetooth report annotated subject",
    )
    wifi = annotated["reports"][1]
    assert_equal(
        wifi.get("subject"),
        "phone (00:11:22:33:44:66)",
        "Wi-Fi report annotated subject",
    )
    lan = annotated["reports"][2]
    assert_equal(
        lan.get("subject"),
        "printer (LAN 00:11:22:33:44:77)",
        "LAN report annotated subject",
    )


def test_low_identity_bluetooth_report_keys_do_not_block_grouping():
    reports = {
        "reports": [
            {
                "source": "bluetooth",
                "type": "ble_device_profile",
                "evidence": {"mac": "12:00:00:00:00:01"},
            }
        ]
    }
    summary = {
        "bluetooth": {
            "devices": [
                {
                    "mac": "12:00:00:00:00:01",
                    "manufacturer": "Apple, Inc. (0x004C)",
                    "first_seen_epoch": 100,
                    "last_seen_epoch": 110,
                },
                {
                    "mac": "12:00:00:00:00:02",
                    "manufacturer": "Apple, Inc. (0x004C)",
                    "first_seen_epoch": 120,
                    "last_seen_epoch": 130,
                },
            ]
        }
    }
    compact = compact_device_history_for_browser(summary, reports)
    devices = (compact.get("bluetooth") or {}).get("devices") or []
    assert_equal(
        len(devices),
        1,
        "low identity Bluetooth rows grouped despite stale report keys",
    )
    assert_equal(
        devices[0].get("grouped_randomized"),
        True,
        "low identity Bluetooth group flag",
    )
    assert_equal(
        devices[0].get("randomized_group_count"),
        2,
        "low identity Bluetooth group count",
    )


def test_wifi_monitor_randomized_clients_group_for_browser():
    summary = {
        "wifi": {
            "access_points": [],
            "clients": [
                {
                    "mac": "02:00:00:00:00:01",
                    "randomized_mac": True,
                    "first_seen_epoch": 100,
                    "last_seen_epoch": 110,
                    "first_seen": "first",
                    "last_seen": "last",
                    "ssids": ["Cafe"],
                    "probe_count": 2,
                },
                {
                    "mac": "06:00:00:00:00:02",
                    "randomized_mac": True,
                    "first_seen_epoch": 120,
                    "last_seen_epoch": 130,
                    "first_seen": "first2",
                    "last_seen": "last2",
                    "ssids": ["Airport"],
                    "probe_count": 3,
                },
                {
                    "mac": "00:BB:CC:00:00:01",
                    "vendor_name": "Stable",
                    "first_seen_epoch": 90,
                    "last_seen_epoch": 95,
                },
            ],
        }
    }
    compact = compact_device_history_for_browser(summary)
    clients = (compact.get("wifi") or {}).get("clients") or []
    groups = [item for item in clients if item.get("grouped_randomized")]
    assert_equal(len(groups), 1, "Wi-Fi randomized client group row")
    assert_equal(
        groups[0].get("randomized_group_count"),
        2,
        "Wi-Fi randomized group count",
    )
    assert_equal(
        groups[0].get("probe_count"), 5, "Wi-Fi randomized group probe count"
    )
    stable = [
        item for item in clients if item.get("mac") == "00:BB:CC:00:00:01"
    ]
    assert_equal(len(stable), 1, "Wi-Fi stable client remains individual")


def test_generated_bluetooth_group_labels_are_not_names():
    generated = (
        "N62N1 randomized Bluetooth devices",
        "N62N1 randomized Bluetooth devices found",
        "N62N1 randomized Bluetooth device",
        "N62N1 randomized Bluetooth device found",
        "Randomized Bluetooth devices",
        "Randomized Bluetooth devices found",
    )
    for label in generated:
        if not generated_bluetooth_group_label(label):
            raise AssertionError(
                "generated Bluetooth label not detected: {}".format(label)
            )
    names = meaningful_bluetooth_names(
        {
            "mac": "12:00:00:00:00:07",
            "name": "N62N1 randomized Bluetooth devices found",
            "names": ["N62N1", "N62N1 randomized Bluetooth device"],
        }
    )
    assert_equal(
        names, ["N62N1"], "generated Bluetooth labels excluded from names"
    )


def test_bluetooth_randomized_devices_group_for_browser():
    summary = {
        "bluetooth": {
            "devices": [
                {
                    "mac": "02:00:00:00:00:01",
                    "randomized_mac": True,
                    "first_seen_epoch": 100,
                    "last_seen_epoch": 110,
                    "first_seen": "first",
                    "last_seen": "last",
                    "seen_count": 2,
                },
                {
                    "mac": "02:00:00:00:00:08",
                    "randomized_mac": True,
                    "first_seen_epoch": 111,
                    "last_seen_epoch": 112,
                    "first_seen": "first1b",
                    "last_seen": "last1b",
                    "seen_count": 1,
                },
                {
                    "mac": "06:00:00:00:00:02",
                    "randomized_mac": True,
                    "manufacturer_name": "Apple, Inc.",
                    "first_seen_epoch": 120,
                    "last_seen_epoch": 130,
                    "first_seen": "first2",
                    "last_seen": "last2",
                    "seen_count": 3,
                },
                {
                    "mac": "06:00:00:00:00:09",
                    "randomized_mac": True,
                    "manufacturer_name": "Apple, Inc.",
                    "first_seen_epoch": 121,
                    "last_seen_epoch": 131,
                    "first_seen": "first2b",
                    "last_seen": "last2b",
                    "seen_count": 1,
                },
                {
                    "mac": "randomized:manufacturer:apple, inc.",
                    "grouped_randomized": True,
                    "identity_bucket": "manufacturer",
                    "identity_label": "Apple, Inc.",
                    "name": "Apple, Inc. randomized Bluetooth devices",
                    "manufacturer_name": "Apple, Inc.",
                    "first_seen_epoch": 122,
                    "last_seen_epoch": 132,
                    "randomized_group_count": 2,
                    "seen_count": 7,
                },
                {
                    "mac": "0A:00:00:00:00:03",
                    "randomized_mac": True,
                    "manufacturer_name": "Apple, Inc.",
                    "findmy_accessory": True,
                    "first_seen_epoch": 125,
                    "last_seen_epoch": 135,
                    "first_seen": "first3",
                    "last_seen": "last3",
                    "seen_count": 4,
                },
                {
                    "mac": "0A:00:00:00:00:0A",
                    "randomized_mac": True,
                    "manufacturer_name": "Apple, Inc.",
                    "findmy_accessory": True,
                    "first_seen_epoch": 126,
                    "last_seen_epoch": 136,
                    "first_seen": "first3b",
                    "last_seen": "last3b",
                    "seen_count": 1,
                },
                {
                    "mac": "D0:00:00:00:00:0B",
                    "manufacturer_name": "Apple, Inc.",
                    "findmy_accessory": True,
                    "first_seen_epoch": 127,
                    "last_seen_epoch": 137,
                    "first_seen": "first3c",
                    "last_seen": "last3c",
                    "seen_count": 1,
                },
                {
                    "mac": "0E:00:00:00:00:06",
                    "randomized_mac": True,
                    "names": ["N62N1"],
                    "first_seen_epoch": 136,
                    "last_seen_epoch": 137,
                    "seen_count": 5,
                },
                {
                    "mac": "12:00:00:00:00:07",
                    "names": ["N62N1"],
                    "first_seen_epoch": 138,
                    "last_seen_epoch": 139,
                    "seen_count": 6,
                },
                {
                    "mac": "40:83:FF:D4:26:38",
                    "names": ["N62N1"],
                    "first_seen_epoch": 140,
                    "last_seen_epoch": 141,
                    "seen_count": 1,
                },
                {
                    "mac": "CD:BA:A2:DA:05:D4",
                    "name": "rnet",
                    "names": ["rnet"],
                    "manufacturer": "Amazon.com Services LLC (0x0171)",
                    "first_seen_epoch": 10,
                    "last_seen_epoch": 100000,
                    "update_count": 100,
                    "active_session": {"start_epoch": 10, "end_epoch": 100000},
                },
                {
                    "mac": "75:BD:69:F3:53:A1",
                    "name": "rnet",
                    "names": ["rnet"],
                    "manufacturer": "Amazon.com Services LLC (0x0171)",
                    "first_seen_epoch": 12,
                    "last_seen_epoch": 100000,
                    "update_count": 100,
                    "active_session": {"start_epoch": 12, "end_epoch": 100000},
                },
                {
                    "mac": "F0:A5:77:80:5A:1F",
                    "name": "rnet",
                    "names": ["rnet"],
                    "manufacturer": "Amazon.com Services LLC (0x0171)",
                    "first_seen_epoch": 14,
                    "last_seen_epoch": 100000,
                    "update_count": 100,
                    "active_session": {"start_epoch": 14, "end_epoch": 100000},
                },
                {
                    "mac": "00:BB:CC:00:00:01",
                    "names": ["Keyboard"],
                    "first_seen_epoch": 90,
                    "last_seen_epoch": 95,
                },
                {
                    "mac": "00:11:22:33:44:55",
                    "manufacturer_name": "Garmin International",
                    "first_seen_epoch": 96,
                    "last_seen_epoch": 97,
                },
                {
                    "mac": "0E:00:00:00:00:04",
                    "randomized_mac": True,
                    "manufacturer_name": "Garmin International",
                    "annotation": {"custom_name": "Garmin watch"},
                    "first_seen_epoch": 98,
                    "last_seen_epoch": 99,
                },
            ],
        }
    }
    compact = compact_device_history_for_browser(summary)
    devices = (compact.get("bluetooth") or {}).get("devices") or []
    groups = [item for item in devices if item.get("grouped_randomized")]
    assert_equal(len(groups), 2, "Bluetooth randomized device group rows")
    names = sorted(item.get("name") or "" for item in groups)
    if not any(
        "Apple, Inc. randomized Bluetooth devices" == name
        for name in names
    ):
        raise AssertionError("Bluetooth Apple randomized group missing")
    if not any(
        "Apple Find My accessories with rotating addresses found" == name
        for name in names
    ):
        raise AssertionError("Bluetooth Find My randomized group missing")
    if any(
        "N62N1 randomized Bluetooth devices found" == name for name in names
    ):
        raise AssertionError(
            "Bluetooth named group should not be created by browser compaction"
        )
    if any(
        "randomized Bluetooth devices randomized Bluetooth devices" in name
        for name in names
    ):
        raise AssertionError(
            "Bluetooth generated randomized label was re-used as identity"
        )
    total_grouped = sum(
        int(item.get("randomized_group_count") or 0) for item in groups
    )
    assert_equal(total_grouped, 4, "Bluetooth randomized group count")
    total_seen = sum(int(item.get("seen_count") or 0) for item in groups)
    assert_equal(total_seen, 9, "Bluetooth randomized group seen count")
    stable = [
        item for item in devices if item.get("mac") == "00:BB:CC:00:00:01"
    ]
    assert_equal(len(stable), 1, "Bluetooth named device remains individual")
    rnet = [item for item in devices if "rnet" in (item.get("names") or [])]
    assert_equal(
        len(rnet), 3, "Bluetooth stable same-name MACs remain individual"
    )
    if any(item.get("grouped_randomized") for item in rnet):
        raise AssertionError("Bluetooth stable same-name MACs were grouped")
    garmin = [
        item for item in devices if item.get("mac") == "00:11:22:33:44:55"
    ]
    assert_equal(
        len(garmin), 1, "Bluetooth public Garmin MAC remains individual"
    )
    annotated = [
        item for item in devices if item.get("mac") == "0E:00:00:00:00:04"
    ]
    assert_equal(
        len(annotated), 1, "Bluetooth annotated private MAC remains individual"
    )


def test_device_history_storage_groups_randomized_rows():
    builder = WiFiBLEPostprocessor("/tmp/skannr-validator")
    clients = builder.compact_wifi_clients_for_storage(
        [
            {
                "mac": "02:00:00:00:00:01",
                "randomized_mac": True,
                "first_seen_epoch": 100,
                "last_seen_epoch": 110,
                "first_seen": "first",
                "last_seen": "last",
                "ssids": ["Cafe"],
                "probe_count": 2,
            },
            {
                "mac": "06:00:00:00:00:02",
                "randomized_mac": True,
                "first_seen_epoch": 120,
                "last_seen_epoch": 130,
                "first_seen": "first2",
                "last_seen": "last2",
                "ssids": ["Airport"],
                "probe_count": 3,
            },
            {
                "mac": "00:BB:CC:00:00:01",
                "vendor_name": "Stable",
                "first_seen_epoch": 90,
                "last_seen_epoch": 95,
            },
        ]
    )
    wifi_groups = [item for item in clients if item.get("grouped_randomized")]
    assert_equal(
        len(wifi_groups), 1, "Device History Wi-Fi storage group count"
    )
    assert_equal(
        wifi_groups[0].get("randomized_group_count"),
        2,
        "Device History Wi-Fi storage represented count",
    )
    assert_equal(
        wifi_groups[0].get("probe_count"),
        5,
        "Device History Wi-Fi storage probe count",
    )
    stable_clients = [
        item for item in clients if item.get("mac") == "00:BB:CC:00:00:01"
    ]
    assert_equal(
        len(stable_clients), 1, "Device History Wi-Fi storage stable client"
    )

    devices = builder.compact_bluetooth_devices_for_storage(
        [
            {
                "mac": "02:00:00:00:00:01",
                "randomized_mac": True,
                "manufacturer": "Evil Corp (0x9999)",
                "first_seen_epoch": 100,
                "last_seen_epoch": 110,
                "first_seen": "first",
                "last_seen": "last",
                "seen_count": 2,
                "sessions": [{"start_epoch": 100}],
            },
            {
                "mac": "06:00:00:00:00:02",
                "randomized_mac": True,
                "manufacturer": "Evil Corp (0x9999)",
                "first_seen_epoch": 120,
                "last_seen_epoch": 130,
                "first_seen": "first2",
                "last_seen": "last2",
                "seen_count": 3,
                "sessions": [{"start_epoch": 120}, {"start_epoch": 125}],
            },
            {
                "mac": "0A:00:00:00:00:03",
                "randomized_mac": True,
                "manufacturer": "Apple, Inc. (0x004C)",
                "findmy_accessory": True,
                "first_seen_epoch": 125,
                "last_seen_epoch": 135,
                "first_seen": "first3",
                "last_seen": "last3",
                "seen_count": 4,
            },
            {
                "mac": "0A:00:00:00:00:0A",
                "randomized_mac": True,
                "manufacturer": "Apple, Inc. (0x004C)",
                "findmy_accessory": True,
                "first_seen_epoch": 126,
                "last_seen_epoch": 136,
                "first_seen": "first3b",
                "last_seen": "last3b",
                "seen_count": 1,
            },
            {
                "mac": "D0:00:00:00:00:0B",
                "manufacturer": "Apple, Inc. (0x004C)",
                "findmy_accessory": True,
                "first_seen_epoch": 127,
                "last_seen_epoch": 137,
                "first_seen": "first3c",
                "last_seen": "last3c",
                "seen_count": 1,
            },
            {
                "mac": "0E:00:00:00:00:06",
                "randomized_mac": True,
                "names": ["N62N1"],
                "first_seen_epoch": 136,
                "last_seen_epoch": 137,
                "seen_count": 5,
            },
            {
                "mac": "12:00:00:00:00:07",
                "names": ["N62N1"],
                "first_seen_epoch": 138,
                "last_seen_epoch": 139,
                "seen_count": 6,
            },
            {
                "mac": "40:83:FF:D4:26:38",
                "names": ["N62N1"],
                "first_seen_epoch": 140,
                "last_seen_epoch": 141,
                "seen_count": 1,
            },
            {
                "mac": "randomized:manufacturer:apple, inc. (0x004c)",
                "grouped_randomized": True,
                "identity_bucket": "manufacturer",
                "identity_label": "Apple, Inc. (0x004C)",
                "name": "Apple, Inc. (0x004C) randomized Bluetooth devices",
                "manufacturer": "Apple, Inc. (0x004C)",
                "first_seen_epoch": 80,
                "last_seen_epoch": 88,
                "randomized_group_count": 2,
                "seen_count": 7,
                "group_members": [
                    {
                        "mac": "06:00:00:00:00:0D",
                        "first_seen_epoch": 80,
                        "last_seen_epoch": 85,
                        "seen_count": 3,
                        "update_count": 1,
                        "lost_count": 0,
                        "session_count": 1,
                        "signal_min": -90,
                        "signal_max": -70,
                    },
                    {
                        "mac": "06:00:00:00:00:0E",
                        "first_seen_epoch": 82,
                        "last_seen_epoch": 88,
                        "seen_count": 4,
                        "update_count": 2,
                        "lost_count": 0,
                        "session_count": 1,
                        "signal_min": -88,
                        "signal_max": -72,
                    },
                ],
            },
            {
                "mac": "06:00:00:00:00:0C",
                "randomized_mac": True,
                "manufacturer": "Apple, Inc. (0x004C)",
                "first_seen_epoch": 81,
                "last_seen_epoch": 89,
                "seen_count": 1,
            },
            {
                "mac": "CD:BA:A2:DA:05:D4",
                "name": "rnet",
                "names": ["rnet"],
                "manufacturer": "Amazon.com Services LLC (0x0171)",
                "first_seen_epoch": 10,
                "last_seen_epoch": 100000,
                "update_count": 100,
                "active_session": {"start_epoch": 10, "end_epoch": 100000},
            },
            {
                "mac": "75:BD:69:F3:53:A1",
                "name": "rnet",
                "names": ["rnet"],
                "manufacturer": "Amazon.com Services LLC (0x0171)",
                "first_seen_epoch": 12,
                "last_seen_epoch": 100000,
                "update_count": 100,
                "active_session": {"start_epoch": 12, "end_epoch": 100000},
            },
            {
                "mac": "F0:A5:77:80:5A:1F",
                "name": "rnet",
                "names": ["rnet"],
                "manufacturer": "Amazon.com Services LLC (0x0171)",
                "first_seen_epoch": 14,
                "last_seen_epoch": 100000,
                "update_count": 100,
                "active_session": {"start_epoch": 14, "end_epoch": 100000},
            },
            {
                "mac": "00:BB:CC:00:00:01",
                "names": ["Keyboard"],
                "first_seen_epoch": 90,
                "last_seen_epoch": 95,
            },
            {
                "mac": "00:11:22:33:44:55",
                "manufacturer": "Garmin International",
                "first_seen_epoch": 96,
                "last_seen_epoch": 97,
            },
            {
                "mac": "0E:00:00:00:00:04",
                "randomized_mac": True,
                "manufacturer": "Garmin International",
                "annotation": {"custom_name": "Garmin watch"},
                "first_seen_epoch": 98,
                "last_seen_epoch": 99,
            },
        ]
    )
    groups = [item for item in devices if item.get("grouped_randomized")]
    assert_equal(len(groups), 1, "Device History Bluetooth storage group count")
    # Manufacturer-only records with ≤ 5 MACs stay individual (same threshold
    # as name-based grouping).  The two Evil Corp MACs are below the threshold
    # and appear as individual rows, not a group.
    evil = [
        item for item in devices if item.get("mac") in ("02:00:00:00:00:01", "06:00:00:00:00:02")
    ]
    assert_equal(len(evil), 2, "Device History manufacturer-only records kept individual below threshold")
    # Apple pre-existing manufacturer group is removed by stale-group cleanup
    # (manufacturer_candidates has ≤ 5 records, triggering candidates.pop).
    # The new individual 06:00:00:00:00:0C survives; group members inside the
    # popped group are pruned (they only existed as group_members in the test
    # input — in production they'd be real individual records from JSONL).
    apple_individuals = [
        item
        for item in devices
        if not item.get("grouped_randomized")
        and item.get("manufacturer") == "Apple, Inc. (0x004C)"
    ]
    assert_equal(
        len(apple_individuals),
        1,
        "Device History Apple manufacturer individual below threshold",
    )
    findmy = [
        item for item in groups if item.get("identity_bucket") == "findmy"
    ]
    assert_equal(len(findmy), 1, "Device History Find My bucket")
    assert_equal(
        findmy[0].get("randomized_group_count"),
        3,
        "Device History Find My represented count",
    )
    named = [item for item in devices if "N62N1" in (item.get("names") or [])]
    assert_equal(
        len(named),
        3,
        "Device History named rotating candidates stay reversible per-MAC",
    )
    if any(item.get("grouped_randomized") for item in named):
        raise AssertionError(
            "Device History named rotating candidates were destructively grouped"
        )
    stable = [
        item for item in devices if item.get("mac") == "00:BB:CC:00:00:01"
    ]
    assert_equal(len(stable), 1, "Device History Bluetooth stable device")
    rnet = [item for item in devices if "rnet" in (item.get("names") or [])]
    assert_equal(
        len(rnet), 3, "Device History Bluetooth stable same-name devices"
    )
    if any(item.get("grouped_randomized") for item in rnet):
        raise AssertionError(
            "Device History stable same-name MACs were grouped"
        )
    garmin = [
        item for item in devices if item.get("mac") == "00:11:22:33:44:55"
    ]
    assert_equal(
        len(garmin), 1, "Device History Bluetooth public Garmin device"
    )
    annotated = [
        item for item in devices if item.get("mac") == "0E:00:00:00:00:04"
    ]
    assert_equal(
        len(annotated), 1, "Device History Bluetooth annotated private device"
    )


def test_rtl433_fixed_plan_frequency():
    fixed = parse_frequency_plan("915:0")
    assert_equal(
        fixed_plan_frequency_mhz(fixed),
        915.0,
        "RTL-433 fixed frequency plan helper",
    )
    dwell = parse_frequency_plan("915:10")
    assert_equal(
        fixed_plan_frequency_mhz(dwell),
        None,
        "RTL-433 dwell plan is not fixed",
    )
    multi = parse_frequency_plan("315:30,433.92:30")
    assert_equal(
        fixed_plan_frequency_mhz(multi),
        None,
        "RTL-433 multi-frequency plan is not fixed",
    )


def test_rtl433_subject_history_retains_tuned_frequency():
    payload = {
        "time": "2026-06-12T23:00:00",
        "model": "Springfield-Soil",
        "id": "yard",
        "rssi": -12.5,
        "snr": 9.25,
        "noise": -21.75,
    }
    data = rtl433_event_data(
        payload, "915 MHz fixed", current_frequency_mhz=915.0
    )
    assert_equal(
        data.get("frequency_mhz"), 915.0, "RTL-433 display frequency fallback"
    )
    assert_equal(
        data.get("tuned_frequency_mhz"),
        915.0,
        "RTL-433 tuned frequency retained",
    )
    events, records = SubjectHistoryBuilder("/tmp").build_rtl433_history(
        [
            {
                "collector": "rtl433",
                "type": "rtl433_event",
                "timestamp": "2026-06-12 16:00:00",
                "timestamp_epoch": 1800000000,
                "severity": "info",
                "data": data,
            }
        ],
        None,
    )
    assert_equal(records, 1, "RTL-433 history records read")
    summary = (events or [{}])[0].get("data") or {}
    assert_equal(
        summary.get("latest_tuned_frequency_mhz"),
        915.0,
        "RTL-433 Subject History tuned frequency",
    )
    assert_equal(
        summary.get("latest_rssi_db"), -12.5, "RTL-433 Subject History RSSI"
    )


def test_subject_history_groups_low_identity_randomized_subjects():
    summary = {
        "wifi": {
            "access_points": [],
            "clients": [
                {
                    "mac": "02:00:00:00:00:01",
                    "randomized_mac": True,
                    "last_seen_epoch": 110,
                    "probe_count": 2,
                },
                {
                    "mac": "06:00:00:00:00:02",
                    "randomized_mac": True,
                    "last_seen_epoch": 120,
                    "probe_count": 3,
                },
                {"mac": "00:BB:CC:00:00:01", "last_seen_epoch": 90},
            ],
        },
        "bluetooth": {
            "devices": [
                {
                    "mac": "02:00:00:00:00:03",
                    "randomized_mac": True,
                    "last_seen_epoch": 130,
                    "seen_count": 1,
                },
                {
                    "mac": "02:00:00:00:00:08",
                    "randomized_mac": True,
                    "last_seen_epoch": 131,
                    "seen_count": 1,
                },
                {
                    "mac": "06:00:00:00:00:04",
                    "randomized_mac": True,
                    "manufacturer_name": "Apple, Inc.",
                    "last_seen_epoch": 140,
                    "seen_count": 2,
                },
                {
                    "mac": "06:00:00:00:00:09",
                    "randomized_mac": True,
                    "manufacturer_name": "Apple, Inc.",
                    "last_seen_epoch": 141,
                    "seen_count": 1,
                },
                {
                    "mac": "0A:00:00:00:00:05",
                    "randomized_mac": True,
                    "manufacturer_name": "Apple, Inc.",
                    "findmy_accessory": True,
                    "last_seen_epoch": 150,
                    "seen_count": 3,
                },
                {
                    "mac": "0A:00:00:00:00:0A",
                    "randomized_mac": True,
                    "manufacturer_name": "Apple, Inc.",
                    "findmy_accessory": True,
                    "last_seen_epoch": 151,
                    "seen_count": 1,
                },
                {
                    "mac": "0E:00:00:00:00:06",
                    "randomized_mac": True,
                    "names": ["N62N1"],
                    "last_seen_epoch": 151,
                    "seen_count": 5,
                },
                {
                    "mac": "12:00:00:00:00:07",
                    "names": ["N62N1"],
                    "last_seen_epoch": 152,
                    "seen_count": 6,
                },
                {
                    "mac": "40:83:FF:D4:26:38",
                    "names": ["N62N1"],
                    "last_seen_epoch": 153,
                    "seen_count": 1,
                },
                {
                    "mac": "00:BB:CC:00:00:02",
                    "names": ["Keyboard"],
                    "last_seen_epoch": 95,
                },
                {
                    "mac": "00:11:22:33:44:55",
                    "manufacturer_name": "Garmin International",
                    "last_seen_epoch": 96,
                },
                {
                    "mac": "0E:00:00:00:00:04",
                    "randomized_mac": True,
                    "manufacturer_name": "Garmin International",
                    "annotation": {"custom_name": "Garmin watch"},
                    "last_seen_epoch": 97,
                },
            ],
        },
        "lan": [
            {
                "type": "lan_device_summary",
                "data": {
                    "subject_key": "02:00:00:00:00:06",
                    "mac": "02:00:00:00:00:06",
                    "ips": ["192.168.1.44"],
                    "last_seen_epoch": 160,
                },
            },
            {
                "type": "lan_device_summary",
                "data": {
                    "subject_key": "00:BB:CC:00:00:03",
                    "mac": "00:BB:CC:00:00:03",
                    "hostname": "printer",
                    "last_seen_epoch": 100,
                },
            },
        ],
    }
    subjects = SubjectHistoryBuilder("/tmp").build_subject_records(summary)
    by_type = {}
    for item in subjects:
        by_type.setdefault(item.get("subject_type"), []).append(item)
    assert_equal(
        len(by_type.get("wifi_client_group") or []),
        1,
        "Subject History Wi-Fi randomized group",
    )
    assert_equal(
        len(by_type.get("wifi_client") or []),
        1,
        "Subject History stable Wi-Fi client",
    )
    assert_equal(
        len(by_type.get("bluetooth_device_group") or []),
        4,
        "Subject History Bluetooth randomized groups",
    )
    assert_equal(
        len(by_type.get("bluetooth_device") or []),
        3,
        "Subject History stable Bluetooth devices",
    )
    assert_equal(
        len(by_type.get("lan_device_group") or []),
        1,
        "Subject History LAN private MAC group",
    )
    assert_equal(
        len(by_type.get("lan_device") or []),
        1,
        "Subject History named LAN device",
    )
    wifi_group = by_type["wifi_client_group"][0]
    assert_equal(
        (wifi_group.get("data") or {}).get("randomized_group_count"),
        2,
        "Wi-Fi group subject count",
    )
    bluetooth_labels = sorted(
        item.get("subject") or "" for item in by_type["bluetooth_device_group"]
    )
    if not any(
        "Apple Find My accessories with rotating addresses found" == label
        for label in bluetooth_labels
    ):
        raise AssertionError("Subject History Bluetooth Find My group missing")
    if not any(
        "N62N1 randomized Bluetooth devices found" == label
        for label in bluetooth_labels
    ):
        raise AssertionError(
            "Subject History Bluetooth named private group missing"
        )


def test_subject_history_browser_compaction_keeps_each_collector():
    subjects = []
    for index in range(1502):
        subjects.append(
            {
                "collector": "noaa",
                "subject_type": "noaa_alert",
                "subject_id": "alert-{}".format(index),
                "subject": "NOAA {}".format(index),
                "last_seen_epoch": 200000 - index,
                "data": {"event_id": "alert-{}".format(index)},
            }
        )
    for index in range(2):
        subjects.append(
            {
                "collector": "adsb",
                "subject_type": "adsb_aircraft",
                "subject_id": "A{:05d}".format(index),
                "subject": "A{:05d}".format(index),
                "last_seen_epoch": 100000 - index,
                "data": {"icao": "A{:05d}".format(index), "seen_count": 1},
            }
        )
    compact = compact_subject_history_for_browser({"subjects": subjects})
    adsb = [
        item
        for item in compact.get("subjects") or []
        if item.get("collector") == "adsb"
    ]
    assert_equal(len(adsb), 2, "ADS-B subjects survive browser payload cap")


def test_noaa_identity():
    forecast_11 = {
        "source": "NHC",
        "basin": "eastern_pacific",
        "event": "Tropical Storm Amanda Forecast Advisory Number 11",
        "summary": "EP012026",
    }
    forecast_12 = {
        "source": "NHC",
        "basin": "eastern_pacific",
        "event": "Tropical Storm Amanda Forecast Advisory Number 12",
        "summary": "EP012026",
    }
    wind_11 = {
        "source": "NHC",
        "basin": "eastern_pacific",
        "event": "Tropical Storm Amanda Wind Speed Probabilities Number 11",
        "summary": "EP012026",
    }
    outlook_old = {
        "source": "NHC",
        "basin": "central_pacific",
        "event": "Tropical Weather Outlook",
        "summary": "There are no tropical cyclones at this time.",
        "source_url": "https://www.nhc.noaa.gov/text/old.shtml",
    }
    outlook_new = {
        "source": "NHC",
        "basin": "central_pacific",
        "event": "Tropical Weather Outlook",
        "summary": "There are no tropical cyclones at this time.",
        "source_url": "https://www.nhc.noaa.gov/text/new.shtml",
    }
    beach_sf = {
        "source": "NWS",
        "area_desc": "San Francisco",
        "event": "Beach Hazards Statement",
    }
    beach_sc = {
        "source": "NWS",
        "area_desc": "Santa Cruz",
        "event": "Beach Hazards Statement",
    }
    tsunami_info = {
        "source": "NTWC",
        "alert_kind": "tsunami",
        "incident_id": "tgacbc",
        "event": "Tsunami Information",
        "headline": "Tsunami Information Statement Number 2",
        "area_desc": "Mindanao, Philippine Islands",
        "severity": "Minor",
    }
    tsunami_update = {
        **tsunami_info,
        "headline": "Tsunami Information Statement Number 3",
        "message_number": "3",
    }
    tsunami_warning = {
        **tsunami_info,
        "event": "Tsunami Warning",
        "headline": "Tsunami Warning Number 1",
        "severity": "Severe",
    }

    forecast_11_key = stable_noaa_event_key(
        forecast_11, "noaa_tropical_advisory"
    )
    assert_equal(
        forecast_11_key,
        "nhc:eastern_pacific:amanda:advisory-11",
        "NHC advisory package subject key",
    )
    assert_not_equal(
        forecast_11_key,
        stable_noaa_event_key(forecast_12, "noaa_tropical_advisory"),
        "NHC advisory number separates subjects",
    )
    assert_equal(
        forecast_11_key,
        stable_noaa_event_key(wind_11, "noaa_tropical_advisory"),
        "NHC product family collapses within one advisory package",
    )
    assert_equal(
        stable_noaa_event_key(outlook_old, "noaa_tropical_advisory"),
        stable_noaa_event_key(outlook_new, "noaa_tropical_advisory"),
        "generic NHC outlook URL churn does not create new subject",
    )
    assert_not_equal(
        stable_noaa_event_key(beach_sf, "noaa_weather_alert"),
        stable_noaa_event_key(beach_sc, "noaa_weather_alert"),
        "NWS event+area separates subjects",
    )
    assert_equal(
        stable_noaa_event_key(tsunami_info, "noaa_tsunami_alert"),
        stable_noaa_event_key(tsunami_update, "noaa_tsunami_alert"),
        "tsunami.gov message updates collapse by incident ID",
    )

    engine = AlertEngine({})
    now = int(time.time())
    assert_equal(
        engine.noaa_alert_key("noaa_tropical_advisory", forecast_11, "unused"),
        "noaa-hazard:{}".format(forecast_11_key),
        "NOAA alert key follows subject key",
    )
    assert_equal(
        engine.noaa_matches_alert(tsunami_info, {}),
        False,
        "tsunami information statements do not alert",
    )
    assert_equal(
        engine.noaa_matches_alert(tsunami_warning, {}),
        True,
        "tsunami warning statements alert",
    )
    persisted_key = "noaa-hazard:{}".format(forecast_11_key)
    engine.load_state(
        {
            "active": [
                {
                    "id": persisted_key,
                    "alert_type": "noaa_hazard",
                    "level": "warning",
                    "source": "NHC",
                    "title": "NHC hazard",
                    "subject": forecast_11["event"],
                    "summary": "NHC: {}".format(forecast_11["event"]),
                    "first_seen_epoch": now - 10,
                    "last_seen_epoch": now - 10,
                    "evidence": {
                        "source": "NHC",
                        "event": forecast_11["event"],
                        "headline": forecast_11["event"],
                        "area_desc": "Eastern Pacific",
                        "alert_kind": "tropical",
                    },
                }
            ]
        }
    )
    engine.process(
        {
            "collector": "noaa",
            "type": "noaa_tropical_advisory",
            "timestamp_epoch": now,
            "data": {
                **forecast_11,
                "alert_kind": "tropical",
                "basin": "eastern_pacific",
                "source": "NHC",
            },
        },
        emit=True,
    )
    assert_equal(
        sorted(engine.active.keys()),
        [persisted_key],
        "Persisted NHC alert area labels collapse into current basin key",
    )


def test_noaa_ack_survives_restart_for_same_item():
    now = int(time.time())
    advisory = {
        "source": "NHC",
        "basin": "eastern_pacific",
        "event": "Tropical Storm Amanda Public Advisory Number 10",
        "headline": "Tropical Storm Amanda Public Advisory Number 10",
        "alert_kind": "tropical",
        "summary": "Issued at 800 PM PDT Thu Jun 04 2026",
        "updated": "Fri, 05 Jun 2026 02:32:13 GMT",
        "source_url": "https://www.nhc.noaa.gov/text/refresh/MIATCPEP1+shtml/050232.shtml",
    }
    first = AlertEngine({})
    emitted = first.process(
        {
            "collector": "noaa",
            "type": "noaa_tropical_advisory",
            "timestamp_epoch": now,
            "data": advisory,
        },
        emit=True,
    )
    assert_equal(len(emitted), 1, "NOAA first alert emits")
    alert_id = emitted[0]["data"]["id"]
    first.ack(alert_id)
    state = first.export_state()

    second = AlertEngine({})
    second.load_state(state)
    emitted = second.process(
        {
            "collector": "noaa",
            "type": "noaa_tropical_advisory",
            "timestamp_epoch": now + 60,
            "data": advisory,
        },
        emit=True,
    )
    assert_equal(emitted, [], "ACKed NOAA restart duplicate does not emit")
    assert_equal(
        second.active[alert_id]["acked"],
        True,
        "ACKed NOAA restart duplicate stays ACKed",
    )
    assert_equal(
        second.active[alert_id]["count"],
        1,
        "ACKed NOAA restart duplicate does not increment Seen",
    )


def test_disabled_nhc_suppresses_noaa_alerts():
    now = int(time.time())
    advisory = {
        "source": "NHC",
        "basin": "eastern_pacific",
        "event": "Tropical Storm Amanda Public Advisory Number 10",
        "headline": "Tropical Storm Amanda Public Advisory Number 10",
        "alert_kind": "tropical",
        "summary": "Issued at 800 PM PDT Thu Jun 04 2026",
        "updated": "Fri, 05 Jun 2026 02:32:13 GMT",
        "source_url": "https://www.nhc.noaa.gov/text/refresh/MIATCPEP1+shtml/050232.shtml",
    }
    enabled = AlertEngine({})
    emitted = enabled.process(
        {
            "collector": "noaa",
            "type": "noaa_tropical_advisory",
            "timestamp_epoch": now,
            "data": advisory,
        },
        emit=True,
    )
    assert_equal(len(emitted), 1, "NHC advisory normally alerts")
    alert_id = emitted[0]["data"]["id"]

    disabled = AlertEngine({"_disabled_noaa_sources": ["nhc"]})
    emitted = disabled.process(
        {
            "collector": "noaa",
            "type": "noaa_tropical_advisory",
            "timestamp_epoch": now,
            "data": advisory,
        },
        emit=True,
    )
    assert_equal(emitted, [], "Disabled NHC live advisory does not alert")
    disabled.load_state(
        {
            "active": [
                {
                    "id": alert_id,
                    "alert_type": "noaa_hazard",
                    "level": "warning",
                    "source": "NHC",
                    "title": "NHC hazard",
                    "subject": advisory["event"],
                    "summary": "NHC: {}".format(advisory["event"]),
                    "first_seen_epoch": now - 10,
                    "last_seen_epoch": now - 10,
                    "evidence": {
                        "source": "NHC",
                        "event": advisory["event"],
                        "headline": advisory["headline"],
                        "area_desc": "Eastern Pacific",
                        "basin": "eastern_pacific",
                        "alert_kind": "tropical",
                    },
                }
            ]
        }
    )
    assert_equal(disabled.active, {}, "Disabled NHC restored alert is dropped")


def assert_poll_alert_ack_memory(event, expected_type, label):
    now = int(time.time())
    first = AlertEngine({"ack_memory_alert_types": []})
    emitted = first.process({**event, "timestamp_epoch": now}, emit=True)
    assert_equal(len(emitted), 1, "{} first alert emits".format(label))
    alert_id = emitted[0]["data"]["id"]
    assert_equal(
        emitted[0]["data"]["alert_type"],
        expected_type,
        "{} alert type".format(label),
    )
    first.ack(alert_id)
    state = first.export_state()
    state["active"] = []

    second = AlertEngine({"ack_memory_alert_types": []})
    second.load_state(state)
    emitted = second.process({**event, "timestamp_epoch": now + 60}, emit=True)
    assert_equal(
        emitted, [], "{} ACK memory suppresses restart duplicate".format(label)
    )
    assert_equal(
        second.active[alert_id]["acked"],
        True,
        "{} restored from ACK memory as ACKed".format(label),
    )


def test_poll_alert_ack_memory_defaults():
    assert_poll_alert_ack_memory(
        {
            "collector": "usgs",
            "type": "usgs_earthquake",
            "data": {
                "event_id": "us-test-ack",
                "magnitude": 5.1,
                "place": "10 km S of Testville",
                "distance_km": 10,
                "event_time_epoch": int(time.time()),
            },
        },
        "usgs_earthquake",
        "USGS poll alert",
    )
    assert_poll_alert_ack_memory(
        {
            "collector": "swpc",
            "type": "swpc_event",
            "data": {
                "event_id": "swpc-r3-test-ack",
                "event_kind": "radio_blackout",
                "event": "Radio blackout",
                "summary": "R3 radio blackout observed",
                "scale_family": "R",
                "scale_value": 3,
                "scale_label": "R3",
                "event_time": "2026-06-05T10:00:00Z",
                "source": "SWPC",
            },
        },
        "swpc_space_weather",
        "SWPC poll alert",
    )


def test_poll_event_fingerprints():
    usgs = USGSCollector({"latitude": 0, "longitude": 0}, None)
    usgs_fields = (
        "event_time_epoch",
        "magnitude",
        "place",
        "updated_epoch",
        "status",
        "felt",
        "cdi",
        "mmi",
        "alert_color",
        "tsunami",
    )
    assert_not_equal(
        usgs.fingerprint(
            {"event_time_epoch": 100, "magnitude": 5.1}, usgs_fields
        ),
        usgs.fingerprint(
            {"event_time_epoch": 200, "magnitude": 5.1}, usgs_fields
        ),
        "USGS fingerprint includes event time",
    )

    swpc = SWPCCollector({}, None)
    swpc_fields = (
        "event_kind",
        "event_time_epoch",
        "summary",
        "message",
        "scale_family",
        "scale_value",
        "xray_class",
    )
    assert_not_equal(
        swpc.fingerprint(
            {
                "event_kind": "radio_blackout",
                "event_time_epoch": 100,
                "scale_family": "R",
                "scale_value": 3,
            },
            swpc_fields,
        ),
        swpc.fingerprint(
            {
                "event_kind": "radio_blackout",
                "event_time_epoch": 200,
                "scale_family": "R",
                "scale_value": 3,
            },
            swpc_fields,
        ),
        "SWPC product fingerprint includes event time",
    )


def test_swpc_scale_label_backfill():
    for family, expected in (("G", "G3"), ("R", "R3"), ("S", "S3")):
        data = clean_swpc_data(
            {
                "event_kind": "swpc_product",
                "scale_family": family,
                "scale_value": 3,
                "summary": "{}3 test event".format(family),
            }
        )
        assert_equal(
            data.get("scale_label"),
            expected,
            "SWPC {} scale label backfill".format(family),
        )


def test_swpc_partial_feed_failure():
    class PartialSWPCCollector(SWPCCollector):
        def feed_sources(self):
            return [
                {"name": "alerts", "kind": "alerts"},
                {"name": "planetary_k", "kind": "planetary_k"},
            ]

        def poll_alert_products(self):
            raise RuntimeError("alerts unavailable")

        def poll_planetary_k(self):
            return [{"event_id": "kp-ok", "fingerprint": "kp-ok"}]

    collector = PartialSWPCCollector({}, None)
    logging.disable(logging.CRITICAL)
    try:
        events = collector.poll_once()
    finally:
        logging.disable(logging.NOTSET)
    assert_equal(
        len(events), 1, "SWPC partial feed failure keeps successful events"
    )
    assert_equal(
        collector._last_subfeed_errors,
        ["alerts: alerts unavailable"],
        "SWPC partial feed failure records warning text",
    )


def test_pws_ambient_sample_normalization():
    sample = {
        "macAddress": "E8:DB:84:E4:03:A2",
        "lastData": {
            "dateutc": 1780702860000,
            "tempinf": 77.9,
            "battin": 1,
            "humidityin": 74,
            "baromrelin": 30.092,
            "baromabsin": 28.553,
            "tempf": 74.5,
            "battout": 1,
            "humidity": 86,
            "winddir": 262,
            "winddir_avg10m": 223,
            "windspeedmph": 0,
            "windspdmph_avg10m": 1.1,
            "windgustmph": 2.2,
            "maxdailygust": 6.9,
            "hourlyrainin": 0,
            "eventrainin": 0.1,
            "dailyrainin": 0.01,
            "weeklyrainin": 0.4,
            "monthlyrainin": 0.4,
            "yearlyrainin": 29.63,
            "solarradiation": 84.53,
            "uv": 0,
            "batt_co2": 1,
            "feelsLike": 75.69,
            "dewPoint": 70.03,
            "feelsLikein": 78.9,
            "dewPointin": 68.9,
            "lastRain": "2026-06-05T15:30:00.000Z",
            "tz": "Pacific/Honolulu",
            "date": "2026-06-05T23:41:00.000Z",
        },
        "info": {
            "name": "KHIKAILU239",
            "coords": {
                "coords": {"lon": -155.978209, "lat": 19.706678},
                "address": "73-1222 Akamai St, Kailua-Kona, HI 96740, USA",
                "location": "Kailua-Kona",
                "elevation": 449.2904052734375,
            },
        },
    }
    collector = PWSCollector({"station_id": "GW0154"}, None)
    data = collector.weather_data(sample, 0, 1)
    assert_equal(data["station_id"], "GW0154", "PWS configured station ID")
    assert_equal(data["latitude"], 19.706678, "PWS nested latitude")
    assert_equal(data["longitude"], -155.978209, "PWS nested longitude")
    assert_equal(data["rain_1h_in"], 0.0, "PWS hourly rain rate")
    assert_equal(data["indoor_temperature_f"], 77.9, "PWS indoor temperature")
    assert_equal(data["rain_year_in"], 29.63, "PWS yearly rain total")
    assert_equal(
        data["ambient_date"],
        format_epoch(data["ambient_date_epoch"]),
        "PWS Ambient API date is local display time",
    )
    assert_equal(
        data["last_rain_time"],
        format_epoch(data["last_rain_epoch"]),
        "PWS last rain is local display time",
    )
    if "address" in data:
        raise AssertionError("PWS data must not retain Ambient street address")


def test_pws_period_rollups():
    def epoch(year, month, day, hour):
        dt = datetime.datetime(year, month, day, hour, 0, 0)
        return int(time.mktime(dt.timetuple()))

    def event(ts, temp, rain_rate, daily_rain, pressure, gust):
        return {
            "collector": "pws",
            "type": "pws_weather",
            "timestamp": format_epoch(ts),
            "timestamp_epoch": ts,
            "severity": "info",
            "data": {
                "station_id": "GW0154",
                "station_name": "GW0154",
                "event_time": format_epoch(ts),
                "event_time_epoch": ts,
                "temperature_f": temp,
                "humidity_percent": 80,
                "pressure_rel_inhg": pressure,
                "wind_speed_mph": 3,
                "wind_gust_mph": gust,
                "rain_1h_in": rain_rate,
                "rain_day_in": daily_rain,
                "source": "Ambient Weather",
            },
        }

    observations = [
        event(epoch(2026, 6, 1, 10), 70, 0.0, 0.0, 30.00, 5),
        event(epoch(2026, 6, 1, 11), 74, 0.2, 0.1, 29.95, 9),
        event(epoch(2026, 6, 2, 10), 78, 0.0, 0.2, 29.90, 12),
    ]
    events, records = SubjectHistoryBuilder("/tmp").build_pws_history(
        observations, None
    )
    assert_equal(records, 3, "PWS rollup record count")
    weekly = [
        (item.get("data") or {})
        for item in events
        if item.get("type") == "pws_weather_period_summary"
        and (item.get("data") or {}).get("period_kind") == "weekly"
    ]
    assert_equal(len(weekly), 1, "PWS weekly rollup count")
    assert_equal(weekly[0].get("sample_count"), 3, "PWS weekly sample count")
    assert_equal(weekly[0].get("coverage_days"), 2, "PWS weekly coverage days")
    assert_equal(
        weekly[0].get("rain_period_total_in"), 0.3, "PWS weekly rain total"
    )
    assert_equal(
        weekly[0].get("temperature_change_f"), 8.0, "PWS weekly temp change"
    )
    reports = ReportsBuilder().pws_reports(
        events, format_epoch(epoch(2026, 6, 2, 12))
    )
    if not any(
        report.get("type") == "pws_weather_weekly_pattern" for report in reports
    ):
        raise AssertionError("PWS weekly report missing")


def test_feed_period_rollup_reports():
    ts = format_epoch(
        int(time.mktime(datetime.datetime(2026, 6, 8, 12, 0, 0).timetuple()))
    )
    generated = format_epoch(
        int(time.mktime(datetime.datetime(2026, 6, 8, 12, 5, 0).timetuple()))
    )
    builder = ReportsBuilder()

    aprs_reports = builder.aprsis_reports(
        [
            {
                "collector": "aprsis",
                "type": "aprsis_weather_period_summary",
                "timestamp": ts,
                "timestamp_epoch": int(time.time()),
                "data": {
                    "callsign": "GW0154",
                    "period_kind": "weekly",
                    "period_label": "week 2026-W23",
                    "sample_count": 3,
                    "coverage_days": 2,
                    "temperature_min_f": 70,
                    "temperature_max_f": 78,
                    "temperature_change_f": 8,
                    "rain_1h_max_in": 0.4,
                    "wind_gust_max_mph": 18,
                    "pressure_min_hpa": 1010.1,
                    "pressure_max_hpa": 1012.2,
                    "pressure_change_hpa": 1.1,
                    "last_seen": ts,
                },
            }
        ],
        generated,
    )
    if not any(
        report.get("type") == "aprsis_weather_weekly_pattern"
        for report in aprs_reports
    ):
        raise AssertionError("APRS weather weekly report missing")

    noaa_reports = builder.noaa_reports(
        [
            {
                "collector": "noaa",
                "type": "noaa_period_summary",
                "timestamp": ts,
                "data": {
                    "period_kind": "monthly",
                    "period_label": "2026-06",
                    "event_count": 3,
                    "tropical_system_count": 1,
                    "nws_hazard_count": 1,
                    "tsunami_incident_count": 1,
                    "forecast_count": 1,
                    "tropical_systems": ["Amanda"],
                    "basins": ["eastern_pacific"],
                    "sources": ["NHC", "NWS", "PTWC"],
                    "last_seen": ts,
                },
            }
        ],
        generated,
    )
    if not any(
        report.get("type") == "noaa_monthly_pattern" for report in noaa_reports
    ):
        raise AssertionError("NOAA monthly report missing")

    usgs_reports = builder.usgs_reports(
        [
            {
                "collector": "usgs",
                "type": "usgs_earthquake_period_summary",
                "timestamp": ts,
                "data": {
                    "period_kind": "weekly",
                    "period_label": "week 2026-W23",
                    "event_count": 2,
                    "local_count": 1,
                    "global_major_count": 1,
                    "notable_count": 1,
                    "tsunami_count": 1,
                    "magnitude_min": 4.2,
                    "magnitude_max": 7.1,
                    "nearest_distance_km": 80,
                    "shallowest_depth_km": 10,
                    "event_ids": ["us-test"],
                    "last_seen": ts,
                },
            }
        ],
        generated,
    )
    if not any(
        report.get("type") == "usgs_earthquake_weekly_pattern"
        for report in usgs_reports
    ):
        raise AssertionError("USGS weekly report missing")

    swpc_reports = builder.swpc_reports(
        [
            {
                "collector": "swpc",
                "type": "swpc_event_period_summary",
                "timestamp": ts,
                "data": {
                    "period_kind": "weekly",
                    "period_label": "week 2026-W23",
                    "event_count": 2,
                    "alert_count": 1,
                    "critical_count": 1,
                    "xray_flare_count": 1,
                    "geomagnetic_storm_count": 1,
                    "highest_xray_class": "X1.2",
                    "max_kp": 7.0,
                    "max_geomagnetic_storm_label": "G3",
                    "kind_counts": ["xray_flare 1", "geomagnetic_storm 1"],
                    "last_seen": ts,
                },
            }
        ],
        generated,
    )
    if not any(
        report.get("type") == "swpc_space_weather_weekly_pattern"
        for report in swpc_reports
    ):
        raise AssertionError("SWPC weekly report missing")

    swpc_history, records_read = SubjectHistoryBuilder(
        "/tmp"
    ).build_swpc_history(
        [
            {
                "collector": "swpc",
                "type": "swpc_event",
                "timestamp": ts,
                "timestamp_epoch": int(time.time()),
                "data": {
                    "event_id": "swpc-x1-test",
                    "event_kind": "xray_flare",
                    "event": "X-class solar flare",
                    "event_time": ts,
                    "event_time_epoch": int(time.time()),
                    "xray_class": "X1.2",
                    "summary": "X1.2 flare",
                    "source": "SWPC",
                    "source_url": "https://services.swpc.noaa.gov/",
                },
            },
            {
                "collector": "swpc",
                "type": "swpc_event",
                "timestamp": ts,
                "timestamp_epoch": int(time.time()),
                "data": {
                    "event_id": "swpc-g3-test",
                    "event_kind": "geomagnetic_storm",
                    "event": "Geomagnetic storm",
                    "event_time": ts,
                    "event_time_epoch": int(time.time()),
                    "scale_family": "G",
                    "scale_value": 3,
                    "scale_label": "G3",
                    "kp_index": 7,
                    "summary": "G3 storm",
                    "source": "SWPC",
                    "source_url": "https://services.swpc.noaa.gov/",
                },
            },
        ],
        None,
    )
    assert_equal(records_read, 2, "SWPC rollup source records")
    if not any(
        item.get("type") == "swpc_event_period_summary"
        and (item.get("data") or {}).get("period_kind") == "weekly"
        and (item.get("data") or {}).get("kind_counts")
        for item in swpc_history
    ):
        raise AssertionError("SWPC Subject History weekly period row missing")


def test_bluetooth_reports_keep_findmy_private_bucket_separate():
    start_epoch = int(
        time.mktime(datetime.datetime(2026, 6, 12, 11, 0, 0).timetuple())
    )
    end_epoch = int(
        time.mktime(datetime.datetime(2026, 6, 12, 12, 0, 0).timetuple())
    )
    now = format_epoch(end_epoch)

    def device(mac, findmy=False):
        data = {
            "mac": mac,
            "manufacturer_name": "Apple, Inc.",
            "transports": ["ble"],
            "first_seen": now,
            "first_seen_epoch": start_epoch,
            "last_seen": now,
            "last_seen_epoch": end_epoch,
            "seen_count": 2,
            "sessions": [
                {
                    "start": now,
                    "start_epoch": start_epoch,
                    "end": now,
                    "end_epoch": end_epoch,
                    "duration_sec": 3600,
                }
            ],
        }
        if findmy:
            data["findmy_accessory"] = True
            data["findmy_label"] = "Apple Find My accessory"
        return data

    builder = ReportsBuilder({"ble_private_address_group_min_count": 2})
    reports = builder.ble_reports(
        [
            device("02:00:00:00:00:01"),
            device("06:00:00:00:00:02"),
            device("0A:00:00:00:00:03", findmy=True),
            device("0E:00:00:00:00:04", findmy=True),
        ],
        now,
    )
    clusters = [
        report
        for report in reports
        if report.get("type") == "ble_private_address_cluster"
    ]
    assert_equal(len(clusters), 2, "Bluetooth private cluster report count")
    subjects = sorted(report.get("subject") or "" for report in clusters)
    if not any("Apple, Inc." in subject for subject in subjects):
        raise AssertionError("Bluetooth Apple private-address report missing")
    if not any("Find My" in subject for subject in subjects):
        raise AssertionError("Bluetooth Find My private-address report missing")


def main():
    test_ble_findmy_payload_detection()
    test_sqlite_history_normalizes_legacy_ble_events()
    test_sqlite_legacy_jsonl_import()
    test_sqlite_v1_database_upgrade_backfills_evidence()
    test_acquisition_modes()
    test_browser_tab_coverage()
    test_config_templates_do_not_expose_subject_history_flag()
    test_subject_history_event_contracts()
    test_adsb_direct_history_keys_use_icao()
    test_adsb_empty_checkpoint_recovers_latest_daily_file()
    test_adsb_pending_events_survive_collector_switch_before_refresh()
    test_adsb_recovers_when_collector_switch_already_advanced_checkpoint()
    test_pending_stats_include_disabled_direct_collectors()
    test_small_delta_reuse_does_not_skip_direct_collectors()
    test_subject_annotations_overlay_preserves_subject_identity()
    test_wifi_monitor_randomized_clients_group_for_browser()
    test_generated_bluetooth_group_labels_are_not_names()
    test_bluetooth_randomized_devices_group_for_browser()
    test_device_history_storage_groups_randomized_rows()
    test_bluetooth_reports_keep_findmy_private_bucket_separate()
    test_subject_history_browser_compaction_keeps_each_collector()
    test_noaa_identity()
    test_noaa_ack_survives_restart_for_same_item()
    test_disabled_nhc_suppresses_noaa_alerts()
    test_poll_alert_ack_memory_defaults()
    test_poll_event_fingerprints()
    test_swpc_scale_label_backfill()
    test_swpc_partial_feed_failure()
    test_pws_ambient_sample_normalization()
    test_pws_period_rollups()
    test_feed_period_rollup_reports()
    print("collector contract ok")


if __name__ == "__main__":
    main()
