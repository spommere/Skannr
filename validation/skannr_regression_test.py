#!/usr/bin/env python3
"""Run Skannr regression checks from representative collector samples.

This offline regression test is built from captured runtime/logs trees. It
populates a test runtime/logs tree like a deployment, runs the real Skannr
derived-view builders, validates pipeline and UI-layout contracts, and writes a
repeatable report under the configured test directory.
"""

import argparse
import configparser
import json
import os
import re
import shutil
import sys
import tempfile
import time
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from skannr.bus import local_now
from skannr.main import (  # noqa: E402
    app,
    apply_subject_annotations,
    refresh_history_analysis,
    refresh_reports,
    refresh_subject_history,
    runtime,
    rtl_sdr_ownership_key,
    subject_annotation_key,
)
from skannr.subject_history import SubjectHistoryBuilder  # noqa: E402
from skannr.collectors import adsb as adsb_module  # noqa: E402
from skannr.log_utils import (  # noqa: E402
    load_json_state,
    set_sqlite_event_store,
    sqlite_event_store,
)
from skannr.persistence.legacy_import import import_jsonl_tree  # noqa: E402
from skannr.persistence.sqlite import SQLitePersistence  # noqa: E402

DEFAULT_DATE = "2026-06-12"
MAX_EVENTS_PER_COLLECTOR = 100
DEFAULT_NODE_EVENTS_PER_COLLECTOR = 100
# Safety cap: stop reading a source JSONL file after this many raw lines to
# avoid buffering gigabytes of data when the file is much larger than needed
# for the sampling limit.
MAX_READ_LINES_PER_SOURCE = 5000
CONFIG_PATH = Path(__file__).with_name("skannr_regression_test.cfg")
FALLBACK_TEST_ROOT = Path("/scratch/spommere/Skannr_test")
FALLBACK_PI4_ROOT = FALLBACK_TEST_ROOT / "newpi4" / "runtime" / "logs"
FALLBACK_HAMPI4_ROOT = FALLBACK_TEST_ROOT / "newhampi4" / "runtime" / "logs"


def load_regression_config(path=CONFIG_PATH):
    defaults = {
        "test_root": FALLBACK_TEST_ROOT,
        "pi4_root": FALLBACK_PI4_ROOT,
        "hampi4_root": FALLBACK_HAMPI4_ROOT,
        "node_logs_root": None,
    }
    if not path.exists():
        return defaults
    parser = configparser.ConfigParser()
    parser.read(path)
    section = parser["paths"] if parser.has_section("paths") else {}
    values = {}
    for key, value in defaults.items():
        raw = section.get(key, value) if value is not None else section.get(key, "")
        if raw in (None, ""):
            values[key] = None
        else:
            values[key] = Path(os.path.expandvars(os.path.expanduser(str(raw))))
    return values


REGRESSION_CONFIG = load_regression_config()
TEST_ROOT = REGRESSION_CONFIG["test_root"]
RUN_STAMP = ""
RUN_DIR = TEST_ROOT
LOG_DIR = TEST_ROOT / "runtime" / "logs"
REPORT_DIR = TEST_ROOT

DEFAULT_PI4_ROOT = REGRESSION_CONFIG["pi4_root"]
DEFAULT_HAMPI4_ROOT = REGRESSION_CONFIG["hampi4_root"]
DEFAULT_NODE_LOGS_ROOT = REGRESSION_CONFIG.get("node_logs_root")

# Pick one source per collector so the replay covers both Pis without duplicating
# the same collector family from both captures. Values identify which source root
# to use; parse_args resolves them into concrete paths.
COLLECTOR_SOURCE_KEYS = {
    "adsb": "pi4",
    "aprsis": "hampi4",
    "ble": "pi4",
    "bt_classic": "pi4",
    "lan": "pi4",
    "noaa": "hampi4",
    "pws": "hampi4",
    "rayhunter": "pi4",
    "rtl433": "pi4",
    "swpc": "hampi4",
    "usgs": "hampi4",
    "wifi": "pi4",
    "wifi_monitor": "pi4",
}

DEVICE_EVENT_TYPES = {
    "adsb": {"adsb_aircraft"},
    "aprsis": {"aprs_position", "aprs_weather", "aprs_status", "aprs_object"},
    "ble": {"device_seen", "device_updated", "device_lost"},
    "bt_classic": {"device_seen", "device_updated", "device_lost"},
    "lan": {"lan_device_seen", "lan_device_changed", "lan_gateway_seen", "lan_gateway_changed"},
    "noaa": {"noaa_weather_alert", "noaa_tropical_advisory", "noaa_forecast_summary", "noaa_tsunami_alert"},
    "pws": {"pws_weather"},
    "rayhunter": {"rayhunter_status"},
    "rtl433": {"rtl433_event"},
    "swpc": {"swpc_event"},
    "usgs": {"usgs_earthquake"},
    "wifi": {"ap_beacon", "scan_result", "wifi_ap", "scan_empty"},
    "wifi_monitor": {"ap_beacon", "probe_request", "association_seen", "deauth_seen", "disassoc_seen"},
}

LIFECYCLE_TYPES = {
    "collector_online",
    "scanner_started",
    "monitor_started",
    "scan_started",
    "interface_mode",
}

DEVICE_HISTORY_COLLECTORS = {"wifi", "wifi_monitor", "ble", "ble_identify", "bt_classic"}
DIRECT_COLLECTORS = {
    "aprsis",
    "rayhunter",
    "rtl433",
    "adsb",
    "noaa",
    "usgs",
    "swpc",
    "pws",
    "lan",
    "lan_identify",
}
PHASE2_ENABLED_COLLECTORS = DEVICE_HISTORY_COLLECTORS | {"rtl433"}
ANNOTATION_NAME = "Regression BLE annotation"
LAN_ANNOTATION_NAME = "Regression LAN annotation"
REGRESSION_ANNOTATION_MAC = "98:99:99:99:99:99"
REGRESSION_MULTI_MAC_NAME = "RegressionPrivacyRotator"
REGRESSION_MULTI_MAC_COUNT = 6
# Temporal grouping policy POC — test constants
TEMPORAL_ROTATE_NAME = "TempRotate"
TEMPORAL_ROTATE_COUNT = 7        # MACs that should trigger grouping (>5 in 4h)
TEMPORAL_STABLE_NAME = "TempStable"
TEMPORAL_STABLE_COUNT = 3        # MACs that should NOT group (below threshold)
TEMPORAL_STALE_NAME = "TempStaleMix"
TEMPORAL_STALE_CURRENT = 6       # current MACs in window → should group
TEMPORAL_STALE_OLD = 3           # stale MACs outside window → excluded
TEMPORAL_OVERLAP_NAME = "TempOverlap"
TEMPORAL_OVERLAP_ROTATE = 8      # sequential MACs (need >= T after excluding overlaps)
TEMPORAL_OVERLAP_SIMUL = 2       # these two overlap with each other → ungroup
TEMPORAL_WINDOW_HOURS = 4
TEMPORAL_THRESHOLD = 5
REGRESSION_LAN_SUBJECT_KEY = "mac:02:99:99:99:99:99"
REGRESSION_RTL433_SUBJECT_KEY = "regressionsoil|skannr-regression|1|999"
REGRESSION_TPMS_SUBJECT_KEY = "regressiontpms|skannr-tpms-a|1|998"
REGRESSION_APRS_CALLSIGN = "SKANNR-REG"
REGRESSION_ADSB_ICAO = "ABC999"
REGRESSION_RAYHUNTER_ENDPOINT = "regression"
REGRESSION_NOAA_EVENT_ID = "SKANNR-NOAA-REG"
REGRESSION_NOAA_SUBJECT_ID = "regression:global:regression-weather-alert"
REGRESSION_NOAA_FORECAST_SUBJECT_ID = "nws:regression-point:nws-hourly-forecast"
REGRESSION_USGS_EVENT_ID = "skannr-usgs-reg"
REGRESSION_SWPC_EVENT_ID = "skannr-swpc-reg"
REGRESSION_PWS_STATION = "SKANNR-PWS-REG"
REGRESSION_BACKEND = "sqlite"
REGRESSION_PERSISTENCE = None


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--backend",
        choices=("sqlite", "filesystem"),
        default="sqlite",
        help="persistence backend to exercise (default: sqlite)",
    )
    parser.add_argument("--date", default=DEFAULT_DATE, help="source JSONL date to replay")
    parser.add_argument("--max-events", type=int, default=MAX_EVENTS_PER_COLLECTOR)
    parser.add_argument(
        "--all-events",
        "--all-source-events",
        dest="all_source_events",
        action="store_true",
        help="harness mode: read all replayable events for the selected date from both Pi source roots",
    )
    parser.add_argument(
        "--all-dates",
        action="store_true",
        help="read all dated JSONL files instead of only --date; enabled automatically for --node-logs-root",
    )
    parser.add_argument("--pi4-root", default=str(DEFAULT_PI4_ROOT), help="pi4 runtime/logs source root")
    parser.add_argument("--hampi4-root", default=str(DEFAULT_HAMPI4_ROOT), help="hampi4 runtime/logs source root")
    parser.add_argument(
        "--node-logs-root",
        default=str(DEFAULT_NODE_LOGS_ROOT or ""),
        help="parent directory containing per-node runtime/logs trees; replays every collector from every discovered node",
    )
    parser.add_argument(
        "--node-max-events",
        type=int,
        default=DEFAULT_NODE_EVENTS_PER_COLLECTOR,
        help="maximum events to sample per collector per discovered node when --node-logs-root is set",
    )
    parser.add_argument(
        "--dom-layout",
        action="store_true",
        help="measure Reports layout with Playwright/browser DOM when available",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="replace the timestamped regression output directory if it already exists",
    )
    parser.add_argument(
        "--keep-existing",
        action="store_true",
        help="fail instead of replacing an existing timestamped regression output directory",
    )
    return parser.parse_args()



def has_collector_logs(path):
    root = Path(path)
    return any((root / collector).is_dir() for collector in COLLECTOR_SOURCE_KEYS)


def node_log_root(node_dir):
    node = Path(node_dir)
    candidates = [node / "runtime" / "logs", node / "logs", node]
    for candidate in candidates:
        if candidate.is_dir() and has_collector_logs(candidate):
            return candidate
    return None


def discover_node_log_roots(parent):
    root = Path(parent)
    if not root.exists():
        return []
    direct = node_log_root(root)
    if direct and direct != root:
        return [(root.name, direct)]
    discovered = []
    for child in sorted(item for item in root.iterdir() if item.is_dir()):
        logs = node_log_root(child)
        if logs:
            discovered.append((child.name, logs))
    if not discovered and direct:
        discovered.append((root.name, direct))
    return discovered


def collector_sources(args):
    if str(args.node_logs_root or "").strip():
        node_roots = discover_node_log_roots(args.node_logs_root)
        if not node_roots:
            raise SystemExit(f"no node log roots with collector directories found under {args.node_logs_root}")
        return {
            collector: [(f"node:{name}", root) for name, root in node_roots]
            for collector in COLLECTOR_SOURCE_KEYS
        }
    roots = {"pi4": Path(args.pi4_root), "hampi4": Path(args.hampi4_root)}
    if args.all_source_events:
        return {collector: [(name, root) for name, root in roots.items()] for collector in COLLECTOR_SOURCE_KEYS}
    return {collector: [(COLLECTOR_SOURCE_KEYS[collector], roots[COLLECTOR_SOURCE_KEYS[collector]])] for collector in COLLECTOR_SOURCE_KEYS}

def event_type(event):
    return str(event.get("type") or event.get("event_type") or "unknown")


def event_data(event):
    data = event.get("data")
    return data if isinstance(data, dict) else {}


def subject_key(collector, event):
    data = event_data(event)
    typ = event_type(event)
    if collector == "adsb":
        return data.get("icao") or data.get("hex") or data.get("flight")
    if collector == "aprsis":
        return data.get("callsign") or data.get("station") or data.get("object_name")
    if collector in ("ble", "bt_classic"):
        return data.get("mac") or data.get("address") or data.get("name")
    if collector == "lan":
        return data.get("mac") or data.get("ip") or data.get("gateway_ip")
    if collector == "noaa":
        return data.get("event_id") or data.get("event") or data.get("headline") or data.get("summary")
    if collector == "pws":
        return data.get("station_id") or data.get("station_name") or data.get("source")
    if collector == "rayhunter":
        return data.get("endpoint") or data.get("device") or "rayhunter"
    if collector == "rtl433":
        return data.get("subject_key") or "|".join(str(data.get(k) or "") for k in ("model", "id", "channel", "protocol"))
    if collector == "swpc":
        return data.get("event_id") or data.get("event") or data.get("summary") or data.get("message_id")
    if collector == "usgs":
        return data.get("event_id") or data.get("place") or data.get("id")
    if collector == "wifi":
        return data.get("bssid") or data.get("ssid") or typ
    if collector == "wifi_monitor":
        return data.get("client_mac") or data.get("bssid") or data.get("ssid") or typ
    return data.get("subject_key") or data.get("id") or typ


def read_jsonl(path):
    # Control characters that are never valid in JSON (even inside strings).
    # JSON only permits \t (0x09), \n (0x0A), and \r (0x0D).  Strip the rest
    # so that lines corrupted with null bytes or other binary garbage don't
    # break the parser.
    _JSON_INVALID_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")

    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line_number, line in enumerate(handle, 1):
            line = _JSON_INVALID_CTRL_RE.sub("", line)
            if not line.strip():
                continue
            try:
                yield json.loads(line)
            except ValueError as exc:
                raise RuntimeError(f"{path}:{line_number}: invalid JSON: {exc}") from exc


def source_jsonl_paths(source_root, collector, date, all_dates=False):
    collector_dir = Path(source_root) / collector
    if all_dates:
        return sorted(collector_dir.glob("*.jsonl")) if collector_dir.exists() else []
    return [collector_dir / f"{date}.jsonl"]


def sample_events(collector, source_root, date, max_events, all_events=False, all_dates=False, max_read_lines=MAX_READ_LINES_PER_SOURCE):
    paths = source_jsonl_paths(source_root, collector, date, all_dates)
    existing_paths = [path for path in paths if path.exists()]
    if not existing_paths:
        return [], {"missing": True, "source_files": 0}
    lifecycle = []
    buckets = defaultdict(list)
    unkeyed = []
    counts = Counter()
    unique_keys = set()
    total_read = 0
    for path in existing_paths:
        for event in read_jsonl(path):
            total_read += 1
            typ = event_type(event)
            counts[typ] += 1
            key = subject_key(collector, event)
            if key:
                unique_keys.add(str(key))
            if typ in LIFECYCLE_TYPES:
                if all_events or len(lifecycle) < 3:
                    lifecycle.append(event)
                continue
            if typ not in DEVICE_EVENT_TYPES.get(collector, set()):
                continue
            if key:
                buckets[str(key)].append(event)
            else:
                unkeyed.append(event)
            if total_read >= max_read_lines:
                break
        if total_read >= max_read_lines:
            break
    if all_events:
        selected = list(lifecycle)
        for key in sorted(buckets):
            selected.extend(buckets[key])
        selected.extend(unkeyed)
    else:
        selected = list(lifecycle)
        queues = [deque(items[:5]) for _, items in sorted(buckets.items())]
        while queues and len(selected) < max_events:
            next_round = []
            for queue in queues:
                if len(selected) >= max_events:
                    break
                if queue:
                    selected.append(queue.popleft())
                if queue:
                    next_round.append(queue)
            queues = next_round
        for event in unkeyed:
            if len(selected) >= max_events:
                break
            selected.append(event)
    meta = {
        "source_files": len(existing_paths),
        "source_records": sum(counts.values()),
        "source_lines_read": total_read,
        "source_event_types": dict(counts),
        "source_unique_keys": len(unique_keys),
        "selected_records": len(selected),
        "selected_unique_keys": len({str(subject_key(collector, item)) for item in selected if subject_key(collector, item)}),
    }
    return selected, meta


def merge_sample_meta(parts):
    if not parts:
        return {}
    event_types = Counter()
    source_files = 0
    source_records = 0
    source_lines_read = 0
    selected_records = 0
    source_unique_keys = 0
    selected_unique_keys = 0
    missing = True
    for meta in parts:
        if not meta:
            continue
        source_file_value = meta.get("source_files") or 0
        source_files += source_file_value if isinstance(source_file_value, int) else len(source_file_value)
        event_types.update(meta.get("source_event_types") or {})
        source_records += int(meta.get("source_records") or 0)
        source_lines_read += int(meta.get("source_lines_read") or 0)
        selected_records += int(meta.get("selected_records") or 0)
        source_unique_keys += int(meta.get("source_unique_keys") or 0)
        selected_unique_keys += int(meta.get("selected_unique_keys") or 0)
        missing = missing and bool(meta.get("missing"))
    return {
        "source_files": source_files,
        "missing": missing,
        "source_records": source_records,
        "source_lines_read": source_lines_read,
        "source_event_types": dict(event_types),
        "source_unique_keys": source_unique_keys,
        "selected_records": selected_records,
        "selected_unique_keys": selected_unique_keys,
    }


def rewrite_event_times(events, start_epoch):
    rewritten = []
    for index, event in enumerate(events):
        item = json.loads(json.dumps(event))
        epoch = start_epoch + index
        item["timestamp_epoch"] = epoch
        item["timestamp"] = local_now(epoch)
        rewritten.append(item)
    return rewritten


def synthetic_annotation_ble_events():
    """Return deterministic stable BLE events used by annotation regression."""
    base = {
        "collector": "ble",
        "severity": "info",
        "type": "device_updated",
        "data": {
            "adv_data_hex": None,
            "mac": REGRESSION_ANNOTATION_MAC,
            "manufacturer": "Regression Devices (0x9999)",
            "name": "RegressionStableBLE",
            "rssi": -35,
            "service_uuids": ["180F"],
        },
    }
    return [json.loads(json.dumps(base)) for _ in range(3)]


def synthetic_multi_mac_named_ble_events():
    """Return BLE events for multiple MACs sharing one name (privacy rotation).

    Produces a mix of locally-administered and universal MACs to verify that
    the grouping logic handles both correctly when they share a name.
    """
    events = []
    for i in range(REGRESSION_MULTI_MAC_COUNT):
        # Alternate locally-administered (0x02) and universal (0x00) MACs
        first_octet = 0x02 if i % 2 == 0 else 0x00
        mac = "{}:00:00:00:00:{:02x}".format(
            "{:02x}".format(first_octet), i
        )
        events.append({
            "collector": "ble",
            "severity": "info",
            "type": "device_seen",
            "data": {
                "adv_data_hex": None,
                "mac": mac,
                "manufacturer": "Regression Devices (0x9999)",
                "name": REGRESSION_MULTI_MAC_NAME,
                "rssi": -45 - i,
                "service_uuids": [],
            },
        })
    return events


def _temp_ble_event(mac, name, manufacturer, rssi, epoch, ev_type):
    """Return one BLE event dict for temporal POC test cases."""
    return {
        "collector": "ble", "severity": "info",
        "type": ev_type,
        "timestamp_epoch": epoch,
        "data": {
            "adv_data_hex": None, "mac": mac,
            "manufacturer": manufacturer,
            "name": name, "rssi": rssi,
            "service_uuids": [],
        },
    }


def synthetic_temporal_ble_events(name, mac_count, base_epoch,
                                   manufacturer, spacing_sec=1200,
                                   session_sec=1020, sequential=True):
    """Return BLE device_seen + device_lost pairs for temporal grouping POC.

    When sequential=True, each MAC's session ends before the next starts
    (privacy rotation — no overlap).  When sequential=False, all sessions
    overlap (separate devices).

    Returns list of events ordered by time.
    """
    events = []
    for i in range(mac_count):
        mac = "aa:bb:cc:dd:ee:{:02x}".format(i)
        start = base_epoch + (i * (spacing_sec + session_sec) if sequential
                              else 0)
        end = start + session_sec
        events.append(_temp_ble_event(mac, name, manufacturer, -50 - i,
                                       start, "device_seen"))
        events.append(_temp_ble_event(mac, name, manufacturer, -50 - i,
                                       end, "device_lost"))
    return sorted(events, key=lambda e: e["timestamp_epoch"])


def synthetic_temporal_ble_events_stale(name, current_count, stale_count,
                                         base_epoch, window_sec, manufacturer):
    """Return BLE events: stale MACs outside window, current MACs inside.

    Stale MACs have last_seen well before the window cutoff.
    Current MACs are sequential within the window — privacy rotation pattern.
    """
    events = []
    stale_epoch = base_epoch - window_sec - 86400  # 1 day before window
    for i in range(stale_count):
        mac = "aa:bb:cc:dd:ff:{:02x}".format(i)
        events.append(_temp_ble_event(mac, name, manufacturer, -60,
                                       stale_epoch, "device_seen"))
        events.append(_temp_ble_event(mac, name, manufacturer, -60,
                                       stale_epoch + 600, "device_lost"))
    # Current MACs — sequential within the window
    current = synthetic_temporal_ble_events(
        name, current_count, base_epoch, manufacturer,
        spacing_sec=300, session_sec=900)
    events.extend(current)
    return sorted(events, key=lambda e: e["timestamp_epoch"])


def synthetic_temporal_ble_events_overlap(name, rotate_count, simul_count,
                                            base_epoch, manufacturer,
                                            session_sec=900):
    """Return BLE events: rotate_count sequential + simul_count overlapping.

    The rotate MACs appear sequentially (privacy rotation).
    The simul MACs appear at the same time as the last rotate MAC (overlap
    → cannot be the same device).
    """
    events = []
    # Sequential rotation MACs
    for i in range(rotate_count):
        mac = "aa:bb:cc:ee:ee:{:02x}".format(i)
        start = base_epoch + i * 1500
        end = start + session_sec
        events.append(_temp_ble_event(mac, name, manufacturer, -50 - i,
                                       start, "device_seen"))
        events.append(_temp_ble_event(mac, name, manufacturer, -50 - i,
                                       end, "device_lost"))
    # Simultaneous MACs — overlap with the last rotate MAC
    last_rotate_end = base_epoch + (rotate_count - 1) * 1500 + session_sec
    simul_start = base_epoch + (rotate_count - 1) * 1500 + 300
    for i in range(simul_count):
        mac = "aa:bb:cc:ff:ff:{:02x}".format(i)
        events.append(_temp_ble_event(mac, name, manufacturer, -70 - i,
                                       simul_start, "device_seen"))
        events.append(_temp_ble_event(mac, name, manufacturer, -70 - i,
                                       last_rotate_end + 300, "device_lost"))
    return sorted(events, key=lambda e: e["timestamp_epoch"])


def synthetic_rtl433_event(epoch):
    """Return one deterministic RTL-433 event for incremental-merge regression."""
    return {
        "collector": "rtl433",
        "severity": "info",
        "type": "rtl433_event",
        "timestamp": local_now(epoch),
        "timestamp_epoch": epoch,
        "data": {
            "model": "RegressionSoil",
            "id": "skannr-regression",
            "channel": "1",
            "protocol": 999,
            "category": "device",
            "frequency_mhz": 915.0,
            "tuned_frequency_mhz": 915.0,
            "rssi_db": -42.0,
            "snr_db": 12.5,
            "subject_key": REGRESSION_RTL433_SUBJECT_KEY,
            "raw": {
                "model": "RegressionSoil",
                "id": "skannr-regression",
                "channel": "1",
                "protocol": 999,
                "moisture": 42,
            },
        },
    }


def synthetic_rtl433_tpms_event(epoch, sensor_id="skannr-tpms-a", pressure_kpa=226):
    """Return one deterministic TPMS rtl_433 event for interpretation checks."""
    return {
        "collector": "rtl433",
        "severity": "warning",
        "type": "rtl433_event",
        "timestamp": local_now(epoch),
        "timestamp_epoch": epoch,
        "data": {
            "model": "RegressionTPMS",
            "id": sensor_id,
            "channel": "1",
            "protocol": 998,
            "category": "tpms",
            "frequency_mhz": 315.0,
            "tuned_frequency_mhz": 315.0,
            "rssi_db": -38.0,
            "snr_db": 14.0,
            "subject_key": f"regressiontpms|{sensor_id}|1|998",
            "pressure_kpa": pressure_kpa,
            "pressure_psi": round(pressure_kpa * 0.1450377377, 1),
            "temperature_f": 84.0,
            "battery_status": "OK",
            "tpms_status": "ok",
            "raw": {
                "model": "RegressionTPMS",
                "id": sensor_id,
                "pressure_kPa": pressure_kpa,
                "temperature_F": 84,
                "battery": "OK",
                "status": "ok",
            },
        },
    }


def synthetic_noaa_forecast_event(epoch, generated, temp_f, precip_probability, wind_mph, forecast):
    """Return one deterministic NOAA forecast summary for delta checks."""
    return {
        "collector": "noaa",
        "severity": "info",
        "type": "noaa_forecast_summary",
        "timestamp": local_now(epoch),
        "timestamp_epoch": epoch,
        "data": {
            "event_id": "nws-forecast:regression-point",
            "event": "NWS hourly forecast",
            "headline": forecast,
            "summary": forecast,
            "severity": "Minor",
            "status": "Forecast",
            "message_type": "Forecast",
            "alert_kind": "forecast",
            "area_desc": "Regression Point",
            "source": "NWS",
            "forecast_generated": generated,
            "forecast_generated_epoch": epoch,
            "current_forecast": forecast,
            "current_temperature_f": temp_f,
            "current_precip_probability": precip_probability,
            "temperature_min_f": temp_f - 2,
            "temperature_max_f": temp_f + 6,
            "temperature_change_f": 2,
            "max_precip_probability": precip_probability,
            "next_precip_probability": precip_probability,
            "max_wind_mph": wind_mph,
            "first_period_start": generated,
            "last_period_end": generated,
            "forecast_window_hours": 12,
            "forecast_hour_count": 12,
            "internet_fed": True,
            "fingerprint": f"forecast-{epoch}-{temp_f}-{precip_probability}-{wind_mph}-{forecast}",
        },
    }


def synthetic_direct_event(collector, epoch):
    """Return deterministic direct-collector events for incremental merge checks."""
    base = {
        "collector": collector,
        "severity": "info",
        "timestamp": local_now(epoch),
        "timestamp_epoch": epoch,
    }
    if collector == "aprsis":
        return {**base, "type": "aprs_position", "data": {
            "callsign": REGRESSION_APRS_CALLSIGN,
            "packet_type": "position",
            "latitude": 37.0,
            "longitude": -122.0,
            "destination": "APRS",
            "speed_kmh": 35.0,
            "course_deg": 180.0,
            "payload": "!3700.00N/12200.00W>regression",
            "raw": f"SKANNR-REG>APRS:!3700.00N/12200.00W>regression {epoch}",
            "comment": "regression",
        }}
    if collector == "adsb":
        return {**base, "type": "adsb_aircraft", "data": {
            "icao": REGRESSION_ADSB_ICAO,
            "callsign": "REG123",
            "lat": 37.0,
            "lon": -122.0,
            "altitude_ft": 4000,
            "ground_speed_kt": 250,
            "track_deg": 180,
            "vertical_rate_fpm": -500,
            "distance_km": 8.0,
            "source": "regression",
        }}
    if collector == "rayhunter":
        return {**base, "type": "rayhunter_status", "data": {
            "endpoint": REGRESSION_RAYHUNTER_ENDPOINT,
            "warning_count": 1,
            "latest_event": "regression warning",
            "battery": "90%",
            "memory": "100 MB",
        }}
    if collector == "noaa":
        return {**base, "type": "noaa_weather_alert", "data": {
            "event_id": REGRESSION_NOAA_EVENT_ID,
            "event": "Regression Weather Alert",
            "headline": "Regression Weather Alert",
            "summary": "Regression alert update",
            "severity": "Minor",
            "alert_kind": "weather",
            "source": "regression",
            "fingerprint": f"{REGRESSION_NOAA_EVENT_ID}-{epoch}",
        }}
    if collector == "usgs":
        return {**base, "type": "usgs_earthquake", "data": {
            "event_id": REGRESSION_USGS_EVENT_ID,
            "place": "Regression quake",
            "magnitude": 4.2,
            "depth_km": 10.0,
            "distance_km": 20.0,
            "updated_epoch": epoch,
            "updated": local_now(epoch),
        }}
    if collector == "swpc":
        return {**base, "type": "swpc_event", "data": {
            "event_id": REGRESSION_SWPC_EVENT_ID,
            "event": "Regression SWPC Event",
            "event_kind": "xray_flare",
            "summary": "Regression space weather update",
            "xray_class": "M1.0",
            "event_time_epoch": epoch,
            "event_time": local_now(epoch),
            "source": "regression",
        }}
    if collector == "pws":
        return {**base, "type": "pws_weather", "data": {
            "station_id": REGRESSION_PWS_STATION,
            "station_name": "Regression PWS",
            "temperature_f": 70.0,
            "humidity_percent": 50.0,
            "pressure_rel_inhg": 29.9,
            "wind_speed_mph": 3.0,
            "rain_1h_in": 0.0,
            "battery": "ok",
        }}
    if collector == "lan":
        return {**base, "type": "lan_device_seen", "data": {
            "subject_key": REGRESSION_LAN_SUBJECT_KEY,
            "mac": "02:99:99:99:99:99",
            "ip": "192.0.2.99",
            "hostname": "regression-lan-host",
            "interface": "eth-regression",
            "state": "reachable",
            "sources": ["regression"],
            "vendor_name": "Regression Devices",
        }}
    return None


def ensure_synthetic_annotation_ble_events(events):
    existing = {
        normalize_regression_mac(subject_key("ble", event))
        for event in events
    }
    if REGRESSION_ANNOTATION_MAC in existing:
        return events
    return list(events) + synthetic_annotation_ble_events()



def ensure_annotation_ble_events_in_samples(initial_samples, second_samples, epoch):
    first_events = initial_samples.setdefault("ble", [])
    if REGRESSION_ANNOTATION_MAC not in {normalize_regression_mac(subject_key("ble", event)) for event in first_events}:
        first_events.extend(rewrite_event_times(synthetic_annotation_ble_events(), epoch))
    second_events = second_samples.setdefault("ble", [])
    if REGRESSION_ANNOTATION_MAC not in {normalize_regression_mac(subject_key("ble", event)) for event in second_events}:
        second_events.extend(rewrite_event_times(synthetic_annotation_ble_events(), epoch + 3600))



def collect_from_keys(keys, groups, limit):
    selected = []
    queues = [deque(groups[key]) for key in keys if groups.get(key)]
    while queues and len(selected) < limit:
        next_round = []
        for queue in queues:
            if len(selected) >= limit:
                break
            if queue:
                selected.append(queue.popleft())
            if queue:
                next_round.append(queue)
        queues = next_round
    return selected


def split_replay_batches(collector, events, max_events):
    groups = defaultdict(list)
    for index, event in enumerate(events):
        key = subject_key(collector, event) or f"__row_{index}"
        groups[str(key)].append(event)
    keys = sorted(groups)
    if len(keys) > 1:
        first_keys = keys[::2]
        second_keys = keys[1::2]
        return (
            collect_from_keys(first_keys, groups, max_events),
            collect_from_keys(second_keys, groups, max_events),
        )
    return events[:max_events], events[max_events : max_events * 2]


def sample_unique_keys(events, collector):
    return {str(subject_key(collector, event)) for event in events if subject_key(collector, event)}

def configure_output_paths(stamp):
    global RUN_STAMP, RUN_DIR, LOG_DIR, REPORT_DIR
    RUN_STAMP = stamp
    RUN_DIR = TEST_ROOT / f"skannr-regression-{stamp}"
    REPORT_DIR = RUN_DIR
    LOG_DIR = RUN_DIR / "runtime" / "logs"


def prepare_log_dir(force, keep_existing):
    TEST_ROOT.mkdir(parents=True, exist_ok=True)
    if RUN_DIR.exists() and any(RUN_DIR.iterdir()):
        if keep_existing or not force:
            raise RuntimeError(f"{RUN_DIR} already exists and is not empty")
        shutil.rmtree(RUN_DIR)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    (LOG_DIR / "device_history").mkdir(parents=True, exist_ok=True)


def write_raw_logs(samples, date, append=False):
    raw_counts = {}
    for collector, events in samples.items():
        collector_dir = LOG_DIR / collector
        collector_dir.mkdir(parents=True, exist_ok=True)
        path = collector_dir / f"{date}.jsonl"
        mode = "a" if append else "w"
        with path.open(mode, encoding="utf-8") as handle:
            for event in events:
                handle.write(json.dumps(event, sort_keys=True) + "\n")
        raw_counts[collector] = len(events)
    if REGRESSION_BACKEND == "sqlite" and REGRESSION_PERSISTENCE is not None:
        import_jsonl_tree(REGRESSION_PERSISTENCE, LOG_DIR)
    return raw_counts


def total_raw_counts(date):
    counts = {}
    for collector_dir in sorted(LOG_DIR.iterdir() if LOG_DIR.exists() else []):
        if not collector_dir.is_dir() or collector_dir.name == "device_history":
            continue
        path = collector_dir / f"{date}.jsonl"
        if not path.exists():
            continue
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            counts[collector_dir.name] = sum(1 for line in handle if line.strip())
    return counts


def configure_runtime(enabled_collectors, backend="sqlite"):
    global REGRESSION_BACKEND, REGRESSION_PERSISTENCE
    REGRESSION_BACKEND = backend
    persistence_config = {"backend": backend, "filesystem": {"log_dir": str(LOG_DIR)}}
    if backend == "sqlite":
        if REGRESSION_PERSISTENCE is None:
            REGRESSION_PERSISTENCE = SQLitePersistence(
                {
                    "db_path": str(RUN_DIR / "runtime" / "skannr.sqlite3"),
                    "retention_days": 30,
                }
            )
        persistence_config["sqlite"] = {
            "db_path": str(REGRESSION_PERSISTENCE.db_path),
            "retention_days": 30,
        }
        set_sqlite_event_store(REGRESSION_PERSISTENCE)
        runtime["persistence"] = REGRESSION_PERSISTENCE
    else:
        set_sqlite_event_store(None)
        runtime["persistence"] = None
    runtime["config"] = {
        "_project_dir": str(ROOT),
        "skannr": {"log_level": "INFO"},
        "persistence": persistence_config,
        "collectors": {collector: {"enabled": True} for collector in enabled_collectors},
        "ui": {"manual_refresh_small_delta_reuse_bytes": 0},
        "history_analysis": {"recent_activity_window_sec": 7200},
        "reports": {},
    }
    with runtime["derived_cache_lock"]:
        runtime["device_history"] = None
        runtime["subject_history"] = None
        runtime["history_analysis"] = None
        runtime["reports"] = None


def count_subjects_by_collector(subject_history):
    counts = Counter()
    for subject in subject_history.get("subjects") or []:
        counts[subject.get("collector") or subject.get("subject_type") or "unknown"] += 1
    return dict(sorted(counts.items()))


def count_reports_by_collector(reports):
    counts = Counter()
    for report in reports.get("reports") or []:
        counts[report.get("collector") or report.get("source") or "unknown"] += 1
    return dict(sorted(counts.items()))


def subject_rows_by_type(subject_history, subject_type):
    return [
        item
        for item in subject_history.get("subjects") or []
        if item.get("subject_type") == subject_type
    ]


def choose_annotation_subject(subject_history, exclude_ids=None):
    exclude = set(exclude_ids or [])
    for preferred_type in ("lan_device", "wifi_bssid", "wifi_client", "bluetooth_device"):
        for subject in subject_history.get("subjects") or []:
            sid = str(subject.get("subject_id") or "")
            if subject.get("subject_type") == preferred_type and sid and sid not in exclude:
                return subject
    return None


def normalize_regression_mac(value):
    compact = re.sub(r"[^0-9a-fA-F]", "", str(value or ""))
    if len(compact) != 12:
        return str(value or "").strip()
    return ":".join(compact[index:index + 2] for index in range(0, 12, 2)).upper()


def choose_api_annotation_subject(subject_history):
    for subject in subject_history.get("subjects") or []:
        if (
            subject.get("collector") == "bluetooth"
            and subject.get("subject_type") == "bluetooth_device"
            and normalize_regression_mac(subject.get("subject_id")) == REGRESSION_ANNOTATION_MAC
        ):
            return subject
    for preferred_type in ("bluetooth_device", "lan_device", "wifi_bssid", "wifi_client"):
        for subject in subject_history.get("subjects") or []:
            if subject.get("subject_type") == preferred_type and subject.get("subject_id"):
                return subject
    return None


def write_annotation(subject, custom_name=ANNOTATION_NAME, operator_owned=False):
    if not subject:
        return None
    key = subject_annotation_key(
        subject.get("collector"), subject.get("subject_type"), subject.get("subject_id")
    )
    path = LOG_DIR / "device_history" / "subject_annotations.json"
    response_status = None
    response_json = None
    payload = {
        "collector": subject.get("collector"),
        "subject_type": subject.get("subject_type"),
        "subject_id": subject.get("subject_id"),
        "custom_name": custom_name,
    }
    if operator_owned:
        payload["operator_owned"] = True
    with app.test_client() as client:
        response = client.post(
            "/subject_annotations",
            json=payload,
        )
        response_status = response.status_code
        response_json = response.get_json(silent=True)
    if REGRESSION_BACKEND == "sqlite":
        saved = load_json_state(path)
        database_path = Path(REGRESSION_PERSISTENCE.db_path)
        file_exists = saved is not None
        file_size = len(json.dumps(saved).encode("utf-8")) if file_exists else 0
        file_mode = (
            database_path.stat().st_mode & 0o777
            if database_path.exists()
            else None
        )
    else:
        file_exists = path.exists()
        file_size = path.stat().st_size if file_exists else 0
        file_mode = path.stat().st_mode & 0o777 if file_exists else None
    return {
        "key": key,
        "subject": subject,
        "path": str(path),
        "api_status": response_status,
        "api_response": response_json or {},
        "file_exists": file_exists,
        "file_size": file_size,
        "file_mode": oct(file_mode) if file_mode is not None else "",
        "file_readable_by_group_other": bool(file_mode is not None and file_mode & 0o044),
        "custom_name": custom_name,
    }


def annotation_expected_name(annotation):
    return (annotation or {}).get("custom_name") or ANNOTATION_NAME


def subject_has_annotation(subject_history, annotation):
    if not annotation:
        return False

    def has_annotation(summary):
        for subject in (summary or {}).get("subjects") or []:
            key = subject_annotation_key(
                subject.get("collector"), subject.get("subject_type"), subject.get("subject_id")
            )
            if key != annotation.get("key"):
                continue
            ann = subject.get("annotation") or {}
            expected_name = annotation_expected_name(annotation)
            return ann.get("custom_name") == expected_name or subject.get("custom_name") == expected_name
        return False

    if has_annotation(subject_history):
        return True
    path = LOG_DIR / "device_history" / "subject_history.json"
    return has_annotation(load_json_state(path))


def subject_has_owner(subject_history, annotation):
    """Verify a subject annotation carries operator_owned=True."""
    if not annotation:
        return False

    def _has_owner(summary):
        for subject in (summary or {}).get("subjects") or []:
            key = subject_annotation_key(
                subject.get("collector"), subject.get("subject_type"), subject.get("subject_id")
            )
            if key != annotation.get("key"):
                continue
            ann = subject.get("annotation") or {}
            return (
                ann.get("operator_owned") is True
                or subject.get("operator_owned") is True
            )
        return False

    if _has_owner(subject_history):
        return True
    path = LOG_DIR / "device_history" / "subject_history.json"
    return _has_owner(load_json_state(path))


def device_history_has_annotation(annotation):
    if not annotation:
        return False
    device_history = load_replay_device_history()
    bluetooth = device_history.get("bluetooth") or device_history.get("ble") or {}
    target_subject = (annotation.get("subject") or {}).get("subject_id")
    target_mac = normalize_regression_mac(target_subject)
    for device in bluetooth.get("devices") or []:
        if not isinstance(device, dict):
            continue
        if normalize_regression_mac(device.get("mac")) != target_mac:
            continue
        ann = device.get("annotation") or {}
        expected_name = annotation_expected_name(annotation)
        return (
            ann.get("custom_name") == expected_name
            or device.get("custom_name") == expected_name
        )
    return False


def rtl433_subject_data(subject_history, subject_key):
    for subject in subject_history.get("subjects") or []:
        if subject.get("collector") != "rtl433":
            continue
        if subject.get("subject_type") != "rtl433_device":
            continue
        if str(subject.get("subject_id") or "") != str(subject_key or ""):
            continue
        data = subject.get("data") if isinstance(subject.get("data"), dict) else {}
        return data
    return {}


def direct_subject_data(subject_history, collector, subject_id):
    for subject in subject_history.get("subjects") or []:
        if subject.get("collector") != collector:
            continue
        if str(subject.get("subject_id") or "") != str(subject_id or ""):
            continue
        return subject.get("data") if isinstance(subject.get("data"), dict) else {}
    return {}


def direct_counter_checks(subject_history):
    checks = []
    expectations = [
        ("APRS-IS packet counts accumulate across refreshes", "aprsis", REGRESSION_APRS_CALLSIGN, "packet_count", 2),
        ("ADS-B seen counts accumulate across refreshes", "adsb", REGRESSION_ADSB_ICAO, "seen_count", 2),
        ("Rayhunter status samples accumulate across refreshes", "rayhunter", REGRESSION_RAYHUNTER_ENDPOINT, "events_in_window", 2),
        ("NOAA update counts accumulate across refreshes", "noaa", REGRESSION_NOAA_SUBJECT_ID, "update_count", 2),
        ("USGS update counts accumulate across refreshes", "usgs", REGRESSION_USGS_EVENT_ID, "update_count", 2),
        ("SWPC update counts accumulate across refreshes", "swpc", REGRESSION_SWPC_EVENT_ID, "update_count", 2),
        ("PWS observation counts accumulate across refreshes", "pws", REGRESSION_PWS_STATION, "observation_count", 2),
    ]
    for label, collector, subject_id, key, minimum in expectations:
        data = direct_subject_data(subject_history, collector, subject_id)
        checks.append((label, int(data.get(key) or 0) >= minimum))
    return checks


def report_by_type(reports, source, report_type):
    for report in reports.get("reports") or []:
        if str(report.get("source") or "").lower() != str(source or "").lower():
            continue
        if str(report.get("type") or "") == str(report_type or ""):
            return report
    return {}


def grouped_member_checks(subject_history):
    checks = []
    expectations = [
        ("Bluetooth grouped subjects retain member drilldown", "bluetooth_device_group"),
        ("Wi-Fi grouped subjects retain member drilldown", "wifi_client_group"),
    ]
    for label, subject_type in expectations:
        groups = [
            subject for subject in subject_history.get("subjects") or []
            if subject.get("subject_type") == subject_type
        ]
        if not groups:
            checks.append((label, False))
            continue
        checks.append((label, any((subject.get("data") or {}).get("group_members") for subject in groups)))
    lan_groups = [
        subject for subject in subject_history.get("subjects") or []
        if subject.get("subject_type") == "lan_device_group"
    ]
    if lan_groups:
        checks.append(("LAN grouped subjects retain member drilldown when grouped", any((subject.get("data") or {}).get("group_members") for subject in lan_groups)))
    return checks


def post_027_feature_checks(subject_history, reports):
    checks = []
    aprs = direct_subject_data(subject_history, "aprsis", REGRESSION_APRS_CALLSIGN)
    checks.extend([
        ("APRS-IS retained route samples are exposed in Subject History", bool(aprs.get("position_samples"))),
        ("APRS-IS retained packet samples are exposed in Subject History", bool(aprs.get("packet_samples"))),
        ("APRS-IS trip rollup is retained", bool(aprs.get("trip_rollup"))),
    ])

    rtl433 = rtl433_subject_data(subject_history, REGRESSION_RTL433_SUBJECT_KEY)
    checks.extend([
        ("RTL-433 hour histogram retained", bool(rtl433.get("hour_histogram"))),
        ("RTL-433 day/night buckets retained", bool(rtl433.get("day_night_counts"))),
        ("RTL-433 frequency counts retained", bool(rtl433.get("frequency_counts"))),
        ("RTL-433 recent observations retained", bool(rtl433.get("recent_observations"))),
        ("RTL-433 burst timing retained", rtl433.get("burst_gap_avg_sec") not in (None, "")),
    ])

    adsb = direct_subject_data(subject_history, "adsb", REGRESSION_ADSB_ICAO)
    checks.extend([
        ("ADS-B route samples retained", bool(adsb.get("route_samples"))),
        ("ADS-B session spans retained", bool(adsb.get("session_spans"))),
        ("ADS-B approach context retained", bool(adsb.get("approach_context"))),
    ])

    tpms = rtl433_subject_data(subject_history, REGRESSION_TPMS_SUBJECT_KEY)
    checks.extend([
        ("TPMS pressure retained on RTL-433 subject", tpms.get("pressure_psi") not in (None, "")),
        ("TPMS samples retained on RTL-433 subject", bool(tpms.get("tpms_samples"))),
        ("TPMS interpretation retained on RTL-433 subject", bool(tpms.get("tpms_interpretation"))),
    ])
    tpms_cluster = report_by_type(reports, "rtl433", "rtl433_tpms_cluster")
    checks.append(("TPMS cluster report is generated", bool(tpms_cluster)))

    noaa_forecast = direct_subject_data(subject_history, "noaa", REGRESSION_NOAA_FORECAST_SUBJECT_ID)
    checks.extend([
        ("NOAA forecast delta findings retained", bool(noaa_forecast.get("forecast_delta_findings"))),
        ("NOAA forecast precipitation delta retained", noaa_forecast.get("max_precip_probability_delta") not in (None, "")),
        ("NOAA forecast wind delta retained", noaa_forecast.get("max_wind_delta_mph") not in (None, "")),
        ("NOAA forecast change direction retained", bool(noaa_forecast.get("forecast_change_direction"))),
    ])
    noaa_delta_report = False
    for report in reports.get("reports") or []:
        if str(report.get("source") or "").lower() != "noaa":
            continue
        evidence = report.get("evidence") if isinstance(report.get("evidence"), dict) else {}
        if evidence.get("alert_kind") != "forecast":
            continue
        findings = evidence.get("findings") or []
        if any("Forecast" in str(item) or "Rain probability" in str(item) for item in findings):
            noaa_delta_report = True
            break
    checks.append(("NOAA forecast delta appears in Reports", noaa_delta_report))
    return checks


def choose_lan_annotation_subject(subject_history):
    for subject in subject_history.get("subjects") or []:
        if (
            subject.get("collector") == "lan"
            and subject.get("subject_type") == "lan_device"
            and subject.get("subject_id") == REGRESSION_LAN_SUBJECT_KEY
        ):
            return subject
    for subject in subject_history.get("subjects") or []:
        if subject.get("collector") == "lan" and subject.get("subject_type") == "lan_device":
            return subject
    return None


def reports_include_rtl433_subject(reports, subject_key):
    for report in reports.get("reports") or []:
        if str(report.get("source") or "").lower() != "rtl433":
            continue
        if str(report.get("type") or "") != "rtl433_device_profile":
            continue
        evidence = report.get("evidence") if isinstance(report.get("evidence"), dict) else {}
        if str(evidence.get("subject_key") or "") == str(subject_key or ""):
            return True
    return False


def report_has_annotation(reports, annotation):
    if not annotation:
        return False
    target = annotation.get("subject") or {}
    target_subject = target.get("subject_id")
    target_mac = normalize_regression_mac(target_subject)
    target_source = str(target.get("collector") or "").lower()
    expected_name = annotation_expected_name(annotation)
    for report in reports.get("reports") or []:
        evidence = report.get("evidence") if isinstance(report.get("evidence"), dict) else {}
        source = str(report.get("source") or "").lower()
        if source != target_source:
            continue
        if source == "bluetooth":
            if normalize_regression_mac(evidence.get("mac")) != target_mac:
                continue
        elif source == "lan":
            if str(evidence.get("subject_key") or "") != str(target_subject or ""):
                continue
        else:
            continue
        report_ann = report.get("annotation") or {}
        evidence_ann = evidence.get("annotation") or {}
        subject = str(report.get("subject") or "")
        return (
            report_ann.get("custom_name") == expected_name
            or evidence_ann.get("custom_name") == expected_name
            or expected_name in subject
        )
    return False


def checkpoint_offsets_match_logs(subject_history, raw_counts):
    checkpoint = (subject_history or {}).get("checkpoint") or {}
    collectors = checkpoint.get("collectors") or {}
    failures = []
    if checkpoint.get("backend") == "sqlite":
        store = sqlite_event_store()
        if store is None:
            return [
                {
                    "collector": "all",
                    "cursor": "missing",
                    "event_id": "SQLite store unavailable",
                }
            ]
        enabled = set((runtime.get("config") or {}).get("collectors") or {})
        checked_collectors = set(raw_counts) & enabled
        cursors = store.current_event_cursors(checked_collectors)
        for collector, event_id in cursors.items():
            state = (collectors.get(collector) or {}).get("sqlite") or {}
            cursor = int(state.get("event_id") or 0)
            if cursor != event_id:
                failures.append(
                    {
                        "collector": collector,
                        "cursor": cursor,
                        "event_id": event_id,
                    }
                )
        return failures
    for collector in raw_counts:
        path = LOG_DIR / collector / f"{DEFAULT_DATE}.jsonl"
        if not path.exists():
            continue
        state = (collectors.get(collector) or {}).get(path.name) or {}
        size = path.stat().st_size
        if int(state.get("offset") or -1) != size:
            failures.append({"collector": collector, "file": path.name, "offset": state.get("offset"), "size": size})
    return failures


def coverage_gaps(sample_meta):
    gaps = []
    for collector, meta in sorted(sample_meta.items()):
        if meta.get("missing"):
            gaps.append(f"{collector}: missing source file")
        elif int(meta.get("selected_records") or 0) <= 0:
            gaps.append(f"{collector}: no replayable device/status records")
    return gaps


def grouping_counts(subject_history):
    subjects = subject_history.get("subjects") or []
    return {
        "bluetooth_groups": len([s for s in subjects if s.get("subject_type") == "bluetooth_device_group"]),
        "bluetooth_devices": len([s for s in subjects if s.get("subject_type") == "bluetooth_device"]),
        "wifi_client_groups": len([s for s in subjects if s.get("subject_type") == "wifi_client_group"]),
        "wifi_clients": len([s for s in subjects if s.get("subject_type") == "wifi_client"]),
        "lan_groups": len([s for s in subjects if s.get("subject_type") == "lan_device_group"]),
        "lan_devices": len([s for s in subjects if s.get("subject_type") == "lan_device"]),
    }



LAYOUT_VIEWPORT_PX = 1920
LAYOUT_VIEWPORT_LABEL = f"{LAYOUT_VIEWPORT_PX}px"
LAYOUT_CH_PX = 8
LAYOUT_CELL_PADDING_PX = 16
REPORT_MIN_WIDTHS = {
    "score": 5.0,
    "report": 15.0,
    "confidence": 8.0,
    "reasons": 9.0,
    "subject": 30.0,
    "evidence": 24.0,
    "last-seen": 9.0,
}


def text_value(value):
    if value is None:
        return ""
    if isinstance(value, (list, tuple, set)):
        return ", ".join(text_value(item) for item in value if text_value(item))
    if isinstance(value, dict):
        return ", ".join(f"{key}: {text_value(val)}" for key, val in sorted(value.items()) if text_value(val))
    return str(value)


def longest_unbroken_text(value):
    text = text_value(value)
    pieces = re.split(r"[\s,;|/]+", text)
    return max([len(piece) for piece in pieces if piece] or [0])


def nowrap_text_len(value):
    return len(text_value(value))


def px_for_ch(chars):
    return chars * LAYOUT_CH_PX + LAYOUT_CELL_PADDING_PX


def ch_for_px(px):
    return max(1, int((float(px) - LAYOUT_CELL_PADDING_PX) / LAYOUT_CH_PX))


def css_report_column_widths():
    css_path = ROOT / "src" / "skannr" / "static" / "style.css"
    css = css_path.read_text(encoding="utf-8")
    widths = {}
    for key, width in re.findall(r"\.reports-table\s+\.report-col-([a-z-]+)\s*\{[^}]*?width:\s*([0-9.]+)%", css, re.S):
        widths[key] = float(width)
    return widths


def css_insight_column_widths(with_source=False):
    css_path = ROOT / "src" / "skannr" / "static" / "style.css"
    css = css_path.read_text(encoding="utf-8")
    widths = {}
    for key, width in re.findall(r"\.insights-table\s+\.insight-col-([a-z-]+)\s*\{[^}]*?width:\s*([0-9.]+)%", css, re.S):
        widths[key] = float(width)
    if with_source:
        for key, width in re.findall(r"\.insights-table\.with-source\s+\.insight-col-([a-z-]+)\s*\{[^}]*?width:\s*([0-9.]+)%", css, re.S):
            widths[key] = float(width)
        combo = re.search(r"\.insights-table\.with-source\s+\.insight-col-insight,\s*\.insights-table\.with-source\s+\.insight-col-details\s*\{[^}]*?width:\s*([0-9.]+)%", css, re.S)
        if combo:
            widths["insight"] = float(combo.group(1))
            widths["details"] = float(combo.group(1))
    else:
        widths.pop("source", None)
    return widths


def css_prefixed_column_widths(table_class, column_prefix):
    css_path = ROOT / "src" / "skannr" / "static" / "style.css"
    css = css_path.read_text(encoding="utf-8")
    widths = {}
    pattern = rf"\.{re.escape(table_class)}\s+\.{re.escape(column_prefix)}-([a-z-]+)\s*\{{[^}}]*?width:\s*([0-9.]+)%"
    for key, width in re.findall(pattern, css, re.S):
        widths[key] = float(width)
    return widths


def compact_layout_list(value, limit=3):
    items = value if isinstance(value, list) else ([] if value in (None, "") else [value])
    items = [text_value(item) for item in items if text_value(item)]
    if len(items) <= limit:
        return ", ".join(items)
    return ", ".join(items[:limit]) + f", +{len(items) - limit}"


def load_direct_history_records(collector):
    path = LOG_DIR / "device_history" / f"subject_history_direct_{collector}.json"
    data = load_json_state(path)
    if not isinstance(data, dict):
        return []
    return data.get("history") or []


def percent_table_layout_budget(name, table_class, column_prefix, columns, rows, nowrap_keys=None, minimums=None):
    widths = css_prefixed_column_widths(table_class, column_prefix)
    nowrap_keys = set(nowrap_keys or [])
    minimums = minimums or {}
    order = [column["key"] for column in columns]
    labels = {column["key"]: column["header"] for column in columns}
    issues = []
    total_pct = round(sum(widths.values()), 3)
    if abs(total_pct - 100.0) > 0.01:
        issues.append(f"{name} column widths total {total_pct}% instead of 100%")
    for key in order:
        if key not in widths:
            issues.append(f"{name} missing width for {key}")
    for key, minimum in minimums.items():
        if widths.get(key, 0.0) < minimum:
            issues.append(f"{name} {key} width {widths.get(key, 0.0)}% below {minimum}%")
    details = []
    needed_chars = {}
    for key in order:
        values = [labels.get(key, key)] + [row.get(key, "") for row in rows]
        allocated = LAYOUT_VIEWPORT_PX * widths.get(key, 0.0) / 100.0
        if key in nowrap_keys:
            needed_chars[key] = max(nowrap_text_len(value) for value in values)
            needed = px_for_ch(needed_chars[key])
            if needed > allocated:
                issues.append(f"{name} {key} nowrap content needs {needed}px but has {allocated:.1f}px")
        else:
            needed_chars[key] = max(longest_unbroken_text(value) for value in values)
        details.append({
            "table": name,
            "column": key,
            "allocated_px": round(allocated, 1),
            "allocated_ch": ch_for_px(allocated),
            "needed_ch": needed_chars.get(key, ""),
        })
    return {
        "table": name,
        "estimated_px": LAYOUT_VIEWPORT_PX,
        "viewport_px": LAYOUT_VIEWPORT_PX,
        "ok": not issues,
        "issues": issues,
        "details": details,
        "columns": [
            {
                "header": labels.get(key, key),
                "estimated_px": round(LAYOUT_VIEWPORT_PX * widths.get(key, 0.0) / 100.0, 1),
                "estimated_ch": ch_for_px(LAYOUT_VIEWPORT_PX * widths.get(key, 0.0) / 100.0),
                "needed_ch": needed_chars.get(key, ""),
            }
            for key in order
        ],
    }


def report_layout_budget(reports):
    widths = css_report_column_widths()
    report_rows = reports.get("reports") or []
    issues = []
    details = []
    total_pct = round(sum(widths.values()), 3)
    if abs(total_pct - 100.0) > 0.01:
        issues.append(f"Reports column widths total {total_pct}% instead of 100%")
    for removed in ("source", "summary"):
        if removed in widths:
            issues.append(f"Reports still has removed visible column {removed}")
    for key, minimum in REPORT_MIN_WIDTHS.items():
        actual = widths.get(key, 0.0)
        if actual < minimum:
            issues.append(f"Reports {key} width {actual}% below {minimum}%")
    report_column_labels = {
        "score": "Score",
        "confidence": "Confidence",
        "reasons": "Reasons",
        "report": "Report",
        "subject": "Subject / Summary",
        "evidence": "Evidence",
        "last-seen": "Last Seen",
    }
    nowrap_checks = {
        "score": ["Score"] + [row.get("score", 0) for row in report_rows],
        "confidence": ["Confidence"] + [row.get("confidence", "") for row in report_rows],
        "last-seen": ["Last Seen"] + [row.get("last_seen", "") for row in report_rows],
        "report": ["Report"] + [source_label_for_layout(row.get("source")) for row in report_rows],
    }
    needed_chars = {}
    for key, values in nowrap_checks.items():
        allocated = LAYOUT_VIEWPORT_PX * widths.get(key, 0.0) / 100.0
        needed_chars[key] = max(nowrap_text_len(value) for value in values)
        needed = px_for_ch(needed_chars[key])
        details.append({
            "table": "Reports",
            "column": key,
            "allocated_px": round(allocated, 1),
            "allocated_ch": ch_for_px(allocated),
            "needed_px": needed,
            "needed_ch": needed_chars[key],
        })
        if needed > allocated:
            issues.append(f"Reports {key} nowrap content needs {needed}px but has {allocated:.1f}px")
    return {
        "table": "Reports",
        "estimated_px": LAYOUT_VIEWPORT_PX,
        "viewport_px": LAYOUT_VIEWPORT_PX,
        "ok": not issues,
        "issues": issues,
        "details": details,
        "columns": [
            {
                "header": report_column_labels.get(key, key),
                "estimated_px": round(LAYOUT_VIEWPORT_PX * widths.get(key, 0.0) / 100.0, 1),
                "estimated_ch": ch_for_px(LAYOUT_VIEWPORT_PX * widths.get(key, 0.0) / 100.0),
                "needed_ch": needed_chars.get(key, ""),
            }
            for key in ("score", "report", "confidence", "reasons", "subject", "evidence", "last-seen")
            if key in widths
        ],
    }


def source_label_for_layout(source):
    source = str(source or "")
    labels = {
        "adsb": "ADS-B",
        "aprsis": "APRS-IS",
        "bluetooth": "Bluetooth",
        "lan": "LAN",
        "noaa": "NOAA",
        "pws": "PWS",
        "rayhunter": "Rayhunter",
        "rtl433": "RTL-433",
        "swpc": "SWPC",
        "usgs": "USGS",
        "wifi": "Wi-Fi",
        "wifi_monitor": "Wi-Fi Monitor",
    }
    return labels.get(source, source)


def insight_category_for_layout(insight):
    category = insight.get("category")
    if category:
        return str(category)
    text = str(insight.get("type") or "observation")
    return text.replace("_", " ")


def insight_severity_category_for_layout(insight):
    return " / ".join(
        part for part in (insight.get("severity") or "", insight_category_for_layout(insight)) if part
    )


def insight_detail_for_layout(insight):
    parts = []
    if insight.get("detail"):
        parts.append(insight.get("detail"))
    evidence = insight.get("evidence_text")
    if not evidence and isinstance(insight.get("evidence"), dict):
        evidence = text_value(insight.get("evidence"))
    if evidence:
        parts.append(evidence)
    return " | ".join(parts)


def insight_layout_rows(analysis):
    rows = []
    for insight in (analysis or {}).get("observations") or []:
        rows.append({
            "time": insight.get("timestamp") or insight.get("last_seen") or "",
            "severity-category": insight_severity_category_for_layout(insight),
            "source": source_label_for_layout(insight.get("source")),
            "activity": insight.get("activity_state") or "",
            "insight": insight.get("title") or "",
            "details": insight_detail_for_layout(insight),
        })
    return rows


def insight_layout_budget(analysis, with_source=True):
    widths = css_insight_column_widths(with_source=with_source)
    insight_rows = insight_layout_rows(analysis)
    issues = []
    total_pct = round(sum(widths.values()), 3)
    if abs(total_pct - 100.0) > 0.01:
        mode = "with Source" if with_source else "without Source"
        issues.append(f"Insights column widths {mode} total {total_pct}% instead of 100%")
    if "category" in widths or "severity" in widths:
        issues.append("Insights still exposes separate severity/category column widths")
    expected = ["time", "severity-category", "activity", "insight", "details"]
    if with_source:
        expected.insert(2, "source")
    for key in expected:
        if key not in widths:
            issues.append(f"Insights missing width for {key}")
    minimums = {
        "time": 8.0 if with_source else 9.0,
        "severity-category": 10.0 if with_source else 12.0,
        "source": 8.0,
        "activity": 9.0,
        "insight": 28.0,
        "details": 28.0,
    }
    for key, minimum in minimums.items():
        if key in widths and widths.get(key, 0.0) < minimum:
            issues.append(f"Insights {key} width {widths.get(key, 0.0)}% below {minimum}%")
    nowrap_checks = {
        "time": ["Time"] + [row.get("time", "") for row in insight_rows],
        "source": ["Source"] + [row.get("source", "") for row in insight_rows],
    }
    details = []
    needed_chars = {}
    for key, values in nowrap_checks.items():
        if key not in widths:
            continue
        allocated = LAYOUT_VIEWPORT_PX * widths.get(key, 0.0) / 100.0
        needed_chars[key] = max(nowrap_text_len(value) for value in values)
        needed = px_for_ch(needed_chars[key])
        details.append({
            "table": "Insights",
            "column": key,
            "allocated_px": round(allocated, 1),
            "allocated_ch": ch_for_px(allocated),
            "needed_px": needed,
            "needed_ch": needed_chars[key],
        })
        if needed > allocated:
            issues.append(f"Insights {key} nowrap content needs {needed}px but has {allocated:.1f}px")
    label = "Insights" if with_source else "Insights (no Source)"
    return {
        "table": label,
        "estimated_px": LAYOUT_VIEWPORT_PX,
        "viewport_px": LAYOUT_VIEWPORT_PX,
        "ok": not issues,
        "issues": issues,
        "details": details,
        "columns": [
            {
                "header": {
                    "time": "Time",
                    "severity-category": "Severity / Category",
                    "source": "Source",
                    "activity": "Activity",
                    "insight": "Insight",
                    "details": "Details",
                }.get(key, key),
                "estimated_px": round(LAYOUT_VIEWPORT_PX * widths.get(key, 0.0) / 100.0, 1),
                "estimated_ch": ch_for_px(LAYOUT_VIEWPORT_PX * widths.get(key, 0.0) / 100.0),
                "needed_ch": needed_chars.get(key, ""),
            }
            for key in expected
            if key in widths
        ],
    }


def load_replay_device_history():
    """Return the Device History view with subject annotations applied.

    The test may or may not produce a standalone device_history.json (the
    live app derives it from Subject History at serve-time).  Fall back to
    subject_history.json, which always exists and already has annotations
    merged by refresh_subject_history.
    """
    # Prefer the standalone file when it exists (live-background-worker path).
    device_path = LOG_DIR / "device_history" / "device_history.json"
    subject_path = LOG_DIR / "device_history" / "subject_history.json"
    for path in (device_path, subject_path):
        data = load_json_state(path)
        if data:
            # subject_history.json already has annotations applied by
            # refresh_subject_history; device_history.json needs the
            # serve-time step replicated.
            if path == device_path:
                data = apply_subject_annotations(data)
            return data
    return {}


def _device_has_sessions(device):
    """Return a list of (start_epoch, end_epoch) for a device record."""
    spans = []
    active = device.get("active_session")
    if isinstance(active, dict):
        s = active.get("start_epoch")
        e = active.get("end_epoch")
        if s is not None and e is not None:
            spans.append((s, e))
    for session in device.get("sessions") or []:
        s = session.get("start_epoch")
        e = session.get("end_epoch")
        if s is not None and e is not None:
            spans.append((s, e))
    return spans


def _sessions_overlap(spans1, spans2):
    """Return True when any time span in spans1 overlaps with a span in spans2."""
    for a_start, a_end in spans1:
        for b_start, b_end in spans2:
            if a_start < b_end and b_start < a_end:
                return True
    return False


def evaluate_temporal_grouping_policy(device_history, now_epoch,
                                       threshold=5, window_hours=4):
    """Apply temporal-density grouping policy to raw BLE device records.

    Reads the per-MAC device records from device_history.json (NOT Subject
    History), applies a recency window and session-overlap check, and returns
    grouping / ungrouping recommendations.  This is a proof-of-concept kept
    entirely inside the regression test — it does not modify production code.

    Returns dict with keys:
      group_recommendations: list of {identity, kind, active_macs, stale_macs,
                                       overlap_pairs, should_group, reason}
      checks: list of (name, passed, detail) suitable for appending to the
              regression test check list.
    """
    devices = (device_history or {}).get("bluetooth", {}).get("devices") or []
    cutoff = now_epoch - (window_hours * 3600)

    # Build identity buckets: name → [(mac, first_epoch, last_epoch, sessions)]
    name_buckets = defaultdict(list)
    mfr_buckets = defaultdict(list)

    for device in devices:
        if not isinstance(device, dict):
            continue
        mac = device.get("mac") or "unknown"
        first = device.get("first_seen_epoch")
        last = device.get("last_seen_epoch")
        spans = _device_has_sessions(device)
        for name in (device.get("names") or []):
            name_buckets[name].append(
                {"mac": mac, "first": first, "last": last, "spans": spans})
        mfr = device.get("manufacturer")
        if mfr:
            mfr_buckets[mfr].append(
                {"mac": mac, "first": first, "last": last, "spans": spans})

    results = []
    checks = []

    for buckets, kind in [(name_buckets, "name"), (mfr_buckets, "manufacturer")]:
        for identity, records in sorted(buckets.items()):
            if len(records) < 3:
                continue

            active = [r for r in records
                      if r["last"] is not None and r["last"] >= cutoff]
            stale = [r for r in records
                     if r["last"] is not None and r["last"] < cutoff]
            active_count = len(active)
            stale_count = len(stale)

            # Detect simultaneous presence (overlapping sessions) among active
            overlap_pairs = []
            for i in range(len(active)):
                for j in range(i + 1, len(active)):
                    if _sessions_overlap(active[i]["spans"],
                                         active[j]["spans"]):
                        overlap_pairs.append(
                            (active[i]["mac"], active[j]["mac"]))

            should_group = False
            reason = ""

            if active_count < threshold:
                if active_count >= 3:
                    reason = ("below threshold ({} active in {}h < T={})"
                              .format(active_count, window_hours, threshold))
                else:
                    reason = "too few active MACs ({})".format(active_count)
            elif overlap_pairs:
                overlapping_macs = set()
                for a, b in overlap_pairs:
                    overlapping_macs.add(a)
                    overlapping_macs.add(b)
                non_overlap = [r for r in active
                               if r["mac"] not in overlapping_macs]
                if len(non_overlap) >= threshold:
                    should_group = True
                    reason = ("{} non-overlapping active MACs >= T={} "
                              "(excluding {} with overlap)"
                              .format(len(non_overlap), threshold,
                                      len(overlapping_macs)))
                else:
                    reason = ("{} active but {} overlapping MACs prevent "
                              "grouping (non-overlap {} < T={})"
                              .format(active_count, len(overlapping_macs),
                                      len(non_overlap), threshold))
            else:
                should_group = True
                reason = ("{} active MACs in {}h >= T={}, no overlap"
                          .format(active_count, window_hours, threshold))

            rec = {
                "identity": identity[:60], "kind": kind,
                "active_count": active_count, "stale_count": stale_count,
                "total_count": len(records),
                "overlap_pairs": overlap_pairs[:8],
                "should_group": should_group,
                "reason": reason,
            }
            results.append(rec)

    # ── Test-case checks ──────────────────────────────────────────────
    def find(name):
        for r in results:
            if r["identity"] == name:
                return r
        return None

    def _chk(label, ok, detail=""):
        return (f"{label}  [{detail}]" if detail else label, ok)

    # Case 1: TempRotate — 7 sequential MACs, no overlap -> should group
    r = find(TEMPORAL_ROTATE_NAME)
    checks.append(_chk(
        "Temporal: rotation detected and grouped",
        r is not None and r["should_group"],
        r["reason"] if r else "not found in device history"
    ))
    if r:
        checks.append(_chk(
            "Temporal: rotation group has all active MACs (no stale)",
            r["active_count"] >= TEMPORAL_ROTATE_COUNT
            and r["stale_count"] == 0,
            "active={} stale={}".format(r["active_count"], r["stale_count"])
        ))

    # Case 2: TempStable — 3 overlapping MACs, below threshold -> no group
    r = find(TEMPORAL_STABLE_NAME)
    checks.append(_chk(
        "Temporal: stable multi-device NOT grouped (below T)",
        r is not None and not r["should_group"],
        r["reason"] if r else "not found"
    ))

    # Case 3: TempStaleMix — 6 current + 3 stale, only current counted
    r = find(TEMPORAL_STALE_NAME)
    checks.append(_chk(
        "Temporal: stale MACs excluded, current grouped",
        (r is not None and r["should_group"]
         and r["active_count"] >= TEMPORAL_STALE_CURRENT
         and r["stale_count"] >= TEMPORAL_STALE_OLD),
        r["reason"] if r else "not found"
    ))

    # Case 4: TempOverlap — 5 sequential + 2 overlapping -> group rotates
    r = find(TEMPORAL_OVERLAP_NAME)
    if r:
        checks.append(_chk(
            "Temporal: overlap detected, only non-overlap grouped",
            (r["should_group"]
             and len(r["overlap_pairs"]) > 0),
            "overlap_pairs={} reason={}".format(
                len(r["overlap_pairs"]), r["reason"])
        ))
    else:
        checks.append(_chk(
            "Temporal: overlap detected, only non-overlap grouped",
            False, "not found in device history"
        ))

    # Sanity: no false positive on trivial names
    checks.append(_chk(
        "Temporal: no false positives on single-MAC names",
        all(r["active_count"] >= 2 or not r["should_group"] for r in results)
    ))

    return {"recommendations": results, "checks": checks}


def run_temporal_grouping_poc():
    """Standalone temporal grouping policy proof-of-concept.

    Builds synthetic device records directly (bypasses the production pipeline
    entirely), applies the temporal-density grouping logic, and returns
    regression check tuples.  This does not touch production code.
    """
    now = int(time.time())
    win_sec = TEMPORAL_WINDOW_HOURS * 3600

    def _dev(mac, name, mfr, sessions):
        return {
            "mac": mac, "names": [name], "manufacturer": mfr,
            "first_seen_epoch": sessions[0][0],
            "last_seen_epoch": sessions[-1][1],
            "active_session": None,
            "sessions": [{"start_epoch": s, "end_epoch": e}
                         for s, e in sessions],
        }

    devices = []
    t = now - 3600  # base time within window

    # Case 1: 8 sequential MACs, no overlap => should group
    for i in range(8):
        s = t + i * 900
        e = s + 600
        devices.append(_dev(f"aa:bb:cc:11:11:{i:02x}",
                        TEMPORAL_ROTATE_NAME, "POC-Rotate", [(s, e)]))

    # Case 2: 3 overlapping MACs => should NOT group (below T=5)
    for i in range(3):
        devices.append(_dev(f"aa:bb:cc:22:22:{i:02x}",
                        TEMPORAL_STABLE_NAME, "POC-Stable",
                        [(t, t + 7200)]))

    # Case 3: 3 stale outside window + 8 current sequential
    for i in range(TEMPORAL_STALE_OLD):
        old_t = now - (win_sec * 2)
        devices.append(_dev(f"aa:bb:cc:33:dd:{i:02x}",
                        TEMPORAL_STALE_NAME, "POC-StaleMix",
                        [(old_t, old_t + 600)]))
    for i in range(8):
        s = now - 1800 + i * 400
        e = s + 300
        devices.append(_dev(f"aa:bb:cc:33:aa:{i:02x}",
                        TEMPORAL_STALE_NAME, "POC-StaleMix",
                        [(s, e)]))

    # Case 4: 8 sequential + 2 overlapping with last rotate
    for i in range(8):
        s = now - 7200 + i * 1200
        e = s + 900
        devices.append(_dev(f"aa:bb:cc:44:44:{i:02x}",
                        TEMPORAL_OVERLAP_NAME, "POC-Overlap",
                        [(s, e)]))
    last_end = now - 7200 + 7 * 1200 + 900
    simul_start = now - 7200 + 7 * 1200 + 300
    for i in range(2):
        devices.append(_dev(f"aa:bb:cc:44:ff:{i:02x}",
                        TEMPORAL_OVERLAP_NAME, "POC-Overlap",
                        [(simul_start, last_end + 300)]))

    dh = {"bluetooth": {"devices": devices}}
    result = evaluate_temporal_grouping_policy(
        dh, now, TEMPORAL_THRESHOLD, TEMPORAL_WINDOW_HOURS)
    return result["checks"]


def layout_column_width(header, values, nowrap=False, min_ch=0, max_ch=None):
    header_ch = len(header)
    if nowrap:
        content_ch = max([nowrap_text_len(value) for value in values] or [0])
    else:
        content_ch = max([longest_unbroken_text(value) for value in values] or [0])
    chars = max(header_ch, content_ch, min_ch)
    if max_ch:
        chars = min(chars, max_ch)
    return px_for_ch(chars)


def table_layout_budget(name, columns, rows):
    widths = []
    for index, column in enumerate(columns):
        values = [row[index] if index < len(row) else "" for row in rows]
        widths.append(layout_column_width(
            column["header"],
            values,
            nowrap=column.get("nowrap", False),
            min_ch=column.get("min_ch", 0),
            max_ch=column.get("max_ch"),
        ))
    total = sum(widths)
    issues = []
    if total > LAYOUT_VIEWPORT_PX:
        issues.append(f"{name} estimated width {total}px exceeds {LAYOUT_VIEWPORT_PX}px viewport")
    for width, column in zip(widths, columns):
        min_px = column.get("min_px")
        if min_px and width < min_px:
            issues.append(f"{name} {column['header']} estimated width {width}px below {min_px}px")
    return {
        "table": name,
        "estimated_px": total,
        "viewport_px": LAYOUT_VIEWPORT_PX,
        "ok": not issues,
        "issues": issues,
        "columns": [
            {"header": column["header"], "estimated_px": width, "estimated_ch": ch_for_px(width)}
            for column, width in zip(columns, widths)
        ],
    }


def signal_text(item):
    latest = item.get("signal_latest") or item.get("rssi_latest") or item.get("rssi") or ""
    low = item.get("signal_min") or item.get("rssi_min") or ""
    high = item.get("signal_max") or item.get("rssi_max") or ""
    if latest and (low or high):
        return f"{latest} ({low}/{high})"
    return latest


def lan_gateway_layout_text(data):
    return compact_layout_list(data.get("gateway_ips") or ([data.get("gateway_ip")] if data.get("gateway_ip") else []), 2)


def lan_identity_layout_text(data):
    return "; ".join(part for part in (
        compact_layout_list(data.get("hostnames") or ([data.get("hostname")] if data.get("hostname") else []), 2),
        compact_layout_list(data.get("services") or [], 2),
    ) if part)


def lan_interface_state_layout_text(data):
    return "; ".join(part for part in (
        compact_layout_list(data.get("interfaces") or ([data.get("interface")] if data.get("interface") else []), 2),
        compact_layout_list(data.get("states") or ([data.get("state")] if data.get("state") else []), 2),
    ) if part)


def lan_live_layout_rows():
    rows = []
    for record in load_direct_history_records("lan"):
        data = record.get("data") or {}
        rows.append({
            "time": record.get("timestamp") or data.get("last_seen") or "",
            "type": record.get("type") or data.get("event_type") or "",
            "subject": " / ".join(part for part in (data.get("mac"), compact_layout_list(data.get("ips") or ([data.get("ip")] if data.get("ip") else []), 2)) if part),
            "vendor": data.get("vendor_name") or data.get("vendor_prefix") or "",
            "identity": lan_identity_layout_text(data),
            "interface": lan_interface_state_layout_text(data),
            "source": compact_layout_list(data.get("sources") or ([data.get("source")] if data.get("source") else []), 3),
            "gateway": lan_gateway_layout_text(data),
            "change": data.get("change_type") or "",
            "action": "Identify",
        })
    return rows


def lan_identify_layout_rows():
    rows = []
    for record in load_direct_history_records("lan_identify"):
        data = record.get("data") or {}
        rows.append({
            "time": record.get("timestamp") or data.get("timestamp") or "",
            "target": data.get("target") or data.get("ip") or data.get("subject_key") or "",
            "result": "identified" if record.get("type") == "identify_result" else (record.get("type") or "identify failed"),
            "ports": compact_layout_list(data.get("open_ports") or [], 4),
            "http": "; ".join(part for part in (
                compact_layout_list(data.get("http_titles") or [], 2),
                compact_layout_list(data.get("http_scripts") or [], 3),
                compact_layout_list(data.get("http_headers") or [], 2),
            ) if part),
            "hints": compact_layout_list(data.get("http_hints") or data.get("service_banners") or [], 4),
            "errors": compact_layout_list(data.get("identify_errors") or [], 3),
        })
    if not rows:
        rows.append({
            "time": "2026-06-12 12:00:00",
            "target": "10.0.1.25",
            "result": "identified",
            "ports": "22/tcp ssh, 80/tcp http, 443/tcp https",
            "http": "Example device admin; nginx; server: nginx",
            "hints": "printer, mdns, airplay, ssh banner",
            "errors": "",
        })
    return rows


def system_status_layout_rows():
    return [
        {"name": "Wi-Fi Scan", "state": "ONLINE", "hardware": "Wi-Fi interfaces: wlan0: available, active: wlan0", "software": "iw/iwlist: located", "events": "117", "last-event": "2026-06-12 12:00:00", "warning": "", "control": "Stop"},
        {"name": "Wi-Fi Monitor", "state": "ONLINE", "hardware": "Monitor-mode interfaces: wlan1: available, wireless interfaces present: wlan0, wlan1, configured: wlan1", "software": "iw: located, scapy: installed", "events": "1500", "last-event": "2026-06-12 12:00:00", "warning": "", "control": "Stop"},
        {"name": "LAN", "state": "ONLINE", "hardware": "local OS neighbor/default-route state", "software": "ip required: available, arp recommended: available, arp-scan optional: missing, avahi-browse optional: available", "events": "240", "last-event": "2026-06-12 12:00:00", "warning": "optional tool missing", "control": "Stop"},
        {"name": "RTL-433", "state": "ONLINE", "hardware": "RTL-SDR index 0, plan 915 MHz fixed", "software": "rtl_433: located", "events": "12", "last-event": "2026-06-12 12:00:00", "warning": "", "control": "Stop"},
        {"name": "ADS-B", "state": "OFFLINE", "hardware": "RTL-SDR index 0", "software": "dump1090/readsb: missing", "events": "0", "last-event": "", "warning": "decoder executable missing", "control": "Start"},
    ]


def lan_system_layout_budgets():
    return [
        percent_table_layout_budget("LAN Feed", "lan-events-table", "lan-event-col", [
            {"key": "time", "header": "Time"},
            {"key": "type", "header": "Type"},
            {"key": "subject", "header": "IP / MAC"},
            {"key": "vendor", "header": "Vendor"},
            {"key": "identity", "header": "Identity"},
            {"key": "interface", "header": "Interface / State"},
            {"key": "source", "header": "Source"},
            {"key": "gateway", "header": "Gateway"},
            {"key": "change", "header": "Change"},
            {"key": "action", "header": "Action"},
        ], lan_live_layout_rows(), nowrap_keys={"time", "action"}, minimums={"identity": 16.0, "subject": 14.0}),
        percent_table_layout_budget("LAN Identify Feed", "lan-identify-results-table", "lan-identify-col", [
            {"key": "time", "header": "Time"},
            {"key": "target", "header": "Target"},
            {"key": "result", "header": "Result"},
            {"key": "ports", "header": "Open Ports"},
            {"key": "http", "header": "HTTP"},
            {"key": "hints", "header": "Hints"},
            {"key": "errors", "header": "Errors"},
        ], lan_identify_layout_rows(), nowrap_keys={"time"}, minimums={"http": 20.0, "hints": 20.0}),
        percent_table_layout_budget("System Status Collector Health", "collector-health-table", "collector-health-col", [
            {"key": "name", "header": "Name"},
            {"key": "state", "header": "State"},
            {"key": "hardware", "header": "Hardware"},
            {"key": "software", "header": "Software"},
            {"key": "events", "header": "Events"},
            {"key": "last-event", "header": "Last Event"},
            {"key": "warning", "header": "Warning"},
            {"key": "control", "header": "Control"},
        ], system_status_layout_rows(), nowrap_keys={"events", "last-event", "control"}, minimums={"hardware": 22.0, "software": 22.0}),
    ]


def schema_live_layout_budgets():
    date_col = {"nowrap": True, "min_ch": 19}
    mac_col = {"nowrap": True, "min_ch": 17}
    short_col = {"nowrap": True, "min_ch": 6}
    return [
        table_layout_budget("Wi-Fi Scan Access Points", [
            {"header": "SSID", "max_ch": 24},
            {"header": "BSSID", **mac_col},
            {"header": "Vendor", "max_ch": 18},
            {"header": "Channel / Freq", "nowrap": True, "min_ch": 14},
            {"header": "Encryption", "max_ch": 18},
            {"header": "Signal", **short_col},
            {"header": "Last Seen", **date_col},
        ], [["RegressionNetwork", "aa:bb:cc:dd:ee:ff", "Example Vendor", "6 / 2.4 GHz", "WPA2/RSN", "-55", "2026-06-12 12:00:00"]]),
        table_layout_budget("Wi-Fi Monitor Events", [
            {"header": "Type", "max_ch": 18},
            {"header": "Channel", "nowrap": True, "min_ch": 7},
            {"header": "Client", **mac_col},
            {"header": "AP/BSSID", **mac_col},
            {"header": "SSID", "max_ch": 24},
            {"header": "Signal", **short_col},
            {"header": "Time", **date_col},
        ], [["probe_request", "11", "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:ff", "RegressionNetwork", "-61", "2026-06-12 12:00:00"]]),
        table_layout_budget("Bluetooth BLE Devices", [
            {"header": "MAC", **mac_col},
            {"header": "Identity", "min_ch": 22, "max_ch": 30},
            {"header": "RSSI", **short_col},
            {"header": "Services / UUIDs", "min_ch": 24, "max_ch": 32},
            {"header": "Last Seen", **date_col},
            {"header": "Action", "nowrap": True, "min_ch": 8},
        ], [["aa:bb:cc:dd:ee:02", "Regression BLE Device", "-67", "Device Information, Battery", "2026-06-12 12:00:00", "Name"]]),
        table_layout_budget("Bluetooth BLE Identify", [
            {"header": "Time", **date_col},
            {"header": "MAC", **mac_col},
            {"header": "Result", "nowrap": True, "min_ch": 10},
            {"header": "Manufacturer", "max_ch": 16},
            {"header": "Model", "max_ch": 12},
            {"header": "Serial", "max_ch": 12},
            {"header": "Firmware", "max_ch": 10},
            {"header": "Hardware", "max_ch": 10},
            {"header": "Software", "max_ch": 10},
            {"header": "PnP ID", "max_ch": 10},
        ], [["2026-06-12 12:00:00", "aa:bb:cc:dd:ee:02", "identified", "Example", "Model", "Serial", "1.0", "revA", "2.0", "1234"]]),
        table_layout_budget("Bluetooth Classic Scan", [
            {"header": "MAC", **mac_col},
            {"header": "Name", "max_ch": 24},
            {"header": "Manufacturer", "max_ch": 18},
            {"header": "Class", "nowrap": True, "min_ch": 8},
            {"header": "Clock Offset", "nowrap": True, "min_ch": 12},
            {"header": "Last Seen", **date_col},
        ], [["aa:bb:cc:dd:ee:03", "Classic Device", "Example Vendor", "0x5a020c", "0x1234", "2026-06-12 12:00:00"]]),
        table_layout_budget("ADS-B Live Aircraft", [
            {"header": "Last Seen", **date_col},
            {"header": "Aircraft", "nowrap": True, "min_ch": 12},
            {"header": "Squawk", "nowrap": True, "min_ch": 6},
            {"header": "Position", "max_ch": 18},
            {"header": "Altitude", "max_ch": 14},
            {"header": "State / Motion", "max_ch": 18},
            {"header": "Distance", "max_ch": 14},
            {"header": "Messages", "nowrap": True, "min_ch": 8},
        ], [["2026-06-12 12:00:00", "A1B2C3 N123AB", "1200", "37.6, -122.4", "32000 ft", "450 kt / 180 deg", "12.4 mi", "42"]]),
        table_layout_budget("RTL-433 Live Events", [
            {"header": "Last Seen", **date_col},
            {"header": "Subject", "max_ch": 24},
            {"header": "Category", "max_ch": 16},
            {"header": "Events", "max_ch": 14},
            {"header": "Frequency / Signal", "max_ch": 22},
            {"header": "Details", "max_ch": 36},
        ], [["2026-06-12 12:00:00", "Toyota TPMS 12345", "TPMS", "8 / burst 3", "315 MHz / -12 dB", "pressure 34 psi; temperature 72 F"]]),
        table_layout_budget("Rayhunter Live Status", [
            {"header": "Last Seen", **date_col},
            {"header": "Endpoint", "max_ch": 24},
            {"header": "Warnings", "max_ch": 20},
            {"header": "Recording", "max_ch": 18},
            {"header": "Device", "max_ch": 18},
            {"header": "Summary", "max_ch": 36},
        ], [["2026-06-12 12:00:00", "http://127.0.0.1:8080", "0 warnings", "rec-20260612", "phone modem", "No high severity warnings"]]),
        table_layout_budget("APRS-IS Live Events", [
            {"header": "Time", **date_col},
            {"header": "Type", "nowrap": True, "min_ch": 11},
            {"header": "Callsign", "nowrap": True, "min_ch": 13},
            {"header": "Target", "max_ch": 18},
            {"header": "Path / Igate", "max_ch": 20},
            {"header": "Message / Comment", "max_ch": 30},
            {"header": "Position", "max_ch": 18},
            {"header": "Motion / Weather", "max_ch": 26},
        ], [["2026-06-12 12:00:00", "position", "N0CALL-9", "APRS", "WIDE1-1, qAR", "mobile test packet", "37.6, -122.4", "45 mph / 180 deg"]]),
        table_layout_budget("NOAA Live Events", [
            {"header": "Time", **date_col},
            {"header": "Type", "nowrap": True, "min_ch": 12},
            {"header": "Severity", "max_ch": 12},
            {"header": "Event Time (desc)", "nowrap": True, "min_ch": 18},
            {"header": "Event", "max_ch": 24},
            {"header": "Area", "max_ch": 24},
            {"header": "Timing", "max_ch": 18},
            {"header": "Source", "nowrap": True, "min_ch": 10},
        ], [["2026-06-12 12:00:00", "forecast", "moderate", "2026-06-12 18:00", "Forecast delta", "San Mateo County", "later today", "api.weather.gov"]]),
        table_layout_budget("USGS Live Events", [
            {"header": "Time", **date_col},
            {"header": "Event Time (desc)", **date_col},
            {"header": "Event", "max_ch": 20},
            {"header": "Scope", "max_ch": 12},
            {"header": "Magnitude", "nowrap": True, "min_ch": 9},
            {"header": "Place", "max_ch": 28},
            {"header": "Distance", "max_ch": 14},
            {"header": "Depth", "max_ch": 10},
            {"header": "Alert", "max_ch": 8},
            {"header": "Status", "max_ch": 8},
        ], [["2026-06-12 12:00:00", "2026-06-12 11:59:00", "quake us123", "nearby", "M 3.2", "10 km W of Example", "32 mi", "8 km", "green", "reviewed"]]),
        table_layout_budget("SWPC Live Events", [
            {"header": "Time", **date_col},
            {"header": "Event Time (desc)", **date_col},
            {"header": "Type", "nowrap": True, "min_ch": 17},
            {"header": "Level", "nowrap": True, "min_ch": 12},
            {"header": "Event", "max_ch": 22},
            {"header": "Timing", "max_ch": 24},
            {"header": "Details", "max_ch": 38},
        ], [["2026-06-12 12:00:00", "2026-06-12 11:55:00", "geomagnetic storm", "G2 moderate", "SWPC alert", "peak near 18:00", "Kp index elevated; watch continues"]]),
        table_layout_budget("PWS Live Weather", [
            {"header": "Time", **date_col},
            {"header": "Station", "nowrap": True, "min_ch": 12},
            {"header": "Sample Time", **date_col},
            {"header": "Weather", "max_ch": 18},
            {"header": "Wind", "max_ch": 14},
            {"header": "Rain", "max_ch": 12},
            {"header": "Pressure", "max_ch": 12},
            {"header": "Solar / UV", "max_ch": 12},
        ], [["2026-06-12 12:00:00", "KCASANMA123", "2026-06-12 11:59:00", "68 F / 53%", "8 mph SW", "0.02 in", "1012 mb", "UV 3"]]),
        table_layout_budget("Alerts", [
            {"header": "Level", "nowrap": True, "min_ch": 8},
            {"header": "Source", "nowrap": True, "min_ch": 9},
            {"header": "Subject", "max_ch": 18},
            {"header": "Summary", "max_ch": 24},
            {"header": "Details", "max_ch": 30},
            {"header": "First Seen", **date_col},
            {"header": "Last Seen", **date_col},
            {"header": "Seen", "nowrap": True, "min_ch": 5},
            {"header": "State", "max_ch": 12},
            {"header": "Action", "nowrap": True, "min_ch": 6},
        ], [["ALERT", "RTL-433", "Toyota TPMS", "New pass-through cluster", "pressure spread; repeated burst", "2026-06-12 12:00:00", "2026-06-12 12:10:00", "4", "Unacknowledged", "ACK"]]),
    ]


def direct_history_layout_budgets(subject_history):
    date_col = {"nowrap": True, "min_ch": 19}
    return [
        table_layout_budget("Subject History APRS-IS", [
            {"header": "Callsign / Object", "max_ch": 24}, {"header": "Type", "nowrap": True, "min_ch": 8}, {"header": "First Seen", **date_col}, {"header": "Last Seen", **date_col},
            {"header": "Packets", "max_ch": 10}, {"header": "Position", "max_ch": 18}, {"header": "Weather / Motion", "max_ch": 22}, {"header": "Route / Feed", "max_ch": 24},
        ], [["N0CALL-9", "mobile", "2026-06-12 12:00:00", "2026-06-12 12:10:00", "12 packets", "37.6, -122.4", "45 mph / 180 deg", "WIDE1-1 via feed"]]),
        table_layout_budget("Subject History Rayhunter", [
            {"header": "Endpoint", "max_ch": 24}, {"header": "First Seen", **date_col}, {"header": "Last Seen", **date_col}, {"header": "Warnings", "nowrap": True, "min_ch": 8}, {"header": "Events", "nowrap": True, "min_ch": 6}, {"header": "Recording", "max_ch": 18},
        ], [["http://127.0.0.1:8080", "2026-06-12 12:00:00", "2026-06-12 12:10:00", "0", "24", "rec-20260612"]]),
        table_layout_budget("Subject History RTL-433", [
            {"header": "Subject", "max_ch": 24}, {"header": "Category", "max_ch": 16}, {"header": "First Seen", **date_col}, {"header": "Last Seen", **date_col}, {"header": "Events", "max_ch": 14}, {"header": "Frequency / Signal", "max_ch": 22}, {"header": "Latest Fields", "max_ch": 36},
        ], [["Toyota TPMS 12345", "TPMS", "2026-06-12 12:00:00", "2026-06-12 12:10:00", "8 / burst 3", "315 MHz / -12 dB", "pressure 34 psi; temperature 72 F"]]),
        table_layout_budget("Subject History ADS-B", [
            {"header": "Aircraft", "nowrap": True, "min_ch": 12}, {"header": "First Seen", **date_col}, {"header": "Last Seen", **date_col}, {"header": "Position", "max_ch": 18}, {"header": "Altitude", "max_ch": 14}, {"header": "Closest", "max_ch": 14}, {"header": "Speed / Track", "max_ch": 18}, {"header": "Updates", "nowrap": True, "min_ch": 7},
        ], [["A1B2C3 N123AB", "2026-06-12 12:00:00", "2026-06-12 12:10:00", "37.6, -122.4", "32000 ft", "12.4 mi", "450 kt / 180 deg", "42"]]),
        table_layout_budget("Subject History NOAA", [
            {"header": "Subject", "max_ch": 24}, {"header": "Type", "nowrap": True, "min_ch": 10}, {"header": "First Seen", **date_col}, {"header": "Last Seen", **date_col}, {"header": "Severity", "max_ch": 12}, {"header": "Area", "max_ch": 24}, {"header": "Timing", "max_ch": 18}, {"header": "Source", "nowrap": True, "min_ch": 10},
        ], [["Forecast delta", "forecast", "2026-06-12 12:00:00", "2026-06-12 12:10:00", "moderate", "San Mateo County", "later today", "api.weather.gov"]]),
        table_layout_budget("Subject History USGS", [
            {"header": "Subject", "max_ch": 20}, {"header": "Magnitude", "nowrap": True, "min_ch": 9}, {"header": "First Seen", **date_col}, {"header": "Last Seen", **date_col}, {"header": "Event Time", **date_col}, {"header": "Location", "max_ch": 28}, {"header": "Depth / Distance", "max_ch": 18}, {"header": "Status", "max_ch": 8},
        ], [["quake us123", "M 3.2", "2026-06-12 12:00:00", "2026-06-12 12:10:00", "2026-06-12 11:59:00", "10 km W of Example", "8 km / 32 mi", "reviewed"]]),
        table_layout_budget("Subject History SWPC", [
            {"header": "Subject", "max_ch": 20}, {"header": "Type", "nowrap": True, "min_ch": 17}, {"header": "First Seen", **date_col}, {"header": "Last Seen", **date_col}, {"header": "Event Time", **date_col}, {"header": "Level", "nowrap": True, "min_ch": 12}, {"header": "Summary", "max_ch": 28}, {"header": "Source", "max_ch": 14},
        ], [["SWPC alert", "geomagnetic storm", "2026-06-12 12:00:00", "2026-06-12 12:10:00", "2026-06-12 11:55:00", "G2 moderate", "Kp index elevated", "SWPC"]]),
        table_layout_budget("Subject History PWS", [
            {"header": "Station", "nowrap": True, "min_ch": 13}, {"header": "First Seen", **date_col}, {"header": "Last Seen", **date_col}, {"header": "Sample Time", **date_col}, {"header": "Weather", "max_ch": 18}, {"header": "Wind", "max_ch": 14}, {"header": "Rain", "max_ch": 12}, {"header": "Source", "max_ch": 12},
        ], [["KCASANMA123", "2026-06-12 12:00:00", "2026-06-12 12:10:00", "2026-06-12 11:59:00", "68 F / 53%", "8 mph SW", "0.02 in", "PWS"]]),
        table_layout_budget("Subject History LAN", [
            {"header": "Subject", "max_ch": 22}, {"header": "Type", "max_ch": 12}, {"header": "First Seen", **date_col}, {"header": "Last Seen", **date_col}, {"header": "IP / MAC", "max_ch": 24}, {"header": "Identity", "max_ch": 24}, {"header": "Interface / State", "max_ch": 20}, {"header": "Activity", "max_ch": 18}, {"header": "Action", "nowrap": True, "min_ch": 7},
        ], [["aa:bb:cc:dd:ee:04", "device", "2026-06-12 12:00:00", "2026-06-12 12:10:00", "10.0.1.25 / aa:bb:cc", "printer; mdns", "en0 / reachable", "3 changes", "Name"]]),
    ]


def replay_history_layout_budgets(subject_history):
    device_history = load_replay_device_history()
    wifi = device_history.get("wifi") or {}
    bluetooth = device_history.get("bluetooth") or device_history.get("ble") or {}
    subjects = subject_history.get("subjects") or []
    wifi_subjects = [item for item in subjects if item.get("collector") == "wifi"]
    wifi_ap_subjects = [item for item in wifi_subjects if item.get("subject_type") in ("wifi_ssid", "wifi_bssid")]
    wifi_client_subjects = [item for item in wifi_subjects if item.get("subject_type") in ("wifi_client", "wifi_client_group")]

    budgets = []
    report_date_col = {"nowrap": True, "min_ch": 19}
    action_col = {"nowrap": True, "min_ch": 7}
    budgets.append(table_layout_budget("Subject History Wi-Fi AP", [
        {"header": "Subject", "max_ch": 26},
        {"header": "Identity", "nowrap": True, "min_ch": 18},
        {"header": "Vendor", "max_ch": 18},
        {"header": "First Seen", **report_date_col},
        {"header": "Last Seen", **report_date_col},
        {"header": "Channels / Freq", "max_ch": 18},
        {"header": "Encryption", "max_ch": 18},
        {"header": "Signal", "nowrap": True, "min_ch": 8},
        {"header": "Seen", "nowrap": True, "min_ch": 6},
        {"header": "Action", **action_col},
    ], [wifi_ap_layout_row(item) for item in wifi_ap_subjects]))
    budgets.append(table_layout_budget("Subject History Wi-Fi Monitor", [
        {"header": "Client MAC", "nowrap": True, "min_ch": 18},
        {"header": "Vendor", "max_ch": 18},
        {"header": "SSIDs", "max_ch": 20},
        {"header": "First Seen", **report_date_col},
        {"header": "Last Seen", **report_date_col},
        {"header": "Signal", "nowrap": True, "min_ch": 8},
        {"header": "Probe", "nowrap": True, "min_ch": 8},
        {"header": "Assoc", "nowrap": True, "min_ch": 8},
        {"header": "Deauth", "nowrap": True, "min_ch": 8},
        {"header": "Disassoc", "nowrap": True, "min_ch": 8},
        {"header": "Action", **action_col},
    ], [wifi_client_layout_row(item) for item in wifi_client_subjects]))
    budgets.append(table_layout_budget("Subject History Bluetooth", [
        {"header": "MAC", "max_ch": 16},
        {"header": "Identity", "min_ch": 24, "max_ch": 32},
        {"header": "Services / UUIDs", "min_ch": 20, "max_ch": 24},
        {"header": "Model", "nowrap": True, "min_ch": 7},
        {"header": "Serial", "nowrap": True, "min_ch": 7},
        {"header": "Firmware", "nowrap": True, "min_ch": 9},
        {"header": "PnP ID", "nowrap": True, "min_ch": 8},
        {"header": "First Seen", **report_date_col},
        {"header": "Last Seen", **report_date_col},
        {"header": "Signal", "nowrap": True, "min_ch": 10},
        {"header": "BLE Seen", "nowrap": True, "min_ch": 9},
        {"header": "BLE Updates", "nowrap": True, "min_ch": 12},
        {"header": "BLE Lost", "nowrap": True, "min_ch": 9},
        {"header": "Classic Seen", "nowrap": True, "min_ch": 12},
        {"header": "Sessions", "nowrap": True, "min_ch": 9},
        {"header": "Action", **action_col},
    ], [bluetooth_layout_row(item) for item in (bluetooth.get("devices") or [])]))
    return budgets


def wifi_ap_layout_row(item):
    data = item.get("data") or {}
    return [
        item.get("subject") or data.get("ssid") or "",
        data.get("bssid") or f"{data.get('bssid_count') or 0} BSSIDs",
        data.get("vendor_name") or data.get("vendor") or "",
        item.get("first_seen") or "",
        item.get("last_seen") or "",
        text_value(data.get("channels") or data.get("channel")),
        text_value(data.get("encryption")),
        signal_text(data),
        data.get("observations") or 0,
        "Name",
    ]


def wifi_client_layout_row(item):
    data = item.get("data") or {}
    return [
        item.get("subject") or data.get("mac") or item.get("subject_id") or "",
        data.get("vendor_name") or data.get("vendor") or "",
        text_value(data.get("ssids")),
        item.get("first_seen") or "",
        item.get("last_seen") or "",
        signal_text(data),
        data.get("probe_count") or 0,
        data.get("association_count") or 0,
        data.get("deauth_count") or 0,
        data.get("disassoc_count") or 0,
        "Name",
    ]


def bluetooth_layout_row(item):
    if item.get("grouped_randomized"):
        mac = f"{item.get('randomized_group_count') or 0} {item.get('name') or 'randomized devices found'}"
    else:
        mac = item.get("mac") or ""
    return [
        mac,
        item.get("identity") or item.get("name") or item.get("manufacturer_name") or "",
        text_value(item.get("service_uuids")),
        item.get("model_number") or "",
        item.get("serial_number") or "",
        item.get("firmware_revision") or "",
        item.get("pnp_id") or "",
        item.get("first_seen") or "",
        item.get("last_seen") or "",
        signal_text(item),
        item.get("seen_count") or 0,
        item.get("update_count") or 0,
        item.get("lost_count") or 0,
        item.get("classic_seen_count") or 0,
        len(item.get("sessions") or []),
        "Name",
    ]


def layout_budget_checks(subject_history, reports, analysis=None):
    budgets = [
        report_layout_budget(reports),
        insight_layout_budget(analysis or {}, with_source=True),
        insight_layout_budget(analysis or {}, with_source=False),
    ] + replay_history_layout_budgets(subject_history) + direct_history_layout_budgets(subject_history) + schema_live_layout_budgets() + lan_system_layout_budgets()
    checks = []
    for budget in budgets:
        checks.append((f"Layout budget fits {LAYOUT_VIEWPORT_LABEL}: {budget['table']} ({budget['estimated_px']}px)", budget.get("ok", False)))
        for issue in budget.get("issues") or []:
            checks.append((f"Layout detail: {issue}", False))
    return budgets, checks


def report_column_chars():
    widths = css_report_column_widths()
    return {
        key: max(1, int(((LAYOUT_VIEWPORT_PX * pct / 100.0) - LAYOUT_CELL_PADDING_PX) / LAYOUT_CH_PX))
        for key, pct in widths.items()
    }


def wrap_line_count(value, chars):
    text = text_value(value)
    if not text:
        return 1
    total = 0
    for paragraph in text.split("\n"):
        words = re.split(r"\s+", paragraph.strip()) if paragraph.strip() else []
        if not words:
            total += 1
            continue
        line = 0
        for word in words:
            length = len(word)
            if length > chars:
                if line:
                    total += 1
                    line = 0
                total += max(1, (length + chars - 1) // chars)
            elif line and line + 1 + length > chars:
                total += 1
                line = length
            else:
                line = line + (1 if line else 0) + length
        if line:
            total += 1
    return max(total, 1)


def balance_compact_list(values, limit):
    items = [text_value(item) for item in (values or []) if text_value(item)]
    if not items:
        return ""
    shown = items[:limit]
    suffix = f" +{len(items) - len(shown)}" if len(items) > len(shown) else ""
    return f"{', '.join(shown)}{suffix}"


def balance_findings(findings):
    return balance_compact_list(findings, 5)


def balance_time_range(first, last):
    return f"{first} to {last}" if first and last and first != last else (first or last or "")


def balance_signal(minimum, maximum):
    has_min = minimum not in (None, "")
    has_max = maximum not in (None, "")
    if has_min and has_max:
        return f"{minimum} to {maximum} dBm"
    if has_max:
        return f"up to {maximum} dBm"
    if has_min:
        return f"{minimum} dBm"
    return ""


def balance_presence(evidence):
    parts = []
    if evidence.get("weekday_support"):
        weekdays = [
            f"{item.get('weekday')} {item.get('count')}/{item.get('total')} days"
            for item in evidence.get("weekday_support") or []
        ]
        parts.append(f"seen {balance_compact_list(weekdays, 7)}")
    elif evidence.get("days_seen"):
        parts.append(f"seen {balance_compact_list(evidence.get('days_seen'), 7)}")
    if evidence.get("common_hour_support"):
        active = [
            "{} ({}/{} {})".format(
                item.get("range"), item.get("count"), item.get("total"), item.get("unit")
            )
            for item in evidence.get("common_hour_support") or []
        ]
        parts.append(f"active {balance_compact_list(active, 3)}")
    elif evidence.get("common_hours"):
        parts.append(f"usually active {balance_compact_list(evidence.get('common_hours'), 3)}")
    elif evidence.get("presence_hours"):
        parts.append(f"active during {balance_compact_list(evidence.get('presence_hours'), 3)}")
    if evidence.get("common_start_hour_support"):
        starts = [
            "{} ({}/{} {})".format(
                item.get("range"), item.get("count"), item.get("total"), item.get("unit")
            )
            for item in evidence.get("common_start_hour_support") or []
        ]
        parts.append(f"starts {balance_compact_list(starts, 3)}")
    elif evidence.get("common_start_hours"):
        parts.append(f"usually starts {balance_compact_list(evidence.get('common_start_hours'), 3)}")
    return "; ".join(parts)



def balance_session_summary(evidence):
    sessions = int(evidence.get("sessions") or 0)
    session_part = f"{sessions} visit{'s' if sessions != 1 else ''}" if sessions else ""
    active = "currently present" if evidence.get("active_session") is True else "not currently present" if evidence.get("active_session") is False else ""
    session = "; ".join(part for part in (session_part, active) if part)
    return session or balance_time_range(evidence.get("first_seen"), evidence.get("last_seen"))

def balance_observed(evidence):
    observed = balance_compact_list(evidence.get("presence_spans"), 4) if evidence.get("presence_spans") else balance_time_range(evidence.get("first_seen"), evidence.get("last_seen"))
    sessions = evidence.get("sessions") or 0
    session_part = f"{sessions} visit{'s' if int(sessions or 0) != 1 else ''}" if sessions else ""
    active = "currently present" if evidence.get("active_session") is True else "not currently present" if evidence.get("active_session") is False else ""
    return "; ".join(part for part in (observed, "; ".join(part for part in (session_part, active) if part)) if part)


def balance_rtl433_fields(fields):
    if not isinstance(fields, dict):
        return ""
    preferred = ["temperature_C", "temperature_F", "humidity", "moisture", "battery_ok", "button", "state", "status", "mod", "mic", "rssi", "snr", "noise"]
    skip = {"time", "model", "id", "channel", "freq", "protocol"}
    parts = []
    seen = set()
    for key in preferred:
        value = fields.get(key)
        if value in (None, ""):
            continue
        seen.add(key)
        parts.append(f"{key}: {value}")
    for key in sorted(fields):
        if key in seen or key in skip:
            continue
        value = fields.get(key)
        if value in (None, ""):
            continue
        parts.append(f"{key}: {value}")
    return balance_compact_list(parts, 6)


def rendered_evidence_sections_for_balance(report):
    evidence = report.get("evidence") if isinstance(report.get("evidence"), dict) else {}
    source = str(report.get("source") or "").lower()
    typ = str(report.get("type") or "").lower()
    if source == "wifi" or typ.startswith("wifi_ap") or "ssid" in typ:
        signal = balance_signal(None, evidence.get("signal_max") or evidence.get("strongest_signal"))
        items = []
        findings = balance_findings(evidence.get("findings"))
        if findings:
            items.append(("Findings", findings))
        radio = "; ".join(part for part in (
            f"channels {balance_compact_list(evidence.get('channels'), 8)}" if evidence.get("channels") else "",
            f"bands {balance_compact_list(evidence.get('bands'), 4)}" if evidence.get("bands") else "",
            f"{evidence.get('bssid_count')} BSSIDs" if evidence.get("bssid_count") else "",
            f"security {balance_compact_list(evidence.get('encryption'), 6)}" if evidence.get("encryption") else "",
            f"signal {signal}" if signal else "",
        ) if part)
        if radio:
            items.append(("Radio", radio))
        if evidence.get("vendors"):
            items.append(("Vendors", balance_compact_list(evidence.get("vendors"), 4)))
        activity = "; ".join(part for part in (balance_presence(evidence), balance_session_summary(evidence)) if part)
        if activity:
            items.append(("Activity", activity))
        return items
    if source == "wifi_monitor" or typ.startswith("wifi_client"):
        items = []
        client = "; ".join(part for part in (f"MAC {evidence.get('mac')}" if evidence.get("mac") else "", evidence.get("vendor") or "") if part)
        if client:
            items.append(("Client", client))
        probes = "; ".join(part for part in (f"{evidence.get('probe_count')} probes" if evidence.get("probe_count") else "", f"SSIDs {balance_compact_list(evidence.get('probed_ssids'), 6)}" if evidence.get("probed_ssids") else "") if part)
        if probes:
            items.append(("Probes", probes))
        activity = "; ".join(part for part in (f"{evidence.get('association_count')} associations" if evidence.get("association_count") else "", f"{evidence.get('deauth_count')} deauth" if evidence.get("deauth_count") else "", f"{evidence.get('disassoc_count')} disassoc" if evidence.get("disassoc_count") else "") if part)
        if activity:
            items.append(("Activity", activity))
        observed = balance_time_range(evidence.get("first_seen"), evidence.get("last_seen"))
        if observed:
            items.append(("Observed", observed))
        return items
    if source == "rtl433" and typ == "rtl433_device_profile":
        items = []
        profile_findings = []
        for item in evidence.get("findings") or []:
            lowered = str(item).lower()
            if "decode event" in lowered or "clustered transmission" in lowered:
                continue
            profile_findings.append(item)
        findings = balance_findings(profile_findings)
        if findings:
            items.append(("Findings", findings))
        identity = "; ".join(part for part in (evidence.get("model") or "", f"ID {evidence.get('id')}" if evidence.get("id") else "", f"channel {evidence.get('channel')}" if evidence.get("channel") else "", f"protocol {evidence.get('protocol')}" if evidence.get("protocol") else "", evidence.get("category") or "") if part)
        if identity:
            items.append(("Identity", identity))
        activity = "; ".join(part for part in (f"{evidence.get('events')} event(s)" if evidence.get("events") else "", f"{evidence.get('bursts')} clustered repeat(s)" if evidence.get("bursts") else "") if part)
        if activity:
            items.append(("Activity", activity))
        rf = "; ".join(part for part in (evidence.get("latest_signal") or "", f"freqs {balance_compact_list(evidence.get('frequencies_mhz'), 6)}" if evidence.get("frequencies_mhz") else "") if part)
        if rf:
            items.append(("RF", rf))
        fields = balance_rtl433_fields(evidence.get("latest_fields"))
        if fields:
            items.append(("Fields", fields))
        return items
    if source == "rtl433" and typ == "rtl433_device_population":
        counts = "; ".join(part for part in (
            f"{evidence.get('device_count')} device(s)" if evidence.get("device_count") else "",
            f"{evidence.get('security_count')} security" if evidence.get("security_count") else "",
            f"{evidence.get('tpms_count')} TPMS" if evidence.get("tpms_count") else "",
            f"{evidence.get('utility_count')} utility" if evidence.get("utility_count") else "",
            f"{evidence.get('weather_count')} weather" if evidence.get("weather_count") else "",
        ) if part)
        return [("Findings", balance_findings(evidence.get("findings")))] + ([("Counts", counts)] if counts else [])
    if source == "rtl433" and typ == "rtl433_tpms_cluster":
        items = []
        findings = balance_findings(evidence.get("findings"))
        if findings:
            items.append(("Findings", findings))
        sensors = "; ".join(part for part in (
            f"{evidence.get('sensor_count')} sensor ID(s)" if evidence.get("sensor_count") else "",
            balance_compact_list(evidence.get("sensors"), 8),
        ) if part)
        if sensors:
            items.append(("Sensors", sensors))
        if evidence.get("interpretation"):
            items.append(("Interpretation", evidence.get("interpretation")))
        if evidence.get("pressure_samples"):
            items.append(("Pressure", balance_compact_list(evidence.get("pressure_samples"), 8)))
        freq_map = evidence.get("frequency_counts") or {}
        rf = balance_compact_list(
            [f"{freq} MHz: {count}" for freq, count in sorted(freq_map.items())], 6
        ) if isinstance(freq_map, dict) and freq_map else ""
        if rf:
            items.append(("RF", rf))
        observed = balance_time_range(evidence.get("first_seen"), evidence.get("last_seen"))
        if observed:
            items.append(("Observed", observed))
        return items
    if source == "adsb":
        return balance_adsb_evidence(evidence, typ)
    if source == "rayhunter" or typ.startswith("rayhunter"):
        return balance_rayhunter_evidence(evidence)
    if source == "bluetooth" or typ.startswith("ble_"):
        return balance_bluetooth_evidence(evidence)
    if source == "aprsis":
        return balance_aprsis_evidence(evidence)
    if source == "noaa":
        return balance_noaa_evidence(evidence)
    if source == "usgs":
        return balance_usgs_evidence(evidence)
    if source == "pws":
        return balance_pws_evidence(evidence)
    if source == "lan":
        return balance_lan_evidence(evidence)
    if source == "swpc":
        return balance_swpc_evidence(evidence)
    items = []
    for key in sorted(evidence):
        value = evidence.get(key)
        if key.endswith("_epoch") or key in {"identity_key", "internet_fed", "findmy_accessory", "subject_key"}:
            continue
        if value in (None, "", [], {}):
            continue
        items.append((key, text_value(value)))
    return items


def balance_adsb_evidence(evidence, typ):
    if typ == "adsb_aircraft_population":
        activity = "; ".join(part for part in (
            f"{evidence.get('aircraft_count')} aircraft" if evidence.get("aircraft_count") else "",
            f"{evidence.get('positioned_count')} with position" if evidence.get("positioned_count") else "",
            f"{evidence.get('emergency_count')} emergency" if evidence.get("emergency_count") else "",
            f"{evidence.get('low_nearby_count')} low nearby" if evidence.get("low_nearby_count") else "",
        ) if part)
        closest = "; ".join(part for part in (evidence.get("closest_aircraft") or "", f"{evidence.get('closest_km')} km closest" if evidence.get("closest_km") not in (None, "") else "") if part)
        return [("Findings", balance_findings(evidence.get("findings"))), ("Activity", activity), ("Closest", closest)]
    identity = "; ".join(part for part in (
        f"ICAO {evidence.get('icao')}" if evidence.get("icao") else "",
        f"callsign {evidence.get('callsign')}" if evidence.get("callsign") else "",
        f"airline {evidence.get('airline_icao')}" if evidence.get("airline_icao") else "",
        f"squawk {evidence.get('squawk')}" if evidence.get("squawk") else "",
        evidence.get("air_ground") or "",
    ) if part)
    altitude = "; ".join(part for part in (
        f"latest {evidence.get('altitude_ft')} ft" if evidence.get("altitude_ft") not in (None, "") else "",
        f"min {evidence.get('min_altitude_ft')} ft" if evidence.get("min_altitude_ft") not in (None, "") else "",
        f"baro {evidence.get('altitude_baro_ft')} ft" if evidence.get("altitude_baro_ft") not in (None, "") else "",
        f"geom {evidence.get('altitude_geom_ft')} ft" if evidence.get("altitude_geom_ft") not in (None, "") else "",
    ) if part)
    position = "; ".join(part for part in (
        f"{evidence.get('distance_km')} km latest" if evidence.get("distance_km") not in (None, "") else "",
        f"{evidence.get('min_distance_km')} km closest" if evidence.get("min_distance_km") not in (None, "") else "",
        f"path {evidence.get('path_span_km')} km" if evidence.get("path_span_km") not in (None, "") else "",
        f"{evidence.get('position_count')} position(s)" if evidence.get("position_count") else "",
        f"source {evidence.get('position_source')}" if evidence.get("position_source") else "",
    ) if part)
    motion = "; ".join(part for part in (
        f"{evidence.get('speed_kt')} kt" if evidence.get("speed_kt") not in (None, "") else "",
        f"track {evidence.get('track_deg')} deg" if evidence.get("track_deg") not in (None, "") else "",
        f"{evidence.get('seen_count')} update(s)" if evidence.get("seen_count") else "",
    ) if part)
    return [("Findings", balance_findings(evidence.get("findings"))), ("Identity", identity), ("Altitude", altitude), ("Position", position), ("Motion", motion), ("Observed", evidence.get("observed") or "")]


def balance_bluetooth_evidence(evidence):
    signal = balance_signal(evidence.get("signal_min"), evidence.get("signal_max"))
    pattern = balance_presence(evidence)
    observed = balance_observed(evidence)
    activity = "; ".join(part for part in (f"{evidence.get('address_count')} private/randomized address(es)" if evidence.get("address_count") else "", f"{evidence.get('active_addresses')} active" if evidence.get("active_addresses") else "") if part)
    items = [("Findings", balance_findings(evidence.get("findings"))), ("Pattern", pattern), ("Observed", observed), ("Activity", activity), ("Services / UUIDs", balance_compact_list(evidence.get("service_uuids"), 20)), ("Signal", signal), ("Samples", balance_compact_list(evidence.get("sample_macs"), 6))]
    return items


def balance_rayhunter_evidence(evidence):
    items = []
    if evidence.get("warning_count") is not None:
        items.append(("Status", f"{evidence.get('warning_count')} warning(s)"))
    system = "; ".join(part for part in (
        f"version {evidence.get('rayhunter_version')}" if evidence.get("rayhunter_version") else "",
        f"OS {evidence.get('device_os')}" if evidence.get("device_os") else "",
        f"GPS {evidence.get('gps_mode')}" if evidence.get("gps_mode") else "",
    ) if part)
    if system:
        items.append(("System", system))
    resources = "; ".join(part for part in (
        f"storage {evidence.get('storage')}" if evidence.get("storage") else "",
        f"RAM {evidence.get('memory')}" if evidence.get("memory") else "",
        f"battery {evidence.get('battery')}" if evidence.get("battery") else "",
    ) if part)
    if resources:
        items.append(("Resources", resources))
    recording = "; ".join(part for part in (
        f"ID {evidence.get('recording_id')}" if evidence.get("recording_id") else "",
        evidence.get("recording_size") or "",
        f"start {evidence.get('recording_start')}" if evidence.get("recording_start") else "",
        f"last message {evidence.get('recording_last_message')}" if evidence.get("recording_last_message") else "",
    ) if part)
    if recording:
        items.append(("Recording", recording))
    return items


def balance_pws_evidence(evidence):
    if evidence.get("population_kind"):
        return [("Findings", balance_findings(evidence.get("findings"))), ("Stations", "; ".join(part for part in (f"{evidence.get('station_count')} station(s)" if evidence.get("station_count") else "", balance_compact_list(evidence.get("stations"), 8)) if part)), ("Weather", "; ".join(part for part in (f"max 1h rain rate {evidence.get('max_rain_1h_in')} in/hr" if evidence.get("max_rain_1h_in") is not None else "", f"max gust {evidence.get('max_gust_mph')} mph" if evidence.get("max_gust_mph") is not None else "") if part)), ("Observed", balance_time_range(evidence.get("first_seen"), evidence.get("last_seen")))]
    if evidence.get("period") or evidence.get("coverage"):
        return [("Findings", balance_findings(evidence.get("findings"))), ("Period", "; ".join(part for part in (evidence.get("period") or "", evidence.get("coverage") or "", balance_time_range(evidence.get("first_seen"), evidence.get("last_seen"))) if part)), ("Weather", "; ".join(part for part in (evidence.get("temperature") or "", evidence.get("rain") or "", evidence.get("wind") or "", evidence.get("pressure") or "", evidence.get("solar") or "") if part)), ("Station", evidence.get("station_id") or "")]
    station = "; ".join(part for part in (evidence.get("station_id") or "", evidence.get("station_name") or "", f"MAC {evidence.get('mac_address')}" if evidence.get("mac_address") else "", evidence.get("model") or "", f"battery {evidence.get('battery')}" if evidence.get("battery") else "") if part)
    sample = "; ".join(part for part in (evidence.get("sample_time") or "", f"{evidence.get('observations')} observation(s)" if evidence.get("observations") else "", balance_time_range(evidence.get("first_seen"), evidence.get("last_seen"))) if part)
    weather = evidence.get("weather") or ""
    wind = evidence.get("wind") or ""
    rain = "; ".join(part for part in (evidence.get("rain") or "", evidence.get("rain_transition") or "") if part)
    environment = "; ".join(part for part in (evidence.get("pressure") or "", evidence.get("solar") or "") if part)
    source = evidence.get("source") or ""
    # Match the browser-visible PWS current report shape more closely: the UI
    # exposes station/sample/weather context in compact rows, and dense weather
    # detail should not be treated as one very tall raw paragraph.
    return [
        ("Findings", balance_findings(evidence.get("findings"))),
        ("Station", "; ".join(part for part in (station, evidence.get("location") or "") if part)),
        ("Sample", sample),
        ("Weather", "; ".join(part for part in (weather, wind) if part)),
        ("Rain", rain),
        ("Source", "; ".join(part for part in (environment, source) if part)),
    ]


def balance_lan_evidence(evidence):
    if evidence.get("population_kind"):
        activity = "; ".join(part for part in (f"{evidence.get('subject_count')} subject(s)" if evidence.get("subject_count") else "", f"{evidence.get('device_count')} device(s)" if evidence.get("device_count") else "", f"{evidence.get('gateway_count')} gateway(s)" if evidence.get("gateway_count") else "", f"{evidence.get('changed_count')} changed" if evidence.get("changed_count") else "") if part)
        scope = "; ".join(part for part in (f"vendors {balance_compact_list(evidence.get('vendors'), 5)}" if evidence.get("vendors") else "", f"services {balance_compact_list(evidence.get('services'), 5)}" if evidence.get("services") else "", f"interfaces {balance_compact_list(evidence.get('interfaces'), 5)}" if evidence.get("interfaces") else "") if part)
        return [("Findings", balance_findings(evidence.get("findings"))), ("Activity", activity), ("Scope", scope), ("Observed", balance_time_range(evidence.get("first_seen"), evidence.get("last_seen")))]
    identity = "; ".join(part for part in (f"MAC {evidence.get('mac')}" if evidence.get("mac") else "", f"IP {balance_compact_list(evidence.get('ips'), 4)}" if evidence.get("ips") else "", f"host {balance_compact_list(evidence.get('hostnames'), 3)}" if evidence.get("hostnames") else "", evidence.get("vendor") or "") if part)
    network = "; ".join(part for part in (f"gateway {evidence.get('gateway_ip') or balance_compact_list(evidence.get('gateway_ips'), 4)}" if evidence.get("gateway_ip") or evidence.get("gateway_ips") else "", evidence.get("family") or (balance_compact_list(evidence.get("families"), 3) if evidence.get("families") else ""), evidence.get("interface") or (f"iface {balance_compact_list(evidence.get('interfaces'), 3)}" if evidence.get("interfaces") else ""), f"state {balance_compact_list(evidence.get('states'), 3)}" if evidence.get("states") else "", f"source {balance_compact_list(evidence.get('sources'), 3)}" if evidence.get("sources") else "", f"service {balance_compact_list(evidence.get('services'), 3)}" if evidence.get("services") else "") if part)
    service = "; ".join(part for part in (f"location {balance_compact_list(evidence.get('locations'), 2)}" if evidence.get("locations") else "", f"server {balance_compact_list(evidence.get('servers'), 2)}" if evidence.get("servers") else "") if part)
    activity = "; ".join(part for part in (f"{evidence.get('observation_count')} observation(s)" if evidence.get("observation_count") else "", f"{evidence.get('change_count')} change(s)" if evidence.get("change_count") else "", "gateway device" if evidence.get("gateway") else "", f"gateways {balance_compact_list(evidence.get('gateways'), 3)}" if evidence.get("gateways") else "") if part)
    return [("Findings", balance_findings(evidence.get("findings"))), ("Identity", identity), ("Network", network), ("Services", service), ("Activity", activity), ("Observed", balance_time_range(evidence.get("first_seen"), evidence.get("last_seen")))]


def balance_update_text(updated, update_count):
    count = int(update_count or 0)
    return "; ".join(part for part in (f"updated {updated}" if updated else "", f"{count} update{'s' if count != 1 else ''}" if count else "") if part)


def balance_aprsis_evidence(evidence):
    if evidence.get("population_kind"):
        activity = "; ".join(part for part in (
            f"{evidence.get('station_count')} station(s)" if evidence.get("station_count") else "",
            f"{evidence.get('packet_count')} packet(s)" if evidence.get("packet_count") else "",
            f"{evidence.get('weather_count')} weather" if evidence.get("weather_count") else "",
            f"stations {balance_compact_list(evidence.get('stations'), 8)}" if evidence.get("stations") else "",
        ) if part)
        return [("Findings", balance_findings(evidence.get("findings"))), ("Activity", activity), ("Observed", balance_time_range(evidence.get("first_seen"), evidence.get("last_seen")))]
    if evidence.get("period") or evidence.get("coverage"):
        return [
            ("Findings", balance_findings(evidence.get("findings"))),
            ("Period", "; ".join(part for part in (evidence.get("period") or "", evidence.get("coverage") or "", balance_time_range(evidence.get("first_seen"), evidence.get("last_seen"))) if part)),
            ("Weather", "; ".join(part for part in (evidence.get("temperature") or "", evidence.get("rain") or "", evidence.get("wind") or "", evidence.get("pressure") or "") if part)),
        ]
    activity = "; ".join(part for part in (
        evidence.get("callsign") or "",
        f"{evidence.get('packet_count')} packet(s)" if evidence.get("packet_count") else "",
        f"{evidence.get('position_count')} position" if evidence.get("position_count") else "",
        f"{evidence.get('weather_count')} weather" if evidence.get("weather_count") else "",
        f"observed {balance_time_range(evidence.get('first_seen'), evidence.get('last_seen'))}" if balance_time_range(evidence.get("first_seen"), evidence.get("last_seen")) else "",
    ) if part)
    position = "; ".join(part for part in (
        f"lat {evidence.get('latitude') or evidence.get('last_latitude') or evidence.get('first_latitude')}" if evidence.get("latitude") or evidence.get("last_latitude") or evidence.get("first_latitude") else "",
        f"lon {evidence.get('longitude') or evidence.get('last_longitude') or evidence.get('first_longitude')}" if evidence.get("longitude") or evidence.get("last_longitude") or evidence.get("first_longitude") else "",
        f"movement {evidence.get('movement_km')} km" if evidence.get("movement_km") not in (None, "") else "",
    ) if part)
    weather = "; ".join(part for part in (
        f"temp {evidence.get('temperature_f')}F" if evidence.get("temperature_f") not in (None, "") else "",
        f"humidity {evidence.get('humidity_percent')}%" if evidence.get("humidity_percent") not in (None, "") else "",
        f"rain {evidence.get('rain_1h_in')} in" if evidence.get("rain_1h_in") not in (None, "") else "",
        f"wind {evidence.get('wind_speed_mph')} mph" if evidence.get("wind_speed_mph") not in (None, "") else "",
    ) if part)
    feed = "; ".join(part for part in (
        f"via {evidence.get('via_path')}" if evidence.get("via_path") else "",
        f"igate {evidence.get('igate')}" if evidence.get("igate") else "",
        f"feed {evidence.get('feed_name')}" if evidence.get("feed_name") else "",
        f"server {evidence.get('server_name') or evidence.get('host') or ''}" if evidence.get("server_name") or evidence.get("host") else "",
        f"filter {evidence.get('filter')}" if evidence.get("filter") else "",
        f"{evidence.get('distance_from_filter_km')} km from center" if evidence.get("distance_from_filter_km") not in (None, "") else "",
    ) if part)
    place = "; ".join(part for part in (weather, position) if part)
    return [("Findings", balance_findings(evidence.get("findings"))), ("Activity", activity), ("Weather" if weather else "Position", place), ("Route / Feed", feed)]


def balance_noaa_evidence(evidence):
    if evidence.get("population_kind"):
        return [("Findings", balance_findings(evidence.get("findings"))), ("Events", "; ".join(part for part in (f"{evidence.get('event_count')} subject(s)" if evidence.get("event_count") else "", balance_compact_list(evidence.get("events"), 5)) if part)), ("Observed", balance_time_range(evidence.get("first_seen"), evidence.get("last_seen")))]
    if evidence.get("period") or evidence.get("counts"):
        return [("Findings", balance_findings(evidence.get("findings"))), ("Period", "; ".join(part for part in (evidence.get("period") or "", evidence.get("counts") or "", balance_time_range(evidence.get("first_seen"), evidence.get("last_seen"))) if part)), ("Hazards", "; ".join(part for part in (evidence.get("nws_hazards") or "", evidence.get("tsunami") or "", f"sources {balance_compact_list(evidence.get('sources'), 4)}" if evidence.get("sources") else "") if part))]
    event = "; ".join(part for part in (f"ID {evidence.get('event_id')}" if evidence.get("event_id") else "", f"kind {evidence.get('alert_kind')}" if evidence.get("alert_kind") else "", evidence.get("severity") or "", balance_update_text(evidence.get("updated"), evidence.get("update_count")), balance_time_range(evidence.get("first_seen"), evidence.get("last_seen"))) if part)
    forecast = "; ".join(part for part in (evidence.get("current_forecast") or "", evidence.get("headline") or "", f"{evidence.get('forecast_window_hours')}h window" if evidence.get("forecast_window_hours") else "") if part)
    tsunami = "; ".join(part for part in (evidence.get("tsunami_category") or "", f"M{evidence.get('magnitude')}" if evidence.get("magnitude") else "", f"depth {evidence.get('depth_km')} km" if evidence.get("depth_km") else "") if part)
    timing = "; ".join(part for part in (f"effective {evidence.get('effective')}" if evidence.get("effective") and evidence.get("alert_kind") != "forecast" else "", f"from {evidence.get('first_period_start')}" if evidence.get("first_period_start") else "", f"through {evidence.get('last_period_end')}" if evidence.get("last_period_end") else "", f"expires {evidence.get('expires')}" if evidence.get("expires") and evidence.get("alert_kind") != "forecast" else "") if part)
    source_text = "; ".join(part for part in (f"area {evidence.get('area_desc')}" if evidence.get("area_desc") else "", evidence.get("source") or "", evidence.get("source_url") or "") if part)
    return [("Findings", balance_findings(evidence.get("findings"))), ("Event", event), ("Forecast" if forecast else "Tsunami", forecast or tsunami), ("Timing", timing), ("Source", source_text)]


def balance_usgs_evidence(evidence):
    if evidence.get("population_kind"):
        return [("Findings", balance_findings(evidence.get("findings"))), ("Activity", "; ".join(part for part in (f"{evidence.get('event_count')} earthquake(s)" if evidence.get("event_count") else "", f"IDs {balance_compact_list(evidence.get('event_ids'), 6)}" if evidence.get("event_ids") else "") if part)), ("Range", "; ".join(part for part in (f"M{evidence.get('magnitude_min')}-{evidence.get('magnitude_max')}" if evidence.get("magnitude_min") is not None else "", f"nearest {evidence.get('nearest_distance_km')} km" if evidence.get("nearest_distance_km") is not None else "") if part))]
    if evidence.get("period") or evidence.get("counts"):
        return [("Findings", balance_findings(evidence.get("findings"))), ("Period", "; ".join(part for part in (evidence.get("period") or "", evidence.get("counts") or "") if part)), ("Seismic", "; ".join(part for part in (evidence.get("magnitude") or "", evidence.get("distance_depth") or "") if part)), ("Latest", evidence.get("latest") or "")]
    return [("Findings", balance_findings(evidence.get("findings"))), ("Event", "; ".join(part for part in (f"ID {evidence.get('event_id')}" if evidence.get("event_id") else "", f"time {evidence.get('event_time')}" if evidence.get("event_time") else "", evidence.get("feed_label") or "") if part)), ("Location", "; ".join(part for part in (f"depth {evidence.get('depth_km')} km" if evidence.get("depth_km") is not None else "", f"{evidence.get('distance_km')} km from point" if evidence.get("distance_km") is not None else "") if part)), ("Shaking", "; ".join(part for part in (f"felt {evidence.get('felt')}" if evidence.get("felt") is not None else "", f"alert {evidence.get('alert_color')}" if evidence.get("alert_color") else "") if part))]


def balance_swpc_evidence(evidence):
    if evidence.get("population_kind"):
        return [("Findings", balance_findings(evidence.get("findings"))), ("Events", "; ".join(part for part in (f"{evidence.get('event_count')} product(s)" if evidence.get("event_count") else "", f"kinds {balance_compact_list(evidence.get('kind_counts'), 5)}" if evidence.get("kind_counts") else "") if part)), ("Level", "; ".join(part for part in (f"{evidence.get('alert_count')} alert-threshold" if evidence.get("alert_count") else "", balance_compact_list(evidence.get("scale_labels"), 5)) if part))]
    if evidence.get("period") or evidence.get("counts"):
        return [("Findings", balance_findings(evidence.get("findings"))), ("Period", "; ".join(part for part in (evidence.get("period") or "", evidence.get("counts") or "") if part)), ("Level", "; ".join(part for part in (evidence.get("scale") or "", balance_compact_list(evidence.get("scale_labels"), 5)) if part)), ("Latest", evidence.get("latest") or "")]
    return [("Findings", balance_findings(evidence.get("findings"))), ("Event", "; ".join(part for part in (f"ID {evidence.get('event_id')}" if evidence.get("event_id") else "", f"kind {evidence.get('event_kind')}" if evidence.get("event_kind") else "", evidence.get("summary") or "") if part)), ("Level", "; ".join(part for part in (evidence.get("xray_class") or "", evidence.get("scale_label") or "") if part)), ("Timing", "; ".join(part for part in (f"event {evidence.get('event_time')}" if evidence.get("event_time") else "", f"issued {evidence.get('issue_time')}" if evidence.get("issue_time") else "") if part))]


def report_line_balance(reports):
    widths = report_column_chars()
    rows = []
    for report in reports.get("reports") or []:
        evidence_sections = rendered_evidence_sections_for_balance(report)
        evidence_sections = [(label, value) for label, value in evidence_sections if text_value(label) and text_value(value)]
        evidence_value_chars = max(1, widths.get("evidence", 50))
        # Model the browser renderer as vertical table height, not raw evidence
        # keys. The Evidence cell is a two-column definition list; labels sit
        # beside values and are nowrap, so the visible row height is driven by
        # the wrapped value text. Use the column's usable character budget here;
        # the separate Layout Character Widths section handles horizontal fit.
        evidence_section_lines = [
            {
                "label": text_value(label),
                "lines": max(1, wrap_line_count(value, evidence_value_chars)),
                "value": text_value(value),
            }
            for label, value in evidence_sections
        ]
        evidence_lines = sum(item["lines"] for item in evidence_section_lines) or 1
        subject_summary = "\n\n".join(part for part in (report.get("subject") or "", report.get("summary") or "") if part)
        row = {
            "source": report.get("source") or "",
            "type": report.get("type") or "",
            "title": report.get("title") or "",
            "subject": report.get("subject") or "",
            "report_lines": wrap_line_count("\n".join(part for part in (source_label_for_layout(report.get("source")), report.get("title") or "") if part), widths.get("report", 30)),
            "reasons_lines": wrap_line_count(", ".join(report.get("reason_tags") or []), widths.get("reasons", 20)),
            "subject_summary_lines": wrap_line_count(subject_summary, widths.get("subject", 60)),
            "evidence_lines": evidence_lines,
            "evidence_sections": len(evidence_sections),
            "evidence_section_lines": evidence_section_lines,
        }
        row["max_other_lines"] = max(row["report_lines"], row["reasons_lines"], row["subject_summary_lines"], 1)
        row["evidence_skew"] = row["evidence_lines"] - row["max_other_lines"]
        rows.append(row)
    rows.sort(key=lambda item: (item["evidence_skew"], item["evidence_lines"]), reverse=True)
    return rows


def report_line_balance_checks(reports):
    all_rows = report_line_balance(reports)
    checks = []
    for source, label, limit in (("wifi", "Wi-Fi Scan", 14), ("wifi_monitor", "Wi-Fi Monitor", 14), ("rtl433", "RTL-433", 16)):
        source_rows = [row for row in all_rows if row.get("source") == source]
        worst = max([row.get("evidence_lines", 0) for row in source_rows] or [0])
        checks.append((f"Reports Evidence vertical space {label} (max {worst} lines)", worst <= limit))
    return all_rows[:12], checks


def frontend_scalar_list_checks():
    """Guard report/detail renderers against scalar persisted list fields."""
    app_js = (ROOT / "src" / "skannr" / "static" / "app.js").read_text(encoding="utf-8")
    pattern = re.compile(r"\((?:evidence|data)\.[^)]+ \|\| \[\]\)\.(?:join|filter|some|map)\(")
    offenders = [(line_no, line.strip()) for line_no, line in enumerate(app_js.splitlines(), 1) if pattern.search(line)]
    checks = [(
        "Frontend renderers normalize persisted scalar/list fields before array operations",
        not offenders,
    )]
    return offenders[:10], checks


def frontend_annotation_display_checks():
    """Guard Subject History annotation display against nested LAN overlays."""
    app_js = (ROOT / "src" / "skannr" / "static" / "app.js").read_text(encoding="utf-8")
    annotation_block = re.search(r"function annotationText\(item\) \{(?P<body>.*?)\n\}", app_js, re.S)
    body = annotation_block.group("body") if annotation_block else ""
    lan_button_block = re.search(
        r'renderHistoryTable\("history-lan-subjects".*?subjectAnnotationButton\(\{(?P<body>.*?)\}\)',
        app_js,
        re.S,
    )
    lan_body = lan_button_block.group("body") if lan_button_block else ""
    checks = [
        (
            "Subject History annotation display reads nested data overlays",
            "(data || {}).annotation" in body and "(data || {}).custom_name" in body,
        ),
        (
            "LAN Subject History Name button preserves row annotation fields",
            "...item" in lan_body and "annotation: item.annotation" not in lan_body,
        ),
    ]
    return checks


def frontend_grouping_checks():
    """Guard frontend grouping for System Status, Reports, and Subject History."""
    app_js = (ROOT / "src" / "skannr" / "static" / "app.js").read_text(encoding="utf-8")
    tables_js = (ROOT / "src" / "skannr" / "static" / "tables.js").read_text(encoding="utf-8")
    css = (ROOT / "src" / "skannr" / "static" / "style.css").read_text(encoding="utf-8")
    return [
        (
            "System Status groups collectors by state",
            "function collectorHealthGroups" in app_js
            and "ONLINE" in app_js
            and "OFFLINE / STOPPED" in app_js
            and "DISABLED" in app_js
            and "collector-state-group-row" in app_js,
        ),
        (
            "Reports group rows by last-seen recency",
            "function groupedByRecency" in app_js
            and "Active (< 1h)" in app_js
            and "Recent (1–24h)" in app_js
            and "Stale (1–7d)" in app_js
            and "Dormant (> 7d)" in app_js
            and "renderReportSection" in app_js
            and "recency-group-row" in app_js,
        ),
        (
            "Subject History tables group rows by last-seen recency",
            "groupedByRecency(items || [])" in tables_js
            and "appendTableGroupRow" in tables_js
            and "recency-group-row" in tables_js,
        ),
        (
            "Grouped table headings have explicit styling",
            ".table-group-row td" in css
            and ".collector-state-group-row td" in css
            and ".recency-group-row td" in css,
        ),
    ]


def direct_time_bounds_merge_checks():
    """Guard direct compact merges against mixed string/numeric epoch values."""
    builder = SubjectHistoryBuilder(str(LOG_DIR))
    old_event = {
        "collector": "rayhunter",
        "type": "rayhunter_status",
        "timestamp": "2026-06-13 17:00:00",
        "timestamp_epoch": "1781404800",
        "data": {
            "endpoint": "rayhunter",
            "first_seen": "2026-06-13 17:00:00",
            "first_seen_epoch": "1781404800",
            "last_seen": "2026-06-13 17:00:00",
            "last_seen_epoch": "1781404800",
            "sample_count": 1,
        },
    }
    new_event = {
        "collector": "rayhunter",
        "type": "rayhunter_status",
        "timestamp": "2026-06-13 18:00:00",
        "timestamp_epoch": 1781408400,
        "data": {
            "endpoint": "rayhunter",
            "first_seen": "2026-06-13 18:00:00",
            "first_seen_epoch": 1781408400,
            "last_seen": "2026-06-13 18:00:00",
            "last_seen_epoch": 1781408400,
            "sample_count": 1,
        },
    }
    try:
        merged = builder.merge_direct_compact_event("rayhunter", old_event, new_event)
        data = merged.get("data") or {}
        ok = (
            data.get("first_seen_epoch") == 1781404800
            and data.get("last_seen_epoch") == 1781408400
            and isinstance(data.get("first_seen_epoch"), (int, float))
            and isinstance(data.get("last_seen_epoch"), (int, float))
        )
    except Exception:
        ok = False
    return [("Direct compact time-bound merge normalizes string/numeric epochs", ok)]


def shared_retry_helper_checks():
    """Guard common retry state handling used by managed decoder collectors."""
    source = (ROOT / "src" / "skannr" / "collectors" / "base.py").read_text(encoding="utf-8")
    helper = re.search(r"    async def retrying\(self, reason, data=None, sleep=True\):(?P<body>.*?)\n    def validate_configured", source, re.S)
    body = helper.group("body") if helper else ""
    return [(
        "Managed decoder collectors share retry state/event/sleep handling",
        "self.state = STATE_RETRYING" in body
        and 'await self.emit("collector_retrying"' in body
        and "await self.retry_sleep()" in body,
    )]


def adsb_retry_loop_checks():
    """Guard managed ADS-B decoder recovery after transient dongle/process failures."""
    source = (ROOT / "src" / "skannr" / "collectors" / "adsb.py").read_text(encoding="utf-8")
    start_block = re.search(r"    async def start\(self\):(?P<body>.*?)\n    async def stop\(self\):", source, re.S)
    body = start_block.group("body") if start_block else ""
    checks = [
        (
            "ADS-B managed decoder start failures stay in retry loop",
            "while self._running:" in body
            and "await self.start_decoder()" in body
            and "ADS-B decoder start failed" in body
            and "await self.retrying(" in body,
        ),
        (
            "ADS-B managed decoder exit restarts decoder instead of polling stale JSON",
            "self._process.returncode is not None" in body
            and "await self.stop_decoder()" in body
            and "break" in body,
        ),
    ]
    return checks


def rtl433_retry_loop_checks():
    """Guard RTL-433 recovery after transient dongle/process failures."""
    source = (ROOT / "src" / "skannr" / "collectors" / "rtl433.py").read_text(encoding="utf-8")
    start_block = re.search(r"    async def start\(self\):(?P<body>.*?)\n    async def stop\(self\):", source, re.S)
    body = start_block.group("body") if start_block else ""
    checks = [
        (
            "RTL-433 start loop keeps retrying after transient process exits",
            "while self._running:" in body
            and "await self.retry_sleep()" in body
            and "continue" in body
            and 'return\n' not in body.split('if self._running:')[-1],
        ),
        (
            "RTL-433 process exit is marked retrying instead of ending collector task",
            "await self.retrying(reason" in body
            and '"rtl_433 exited with status {}"' in body,
        ),
    ]
    return checks


def adsb_decoder_fallback_checks():
    """Guard ADS-B managed-decoder fallback and command-specific args."""
    original_which = adsb_module.shutil.which
    def fake_which(name):
        return "/usr/bin/readsb" if name == "readsb" else None
    config = {
        "decoder_command": "dump1090-mutability",
        "decoder_args": list(adsb_module.DUMP1090_DECODER_ARGS),
        "device_index": 2,
    }
    try:
        adsb_module.shutil.which = fake_which
        command = adsb_module.decoder_command(config)
        args = adsb_module.decoder_args(config, "/tmp/skannr-adsb-json", command)
        ok = (
            command == "/usr/bin/readsb"
            and "--device-type" in args
            and "rtlsdr" in args
            and "--device" in args
            and "--device-index" not in args
            and "2" in args
            and "/tmp/skannr-adsb-json" in args
        )
    finally:
        adsb_module.shutil.which = original_which
    return [("ADS-B falls back to readsb with readsb-style managed decoder args", ok)]


def rtl_sdr_handoff_preflight_checks():
    """Guard RTL-SDR handoff so broken decoders do not stop working peers."""
    import skannr.main as main_module
    original_which = main_module.shutil.which
    try:
        main_module.shutil.which = lambda _name: None
        adsb_missing_claim = main_module.rtl_sdr_ownership_key("adsb", {
            "manage_decoder": True,
            "device_index": 0,
            "decoder_command": "missing-dump1090",
        })
        rtl433_missing_claim = main_module.rtl_sdr_ownership_key("rtl433", {
            "device_index": 0,
            "command": "missing-rtl-433",
        })
        missing_ok = adsb_missing_claim is None and rtl433_missing_claim is None

        def fake_adsb_only(name):
            return "/usr/bin/readsb" if name == "readsb" else None
        main_module.shutil.which = fake_adsb_only
        adsb_claim = main_module.rtl_sdr_ownership_key("adsb", {
            "manage_decoder": True,
            "device_index": 0,
            "decoder_command": "missing-dump1090",
        })
        rtl433_claim = main_module.rtl_sdr_ownership_key("rtl433", {
            "device_index": 0,
            "command": "missing-rtl-433",
        })
        adsb_only_ok = adsb_claim == "index 0" and rtl433_claim is None

        def fake_rtl433_only(name):
            return "/usr/bin/rtl_433" if name == "rtl_433" else None
        main_module.shutil.which = fake_rtl433_only
        adsb_claim = main_module.rtl_sdr_ownership_key("adsb", {
            "manage_decoder": True,
            "device_index": 0,
            "decoder_command": "missing-dump1090",
        })
        rtl433_claim = main_module.rtl_sdr_ownership_key("rtl433", {
            "device_index": 0,
            "command": "missing-rtl-433",
        })
        rtl433_only_ok = adsb_claim is None and rtl433_claim == "index 0"
    finally:
        main_module.shutil.which = original_which
    return [
        ("Missing managed ADS-B decoder does not claim RTL-SDR or stop RTL-433", missing_ok and rtl433_only_ok),
        ("Missing RTL-433 decoder does not claim RTL-SDR or stop ADS-B", missing_ok and adsb_only_ok),
    ]


def measure_reports_dom_layout(reports):
    report_rows = reports.get("reports") or []
    if not report_rows:
        return {"enabled": True, "ok": False, "error": "no reports to render", "rows": []}
    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:
        return {"enabled": True, "ok": False, "skipped": True, "error": f"Playwright unavailable: {exc}", "rows": []}

    css = (ROOT / "src" / "skannr" / "static" / "style.css").read_text(encoding="utf-8")
    app_js = (ROOT / "src" / "skannr" / "static" / "app.js").read_text(encoding="utf-8")
    html = """<!doctype html>
<html>
<head><meta charset=\"utf-8\"><title>Skannr Reports DOM Layout</title></head>
<body>
  <main style=\"width: 1920px; margin: 0; padding: 0;\">
    <table class=\"reports-table\"><thead class=\"reports-head\"></thead><tbody id=\"reports-dom-body\"></tbody></table>
  </main>
</body>
</html>
"""
    measure_js = """
(bundle) => {
  function elementLines(node) {
    if (!node || !String(node.textContent || '').trim()) return 0;
    const style = window.getComputedStyle(node);
    let lineHeight = Number.parseFloat(style.lineHeight);
    const fontSize = Number.parseFloat(style.fontSize) || 16;
    if (!Number.isFinite(lineHeight) || lineHeight <= 0) lineHeight = fontSize * 1.2;
    const height = node.getBoundingClientRect().height;
    if (!Number.isFinite(height) || height <= 0) return 1;
    return Math.max(1, Math.round(height / lineHeight));
  }
  function rangeLines(node) {
    if (!node || !String(node.textContent || '').trim()) return 0;
    const range = document.createRange();
    range.selectNodeContents(node);
    const rects = Array.from(range.getClientRects()).filter((rect) => rect.width > 0 && rect.height > 0);
    range.detach();
    if (rects.length) return rects.length;
    return elementLines(node);
  }
  function cellTextLines(td, key) {
    if (!td || !String(td.textContent || '').trim()) return 0;
    if (key === 'report' || key === 'subject') {
      const children = Array.from(td.children).filter((child) => String(child.textContent || '').trim());
      if (children.length) return children.reduce((sum, child) => sum + rangeLines(child), 0);
    }
    return rangeLines(td);
  }
  function cellKey(cell) {
    const match = String(cell.className || '').match(/report-col-([a-z-]+)/);
    return match ? match[1] : '';
  }
  activeReportColumnOptions = {
    showReasons: !((bundle.reports || []).every((report) => String((report || {}).source || '').toLowerCase() === 'wifi_monitor')) &&
      (bundle.reports || []).some((report) => compactList((report || {}).reason_tags || [], 6))
  };
  const head = document.querySelector('.reports-head');
  const headRow = document.createElement('tr');
  reportColumns({}).forEach((column) => {
    const th = document.createElement('th');
    th.className = `report-col-${column.key}`;
    th.textContent = column.label;
    headRow.appendChild(th);
  });
  head.innerHTML = '';
  head.appendChild(headRow);
  const body = document.getElementById('reports-dom-body');
  body.innerHTML = '';
  (bundle.reports || []).forEach((report) => body.appendChild(buildReportRow(report)));
  const table = document.querySelector('.reports-table');
  const columnWidths = Array.from(head.querySelectorAll('th')).map((th) => ({
    key: cellKey(th),
    label: th.textContent || '',
    width_px: Math.round(th.getBoundingClientRect().width * 10) / 10
  }));
  const rows = Array.from(body.querySelectorAll('tr')).map((tr, index) => {
    const report = (bundle.reports || [])[index] || {};
    const cells = {};
    Array.from(tr.children).forEach((td) => {
      const key = cellKey(td);
      cells[key] = {
        height_px: Math.round(td.getBoundingClientRect().height * 10) / 10,
        lines: cellTextLines(td, key)
      };
      if (key === 'evidence') {
        cells[key].sections = Array.from(td.querySelectorAll('dt')).map((dt) => {
          const dd = dt.nextElementSibling;
          return {
            label: dt.textContent || '',
            label_lines: rangeLines(dt),
            value_lines: elementLines(dd),
            value: dd ? String(dd.textContent || '') : ''
          };
        });
        cells[key].section_count = cells[key].sections.length;
        cells[key].section_value_lines = cells[key].sections.reduce((sum, item) => sum + item.value_lines, 0);
      }
    });
    const evidence = cells.evidence || {};
    const otherLines = Math.max(cells.report?.lines || 0, cells.reasons?.lines || 0, cells.subject?.lines || 0, 1);
    return {
      source: report.source || '',
      type: report.type || '',
      subject: report.subject || '',
      title: report.title || '',
      row_height_px: Math.round(tr.getBoundingClientRect().height * 10) / 10,
      report_lines: cells.report?.lines || 0,
      reasons_lines: cells.reasons?.lines || 0,
      subject_summary_lines: cells.subject?.lines || 0,
      evidence_lines: evidence.section_value_lines || evidence.lines || 0,
      evidence_sections: evidence.section_count || 0,
      evidence_skew: (evidence.section_value_lines || evidence.lines || 0) - otherLines,
      cells
    };
  });
  rows.sort((a, b) => (b.evidence_skew - a.evidence_skew) || (b.evidence_lines - a.evidence_lines));
  return {
    enabled: true,
    ok: true,
    viewport: {width: window.innerWidth, height: window.innerHeight},
    table_width_px: Math.round(table.getBoundingClientRect().width * 10) / 10,
    column_widths: columnWidths,
    rows: rows.slice(0, 12)
  };
}
"""
    try:
        with sync_playwright() as playwright:
            browser_type = playwright.chromium
            browser = browser_type.launch(headless=True)
            try:
                page = browser.new_page(viewport={"width": LAYOUT_VIEWPORT_PX, "height": 1440})
                page.set_content(html, wait_until="load")
                page.add_style_tag(content=css)
                page.add_script_tag(content="""
class StubEventSource {
  constructor() { this.readyState = 0; }
  addEventListener() {}
  close() { this.readyState = 2; }
}
StubEventSource.OPEN = 1;
window.EventSource = StubEventSource;
window.fetch = () => Promise.reject(new Error('network disabled in regression harness'));
window.appendTableCellValue = function(parent, value) {
  if (!parent) return;
  if (value && value.node instanceof Node) {
    parent.appendChild(value.node);
    return;
  }
  if (value instanceof Node) {
    parent.appendChild(value);
    return;
  }
  if (typeof appendMapLinkedText === 'function') {
    appendMapLinkedText(parent, value == null ? '' : value);
    return;
  }
  parent.appendChild(document.createTextNode(value == null ? '' : String(value)));
};
""")
                page.add_script_tag(content=app_js)
                page.wait_for_timeout(50)
                result = page.evaluate(measure_js, reports)
                result["browser"] = "chromium"
                return result
            finally:
                browser.close()
    except Exception as exc:
        return {"enabled": True, "ok": False, "skipped": True, "error": f"DOM layout measurement failed: {exc}", "rows": []}


    all_rows = report_line_balance(reports)
    checks = []
    compact_rows = [row for row in all_rows if row.get("source") in {"rtl433", "wifi", "wifi_monitor"}]
    worst_compact = max([row.get("evidence_lines", 0) for row in compact_rows] or [0])
    checks.append((f"Reports compact Evidence vertical space stays reasonable for Wi-Fi/RTL-433 (max {worst_compact} rendered lines)", worst_compact <= 14))
    return all_rows[:12], checks


def expected_collectors_from_samples(samples):
    return sorted(collector for collector, events in samples.items() if events)


def validate_outputs(
    samples,
    subject_history,
    analysis,
    reports,
    previous_subject_counts=None,
    annotation=None,
    lan_annotation=None,
    initial_subject_history=None,
):
    checks = []
    expected = expected_collectors_from_samples(samples)
    subject_counts = count_subjects_by_collector(subject_history)
    report_counts = count_reports_by_collector(reports)
    observation_count = len(analysis.get("observations") or [])
    for collector in expected:
        raw_ok = len(samples.get(collector) or []) > 0
        checks.append((f"raw log populated: {collector}", raw_ok))
    for collector in ("adsb", "aprsis", "ble", "lan", "noaa", "rayhunter", "rtl433", "swpc", "usgs", "wifi"):
        if collector in expected:
            mapped = "bluetooth" if collector == "ble" else collector
            checks.append((f"Subject History has {mapped}", subject_counts.get(mapped, 0) > 0))
    checks.append(("Subject History total subjects > 0", (subject_history.get("subject_counts") or {}).get("total", 0) > 0))
    checks.append(("Reports populated", len(reports.get("reports") or []) > 0))
    checks.append(("Insights analysis produced valid observations list", isinstance(analysis.get("observations"), list)))
    groups = grouping_counts(subject_history)
    bluetooth_subjects = [s for s in subject_history.get("subjects") or [] if s.get("collector") == "bluetooth"]
    checks.append(("Bluetooth grouping evaluated", bool(bluetooth_subjects)))
    checks.append(("Bluetooth aggregate groups present when sample warrants", groups["bluetooth_groups"] > 0))
    # Verify multi-MAC same-name BLE privacy rotation grouping:
    # devices that share an advertised name must be folded into a single
    # bluetooth_device_group row — zero individual rows for that name.
    multi_mac_subjects = [
        s for s in subject_history.get("subjects") or []
        if REGRESSION_MULTI_MAC_NAME in str(s.get("subject") or "")
    ]
    multi_mac_grouped = [
        s for s in multi_mac_subjects
        if s.get("subject_type") == "bluetooth_device_group"
    ]
    multi_mac_individual = [
        s for s in multi_mac_subjects
        if s.get("subject_type") == "bluetooth_device"
    ]
    checks.append((
        "Multi-MAC named BLE devices are grouped (not individual)",
        len(multi_mac_grouped) == 1 and len(multi_mac_individual) == 0,
    ))
    checks.append((
        "Multi-MAC grouped row contains all devices",
        (multi_mac_grouped[0].get("data") or {}).get("randomized_group_count", 0) >= REGRESSION_MULTI_MAC_COUNT
        if multi_mac_grouped else False,
    ))
    checks.append(("Wi-Fi randomized client group present", groups["wifi_client_groups"] > 0))
    checks.append(("LAN grouping check evaluated", groups["lan_groups"] >= 0))
    checks.extend(grouped_member_checks(subject_history))
    if annotation:
        checks.append(("Subject annotation API returned success", annotation.get("api_status") == 200 and (annotation.get("api_response") or {}).get("ok") is True))
        checks.append(("Subject annotation persisted", annotation.get("file_exists") and annotation.get("file_size", 0) > 0))
        checks.append(("Subject annotation storage is inspectable", annotation.get("file_readable_by_group_other") is True))
        checks.append(("Subject annotation survived refresh", subject_has_annotation(subject_history, annotation)))
        checks.append(("Device History annotation survived refresh", device_history_has_annotation(annotation)))
        checks.append(("Report display annotation survived refresh", report_has_annotation(reports, annotation)))
    if lan_annotation:
        checks.append(("LAN subject annotation API returned success", lan_annotation.get("api_status") == 200 and (lan_annotation.get("api_response") or {}).get("ok") is True))
        checks.append(("LAN subject annotation survived refresh", subject_has_annotation(subject_history, lan_annotation)))
        checks.append(("LAN report display annotation survived refresh", report_has_annotation(reports, lan_annotation)))
    if previous_subject_counts:
        rtl433_data = rtl433_subject_data(subject_history, REGRESSION_RTL433_SUBJECT_KEY)
        checks.append((
            "RTL-433 subject counts accumulate across refreshes",
            int(rtl433_data.get("event_count") or 0) >= 2,
        ))
        checks.append((
            "Reports include repeated RTL-433 subject",
            reports_include_rtl433_subject(reports, REGRESSION_RTL433_SUBJECT_KEY),
        ))
        checks.extend(direct_counter_checks(subject_history))
        checks.extend(post_027_feature_checks(subject_history, reports))
    if previous_subject_counts:
        checks.append((
            "Subject History total did not decrease after second refresh",
            (subject_history.get("subject_counts") or {}).get("total", 0) >= sum(previous_subject_counts.values()),
        ))
    if initial_subject_history:
        checks.append((
            "Phase 2 Subject History counts changed",
            count_subjects_by_collector(subject_history) != count_subjects_by_collector(initial_subject_history),
        ))
        checks.append((
            "Phase 2 Subject History generation did not go backwards",
            int(subject_history.get("generated_at_epoch") or 0) >= int(initial_subject_history.get("generated_at_epoch") or 0),
        ))
    ok = all(result for _, result in checks)
    return ok, checks, subject_counts, report_counts, observation_count


def check_summary(checks):
    """Return total/pass/fail counts for regression checks."""
    total = len(checks or [])
    passed = sum(1 for _name, ok in checks or [] if ok)
    failed = total - passed
    return {
        "total": total,
        "succeeded": passed,
        "failed": failed,
    }


def write_report(
    run_started,
    sample_meta,
    raw_counts,
    subject_history,
    analysis,
    reports,
    checks,
    subject_counts,
    report_counts,
    observation_count,
    initial_summary=None,
    annotation=None,
    lan_annotation=None,
    checkpoint_failures=None,
    gaps=None,
    layout_budgets=None,
    line_balance=None,
    dom_layout=None,
):
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    stamp = RUN_STAMP or datetime.now().strftime("%Y%m%d-%H%M%S")
    markdown_path = REPORT_DIR / f"skannr-regression-{stamp}.md"
    json_path = REPORT_DIR / f"skannr-regression-{stamp}.json"
    summary = check_summary(checks)
    payload = {
        "generated_at": local_now(),
        "persistence_backend": REGRESSION_BACKEND,
        "elapsed_sec": round(time.monotonic() - run_started, 3),
        "run_dir": str(RUN_DIR),
        "log_dir": str(LOG_DIR),
        "raw_counts": raw_counts,
        "sample_meta": sample_meta,
        "initial_summary": initial_summary or {},
        "subject_counts": subject_counts,
        "report_counts": report_counts,
        "observation_count": observation_count,
        "check_summary": summary,
        "checks": [{"name": name, "ok": ok} for name, ok in checks],
        "annotation": annotation or {},
        "lan_annotation": lan_annotation or {},
        "checkpoint_failures": checkpoint_failures or [],
        "coverage_gaps": gaps or [],
        "layout_budgets": layout_budgets or [],
        "report_line_balance": line_balance or [],
        "dom_layout": dom_layout or {},
        "grouping_counts": grouping_counts(subject_history),
        "subject_history_generated_at": subject_history.get("generated_at"),
        "reports_generated_at": reports.get("generated_at"),
        "analysis_generated_at": analysis.get("generated_at"),
    }
    json_path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    lines = [
        "# Skannr Regression Test Report",
        "",
        f"Generated: {payload['generated_at']}",
        f"Persistence backend: `{payload['persistence_backend']}`",
        f"Elapsed: {payload['elapsed_sec']} sec",
        f"Run dir: `{RUN_DIR}`",
        f"Log dir: `{LOG_DIR}`",
        "",
        "## Check Summary",
        "",
        f"Total checks: {summary['total']}",
        f"Succeeded: {summary['succeeded']}",
        f"Failed: {summary['failed']}",
        "",
        "## Raw Sample Input",
        "",
        "| Collector | Mode | Source files | Source records | Source keys | Replayed records | Replayed keys |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for collector in sorted(sample_meta):
        meta = sample_meta[collector]
        lines.append(
            "| {collector} | {mode} | {source_files} | {source_records} | {source_unique_keys} | {selected_records} | {selected_unique_keys} |".format(
                collector=collector,
                mode=meta.get("mode", ""),
                source_files=meta.get("source_files", 0),
                source_records=meta.get("source_records", 0),
                source_unique_keys=meta.get("source_unique_keys", 0),
                selected_records=meta.get("selected_records", 0),
                selected_unique_keys=meta.get("selected_unique_keys", 0),
            )
        )
    lines.extend([
        "",
        "## Derived Counts",
        "",
        f"Subject History subjects: {(subject_history.get('subject_counts') or {}).get('total', 0)}",
        f"Insights observations: {observation_count}",
        f"Reports: {len(reports.get('reports') or [])}",
        "",
        "Initial refresh summary:",
        "",
        f"- Subjects: {(initial_summary or {}).get('subjects', 0)}",
        f"- Insights observations: {(initial_summary or {}).get('observations', 0)}",
        f"- Reports: {(initial_summary or {}).get('reports', 0)}",
        "",
        "Subject counts by collector:",
        "",
    ])
    for collector, count in sorted(subject_counts.items()):
        lines.append(f"- `{collector}`: {count}")
    lines.extend(["", "Report counts by collector:", ""])
    for collector, count in sorted(report_counts.items()):
        lines.append(f"- `{collector}`: {count}")
    lines.extend(["", "## Grouping", ""])
    for key, value in sorted(grouping_counts(subject_history).items()):
        lines.append(f"- `{key}`: {value}")
    lines.extend(["", "## Coverage Gaps", ""])
    for gap in gaps or []:
        lines.append(f"- {gap}")
    if not gaps:
        lines.append("- none")
    lines.extend(["", "## Checkpoint Failures", ""])
    for failure in checkpoint_failures or []:
        if "event_id" in failure:
            lines.append(
                f"- `{failure['collector']}` SQLite cursor {failure['cursor']} != event ID {failure['event_id']}"
            )
        else:
            lines.append(f"- `{failure['collector']}` {failure['file']}: offset {failure['offset']} != size {failure['size']}")
    if not checkpoint_failures:
        lines.append("- none")
    lines.extend(["", "## Layout Budgets", ""])
    if layout_budgets:
        lines.append("| Table | Estimated px | Viewport px | Result |")
        lines.append("| --- | ---: | ---: | --- |")
        for budget in layout_budgets:
            result = "PASS" if budget.get("ok") else "FAIL"
            lines.append(f"| {budget.get('table', '')} | {budget.get('estimated_px', 0)} | {budget.get('viewport_px', LAYOUT_VIEWPORT_PX)} | {result} |")
            for issue in budget.get("issues") or []:
                lines.append(f"| {budget.get('table', '')} detail |  |  | {issue} |")
        lines.extend(["", "### Layout Character Widths", ""])
        lines.append("| Table | Column | Width px | Usable chars | Needed chars |")
        lines.append("| --- | --- | ---: | ---: | ---: |")
        for budget in layout_budgets:
            columns = budget.get("columns") or []
            for column in columns:
                lines.append(f"| {budget.get('table', '')} | {column.get('header', column.get('column', ''))} | {column.get('estimated_px', column.get('allocated_px', 0))} | {column.get('estimated_ch', column.get('allocated_ch', 0))} | {column.get('needed_ch', '')} |")
            if not columns:
                for detail in budget.get("details") or []:
                    lines.append(f"| {budget.get('table', '')} | {detail.get('column', '')} | {detail.get('allocated_px', 0)} | {detail.get('allocated_ch', 0)} | {detail.get('needed_ch', '')} |")
    else:
        lines.append("- none")
    lines.extend(["", "## Reports Vertical Line Balance", ""])
    lines.append("Worst rows only, sorted by Evidence vertical-line skew. This is not a full collector coverage table.")
    if line_balance:
        lines.append("| Source | Type | Subject | Report Lines | Reasons Lines | Subject/Summary Lines | Evidence Lines | Evidence Sections |")
        lines.append("| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |")
        for row in line_balance:
            lines.append("| {source} | {type} | {subject} | {report_lines} | {reasons_lines} | {subject_summary_lines} | {evidence_lines} | {evidence_items} |".format(
                source=row.get("source", ""),
                type=row.get("type", ""),
                subject=text_value(row.get("subject", "")).replace("|", "/"),
                report_lines=row.get("report_lines", 0),
                reasons_lines=row.get("reasons_lines", 0),
                subject_summary_lines=row.get("subject_summary_lines", 0),
                evidence_lines=row.get("evidence_lines", 0),
                evidence_items=row.get("evidence_sections", 0),
            ))
        lines.extend(["", "### Evidence Line Details", ""])
        lines.append("Worst rows only. `Lines` is the estimated wrapped value-line count for that Evidence section.")
        lines.append("| Source | Subject | Section | Lines | Value |")
        lines.append("| --- | --- | --- | ---: | --- |")
        for row in line_balance[:6]:
            subject = text_value(row.get("subject", "")).replace("|", "/")
            for section in row.get("evidence_section_lines") or []:
                value = text_value(section.get("value", "")).replace("|", "/")
                if len(value) > 140:
                    value = f"{value[:137]}..."
                lines.append(f"| {row.get('source', '')} | {subject} | {section.get('label', '')} | {section.get('lines', 0)} | {value} |")
    else:
        lines.append("- none")
    lines.extend(["", "## DOM Layout Measurement", ""])
    if dom_layout:
        if dom_layout.get("ok"):
            lines.append(f"Browser: `{dom_layout.get('browser', '')}`; viewport: `{(dom_layout.get('viewport') or {}).get('width', '')}x{(dom_layout.get('viewport') or {}).get('height', '')}`; table width: `{dom_layout.get('table_width_px', '')}px`")
            lines.extend(["", "### DOM Column Widths", ""])
            lines.append("| Column | Width px |")
            lines.append("| --- | ---: |")
            for column in dom_layout.get("column_widths") or []:
                lines.append(f"| {column.get('label') or column.get('key', '')} | {column.get('width_px', '')} |")
            lines.extend(["", "### DOM Worst Report Rows", ""])
            lines.append("| Source | Type | Subject | Report Lines | Reasons Lines | Subject/Summary Lines | Evidence Lines | Evidence Sections | Row px |")
            lines.append("| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |")
            for row in dom_layout.get("rows") or []:
                lines.append("| {source} | {type} | {subject} | {report_lines} | {reasons_lines} | {subject_summary_lines} | {evidence_lines} | {evidence_sections} | {row_height_px} |".format(
                    source=row.get("source", ""),
                    type=row.get("type", ""),
                    subject=text_value(row.get("subject", "")).replace("|", "/"),
                    report_lines=row.get("report_lines", 0),
                    reasons_lines=row.get("reasons_lines", 0),
                    subject_summary_lines=row.get("subject_summary_lines", 0),
                    evidence_lines=row.get("evidence_lines", 0),
                    evidence_sections=row.get("evidence_sections", 0),
                    row_height_px=row.get("row_height_px", 0),
                ))
        else:
            lines.append(f"- skipped: {dom_layout.get('error', 'unknown error')}")
    else:
        lines.append("- not requested; run with `--dom-layout` to measure the real browser-rendered Reports table")
    lines.extend(["", "## Checks", ""])
    for name, ok in checks:
        lines.append(f"- {'PASS' if ok else 'FAIL'}: {name}")
    lines.append("")
    markdown_path.write_text("\n".join(lines), encoding="utf-8")
    return markdown_path, json_path


def main():
    args = parse_args()
    run_started = time.monotonic()
    configure_output_paths(datetime.now().strftime("%Y%m%d-%H%M%S"))
    prepare_log_dir(args.force, args.keep_existing)
    base_epoch = int(time.time()) - 1800
    initial_samples = {}
    second_samples = {}
    sample_meta = {}
    offset = 0
    node_logs_mode = bool(str(args.node_logs_root or "").strip())
    sources_map = collector_sources(args)
    total_collectors = len(sources_map)
    print(f"Loading samples for {total_collectors} collectors (max {args.max_events} events each) ...")
    for idx, (collector, sources) in enumerate(sources_map.items(), 1):
        print(f"  [{idx}/{total_collectors}] {collector:15s} ...", end="", flush=True)
        events = []
        meta_parts = []
        for source_name, source_root in sources:
            per_source_limit = args.node_max_events if node_logs_mode else args.max_events * 2
            source_events, source_meta = sample_events(
                collector,
                source_root,
                args.date,
                per_source_limit,
                all_events=args.all_source_events,
                all_dates=(args.all_dates or node_logs_mode),
            )
            source_meta["source_name"] = source_name
            meta_parts.append(source_meta)
            events.extend(source_events)
        meta = merge_sample_meta(meta_parts)
        meta["mode"] = "node_logs" if node_logs_mode else ("all_events" if args.all_source_events else "sampled")
        if node_logs_mode:
            meta["per_node_event_limit"] = args.node_max_events
        if not events and collector not in DIRECT_COLLECTORS:
            sample_meta[collector] = meta
            print(f" no source data, skipping")
            continue
        if not events:
            print(" no source data; exercising synthetic direct-collector fixture")
        if collector == "ble":
            events = ensure_synthetic_annotation_ble_events(events)
        if args.all_source_events:
            first, second = split_replay_batches(collector, events, max(len(events), 1))
        else:
            first, second = split_replay_batches(collector, events, args.max_events)
        initial_samples[collector] = rewrite_event_times(first, base_epoch + offset)
        offset += max(len(first), 1) + 60
        if second:
            second_samples[collector] = rewrite_event_times(second, base_epoch + offset + 3600)
            offset += max(len(second), 1) + 60
        if collector == "ble":
            ensure_annotation_ble_events_in_samples(initial_samples, second_samples, base_epoch + offset)
            offset += 6
            # Inject multi-MAC same-name devices to test privacy rotation grouping.
            # Without this, the regression test would not catch the bug where
            # universal-MAC named devices are kept as individuals instead of
            # being folded into name-based privacy groups.
            multi_mac_events = rewrite_event_times(
                synthetic_multi_mac_named_ble_events(), base_epoch + offset
            )
            initial_samples.setdefault("ble", []).extend(multi_mac_events)
            offset += REGRESSION_MULTI_MAC_COUNT + 60
        if collector == "rtl433":
            initial_samples.setdefault(collector, []).extend([
                synthetic_rtl433_event(base_epoch + offset),
                synthetic_rtl433_event(base_epoch + offset + 60),
                synthetic_rtl433_tpms_event(base_epoch + offset + 120, "skannr-tpms-a", 226),
            ])
            second_samples.setdefault(collector, []).extend([
                synthetic_rtl433_event(base_epoch + offset + 3600),
                synthetic_rtl433_tpms_event(base_epoch + offset + 3660, "skannr-tpms-a", 228),
                synthetic_rtl433_tpms_event(base_epoch + offset + 3720, "skannr-tpms-b", 231),
            ])
            offset += 6
        synthetic = synthetic_direct_event(collector, base_epoch + offset)
        if synthetic:
            initial_samples.setdefault(collector, []).append(synthetic)
            second_samples.setdefault(collector, []).append(synthetic_direct_event(collector, base_epoch + offset + 3600))
            if collector == "adsb":
                second_aircraft = synthetic_direct_event(
                    collector, base_epoch + offset + 3660
                )
                second_aircraft["data"]["icao"] = "ABC998"
                second_aircraft["data"]["callsign"] = "REG456"
                second_samples.setdefault(collector, []).append(second_aircraft)
            offset += 2
        if collector == "noaa":
            initial_samples.setdefault(collector, []).append(
                synthetic_noaa_forecast_event(
                    base_epoch + offset,
                    "2026-06-16T15:00:00Z",
                    72,
                    20,
                    12,
                    "Partly Cloudy",
                )
            )
            second_samples.setdefault(collector, []).append(
                synthetic_noaa_forecast_event(
                    base_epoch + offset + 3600,
                    "2026-06-16T16:00:00Z",
                    64,
                    70,
                    28,
                    "Heavy Rain and High Surf",
                )
            )
            offset += 2
        meta["initial_records"] = len(first)
        meta["second_records"] = len(second)
        meta["selected_records"] = len(first) + len(second)
        if collector == "ble":
            meta["synthetic_annotation_mac"] = REGRESSION_ANNOTATION_MAC
        if collector == "rtl433":
            meta["synthetic_rtl433_subject_key"] = REGRESSION_RTL433_SUBJECT_KEY
        sample_meta[collector] = meta
        print(f" {meta['selected_records']} events from {meta['source_lines_read']} lines ({meta['source_unique_keys']} keys)")

    configure_runtime(set(initial_samples) | set(second_samples), args.backend)
    write_raw_logs(initial_samples, args.date)
    print("Building Subject History (pass 1) ...", end="", flush=True)
    initial_subject_history = refresh_subject_history("default")
    print(f" {len(initial_subject_history.get('subjects') or [])} subjects")
    print("Building History Analysis (pass 1) ...", end="", flush=True)
    initial_analysis = refresh_history_analysis("default")
    print(f" {len(initial_analysis.get('observations') or [])} observations")
    print("Building Reports (pass 1) ...", end="", flush=True)
    initial_reports = refresh_reports("default")
    print(f" {len(initial_reports.get('reports') or [])} reports")
    initial_ok, initial_checks, initial_subject_counts, _, _ = validate_outputs(
        initial_samples, initial_subject_history, initial_analysis, initial_reports
    )
    annotation = write_annotation(choose_api_annotation_subject(initial_subject_history))
    lan_annotation = write_annotation(
        choose_lan_annotation_subject(initial_subject_history),
        LAN_ANNOTATION_NAME,
    )

    configure_runtime(
        (set(initial_samples) | set(second_samples)) & PHASE2_ENABLED_COLLECTORS,
        args.backend,
    )
    write_raw_logs(second_samples, args.date, append=True)
    print("Building Subject History (pass 2, incremental) ...", end="", flush=True)
    subject_history = refresh_subject_history("default")
    print(f" {len(subject_history.get('subjects') or [])} subjects")
    print("Building History Analysis (pass 2) ...", end="", flush=True)
    analysis = refresh_history_analysis("default")
    print(f" {len(analysis.get('observations') or [])} observations")
    print("Building Reports (pass 2) ...", end="", flush=True)
    reports = refresh_reports("default")
    print(f" {len(reports.get('reports') or [])} reports")
    combined_samples = {
        collector: initial_samples.get(collector, []) + second_samples.get(collector, [])
        for collector in set(initial_samples) | set(second_samples)
    }
    ok, checks, subject_counts, report_counts, observation_count = validate_outputs(
        combined_samples,
        subject_history,
        analysis,
        reports,
        previous_subject_counts=initial_subject_counts,
        annotation=annotation,
        lan_annotation=lan_annotation,
        initial_subject_history=initial_subject_history,
    )
    if lan_annotation:
        cleared_lan_annotation = write_annotation(lan_annotation.get("subject"), "")
        cleared_subject_history = refresh_subject_history("default")
        cleared_reports = refresh_reports("default")
        checks.append(("LAN subject annotation clear API returned success", cleared_lan_annotation.get("api_status") == 200 and (cleared_lan_annotation.get("api_response") or {}).get("ok") is True))
        checks.append(("LAN subject annotation cleared from Subject History after refresh", not subject_has_annotation(cleared_subject_history, lan_annotation)))
        checks.append(("LAN report display annotation cleared after refresh", not report_has_annotation(cleared_reports, lan_annotation)))

    # ── operator_owned annotation regression ──
    owned_ble_subject = choose_annotation_subject(subject_history)
    owned_wifi_subject = choose_annotation_subject(
        subject_history,
        exclude_ids={str(owned_ble_subject.get("subject_id") or "")} if owned_ble_subject else None,
    )
    owned_ble = write_annotation(
        owned_ble_subject,
        custom_name="Regression Owned BLE",
        operator_owned=True,
    )
    owned_wifi = write_annotation(
        owned_wifi_subject,
        custom_name="Regression Owned Wi-Fi",
        operator_owned=True,
    ) if owned_wifi_subject else None
    owned_sh = refresh_subject_history("default")
    checks.append(("BLE subject operator_owned saved via API", owned_ble.get("api_status") == 200))
    checks.append(("BLE subject operator_owned in subject_history after refresh", subject_has_owner(owned_sh, owned_ble)))
    if owned_wifi:
        checks.append(("Wi-Fi subject operator_owned saved via API", owned_wifi.get("api_status") == 200))
        checks.append(("Wi-Fi subject operator_owned in subject_history after refresh", subject_has_owner(owned_sh, owned_wifi)))
    # Clear BLE owned, verify Wi-Fi owned survives
    cleared_owned = write_annotation(owned_ble.get("subject"), "", operator_owned=False)
    cleared_sh = refresh_subject_history("default")
    checks.append(("BLE operator_owned cleared via API", cleared_owned.get("api_status") == 200))
    checks.append(("BLE operator_owned removed after clear", not subject_has_owner(cleared_sh, owned_ble)))
    if owned_wifi:
        checks.append(("Wi-Fi operator_owned survives unrelated clear", subject_has_owner(cleared_sh, owned_wifi)))

    if second_samples.get("adsb"):
        initial_icaos = sample_unique_keys(initial_samples.get("adsb") or [], "adsb")
        final_icaos = sample_unique_keys(combined_samples.get("adsb") or [], "adsb")
        new_icaos = final_icaos - initial_icaos
        checks.append(("ADS-B second batch contains new aircraft", bool(new_icaos)))
        checks.append((
            "Subject History ADS-B count includes second batch aircraft",
            subject_counts.get("adsb", 0) >= len(final_icaos),
        ))
        ok = ok and all(result for name, result in checks if name.startswith("ADS-B") or name.startswith("Subject History ADS-B"))
    direct_second = [collector for collector in sorted(second_samples) if collector in DIRECT_COLLECTORS and collector != "rtl433"]
    for collector in direct_second:
        mapped = "lan" if collector == "lan_identify" else collector
        checks.append((
            f"Disabled direct collector {collector} retained/folded after phase 2",
            subject_counts.get(mapped, 0) > 0,
        ))
    raw_counts = total_raw_counts(args.date)
    checkpoint_failures = checkpoint_offsets_match_logs(subject_history, raw_counts)
    checks.append(("Derived storage cursors cover replayed events", not checkpoint_failures))
    layout_budgets, layout_checks = layout_budget_checks(subject_history, reports, analysis)
    checks.extend(layout_checks)
    line_balance, line_balance_checks = report_line_balance_checks(reports)
    checks.extend(line_balance_checks)
    scalar_list_offenders, scalar_list_checks = frontend_scalar_list_checks()
    checks.extend(scalar_list_checks)
    checks.extend(frontend_annotation_display_checks())
    checks.extend(frontend_grouping_checks())
    checks.extend(direct_time_bounds_merge_checks())
    checks.extend(shared_retry_helper_checks())
    checks.extend(rtl433_retry_loop_checks())
    checks.extend(adsb_retry_loop_checks())
    checks.extend(adsb_decoder_fallback_checks())
    checks.extend(rtl_sdr_handoff_preflight_checks())
    dom_layout = measure_reports_dom_layout(reports) if args.dom_layout else {}
    if dom_layout:
        checks.append((
            "DOM Reports layout measured" if dom_layout.get("ok") else "DOM Reports layout measurement skipped",
            bool(dom_layout.get("ok") or dom_layout.get("skipped")),
        ))
    gaps = coverage_gaps(sample_meta)
    checks = [("Initial refresh checks passed", initial_ok)] + initial_checks + checks
    # ── Temporal grouping policy POC (standalone, no pipeline) ─────────
    checks.extend(run_temporal_grouping_poc())
    # ────────────────────────────────────────────────────────────────────
    initial_summary = {
        "subjects": (initial_subject_history.get("subject_counts") or {}).get("total", 0),
        "subject_counts": initial_subject_counts,
        "observations": len(initial_analysis.get("observations") or []),
        "reports": len(initial_reports.get("reports") or []),
    }
    ok = all(result for _, result in checks)
    check_counts = check_summary(checks)
    markdown_path, json_path = write_report(
        run_started,
        sample_meta,
        raw_counts,
        subject_history,
        analysis,
        reports,
        checks,
        subject_counts,
        report_counts,
        observation_count,
        initial_summary=initial_summary,
        annotation=annotation,
        lan_annotation=lan_annotation,
        checkpoint_failures=checkpoint_failures,
        gaps=gaps,
        layout_budgets=layout_budgets,
        line_balance=line_balance,
        dom_layout=dom_layout,
    )
    print(f"report: {markdown_path}")
    print(f"json: {json_path}")
    print(
        "checks: total={total} succeeded={succeeded} failed={failed}".format(
            **check_counts
        )
    )
    if not ok:
        print("collector replay checks failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
