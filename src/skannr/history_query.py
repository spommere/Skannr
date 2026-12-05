"""Read-only, bounded History queries over the SQLite evidence store."""

import json
import math
import time


class HistoryQueryError(ValueError):
    """Invalid History query parameters from an API caller."""


class HistoryQueryService:
    """Expose compact summaries and explicit evidence drilldowns."""

    def __init__(self, persistence):
        self.persistence = persistence

    def subjects(self, since=None, until=None, collectors=None, limit=1000):
        """Return compact Subject summaries for the requested time range."""
        since, until = validate_range(since, until)
        if collectors is None:
            collector_list = None
        elif isinstance(collectors, str):
            collector_list = [
                item.strip() for item in collectors.split(",") if item.strip()
            ]
        else:
            collector_list = [str(item).strip() for item in collectors if str(item).strip()]
        rows = self.persistence.query_subject_summaries(
            since=since,
            until=until,
            collectors=collector_list,
            limit=bounded_int(limit, 1000, 1, 10000),
        )
        subjects = []
        for row in rows:
            item = dict(row)
            try:
                event = json.loads(item.pop("latest_event_json", "{}"))
            except (TypeError, ValueError):
                event = {}
            if (
                item.get("latest_collector") == "ble"
                and item.get("latest_event_type") in ("device_seen", "device_updated")
            ):
                item["latest_event_type"] = "device_sighting"
            collectors = item.get("collectors") or []
            if isinstance(collectors, str):
                collectors = [value for value in collectors.split(",") if value]
            item["collectors"] = sorted(set(collectors))
            item["latest_detail"] = describe_event(event)
            subjects.append(item)
        return subjects

    def collector_summaries(self, since=None, until=None, limit=500):
        """Return event counts by collector and event type for History."""
        since, until = validate_range(since, until)
        return self.persistence.query_collector_summaries(
            since=since,
            until=until,
            limit=bounded_int(limit, 500, 1, 1000),
        )

    def activity(self, since=None, until=None, limit=200):
        """Return compact event summaries for the History activity timeline."""
        since, until = validate_range(since, until)
        records = self.persistence.query_records(
            since=since,
            until=until,
            limit=bounded_int(limit, 200, 1, 500),
            exclude_ble_sightings=bool(
                getattr(self.persistence, "ble_sightings_enabled", False)
            ),
        )
        output = []
        for record in reversed(records):
            event = record.get("event") or {}
            data = event.get("data") or {}
            if not isinstance(data, dict):
                data = {}
            subject = first_text(
                data,
                (
                    "subject",
                    "mac",
                    "bssid",
                    "callsign",
                    "icao",
                    "uas_id",
                    "ssid",
                    "endpoint",
                    "name",
                    "id",
                ),
            )
            summary = describe_event(event)
            event_type = record["type"]
            source_event_type = event_type
            if record["collector"] == "ble" and event_type in (
                "device_seen",
                "device_updated",
            ):
                event_type = "device_sighting"
            output.append(
                {
                    "event_id": record["event_id"],
                    "collector": record["collector"],
                    "type": event_type,
                    "source_type": source_event_type,
                    "severity": record.get("severity") or "info",
                    "timestamp_epoch": record["timestamp_epoch"],
                    "subject": subject[:160],
                    "summary": summary[:240],
                }
            )
        return output

    def skir_inputs(self, window_days=7, now=None):
        """Build bounded History inputs for SKIR from the SQLite source of truth."""
        days = bounded_int(window_days, 7, 1, 30)
        until = finite_number(now if now is not None else time.time(), "now")
        since = until - days * 86400
        subject_rows = self.persistence.query_subject_collector_summaries(
            since=since, until=until, limit=10000
        )
        subjects = [
            {
                "subject_id": "{}:{}".format(row["namespace"], row["value"]),
                "subject": row["value"],
                "subject_type": row["namespace"],
                "collector": row["collector"],
                "event_count": row["observation_count"],
                "observation_count": row["observation_count"],
                "first_seen_epoch": row["first_seen_epoch"],
                "last_seen_epoch": row["last_seen_epoch"],
                "first_seen": time.strftime(
                    "%Y-%m-%d %H:%M:%S", time.localtime(row["first_seen_epoch"])
                ),
                "last_seen": time.strftime(
                    "%Y-%m-%d %H:%M:%S", time.localtime(row["last_seen_epoch"])
                ),
            }
            for row in subject_rows
        ]
        exact = self.same_identifier(since=since, until=until, limit=200)
        coincident = self.coincident(
            since=since,
            until=until,
            within_seconds=120,
            within_meters=250,
            point_limit=1000,
            pair_limit=100,
        )
        reports = []
        for item in exact:
            reports.append(
                {
                    "source": "cross_collector",
                    "type": "exact_identifier_match",
                    "title": "Exact identifier observed by multiple collectors",
                    "summary": "{}:{} appeared in {} collectors across {} observations.".format(
                        item["namespace"],
                        item["value"],
                        len(item["collectors"]),
                        item["observation_count"],
                    ),
                    "severity": "info",
                    "confidence": "High",
                    "score": 50,
                    "evidence": item,
                }
            )
        for item in coincident:
            left, right = item.get("evidence") or ({}, {})
            reports.append(
                {
                    "source": "cross_collector",
                    "type": "spatiotemporal_coincidence",
                    "title": "Different collector events were close in time and location",
                    "summary": "Candidate co-occurrence: {} and {}, {} m apart and {} sec apart. This does not establish shared identity.".format(
                        left.get("collector", "?"),
                        right.get("collector", "?"),
                        item.get("distance_m", "?"),
                        item.get("time_delta_seconds", "?"),
                    ),
                    "severity": "info",
                    "confidence": "Moderate",
                    "score": 40,
                    "evidence": item,
                }
            )
        now_text = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(until))
        report_bundle = {
            "generated_at": now_text,
            "generated_at_epoch": until,
            "window": {
                "label": "Last {} days".format(days),
                "days": days,
                "since_epoch": since,
                "until_epoch": until,
            },
            "reports": reports,
            "counts": {
                "total": len(reports),
                "warning": 0,
                "info": len(reports),
            },
            "history_correlations": {
                "same_identifier": exact,
                "coincident": coincident,
            },
            "collector_summaries": self.collector_summaries(
                since=since, until=until, limit=500
            ),
            "history_query_limits": {
                "subjects": 10000,
                "exact_identifier_matches": 200,
                "coincidence_position_points": 1000,
                "coincidence_candidates": 100,
                "hourly_subject_rows": 50000,
            },
        }
        snapshots = {}
        for row in self.persistence.query_hourly_subject_presence(
            since=since, until=until, limit=50000
        ):
            hour_epoch = int(row["hour_epoch"])
            snapshot = snapshots.setdefault(
                hour_epoch,
                {
                    "hour_start_epoch": hour_epoch,
                    "hour_start": time.strftime(
                        "%Y-%m-%d %H:%M", time.localtime(hour_epoch)
                    ),
                },
            )
            collector = snapshot.setdefault(
                row["collector"], {"subjects": {}, "subject_count": 0}
            )
            identifier = "{}:{}".format(row["namespace"], row["value"])
            collector["subjects"][identifier] = {
                "subject_id": identifier,
                "subject_type": row["namespace"],
                "subject": row["value"],
                "event_count": row["observation_count"],
                "last_seen_epoch": row["last_seen_epoch"],
            }
            collector["subject_count"] = len(collector["subjects"])
        report_bundle["history_source"] = "sqlite"
        return {"report_bundle": report_bundle, "subjects": subjects, "snapshots": snapshots}

    def collector_summary(self, since=None, until=None, limit=500):
        """Return event volume and time coverage by collector and event type."""
        return {"summaries": self.collector_summaries(since, until, limit)}

    def subject_evidence(
        self,
        namespace,
        value,
        since=None,
        until=None,
        limit=500,
        before_timestamp_epoch=None,
        before_event_id=None,
    ):
        """Return event evidence for a clicked exact identifier."""
        namespace = str(namespace or "").strip()
        value = str(value or "").strip()
        if not namespace or not value:
            raise HistoryQueryError("namespace and value are required")
        since, until = validate_range(since, until)
        if (before_event_id is None) != (before_timestamp_epoch is None):
            raise HistoryQueryError(
                "before_timestamp_epoch and before_event_id must be provided together"
            )
        if before_event_id is not None:
            try:
                before_event_id = int(before_event_id)
            except (TypeError, ValueError):
                raise HistoryQueryError("before_event_id must be an integer")
            if not 1 <= before_event_id <= 2**63 - 1:
                raise HistoryQueryError("before_event_id is outside the valid range")
            before_timestamp_epoch = finite_number(
                before_timestamp_epoch, "before_timestamp_epoch"
            )
        limit = bounded_int(limit, 500, 1, 2000)
        evidence = self.persistence.query_identifier_evidence(
            namespace=namespace,
            value=value,
            since=since,
            until=until,
            limit=limit,
            before_timestamp_epoch=before_timestamp_epoch,
            before_event_id=before_event_id,
        )
        return {
            "evidence": evidence,
            "next_cursor": (
                {
                    "timestamp_epoch": evidence[-1]["timestamp_epoch"],
                    "event_id": evidence[-1]["event_id"],
                }
                if len(evidence) == limit
                else None
            ),
        }

    def event_evidence(self, event_id):
        """Return one source payload after an explicit map/correlation click."""
        try:
            event_id = int(event_id)
        except (TypeError, ValueError):
            raise HistoryQueryError("event_id must be an integer")
        if not 1 <= event_id <= 2**63 - 1:
            raise HistoryQueryError("event_id is outside the valid range")
        record = self.persistence.query_event_evidence(event_id)
        if record is None:
            raise HistoryQueryError("event was not found or has expired")
        return {"evidence": record}

    def map_points(
        self,
        since=None,
        until=None,
        roles=None,
        limit=5000,
        include_summaries=False,
    ):
        """Return compact map points while retaining coordinate roles."""
        since, until = validate_range(since, until)
        if roles is None:
            role_list = None
        elif isinstance(roles, str):
            role_list = [item.strip() for item in roles.split(",") if item.strip()]
        else:
            role_list = [
                str(item).strip() for item in roles if str(item).strip()
            ]
        rows = self.persistence.query_location_evidence(
            since=since,
            until=until,
            roles=role_list,
            limit=bounded_int(limit, 5000, 1, 10000),
        )
        event_payloads = {}
        if include_summaries and rows:
            event_payloads = self.persistence.query_event_payloads(
                row["event_id"] for row in rows[:200]
            )
        points = []
        for row in rows:
            event_id = int(row["event_id"])
            event = event_payloads.get(event_id) or {}
            point = {
                "event_id": event_id,
                "collector": row["collector"],
                "type": row["event_type"],
                "role": row["role"],
                "latitude": row["latitude"],
                "longitude": row["longitude"],
                "accuracy_m": row["accuracy_m"],
                "timestamp_epoch": row["timestamp_epoch"],
            }
            if include_summaries and len(points) < 200:
                description = describe_event(
                    event, include_position=False
                )
                event_type = str(row["event_type"] or "Observation")
                point["summary"] = (
                    "No additional event details recorded."
                    if description == event_type
                    else description
                )
            points.append(point)
        return points

    def same_identifier(self, since=None, until=None, limit=1000):
        """Find exact identifier values recorded by multiple collectors."""
        since, until = validate_range(since, until)
        summaries = self.persistence.query_identifier_correlations(
            since=since,
            until=until,
            limit=bounded_int(limit, 1000, 1, 10000),
        )
        return [
            {
                "kind": "exact_identifier",
                "namespace": item["namespace"],
                "value": item["value"],
                "collectors": item["collectors"],
                "observation_count": item["observation_count"],
                "first_seen_epoch": item["first_seen_epoch"],
                "last_seen_epoch": item["last_seen_epoch"],
                "evidence_relation": "same normalized identifier value",
            }
            for item in summaries
        ]

    def coincident(
        self,
        since=None,
        until=None,
        within_seconds=120,
        within_meters=250,
        point_limit=2000,
        pair_limit=500,
    ):
        """Find cross-collector event positions close in time and space."""
        since, until = validate_range(since, until)
        seconds = finite_number(within_seconds, "within_seconds")
        meters = finite_number(within_meters, "within_meters")
        if seconds < 0 or seconds > 86400:
            raise HistoryQueryError("within_seconds must be between 0 and 86400")
        if meters < 0 or meters > 100000:
            raise HistoryQueryError("within_meters must be between 0 and 100000")
        points = self.map_points(
            since=since,
            until=until,
            limit=bounded_int(point_limit, 2000, 1, 2000),
        )
        points.sort(key=lambda item: (item["timestamp_epoch"], item["event_id"]))
        pair_limit = bounded_int(pair_limit, 500, 1, 2000)
        results = []
        start = 0
        for right_index, right in enumerate(points):
            right_time = right["timestamp_epoch"]
            while (
                start < right_index
                and right_time - points[start]["timestamp_epoch"] > seconds
            ):
                start += 1
            for left_index in range(start, right_index):
                left = points[left_index]
                if left["event_id"] == right["event_id"]:
                    continue
                if left["collector"] == right["collector"]:
                    continue
                distance = haversine_m(
                    left["latitude"],
                    left["longitude"],
                    right["latitude"],
                    right["longitude"],
                )
                left_accuracy = left.get("accuracy_m")
                right_accuracy = right.get("accuracy_m")
                has_both_accuracies = (
                    left_accuracy is not None and right_accuracy is not None
                )
                accuracy_sum = (
                    max(0.0, float(left_accuracy))
                    + max(0.0, float(right_accuracy))
                    if has_both_accuracies
                    else 0.0
                )
                min_possible_distance = max(0.0, distance - accuracy_sum)
                max_possible_distance = distance + accuracy_sum
                if min_possible_distance > meters:
                    continue
                if not has_both_accuracies:
                    assessment = "nominal_distance_only"
                elif max_possible_distance <= meters:
                    assessment = "within_reported_accuracy_ranges"
                elif distance <= meters:
                    assessment = "nominally_within_accuracy_ranges_overlap_threshold"
                else:
                    assessment = "possible_within_threshold_by_accuracy_overlap"
                results.append(
                    {
                        "kind": "spatiotemporal_coincidence",
                        "distance_m": round(distance, 1),
                        "minimum_possible_distance_m": round(
                            min_possible_distance, 1
                        ),
                        "maximum_possible_distance_m": round(
                            max_possible_distance, 1
                        ),
                        "distance_assessment": assessment,
                        "time_delta_seconds": round(
                            abs(right_time - left["timestamp_epoch"]), 3
                        ),
                        "within_meters": meters,
                        "within_seconds": seconds,
                        "evidence_relation": (
                            "positions within configured distance and time"
                        ),
                        "evidence": [left, right],
                    }
                )
                if len(results) >= pair_limit:
                    return results
        return results


def validate_range(since, until):
    since_value = finite_number(since, "since") if since is not None else None
    until_value = finite_number(until, "until") if until is not None else None
    if (
        since_value is not None
        and until_value is not None
        and since_value > until_value
    ):
        raise HistoryQueryError("since must be less than or equal to until")
    return since_value, until_value


def finite_number(value, name):
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise HistoryQueryError("{} must be a number".format(name))
    if not math.isfinite(number):
        raise HistoryQueryError("{} must be finite".format(name))
    return number


def bounded_int(value, default, minimum, maximum):
    try:
        integer = int(value)
    except (TypeError, ValueError):
        integer = default
    return max(minimum, min(integer, maximum))


def describe_event(event, include_position=True):
    """Create a short operator-facing description from an event payload."""
    if not isinstance(event, dict):
        return ""
    data = event.get("data") or {}
    if not isinstance(data, dict):
        data = {}
    parts = []
    headline = first_text(
        data,
        (
            "summary",
            "weather_summary",
            "description",
            "reason",
            "title",
            "findmy_label",
            "message",
        ),
    )
    identity = first_text(
        data,
        (
            "place",
            "callsign",
            "ssid",
            "icao",
            "uas_id",
            "hostname",
            "name",
            "model",
            "subject",
            "bssid",
            "mac",
        ),
    )
    if identity:
        parts.append(identity)
    if headline:
        if headline.lower() != identity.lower():
            parts.append(headline)
    elif not identity:
        fallback = first_text(data, ("findmy_label", "model", "manufacturer", "vendor"))
        if fallback:
            parts.append(fallback)
    comment = first_text(data, ("comment", "remarks", "message"))
    if comment and not any(comment.lower() in part.lower() for part in parts):
        parts.append(comment)
    device_class = first_text(
        data, ("findmy_device_class", "device_class", "device_type", "classification")
    )
    if device_class and device_class.lower() not in headline.lower():
        parts.append(device_class.replace("_", " ").title())
    vendor = first_text(data, ("manufacturer", "vendor"))
    if vendor and not any(vendor.lower() in part.lower() for part in parts):
        parts.append(vendor)
    rssi = first_text(data, ("rssi",))
    if rssi:
        parts.append("RSSI {} dBm".format(rssi))
    battery = first_text(
        data, ("battery_level_percent", "battery_percent", "findmy_battery_state")
    )
    if battery:
        suffix = "%" if battery.isdigit() else ""
        parts.append("Battery {}{}".format(battery, suffix))
    channel = first_text(data, ("channel", "frequency_mhz", "frequency"))
    if channel:
        label = "Frequency" if "frequency" in data else "Channel"
        parts.append("{} {}".format(label, channel))
    if not first_text(data, ("weather_summary",)):
        temperature_f = first_text(data, ("temperature_f",))
        temperature_c = first_text(data, ("temperature_c",))
        if temperature_f:
            parts.append("{} F".format(temperature_f))
        elif temperature_c:
            parts.append("{} C".format(temperature_c))
        wind = first_text(data, ("wind_speed_mph", "wind_speed_mps"))
        if wind:
            unit = "mph" if "wind_speed_mph" in data else "m/s"
            parts.append("Wind {} {}".format(wind, unit))
        humidity = first_text(data, ("humidity_percent",))
        if humidity:
            parts.append("Humidity {}%".format(humidity))
        wind_direction = first_text(data, ("wind_direction_deg",))
        if wind_direction:
            parts.append("Wind direction {} deg".format(wind_direction))
        pressure = first_text(data, ("pressure_hpa",))
        if pressure:
            parts.append("Pressure {} hPa".format(pressure))
        rain_rate = first_text(data, ("rain_1h_in",))
        if rain_rate:
            parts.append("1h rain {} in".format(rain_rate))
        rain_daily = first_text(data, ("rain_24h_in", "rain_since_midnight_in"))
        if rain_daily:
            parts.append("24h rain {} in".format(rain_daily))
        altitude = first_text(data, ("altitude_ft", "altitude_m", "altitude"))
        if altitude:
            unit = "ft" if "altitude_ft" in data else "m"
            parts.append("Altitude {} {}".format(altitude, unit))
        speed = first_text(data, ("speed_kmh", "speed_mph", "speed_knots"))
        if speed:
            unit = (
                "km/h" if "speed_kmh" in data else
                "mph" if "speed_mph" in data else "kn"
            )
            parts.append("Speed {} {}".format(speed, unit))
        magnitude = first_text(data, ("magnitude", "mag"))
        if magnitude:
            try:
                magnitude = "{:.1f}".format(float(magnitude))
            except (TypeError, ValueError):
                pass
            parts.append("Magnitude {}".format(magnitude))
        depth = first_text(data, ("depth_km",))
        if depth:
            parts.append("Depth {} km".format(depth))
        alert = first_text(data, ("alert", "alert_color"))
        if alert:
            parts.append("Alert {}".format(alert))
        tsunami = first_text(data, ("tsunami",))
        if tsunami:
            parts.append(
                "Tsunami flag {}".format(
                    "yes" if tsunami.lower() in ("1", "true", "yes") else "no"
                )
            )
    latitude = first_text(data, ("latitude", "lat"))
    longitude = first_text(data, ("longitude", "lon", "lng"))
    if include_position and latitude and longitude:
        parts.append("Position {}, {}".format(latitude, longitude))
    status = first_text(data, ("status", "state", "event_name"))
    if status and status.lower() not in headline.lower():
        parts.append(status)
    if not parts:
        parts.append(str(event.get("type") or event.get("event_type") or "Observation"))
    return " · ".join(parts)[:320]


def first_text(data, keys):
    """Pick the first useful scalar summary field from an event payload."""
    for key in keys:
        value = data.get(key)
        if isinstance(value, (str, int, float)) and str(value).strip():
            return str(value).strip()
    return ""


def haversine_m(lat1, lon1, lat2, lon2):
    """Calculate great-circle distance between two validated coordinates."""
    earth_radius_m = 6371008.8
    lat1, lat2 = math.radians(lat1), math.radians(lat2)
    delta_lat = lat2 - lat1
    delta_lon = math.radians(lon2 - lon1)
    term = (
        math.sin(delta_lat / 2) ** 2
        + math.cos(lat1) * math.cos(lat2) * math.sin(delta_lon / 2) ** 2
    )
    term = max(0.0, min(1.0, term))
    return earth_radius_m * 2 * math.atan2(math.sqrt(term), math.sqrt(1 - term))
