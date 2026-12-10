"""Longer-window report generation from materialized Subject History.

Insights are meant to move quickly. Reports are the slower summary layer for
questions such as "what recurring Bluetooth presence happened this week?" or
"which APs/clients were notable during this retained window?"
"""

import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta

from .bus import local_now
from .collectors.adsb import clean_adsb_data
from .collectors.aprsis import clean_aprs_data
from .collectors.lan import clean_lan_data
from .collectors.noaa import clean_noaa_data, tsunami_is_alertworthy
from .collectors.pws import clean_pws_data
from .collectors.rayhunter import clean_rayhunter_data, clean_rayhunter_field
from .collectors.rtl433 import clean_rtl433_data
from .collectors.swpc import (
    clean_swpc_data,
    number_or_none,
    swpc_event_is_alert,
    swpc_event_is_critical,
    xray_class_to_flux,
)
from .collectors.usgs import clean_usgs_data
from .identity_policy import (
    bluetooth_manufacturer_label,
    bluetooth_visible_manufacturer_label,
    findmy_identity_label,
)
from .log_utils import (
    format_epoch,
    now_epoch,
    record_time_epoch,
    save_json_atomic,
    timestamp_epoch,
    window_metadata,
    window_since_epoch,
)

# alert_type → (report_source, report_type_keyword) for cross-referencing.
# When a report's source matches and its type contains the keyword (if any),
# active alert status is attached to the report evidence.
ALERT_REPORT_CROSSREF = {
    "wifi_drone": ("wifi", "drone"),
    "wifi_sensitive_open": ("wifi", "open"),
    "wifi_disruption": ("wifi_monitor", "disruption"),
    "wifi_disruption_burst": ("wifi_monitor", "disruption"),
    "ble_tracker": ("bluetooth", "tracker"),
    "aprs_weather": ("aprsis", "weather"),
    "pws_weather": ("pws", "weather"),
    "rayhunter_warning": ("rayhunter", ""),
    "noaa_hazard": ("noaa", ""),
    "noaa_tsunami_alert": ("noaa", "tsunami"),
    "usgs_earthquake": ("usgs", ""),
    "swpc_space_weather": ("swpc", ""),
    "lan_gateway_change": ("lan", "gateway"),
    "lan_new_device": ("lan", "new"),
    "collector_issue": ("system", ""),
    "collector_offline": ("system", ""),
    "config_migration": ("system", ""),
    "adsb_aircraft": ("adsb", ""),
    "rtl433_signal": ("rtl433", ""),
}

LEVEL_RANK = {"info": 0, "warning": 1, "critical": 2}


DEFAULT_REPORT_CONFIG = {
    "ble_long_presence_sec": 3600,
    "ble_recurring_min_days": 2,
    "ble_private_address_group_min_count": 3,
    "new_device_window_sec": 3600,
    "ble_strong_rssi": -55,
    "wifi_strong_rssi": -50,
    "wifi_signal_swing_db": 15,
    "wifi_many_bssid_count": 2,
    "wifi_recurring_min_days": 2,
    "wifi_long_presence_sec": 4 * 3600,
    "wifi_intermit_min_sessions": 3,
    "wifi_monitor_event_count": 5,
    "aprs_mobile_min_distance_km": 0.3,
    "aprs_weather_temp_change_f": 5,
    "aprs_weather_high_rain_1h_in": 0.25,
    "aprs_weather_high_wind_mph": 25,
    "aprs_weather_high_gust_mph": 35,
    "pws_weather_temp_change_f": 5,
    "pws_weather_high_rain_1h_in": 0.25,
    "pws_weather_high_wind_mph": 25,
    "pws_weather_high_gust_mph": 35,
    "noaa_high_severities": ["Severe", "Extreme"],
    "usgs_nearby_radius_km": 100,
    "usgs_warning_magnitude": 4.0,
    "swpc_report_xray_class": "X1.0",
    "swpc_report_radio_blackout": "R3",
    "swpc_report_solar_radiation_storm": "S3",
    "swpc_report_geomagnetic_storm": "G3",
    "swpc_report_kp": 7,
    "adsb_low_altitude_ft": 1500,
    "adsb_nearby_radius_km": 10,
    "adsb_report_min_seen": 3,
    "rtl433_report_min_events": 2,
    "lan_report_new_devices": True,
    "lan_report_gateway_changes": True,
}

REPORTS_SCHEMA_VERSION = 2


class ReportsBuilder:
    """Build slower report-style interpretations from Subject History.

    Reports are intentionally separate from Insights. Insights answer "what is
    notable now?", while reports summarize repeated or long-running patterns
    over the selected retained-log window.
    """

    def __init__(self, config=None, window_days=None):
        self.config = DEFAULT_REPORT_CONFIG.copy()
        self.config.update(config or {})
        self.window_days = window_days
        self._counter = 0
        self._generated_at_epoch = None

    def build(
        self, history, active_alerts=None, insight_data=None, collector_health=None
    ):
        """Return a report bundle for RF history and external status sources."""
        generated_at_epoch = self.history_generated_epoch(history)
        self._generated_at_epoch = generated_at_epoch
        generated_at = local_now(generated_at_epoch)
        # Reports never read raw JSONL directly. The Refresh path in main.py
        # first updates Subject History, then hands that summary to this builder.
        self._active_alerts = active_alerts or []
        wifi = (history or {}).get("wifi") or {}
        bluetooth = (history or {}).get("bluetooth") or (history or {}).get("ble") or {}
        reports = []
        reports.extend(self.ble_reports(bluetooth.get("devices") or [], generated_at))
        reports.extend(
            self.wifi_ap_reports(wifi.get("access_points") or [], generated_at)
        )
        reports.extend(
            self.wifi_client_reports(wifi.get("clients") or [], generated_at)
        )
        reports.extend(
            self.rayhunter_reports((history or {}).get("rayhunter") or [], generated_at)
        )
        reports.extend(
            self.aprsis_reports((history or {}).get("aprsis") or [], generated_at)
        )
        reports.extend(
            self.noaa_reports((history or {}).get("noaa") or [], generated_at)
        )
        reports.extend(
            self.usgs_reports((history or {}).get("usgs") or [], generated_at)
        )
        reports.extend(
            self.swpc_reports((history or {}).get("swpc") or [], generated_at)
        )
        reports.extend(self.pws_reports((history or {}).get("pws") or [], generated_at))
        reports.extend(
            self.adsb_reports((history or {}).get("adsb") or [], generated_at)
        )
        reports.extend(
            self.rtl433_reports((history or {}).get("rtl433") or [], generated_at)
        )
        reports.extend(self.lan_reports((history or {}).get("lan") or [], generated_at))
        reports.extend(self.privacy_reports(wifi, bluetooth, generated_at))
        reports.extend(self.scanner_quality_reports(history or {}, generated_at))
        for report in reports:
            self.enrich_report_metadata(report)
        reports.sort(
            key=lambda item: (
                self.report_scope_rank(item),
                self.severity_rank(item["severity"]),
                item.get("score", 0),
                item.get("last_seen_epoch") or 0,
            ),
            reverse=True,
        )
        bundle = {
            "reports_schema_version": REPORTS_SCHEMA_VERSION,
            "generated_at": generated_at,
            "generated_at_epoch": generated_at_epoch,
            "history_generated_at": (history or {}).get("generated_at"),
            "history_generated_at_epoch": (history or {}).get("generated_at_epoch"),
            "window": window_metadata(self.window_days),
            "reports": reports,
            "counts": self.counts(reports),
        }
        if insight_data:
            bundle["insight_summary"] = self._build_insight_summary(insight_data)
        if collector_health:
            bundle["collector_health"] = collector_health
        return bundle

    def _build_insight_summary(self, insight_data):
        """Return compact insight counts by source from analysis output."""
        observations = insight_data.get("observations") or []
        by_source = {}
        for obs in observations:
            source = str(obs.get("source") or "unknown").lower()
            by_source[source] = by_source.get(source, 0) + 1
        return {
            "total": len(observations),
            "by_source": by_source,
            "warning_count": sum(
                1 for o in observations if o.get("severity") == "warning"
            ),
            "info_count": sum(1 for o in observations if o.get("severity") == "info"),
        }

    def history_generated_epoch(self, history):
        """Use the Subject History snapshot time as the report freshness time."""
        try:
            value = float((history or {}).get("generated_at_epoch"))
        except (TypeError, ValueError):
            return now_epoch()
        return int(value) if value > 0 else now_epoch()

    def rayhunter_reports(self, events, timestamp):
        """Return one report row for the latest Rayhunter endpoint status."""
        if not events:
            return []
        latest = max(
            events,
            key=lambda item: record_time_epoch(item, "timestamp") or 0,
        )
        data = clean_rayhunter_data(latest.get("data") or {})
        event_type = latest.get("type") or ""
        last_seen = latest.get("timestamp") or ""
        last_seen_epoch = record_time_epoch(latest, "timestamp")
        endpoint = clean_rayhunter_field(data.get("endpoint")) or ""
        status_events = self.to_int(data.get("events_in_window")) or len(events)
        if event_type in ("collector_offline", "collector_retrying"):
            severity = "warning"
            title = "Rayhunter collector not healthy"
            warning_count = ""
            summary = self.rayhunter_summary_with_event_count(
                clean_rayhunter_field(data.get("reason"))
                or clean_rayhunter_field(data.get("warning"))
                or "Rayhunter collector is not healthy.",
                status_events,
            )
            findings = ["Rayhunter collector not healthy"]
            score = 75
        else:
            warning_count = self.to_int(data.get("warning_count"))
            severity = "warning" if warning_count > 0 else "info"
            title = (
                "Rayhunter warning present" if warning_count > 0 else "Rayhunter status"
            )
            summary = self.rayhunter_warning_summary(warning_count, status_events)
            findings = (
                ["Rayhunter warning"]
                if warning_count > 0
                else ["Rayhunter reachable", "No warnings"]
            )
            score = 88 if warning_count > 0 else 35
        evidence = {
            "endpoint": endpoint,
            "warning_count": warning_count,
            "latest_event": data.get("latest_event") or "",
            "rayhunter_version": data.get("rayhunter_version") or "",
            "storage": data.get("storage") or "",
            "memory": data.get("memory") or "",
            "battery": data.get("battery") or "",
            "recording_id": data.get("recording_id") or "",
            "recording_size": data.get("recording_size") or "",
            "recording_start": data.get("recording_start") or "",
            "recording_last_message": data.get("recording_last_message") or "",
            "device_os": data.get("device_os") or "",
            "gps_mode": data.get("gps_mode") or "",
            "findings": findings,
            "last_seen_epoch": last_seen_epoch,
        }
        evidence = {
            key: value for key, value in evidence.items() if value not in ("", [], None)
        }
        return [
            self.report(
                timestamp,
                severity,
                "rayhunter",
                "rayhunter_status",
                title,
                summary,
                evidence,
                self.score_with_recency(score, last_seen_epoch),
                last_seen,
                subject=self.rayhunter_subject(endpoint),
            )
        ]

    def rayhunter_subject(self, endpoint):
        """Return a compact Rayhunter report subject."""
        endpoint = clean_rayhunter_field(endpoint) or ""
        return "Rayhunter {}".format(endpoint) if endpoint else "Rayhunter"

    def rayhunter_warning_summary(self, warning_count, status_events):
        """Return the compact Rayhunter status summary shown in Reports."""
        warning_label = "warning" if warning_count == 1 else "warnings"
        summary = "{} {}.".format(warning_count, warning_label)
        return self.rayhunter_summary_with_event_count(summary, status_events)

    def rayhunter_summary_with_event_count(self, summary, status_events):
        """Append the selected-window Rayhunter event count to a summary."""
        summary = (clean_rayhunter_field(summary) or "").rstrip(".")
        if not summary:
            summary = "Rayhunter status"
        if status_events:
            event_label = "status event" if status_events == 1 else "status events"
            return "{}. {} {}.".format(summary, status_events, event_label)
        return "{}.".format(summary)

    def aprsis_reports(self, events, timestamp):
        """Return APRS-IS report rows grouped by source callsign."""
        reports = []
        station_entries = []
        period_entries = []
        for event in events or []:
            data = clean_aprs_data(event.get("data") or {})
            event_type = event.get("type") or ""
            if event_type == "aprsis_collector_summary":
                report = self.aprsis_collector_report(data, event, timestamp)
                if report:
                    reports.append(report)
            elif event_type == "aprsis_weather_period_summary":
                period_entries.append((data, event))
            else:
                station_entries.append((data, event))
        reports.extend(self.aprsis_population_reports(station_entries, timestamp))
        for data, event in period_entries:
            report = self.aprsis_weather_period_report(data, event, timestamp)
            if report:
                reports.append(report)
        for data, event in station_entries:
            report = self.aprsis_station_report(data, event, timestamp)
            if report:
                reports.append(report)
        return reports

    def aprsis_population_reports(self, entries, timestamp):
        """Return area-level APRS-IS population rows before station rows."""
        subjects = [
            (data, event)
            for data, event in entries or []
            if self.to_int(data.get("packet_count")) > 0
        ]
        if not subjects:
            return []
        reports = []
        weather = [
            (data, event)
            for data, event in subjects
            if self.to_int(data.get("weather_count")) > 0
        ]
        if len(weather) >= 2:
            reports.append(self.aprsis_weather_population_report(weather, timestamp))

        mobile = [
            (data, event)
            for data, event in subjects
            if self.aprsis_station_is_mobile(data)
        ]
        if len(mobile) >= 2:
            reports.append(self.aprsis_mobile_population_report(mobile, timestamp))
        return [report for report in reports if report]

    def aprsis_station_is_mobile(self, data):
        """Return True when an APRS station looks mobile within the window."""
        if not self.to_int(data.get("position_count")):
            return False
        return (
            bool(data.get("movement_detected"))
            or (self.to_number(data.get("position_span_km")) or 0)
            >= float(self.config["aprs_mobile_min_distance_km"])
            or (self.to_number(data.get("max_speed_kmh")) or 0) >= 5
        )

    def aprsis_weather_population_report(self, entries, timestamp):
        """Return an area-level APRS weather-station report row."""
        datasets = [data for data, _event in entries or []]
        first_seen, last_seen, last_seen_epoch = self.population_time_range(entries)
        rain_max = self.max_numeric(datasets, "rain_1h_max_in")
        wind_max = self.max_numeric(datasets, "wind_speed_max_mph")
        gust_max = self.max_numeric(datasets, "wind_gust_max_mph")
        temp_min = self.min_numeric(
            datasets, "temperature_min_f", fallback_key="temperature_f"
        )
        temp_max = self.max_numeric(
            datasets, "temperature_max_f", fallback_key="temperature_f"
        )
        active_rain = sum(1 for data in datasets if data.get("rain_active"))
        findings = ["APRS weather station population"]
        if active_rain:
            findings.append("{} station(s) reporting active rain".format(active_rain))
        if rain_max is not None and rain_max >= float(
            self.config["aprs_weather_high_rain_1h_in"]
        ):
            findings.append("High rain rate")
        if wind_max is not None and wind_max >= float(
            self.config["aprs_weather_high_wind_mph"]
        ):
            findings.append("High wind")
        if gust_max is not None and gust_max >= float(
            self.config["aprs_weather_high_gust_mph"]
        ):
            findings.append("High wind gust")
        station_count = len(datasets)
        packet_count = sum(self.to_int(data.get("packet_count")) for data in datasets)
        report_count = sum(self.to_int(data.get("weather_count")) for data in datasets)
        summary_parts = [
            "{} weather station(s)".format(station_count),
            "{} weather report(s)".format(report_count),
        ]
        if temp_min is not None and temp_max is not None:
            summary_parts.append(
                "temperature {:.0f}-{:.0f} F".format(temp_min, temp_max)
            )
        if rain_max is not None:
            summary_parts.append("max rain rate {:.2f} in/hr".format(rain_max))
        if gust_max is not None:
            summary_parts.append("max gust {:.0f} mph".format(gust_max))
        evidence = self.clean_evidence(
            {
                "findings": self.unique_ordered(findings),
                "population_kind": "aprs_weather",
                "station_count": station_count,
                "packet_count": packet_count,
                "weather_count": report_count,
                "stations": self.population_subjects(datasets, "callsign"),
                "temperature_min_f": temp_min,
                "temperature_max_f": temp_max,
                "rain_1h_max_in": rain_max,
                "wind_speed_max_mph": wind_max,
                "wind_gust_max_mph": gust_max,
                "rain_active_stations": active_rain,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "last_seen_epoch": last_seen_epoch,
            }
        )
        score = 45 + min(station_count * 5, 20)
        if rain_max is not None and rain_max >= float(
            self.config["aprs_weather_high_rain_1h_in"]
        ):
            score += 25
        if gust_max is not None and gust_max >= float(
            self.config["aprs_weather_high_gust_mph"]
        ):
            score += 20
        return self.report(
            timestamp,
            "warning" if self.aprsis_warning_findings(findings) else "info",
            "aprsis",
            "aprsis_weather_population",
            "APRS weather station pattern",
            "; ".join(summary_parts) + ".",
            evidence,
            self.score_with_recency(score, last_seen_epoch, cap=95),
            last_seen,
            subject="APRS-IS weather stations",
            report_scope="population",
        )

    def aprsis_mobile_population_report(self, entries, timestamp):
        """Return an area-level APRS mobile-station report row."""
        datasets = [data for data, _event in entries or []]
        first_seen, last_seen, last_seen_epoch = self.population_time_range(entries)
        max_span = self.max_numeric(datasets, "position_span_km")
        max_speed = self.max_numeric(datasets, "max_speed_kmh")
        station_count = len(datasets)
        packet_count = sum(self.to_int(data.get("packet_count")) for data in datasets)
        position_count = sum(
            self.to_int(data.get("position_count")) for data in datasets
        )
        findings = ["Mobile stations moved through area"]
        summary_parts = [
            "{} mobile station(s)".format(station_count),
            "{} position report(s)".format(position_count),
        ]
        if max_span is not None:
            summary_parts.append("max span {:.2f} km".format(max_span))
        if max_speed is not None:
            summary_parts.append("max speed {:.1f} km/h".format(max_speed))
        evidence = self.clean_evidence(
            {
                "findings": findings,
                "population_kind": "aprs_mobile",
                "station_count": station_count,
                "packet_count": packet_count,
                "position_count": position_count,
                "stations": self.population_subjects(datasets, "callsign"),
                "position_span_km": max_span,
                "max_speed_kmh": max_speed,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "last_seen_epoch": last_seen_epoch,
            }
        )
        score = 50 + min(station_count * 7, 25)
        return self.report(
            timestamp,
            "info",
            "aprsis",
            "aprsis_mobile_population",
            "APRS mobile station pattern",
            "; ".join(summary_parts) + ".",
            evidence,
            self.score_with_recency(score, last_seen_epoch, cap=90),
            last_seen,
            subject="APRS-IS mobile stations",
            report_scope="population",
        )

    def aprsis_collector_report(self, data, event, timestamp):
        """Return a collector-health row only when APRS-IS is not online."""
        collector_state = str(data.get("collector_state") or "").upper()
        if collector_state not in ("OFFLINE", "RETRYING"):
            return None
        last_seen = data.get("last_seen") or event.get("timestamp") or ""
        last_seen_epoch = self.to_number(
            data.get("last_seen_epoch")
        ) or record_time_epoch(event, "timestamp")
        reason = data.get("reason") or "APRS-IS feed is offline."
        evidence = self.aprsis_clean_evidence(
            {
                "findings": ["APRS-IS collector offline"],
                "collector_state": collector_state,
                "reason": reason,
                "host": data.get("host") or "",
                "port": data.get("port") or "",
                "filter": data.get("filter") or "",
                "feed_name": data.get("feed_name") or "",
                "feed_role": data.get("feed_role") or "",
                "geofence_enforced": data.get("geofence_enforced"),
                "geofence_radius_km": data.get("geofence_radius_km"),
                "last_seen": last_seen,
                "last_seen_epoch": last_seen_epoch,
                "internet_fed": True,
            }
        )
        return self.report(
            timestamp,
            "warning",
            "aprsis",
            "aprsis_collector_offline",
            "APRS-IS feed offline",
            reason,
            evidence,
            self.score_with_recency(75, last_seen_epoch),
            last_seen,
            subject="APRS-IS collector",
        )

    def aprsis_weather_period_report(self, data, event, timestamp):
        """Return one weekly/monthly/yearly APRS weather-station row."""
        callsign = data.get("callsign") or ""
        kind = data.get("period_kind") or ""
        if not callsign or kind not in ("weekly", "monthly", "yearly"):
            return None
        last_seen = data.get("last_seen") or event.get("timestamp") or ""
        last_seen_epoch = self.to_number(
            data.get("last_seen_epoch")
        ) or record_time_epoch(event, "timestamp")
        findings = self.aprsis_weather_period_findings(data)
        warning = self.aprsis_warning_findings(findings)
        evidence = self.clean_evidence(
            {
                "findings": findings,
                "period": self.pws_period_label(data),
                "callsign": callsign,
                "coverage": self.pws_period_coverage_text(data),
                "temperature": self.aprsis_weather_period_temperature_text(data),
                "rain": self.aprsis_weather_period_rain_text(data),
                "wind": self.aprsis_weather_period_wind_text(data),
                "pressure": self.aprsis_weather_period_pressure_text(data),
                "location": self.aprsis_position_text(data),
                "source": self.aprsis_period_source_text(data),
                "first_seen": data.get("first_seen") or "",
                "last_seen": last_seen,
                "last_seen_epoch": last_seen_epoch,
            }
        )
        return self.report(
            timestamp,
            "warning" if warning else "info",
            "aprsis",
            "aprsis_weather_{}_pattern".format(kind),
            "APRS weather {} pattern".format(kind),
            self.aprsis_weather_period_summary_text(data),
            evidence,
            self.score_aprsis_weather_period(data, findings, last_seen_epoch),
            last_seen,
            subject=self.aprsis_subject(data),
        )

    def aprsis_station_report(self, data, event, timestamp):
        """Return one APRS-IS report row for a callsign/object source."""
        callsign = data.get("callsign") or "unknown"
        packet_count = self.to_int(data.get("packet_count"))
        if packet_count <= 0:
            return None
        last_seen = data.get("last_seen") or event.get("timestamp") or ""
        last_seen_epoch = self.to_number(
            data.get("last_seen_epoch")
        ) or record_time_epoch(event, "timestamp")
        findings = self.aprsis_station_findings(data)
        report_type, title = self.aprsis_station_report_kind(data, findings)
        score = self.score_aprsis_station(data, findings, last_seen_epoch)
        severity = "warning" if self.aprsis_warning_findings(findings) else "info"
        evidence = self.aprsis_station_evidence(
            data, findings, last_seen, last_seen_epoch
        )
        return self.report(
            timestamp,
            severity,
            "aprsis",
            report_type,
            title,
            self.aprsis_station_summary_text(data, findings),
            evidence,
            score,
            last_seen,
            subject=self.aprsis_subject(data),
        )

    def aprsis_station_findings(self, data):
        """Return deterministic APRS patterns detected for one callsign."""
        findings = []
        position_count = self.to_int(data.get("position_count"))
        weather_count = self.to_int(data.get("weather_count"))
        object_count = self.to_int(data.get("object_count"))
        message_count = self.to_int(data.get("message_count"))
        movement_span = self.to_number(data.get("position_span_km")) or 0
        max_speed = self.to_number(data.get("max_speed_kmh")) or 0
        if weather_count:
            findings.append("Weather station in configured area")
        if position_count:
            findings.append("Position in configured area")
            if data.get("trip_rollup") == "pass-through path":
                findings.append("Pass-through APRS path")
            elif data.get("trip_rollup") == "repeated local presence":
                findings.append("Repeated local APRS presence")
            if (
                bool(data.get("movement_detected"))
                or movement_span >= float(self.config["aprs_mobile_min_distance_km"])
                or max_speed >= 5
            ):
                findings.append("Mobile station moved through area")
        if object_count:
            findings.append("APRS object activity")
        if message_count:
            findings.append("APRS message activity")
        temp_change = abs(self.to_number(data.get("temperature_change_f")) or 0)
        if temp_change >= float(self.config["aprs_weather_temp_change_f"]):
            findings.append("Weather temperature changed")
        if (self.to_number(data.get("rain_1h_max_in")) or 0) >= float(
            self.config["aprs_weather_high_rain_1h_in"]
        ):
            findings.append("High rain rate")
        transition = self.aprsis_latest_rain_transition(data)
        if transition:
            findings.append(self.aprsis_transition_finding(*transition))
        if (self.to_number(data.get("wind_speed_max_mph")) or 0) >= float(
            self.config["aprs_weather_high_wind_mph"]
        ):
            findings.append("High wind")
        if (self.to_number(data.get("wind_gust_max_mph")) or 0) >= float(
            self.config["aprs_weather_high_gust_mph"]
        ):
            findings.append("High wind gust")
        return self.unique_ordered(findings)

    def aprsis_station_report_kind(self, data, findings):
        """Classify one APRS callsign report row."""
        if self.to_int(data.get("weather_count")):
            return "aprsis_weather_station", "APRS weather station activity"
        if "Mobile station moved through area" in findings:
            return "aprsis_mobile_station", "APRS mobile station moved through area"
        if self.to_int(data.get("position_count")):
            return "aprsis_position_station", "APRS station position activity"
        if self.to_int(data.get("object_count")):
            return "aprsis_object_station", "APRS object activity"
        if self.to_int(data.get("message_count")):
            return "aprsis_message_station", "APRS message activity"
        return "aprsis_station_activity", "APRS station activity"

    def aprsis_station_summary_text(self, data, findings):
        """Return the concise Reports summary for one APRS callsign."""
        packet_count = self.to_int(data.get("packet_count"))
        if self.to_int(data.get("weather_count")):
            return self.aprsis_weather_summary_text(packet_count, data)
        if self.to_int(data.get("position_count")):
            return self.aprsis_position_summary_text(packet_count, data)
        parts = ["{} APRS packet(s) in the configured area".format(packet_count)]
        if data.get("object_name"):
            parts.append("object {}".format(data.get("object_name")))
        if data.get("message"):
            parts.append("latest message {}".format(data.get("message")))
        elif data.get("comment"):
            parts.append(data.get("comment"))
        return "{}.".format("; ".join(parts))

    def aprsis_position_summary_text(self, packet_count, data):
        """Return a movement-oriented APRS summary."""
        parts = [
            "{} APRS packet(s), including {} position report(s)".format(
                packet_count,
                self.to_int(data.get("position_count")),
            )
        ]
        position = self.aprsis_position_text(data)
        if position:
            parts.append("latest {}".format(position))
        movement = self.aprsis_movement_text(data)
        if movement:
            parts.append(movement)
        if data.get("trip_rollup"):
            parts.append(data.get("trip_rollup"))
        motion = self.aprsis_motion_text(data)
        if motion:
            parts.append(motion)
        return "{}.".format("; ".join(parts))

    def aprsis_weather_summary_text(self, packet_count, data):
        """Return a weather-pattern APRS summary."""
        parts = [
            "{} APRS packet(s), including {} weather report(s)".format(
                packet_count,
                self.to_int(data.get("weather_count")),
            )
        ]
        weather_summary = self.aprsis_weather_summary_display(
            data.get("weather_summary")
        )
        if weather_summary:
            parts.append("latest {}".format(weather_summary))
        temperature = self.aprsis_temperature_range_text(data)
        if temperature:
            parts.append(temperature)
        wind = self.aprsis_wind_text(data)
        if wind:
            parts.append(wind)
        rain = self.aprsis_rain_text(data)
        if rain:
            parts.append(rain)
        position = self.aprsis_position_text(data)
        if position:
            parts.append("latest position {}".format(position))
        observed = self.aprsis_observed_text(data)
        if observed:
            parts.append("observed {}".format(observed))
        return "{}.".format("; ".join(parts))

    def score_aprsis_station(self, data, findings, last_seen_epoch):
        """Return an operator-attention score for an APRS callsign row."""
        score = 25 + min(self.to_int(data.get("packet_count")), 20)
        if "Mobile station moved through area" in findings:
            score += 25
        elif self.to_int(data.get("position_count")):
            score += 10
        if "Weather station in configured area" in findings:
            score += 15
        if "Weather temperature changed" in findings:
            score += 10
        if "High rain rate" in findings:
            score += 25
        if "High wind" in findings or "High wind gust" in findings:
            score += 20
        if self.aprsis_has_finding_prefix(findings, ("Rain started", "Rain stopped")):
            score += 8
        if "APRS object activity" in findings:
            score += 10
        if "APRS message activity" in findings:
            score += 10
        return self.score_with_recency(score, last_seen_epoch, cap=95)

    def aprsis_warning_findings(self, findings):
        """Return True for APRS weather conditions that should sort as warnings."""
        warning_labels = {
            "High rain rate",
            "High wind",
            "High wind gust",
        }
        return bool(warning_labels & set(findings or []))

    def aprsis_weather_period_findings(self, data):
        """Return deterministic findings for an APRS weather period."""
        kind = data.get("period_kind") or "period"
        findings = ["APRS weather {} pattern".format(kind)]
        temp_min = self.to_number(data.get("temperature_min_f"))
        temp_max = self.to_number(data.get("temperature_max_f"))
        if temp_min is not None and temp_max is not None:
            temp_range = temp_max - temp_min
            if temp_range >= float(self.config["aprs_weather_temp_change_f"]):
                findings.append("Weather temperature changed")
        temp_change = self.to_number(data.get("temperature_change_f"))
        if temp_change is not None and abs(temp_change) >= float(
            self.config["aprs_weather_temp_change_f"]
        ):
            findings.append("Weather temperature changed")
        if (self.to_number(data.get("rain_1h_max_in")) or 0) >= float(
            self.config["aprs_weather_high_rain_1h_in"]
        ):
            findings.append("High rain rate")
        episodes = self.to_number(data.get("rain_episode_count"))
        if episodes is not None and episodes:
            findings.append("{} rain episode(s)".format(int(episodes)))
        if (self.to_number(data.get("wind_speed_max_mph")) or 0) >= float(
            self.config["aprs_weather_high_wind_mph"]
        ):
            findings.append("High wind")
        if (self.to_number(data.get("wind_gust_max_mph")) or 0) >= float(
            self.config["aprs_weather_high_gust_mph"]
        ):
            findings.append("High wind gust")
        pressure_change = self.to_number(data.get("pressure_change_hpa"))
        if pressure_change is not None and abs(pressure_change) >= 1.0:
            findings.append(
                "Pressure {} {:.1f} hPa".format(
                    "rose" if pressure_change > 0 else "fell",
                    abs(pressure_change),
                )
            )
        return self.unique_ordered(findings)

    def score_aprsis_weather_period(self, data, findings, last_seen_epoch):
        """Return attention score for an APRS weather period."""
        score = 38
        if data.get("period_kind") == "weekly":
            score += 5
        if "High rain rate" in findings:
            score += 28
        if "High wind" in findings:
            score += 16
        if "High wind gust" in findings:
            score += 20
        if any(str(item or "").startswith("Pressure ") for item in findings):
            score += 6
        if "Weather temperature changed" in findings:
            score += 6
        if self.to_number(data.get("rain_episode_count")):
            score += 5
        return self.score_with_recency(score, last_seen_epoch, cap=95)

    def aprsis_weather_period_summary_text(self, data):
        """Return compact APRS weather period summary."""
        parts = [
            self.pws_period_label(data),
            self.aprsis_weather_period_temperature_text(data),
            self.aprsis_weather_period_rain_text(data),
            self.aprsis_weather_period_wind_text(data),
            self.aprsis_weather_period_pressure_text(data),
            self.pws_period_coverage_text(data),
        ]
        return "{}.".format("; ".join(str(part) for part in parts if part))

    def aprsis_weather_period_temperature_text(self, data):
        """Return APRS weather period temperature/humidity text."""
        parts = []
        temp_min = self.to_number(data.get("temperature_min_f"))
        temp_max = self.to_number(data.get("temperature_max_f"))
        temp_avg = self.to_number(data.get("temperature_avg_f"))
        temp_change = self.to_number(data.get("temperature_change_f"))
        humidity_avg = self.to_number(data.get("humidity_avg_percent"))
        if temp_min is not None and temp_max is not None:
            parts.append("temp {:.0f}-{:.0f} F".format(temp_min, temp_max))
        if temp_avg is not None:
            parts.append("avg {:.0f} F".format(temp_avg))
        if temp_change is not None:
            parts.append("change {:+.0f} F".format(temp_change))
        if humidity_avg is not None:
            parts.append("humidity avg {:.0f}%".format(humidity_avg))
        return ", ".join(parts)

    def aprsis_weather_period_rain_text(self, data):
        """Return APRS weather period rain-rate/episode text."""
        parts = []
        rate = self.to_number(data.get("rain_1h_max_in"))
        rain_24h = self.to_number(data.get("rain_24h_max_in"))
        rain_day = self.to_number(data.get("rain_since_midnight_max_in"))
        episodes = self.to_number(data.get("rain_episode_count"))
        active_min = self.to_number(data.get("rain_active_span_min"))
        if rate is not None:
            parts.append("max 1h rate {:.2f} in/hr".format(rate))
        if rain_24h is not None:
            parts.append("max 24h {:.2f} in".format(rain_24h))
        if rain_day is not None:
            parts.append("max since-midnight {:.2f} in".format(rain_day))
        if episodes is not None and episodes:
            parts.append("{} episode(s)".format(int(episodes)))
        if active_min is not None and active_min:
            parts.append("active span {:.0f} min".format(active_min))
        return ", ".join(parts)

    def aprsis_weather_period_wind_text(self, data):
        """Return APRS weather period wind/gust text."""
        parts = []
        direction = self.to_number(data.get("wind_direction_avg_deg"))
        wind = self.to_number(data.get("wind_speed_max_mph"))
        gust = self.to_number(data.get("wind_gust_max_mph"))
        if direction is not None:
            parts.append("avg dir {:.0f} deg".format(direction))
        if wind is not None:
            parts.append("max wind {:.0f} mph".format(wind))
        if gust is not None:
            parts.append("max gust {:.0f} mph".format(gust))
        return ", ".join(parts)

    def aprsis_weather_period_pressure_text(self, data):
        """Return APRS weather period pressure text."""
        parts = []
        pressure_min = self.to_number(data.get("pressure_min_hpa"))
        pressure_max = self.to_number(data.get("pressure_max_hpa"))
        pressure_avg = self.to_number(data.get("pressure_avg_hpa"))
        pressure_change = self.to_number(data.get("pressure_change_hpa"))
        if pressure_min is not None and pressure_max is not None:
            parts.append(
                "pressure {:.1f}-{:.1f} hPa".format(pressure_min, pressure_max)
            )
        if pressure_avg is not None:
            parts.append("avg {:.1f} hPa".format(pressure_avg))
        if pressure_change is not None:
            parts.append("change {:+.1f} hPa".format(pressure_change))
        return ", ".join(parts)

    def aprsis_period_source_text(self, data):
        """Return APRS feed/server source text without repeating APRS-IS basics."""
        parts = []
        feed = data.get("feed_name") or ""
        server = data.get("server_name") or ""
        host = data.get("host") or ""
        if feed:
            parts.append("feed {}".format(feed))
        if server:
            parts.append("server {}".format(server))
        elif host:
            parts.append(host)
        return ", ".join(parts)

    def aprsis_station_evidence(self, data, findings, last_seen, last_seen_epoch):
        """Return compact APRS evidence for one callsign report."""
        evidence = {
            "findings": findings,
            "callsign": data.get("callsign") or "",
            "packet_count": self.to_int(data.get("packet_count")),
            "position_count": self.to_int(data.get("position_count")),
            "weather_count": self.to_int(data.get("weather_count")),
            "object_count": self.to_int(data.get("object_count")),
            "message_count": self.to_int(data.get("message_count")),
            "status_count": self.to_int(data.get("status_count")),
            "first_seen": data.get("first_seen") or "",
            "first_seen_epoch": data.get("first_seen_epoch"),
            "last_seen": last_seen,
            "last_seen_epoch": last_seen_epoch,
            "destination": data.get("destination") or "",
            "via_path": data.get("via_path") or "",
            "q_construct": data.get("q_construct") or "",
            "igate": data.get("igate") or "",
            "sample_destinations": data.get("sample_destinations") or [],
            "sample_paths": data.get("sample_paths") or [],
            "sample_igates": data.get("sample_igates") or [],
            "sample_feeds": data.get("sample_feeds") or [],
            "sample_feed_roles": data.get("sample_feed_roles") or [],
            "sample_servers": data.get("sample_servers") or [],
            "sample_objects": data.get("sample_objects") or [],
            "sample_messages": data.get("sample_messages") or [],
            "object_name": data.get("object_name") or "",
            "addressee": data.get("addressee") or "",
            "message": data.get("message") or "",
            "comment": data.get("comment") or "",
            "first_latitude": data.get("first_latitude"),
            "first_longitude": data.get("first_longitude"),
            "last_latitude": data.get("last_latitude"),
            "last_longitude": data.get("last_longitude"),
            "first_position_at": data.get("first_position_at") or "",
            "first_position_epoch": data.get("first_position_epoch"),
            "last_position_at": data.get("last_position_at") or "",
            "last_position_epoch": data.get("last_position_epoch"),
            "latitude": data.get("latitude"),
            "longitude": data.get("longitude"),
            "position_span_km": data.get("position_span_km"),
            "movement_km": data.get("movement_km"),
            "max_step_km": data.get("max_step_km"),
            "speed_kmh": data.get("speed_kmh"),
            "max_speed_kmh": data.get("max_speed_kmh"),
            "course_deg": data.get("course_deg"),
            "trip_rollup": data.get("trip_rollup") or "",
            "position_samples": data.get("position_samples") or [],
            "packet_samples": data.get("packet_samples") or [],
            "payload": data.get("payload") or "",
            "raw": data.get("raw") or "",
            "weather_summary": self.aprsis_weather_summary_display(
                data.get("weather_summary")
            ),
            "temperature_f": data.get("temperature_f"),
            "temperature_min_f": data.get("temperature_min_f"),
            "temperature_max_f": data.get("temperature_max_f"),
            "temperature_change_f": data.get("temperature_change_f"),
            "wind_speed_mph": data.get("wind_speed_mph"),
            "wind_speed_max_mph": data.get("wind_speed_max_mph"),
            "wind_gust_mph": data.get("wind_gust_mph"),
            "wind_gust_max_mph": data.get("wind_gust_max_mph"),
            "rain_1h_in": data.get("rain_1h_in"),
            "rain_1h_max_in": data.get("rain_1h_max_in"),
            "rain_started": data.get("rain_started"),
            "rain_started_at": data.get("rain_started_at") or "",
            "rain_started_epoch": data.get("rain_started_epoch"),
            "rain_stopped": data.get("rain_stopped"),
            "rain_stopped_at": data.get("rain_stopped_at") or "",
            "rain_stopped_epoch": data.get("rain_stopped_epoch"),
            "rain_active": data.get("rain_active"),
            "rain_last_transition": data.get("rain_last_transition") or "",
            "rain_last_transition_at": data.get("rain_last_transition_at") or "",
            "rain_last_transition_epoch": data.get("rain_last_transition_epoch"),
            "rain_episode_started_at": data.get("rain_episode_started_at") or "",
            "rain_episode_started_epoch": data.get("rain_episode_started_epoch"),
            "rain_episode_stopped_at": data.get("rain_episode_stopped_at") or "",
            "rain_episode_stopped_epoch": data.get("rain_episode_stopped_epoch"),
            "humidity_percent": data.get("humidity_percent"),
            "pressure_hpa": data.get("pressure_hpa"),
            "host": data.get("host") or "",
            "port": data.get("port") or "",
            "filter": data.get("filter") or "",
            "feed_name": data.get("feed_name") or "",
            "feed_role": data.get("feed_role") or "",
            "server_name": data.get("server_name") or "",
            "server_address": data.get("server_address") or "",
            "preferred_servers": data.get("preferred_servers") or [],
            "distance_from_filter_km": data.get("distance_from_filter_km"),
            "geofence_enforced": data.get("geofence_enforced"),
            "geofence_radius_km": data.get("geofence_radius_km"),
            "internet_fed": True,
        }
        return self.aprsis_clean_evidence(evidence)

    def aprsis_clean_evidence(self, evidence):
        """Drop empty APRS evidence fields while preserving numeric zeroes."""
        return {
            key: value
            for key, value in (evidence or {}).items()
            if value not in ("", [], None)
        }

    def clean_evidence(self, evidence):
        """Drop empty evidence fields while preserving numeric zeroes."""
        return {
            key: value
            for key, value in (evidence or {}).items()
            if value not in ("", [], None)
        }

    def population_time_range(self, entries):
        """Return first/last display times for aggregate report rows."""
        first_epochs = []
        last_epochs = []
        for data, event in entries or []:
            first_epoch = (
                self.to_number(data.get("first_seen_epoch"))
                or record_time_epoch(data, "first_seen")
                or record_time_epoch(event, "timestamp")
            )
            last_epoch = (
                self.to_number(data.get("last_seen_epoch"))
                or record_time_epoch(data, "last_seen")
                or record_time_epoch(event, "timestamp")
            )
            if first_epoch is not None:
                first_epochs.append(first_epoch)
            if last_epoch is not None:
                last_epochs.append(last_epoch)
        first_epoch = min(first_epochs) if first_epochs else None
        last_epoch = max(last_epochs) if last_epochs else None
        first_seen = format_epoch(first_epoch) if first_epoch is not None else ""
        last_seen = format_epoch(last_epoch) if last_epoch is not None else ""
        return first_seen, last_seen, last_epoch

    def population_values(self, datasets, key, limit=12):
        """Return compact unique string values for aggregate evidence."""
        values = []
        seen = set()
        for data in datasets or []:
            raw = data.get(key)
            raw_values = raw if isinstance(raw, list) else [raw]
            for value in raw_values:
                text = str(value or "").strip()
                if not text or text in seen:
                    continue
                seen.add(text)
                values.append(text)
                if len(values) >= limit:
                    return values
        return values

    def population_subjects(self, datasets, key, limit=12):
        """Return sorted unique subject identifiers for aggregate evidence."""
        return sorted(self.population_values(datasets, key, limit=1000))[:limit]

    def min_numeric(self, datasets, key, fallback_key=None):
        """Return the minimum numeric value for a data key."""
        values = self.numeric_values(datasets, key, fallback_key=fallback_key)
        return min(values) if values else None

    def max_numeric(self, datasets, key, fallback_key=None):
        """Return the maximum numeric value for a data key."""
        values = self.numeric_values(datasets, key, fallback_key=fallback_key)
        return max(values) if values else None

    def numeric_values(self, datasets, key, fallback_key=None):
        """Return numeric values for a key with an optional fallback key."""
        values = []
        for data in datasets or []:
            value = self.to_number(data.get(key))
            if value is None and fallback_key:
                value = self.to_number(data.get(fallback_key))
            if value is not None:
                values.append(value)
        return values

    def counter_labels(self, counter, limit=8):
        """Return compact counter labels sorted by count then name."""
        return [
            "{} {}".format(key, count)
            for key, count in sorted(
                (counter or {}).items(),
                key=lambda item: (-item[1], str(item[0])),
            )[:limit]
            if key
        ]

    def highest_xray_class(self, datasets):
        """Return the strongest SWPC X-ray class label in a product set."""
        best = ("", 0.0)
        for data in datasets or []:
            label = str(data.get("xray_class") or "").strip().upper()
            flux = xray_class_to_flux(label) if label else None
            if flux is not None and flux > best[1]:
                best = (label, flux)
        return best[0]

    def aprsis_subject(self, data):
        """Return the APRS report subject centered on the source callsign."""
        callsign = data.get("callsign") or "unknown"
        return "APRS {}".format(callsign)

    def aprsis_position_text(self, data):
        """Return latest APRS coordinates as compact text."""
        latitude = self.to_number(data.get("latitude"))
        longitude = self.to_number(data.get("longitude"))
        if latitude is not None and longitude is not None:
            return "{:.5f}, {:.5f}".format(latitude, longitude)
        if latitude is not None:
            return "lat {:.5f}".format(latitude)
        if longitude is not None:
            return "lon {:.5f}".format(longitude)
        return ""

    def aprsis_movement_text(self, data):
        """Return APRS movement span text when available."""
        span = self.to_number(data.get("position_span_km"))
        movement = self.to_number(data.get("movement_km"))
        if span is not None and span > 0:
            return "movement span {:.2f} km".format(span)
        if movement is not None and movement > 0:
            return "first-to-latest movement {:.2f} km".format(movement)
        return ""

    def aprsis_motion_text(self, data):
        """Return APRS latest/max motion text."""
        parts = []
        speed = self.to_number(data.get("speed_kmh"))
        max_speed = self.to_number(data.get("max_speed_kmh"))
        course = self.to_number(data.get("course_deg"))
        if speed is not None:
            parts.append("latest {:.1f} km/h".format(speed))
        if max_speed is not None and max_speed > 0:
            parts.append("max {:.1f} km/h".format(max_speed))
        if course is not None:
            parts.append("{:.0f} deg".format(course))
        return ", ".join(parts)

    def aprsis_temperature_range_text(self, data):
        """Return compact APRS temperature range and net-change text."""
        minimum = self.to_number(data.get("temperature_min_f"))
        maximum = self.to_number(data.get("temperature_max_f"))
        change = self.to_number(data.get("temperature_change_f"))
        parts = []
        if minimum is not None and maximum is not None:
            parts.append("temperature range {:.0f}-{:.0f} F".format(minimum, maximum))
        if change is not None and change:
            parts.append("net {:+.0f} F first-to-latest".format(change))
        return ", ".join(parts)

    def aprsis_wind_text(self, data):
        """Return compact APRS wind text."""
        wind = self.to_number(data.get("wind_speed_max_mph"))
        gust = self.to_number(data.get("wind_gust_max_mph"))
        parts = []
        if wind is not None and wind:
            parts.append("max wind {:.0f} mph".format(wind))
        if gust is not None and gust:
            parts.append("max gust {:.0f} mph".format(gust))
        return ", ".join(parts)

    def aprsis_rain_text(self, data):
        """Return compact APRS rain text."""
        rain = self.to_number(data.get("rain_1h_max_in"))
        parts = []
        if rain is not None:
            parts.append("max 1h rain rate {:.2f} in/hr".format(rain))
        transition = self.aprsis_latest_rain_transition(data, lower_label=True)
        if transition:
            parts.append(self.aprsis_transition_text(*transition))
        return ", ".join(parts)

    def aprsis_weather_summary_display(self, value):
        """Return APRS weather summary text with one-hour rain shown as a rate."""
        text = str(value or "")
        return re.sub(
            r"\brain 1h ([0-9]+(?:\.[0-9]+)?) in\b",
            r"1h rain rate \1 in/hr",
            text,
        )

    def aprsis_latest_rain_transition(self, data, lower_label=False):
        """Return the latest retained APRS rain-rate transition."""
        explicit = str(data.get("rain_last_transition") or "").strip().lower()
        if explicit in ("started", "stopped"):
            label = (
                "rain {}".format(explicit)
                if lower_label
                else "Rain {}".format(explicit)
            )
            return label, self.aprsis_rain_transition_timestamp(data, explicit)

        candidates = []
        if data.get("rain_started"):
            candidates.append(
                (
                    self.to_number(data.get("rain_started_epoch")) or 0,
                    "started",
                    data.get("rain_started_at") or "",
                )
            )
        if data.get("rain_stopped"):
            candidates.append(
                (
                    self.to_number(data.get("rain_stopped_epoch")) or 0,
                    "stopped",
                    data.get("rain_stopped_at") or "",
                )
            )
        if not candidates:
            return None
        _epoch, state, timestamp = max(candidates, key=lambda item: item[0])
        label = "rain {}".format(state) if lower_label else "Rain {}".format(state)
        if state == "stopped":
            timestamp = self.aprsis_rain_transition_timestamp(data, state) or timestamp
        return label, timestamp

    def aprsis_rain_transition_timestamp(self, data, state):
        """Return transition timestamp with episode context when available."""
        if state == "stopped":
            stopped = data.get("rain_episode_stopped_at") or data.get(
                "rain_last_transition_at"
            )
            started = data.get("rain_episode_started_at") or ""
            if stopped and started:
                return "{}; episode started {}".format(stopped, started)
            return stopped or ""
        return (
            data.get("rain_last_transition_at")
            or data.get("rain_episode_started_at")
            or ""
        )

    def aprsis_transition_text(self, label, timestamp):
        """Return a transition label with retained report timing when available."""
        return "{} at {}".format(label, timestamp) if timestamp else label

    def aprsis_transition_finding(self, label, timestamp):
        """Return a report finding that can stand alone in the Reasons column."""
        return "{} at {}".format(label, timestamp) if timestamp else label

    def aprsis_has_finding_prefix(self, findings, prefixes):
        """Return True when timestamped findings still match their base label."""
        return any(
            str(finding or "").startswith(prefix)
            for finding in findings or []
            for prefix in prefixes
        )

    def aprsis_observed_text(self, data):
        """Return the retained first/latest APRS observation range."""
        first = data.get("first_seen") or ""
        last = data.get("last_seen") or ""
        if first and last and first != last:
            return "{} to {}".format(first, last)
        return first or last

    def noaa_reports(self, events, timestamp):
        """Return NOAA/NWS/NHC/tsunami.gov report rows."""
        reports = []
        alert_entries = []
        period_entries = []
        for event in events or []:
            data = clean_noaa_data((event or {}).get("data") or {})
            event_type = (event or {}).get("type") or ""
            if event_type == "noaa_collector_summary":
                report = self.noaa_collector_report(data, event, timestamp)
                if report:
                    reports.append(report)
            elif event_type == "noaa_period_summary":
                period_entries.append((data, event))
            else:
                alert_entries.append((data, event))
        reports.extend(self.noaa_population_reports(alert_entries, timestamp))
        for data, event in period_entries:
            report = self.noaa_period_report(data, event, timestamp)
            if report:
                reports.append(report)
        for data, event in alert_entries:
            report = self.noaa_alert_report(data, event, timestamp)
            if report:
                reports.append(report)
        return reports

    def noaa_population_reports(self, entries, timestamp):
        """Return NOAA/NHC area/product population rows before event rows."""
        subjects = [
            (data, event)
            for data, event in entries or []
            if data.get("event_id") or data.get("event") or data.get("headline")
        ]
        if not subjects:
            return []
        reports = []
        tropical = [
            (data, event)
            for data, event in subjects
            if data.get("alert_kind") == "tropical"
        ]
        if len(tropical) >= 2:
            reports.append(self.noaa_tropical_population_report(tropical, timestamp))
        hazards = [
            (data, event)
            for data, event in subjects
            if data.get("alert_kind")
            not in ("tropical", "tropical_outlook", "forecast")
        ]
        if len(hazards) >= 2:
            reports.append(self.noaa_hazard_population_report(hazards, timestamp))
        return [report for report in reports if report]

    def noaa_tropical_population_report(self, entries, timestamp):
        """Return a population report for active tropical-cyclone products."""
        datasets = [data for data, _event in entries or []]
        first_seen, last_seen, last_seen_epoch = self.population_time_range(entries)
        event_count = len(datasets)
        product_count = sum(
            self.to_int(data.get("nhc_product_count")) or 1 for data in datasets
        )
        basins = self.population_values(datasets, "basin")
        products = self.population_values(datasets, "event", limit=8)
        sources = self.population_values(datasets, "source")
        update_count = sum(self.to_int(data.get("update_count")) for data in datasets)
        findings = ["Tropical cyclone product set"]
        summary_parts = [
            "{} tropical advisory package(s)".format(event_count),
            (
                "{} product(s)".format(product_count)
                if product_count != event_count
                else ""
            ),
            "basins {}".format(", ".join(basins)) if basins else "",
            "sources {}".format(", ".join(sources)) if sources else "",
        ]
        evidence = self.clean_evidence(
            {
                "findings": findings,
                "population_kind": "noaa_tropical",
                "event_count": event_count,
                "product_count": product_count,
                "events": products,
                "basins": basins,
                "sources": sources,
                "update_count": update_count,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "last_seen_epoch": last_seen_epoch,
            }
        )
        return self.report(
            timestamp,
            "warning",
            "noaa",
            "noaa_tropical_population",
            "NOAA tropical cyclone episode",
            "; ".join(part for part in summary_parts if part) + ".",
            evidence,
            self.score_with_recency(75 + min(event_count * 2, 15), last_seen_epoch),
            last_seen,
            subject="NOAA/NHC tropical products",
            report_scope="population",
        )

    def noaa_hazard_population_report(self, entries, timestamp):
        """Return a population report for multiple or high NOAA hazards."""
        if not entries:
            return None
        datasets = [data for data, _event in entries or []]
        first_seen, last_seen, last_seen_epoch = self.population_time_range(entries)
        event_count = len(datasets)
        high = [
            data
            for data in datasets
            if self.noaa_warning_findings(self.noaa_findings(data))
        ]
        event_names = self.population_values(datasets, "event", limit=8)
        areas = self.population_values(datasets, "area_desc", limit=6)
        severity_counts = Counter(
            str(data.get("severity") or "unknown") for data in datasets
        )
        findings = ["NOAA hazard population"]
        if high:
            findings.append("{} high-attention hazard(s)".format(len(high)))
        summary_parts = [
            "{} NOAA hazard subject(s)".format(event_count),
            "{} warning/high-severity".format(len(high)) if high else "",
            "areas {}".format(", ".join(areas)) if areas else "",
        ]
        evidence = self.clean_evidence(
            {
                "findings": findings,
                "population_kind": "noaa_hazards",
                "event_count": event_count,
                "events": event_names,
                "areas": areas,
                "severity_counts": self.counter_labels(severity_counts),
                "first_seen": first_seen,
                "last_seen": last_seen,
                "last_seen_epoch": last_seen_epoch,
            }
        )
        return self.report(
            timestamp,
            "warning" if high else "info",
            "noaa",
            "noaa_hazard_population",
            "NOAA area hazard pattern",
            "; ".join(part for part in summary_parts if part) + ".",
            evidence,
            self.score_with_recency(55 + len(high) * 12, last_seen_epoch, cap=95),
            last_seen,
            subject="NOAA/NWS hazards",
            report_scope="population",
        )

    def noaa_period_report(self, data, event, timestamp):
        """Return one monthly/yearly NOAA hazard-context report row."""
        kind = data.get("period_kind") or ""
        if kind not in ("monthly", "yearly"):
            return None
        last_seen = data.get("last_seen") or event.get("timestamp") or ""
        last_seen_epoch = self.to_number(
            data.get("last_seen_epoch")
        ) or record_time_epoch(event, "timestamp")
        findings = self.noaa_period_findings(data)
        warning = self.noaa_warning_findings(findings)
        evidence = self.clean_evidence(
            {
                "findings": findings,
                "period": self.pws_period_label(data),
                "counts": self.noaa_period_counts_text(data),
                "tropical_systems": data.get("tropical_systems") or [],
                "basins": data.get("basins") or [],
                "nws_hazards": self.noaa_period_hazard_text(data),
                "tsunami": self.noaa_period_tsunami_text(data),
                "forecast_count": data.get("forecast_count"),
                "sources": data.get("sources") or [],
                "change": self.noaa_period_change_text(data),
                "latest": self.noaa_period_latest_text(data),
                "first_seen": data.get("first_seen") or "",
                "last_seen": last_seen,
                "last_seen_epoch": last_seen_epoch,
            }
        )
        return self.report(
            timestamp,
            "warning" if warning else "info",
            "noaa",
            "noaa_{}_pattern".format(kind),
            "NOAA {} hazard pattern".format(kind),
            self.noaa_period_summary_text(data),
            evidence,
            self.score_noaa_period(data, findings, last_seen_epoch),
            last_seen,
            subject="NOAA hazards",
            report_scope="population",
        )

    def noaa_collector_report(self, data, event, timestamp):
        """Return NOAA collector-health row only when not healthy."""
        state = str(data.get("collector_state") or "").upper()
        if state not in ("OFFLINE", "RETRYING"):
            return None
        last_seen = data.get("last_seen") or event.get("timestamp") or ""
        last_seen_epoch = self.to_number(
            data.get("last_seen_epoch")
        ) or record_time_epoch(event, "timestamp")
        evidence = self.clean_evidence(
            {
                "findings": ["NOAA collector offline"],
                "collector_state": state,
                "reason": data.get("reason") or "",
                "last_seen": last_seen,
                "last_seen_epoch": last_seen_epoch,
            }
        )
        return self.report(
            timestamp,
            "warning",
            "noaa",
            "noaa_collector_offline",
            "NOAA feed offline",
            data.get("reason") or "NOAA feed is offline.",
            evidence,
            self.score_with_recency(75, last_seen_epoch),
            last_seen,
            subject="NOAA collector",
        )

    def noaa_alert_report(self, data, event, timestamp):
        """Return one NOAA alert/advisory report row."""
        event_id = data.get("event_id") or ""
        if not event_id and not data.get("headline") and not data.get("event"):
            return None
        last_seen = data.get("last_seen") or event.get("timestamp") or ""
        last_seen_epoch = self.to_number(
            data.get("last_seen_epoch")
        ) or record_time_epoch(event, "timestamp")
        findings = self.noaa_findings(data)
        score = self.score_noaa_alert(data, findings, last_seen_epoch)
        severity = "warning" if self.noaa_warning_findings(findings) else "info"
        evidence = self.clean_evidence(
            {
                "findings": findings,
                "event_id": event_id,
                "source_event_id": data.get("source_event_id") or "",
                "event": data.get("event") or "",
                "headline": data.get("headline") or "",
                "severity": data.get("severity") or "",
                "urgency": data.get("urgency") or "",
                "certainty": data.get("certainty") or "",
                "status": data.get("status") or "",
                "message_type": data.get("message_type") or "",
                "alert_kind": data.get("alert_kind") or "",
                "area_desc": data.get("area_desc") or "",
                "basin": data.get("basin") or "",
                "nhc_system": data.get("nhc_system") or "",
                "nhc_storm_id": data.get("nhc_storm_id") or "",
                "nhc_advisory_number": data.get("nhc_advisory_number") or "",
                "nhc_package_key": data.get("nhc_package_key") or "",
                "nhc_product_count": data.get("nhc_product_count"),
                "nhc_product_types": data.get("nhc_product_types") or [],
                "nhc_product_urls": data.get("nhc_product_urls") or [],
                "effective": data.get("effective") or "",
                "onset": data.get("onset") or "",
                "expires": data.get("expires") or "",
                "ends": data.get("ends") or "",
                "updated": data.get("updated") or "",
                "source": data.get("source") or "",
                "source_url": data.get("source_url") or "",
                "cap_url": data.get("cap_url") or "",
                "json_url": data.get("json_url") or "",
                "tsunami_identifier": data.get("tsunami_identifier") or "",
                "incident_id": data.get("incident_id") or "",
                "tsunami_category": data.get("tsunami_category") or "",
                "message_number": data.get("message_number") or "",
                "event_time": data.get("event_time") or "",
                "magnitude": data.get("magnitude"),
                "magnitude_type": data.get("magnitude_type") or "",
                "depth_km": data.get("depth_km"),
                "product_code": data.get("product_code") or "",
                "resource_urls": data.get("resource_urls") or [],
                "map_urls": data.get("map_urls") or [],
                "latitude": data.get("latitude"),
                "longitude": data.get("longitude"),
                "forecast_generated": data.get("forecast_generated") or "",
                "forecast_window_hours": data.get("forecast_window_hours"),
                "forecast_soon_hours": data.get("forecast_soon_hours"),
                "forecast_hour_count": data.get("forecast_hour_count"),
                "current_forecast": data.get("current_forecast") or "",
                "current_temperature_f": data.get("current_temperature_f"),
                "current_precip_probability": data.get("current_precip_probability"),
                "temperature_min_f": data.get("temperature_min_f"),
                "temperature_max_f": data.get("temperature_max_f"),
                "temperature_change_f": data.get("temperature_change_f"),
                "max_precip_probability": data.get("max_precip_probability"),
                "precip_probability_threshold": data.get(
                    "precip_probability_threshold"
                ),
                "precip_likely_soon": data.get("precip_likely_soon"),
                "next_precip_start": data.get("next_precip_start") or "",
                "next_precip_end": data.get("next_precip_end") or "",
                "next_precip_probability": data.get("next_precip_probability"),
                "next_precip_forecast": data.get("next_precip_forecast") or "",
                "max_wind_mph": data.get("max_wind_mph"),
                "forecast_delta_findings": data.get("forecast_delta_findings") or [],
                "forecast_delta_summary": data.get("forecast_delta_summary") or "",
                "forecast_change_direction": data.get("forecast_change_direction")
                or "",
                "previous_forecast_generated": data.get("previous_forecast_generated")
                or "",
                "previous_current_temperature_f": data.get(
                    "previous_current_temperature_f"
                ),
                "previous_temperature_min_f": data.get("previous_temperature_min_f"),
                "previous_temperature_max_f": data.get("previous_temperature_max_f"),
                "previous_max_precip_probability": data.get(
                    "previous_max_precip_probability"
                ),
                "previous_next_precip_probability": data.get(
                    "previous_next_precip_probability"
                ),
                "previous_max_wind_mph": data.get("previous_max_wind_mph"),
                "current_temperature_delta_f": data.get("current_temperature_delta_f"),
                "temperature_min_delta_f": data.get("temperature_min_delta_f"),
                "temperature_max_delta_f": data.get("temperature_max_delta_f"),
                "max_precip_probability_delta": data.get(
                    "max_precip_probability_delta"
                ),
                "next_precip_probability_delta": data.get(
                    "next_precip_probability_delta"
                ),
                "max_wind_delta_mph": data.get("max_wind_delta_mph"),
                "first_period_start": data.get("first_period_start") or "",
                "last_period_end": data.get("last_period_end") or "",
                "update_count": data.get("update_count") or 0,
                "first_seen": data.get("first_seen") or "",
                "first_seen_epoch": data.get("first_seen_epoch"),
                "last_seen": last_seen,
                "last_seen_epoch": last_seen_epoch,
                "internet_fed": True,
            }
        )
        return self.report(
            timestamp,
            severity,
            "noaa",
            "noaa_alert",
            self.noaa_report_title(data),
            self.noaa_summary_text(data),
            evidence,
            score,
            last_seen,
            subject=self.noaa_subject(data),
        )

    def noaa_findings(self, data):
        """Return deterministic NOAA report findings."""
        findings = []
        kind = data.get("alert_kind") or ""
        severity = data.get("severity") or ""
        event = data.get("event") or data.get("headline") or ""
        if kind == "tsunami":
            findings.append(
                "Tsunami hazard"
                if tsunami_is_alertworthy(data)
                else "Tsunami information"
            )
        elif kind == "tropical":
            findings.append("Tropical cyclone advisory")
        elif kind == "tropical_outlook":
            findings.append("Tropical weather outlook")
        elif kind == "forecast":
            findings.append("Point forecast context")
            if data.get("precip_likely_soon"):
                findings.append("Precipitation likely soon")
            for finding in data.get("forecast_delta_findings") or []:
                findings.append(finding)
            if data.get("forecast_change_direction") == "deteriorating":
                findings.append("Forecast deterioration")
            elif data.get("forecast_change_direction") == "improving":
                findings.append("Forecast improvement")
            max_wind = self.to_number(data.get("max_wind_mph"))
            if max_wind is not None and max_wind >= 25:
                findings.append("Breezy forecast")
        else:
            findings.append("Weather hazard")
        if str(severity).lower() in {
            str(item or "").lower()
            for item in self.config.get("noaa_high_severities") or []
        }:
            findings.append("High NOAA severity")
        if "warning" in str(event).lower():
            findings.append("Warning present")
        if data.get("message_type"):
            findings.append("NOAA {}".format(data.get("message_type")))
        return self.unique_ordered(findings)

    def noaa_warning_findings(self, findings):
        """Return True for NOAA findings that should sort as warnings."""
        warning_labels = {
            "Tsunami hazard",
            "Tropical cyclone advisory",
            "High NOAA severity",
            "Warning present",
        }
        return bool(warning_labels & set(findings or []))

    def noaa_period_findings(self, data):
        """Return deterministic NOAA period findings."""
        kind = data.get("period_kind") or "period"
        findings = ["NOAA {} pattern".format(kind)]
        if self.to_int(data.get("tropical_system_count")):
            findings.append("Tropical cyclone advisory")
        if self.to_int(data.get("tsunami_incident_count")):
            findings.append("Tsunami hazard")
        if self.to_int(data.get("nws_hazard_count")):
            findings.append("Weather hazard")
        if self.to_int(data.get("forecast_count")):
            findings.append("Point forecast context")
        delta = self.to_number(data.get("event_count_delta"))
        if delta is not None and delta > 0:
            findings.append("More NOAA subjects than previous retained period")
        elif delta is not None and delta < 0:
            findings.append("Fewer NOAA subjects than previous retained period")
        return self.unique_ordered(findings)

    def score_noaa_period(self, data, findings, last_seen_epoch):
        """Return attention score for a NOAA period report."""
        score = 35 + min(self.to_int(data.get("event_count")) * 3, 25)
        score += min(self.to_int(data.get("tropical_system_count")) * 12, 30)
        score += min(self.to_int(data.get("tsunami_incident_count")) * 18, 35)
        score += min(self.to_int(data.get("nws_hazard_count")) * 5, 25)
        if "More NOAA subjects than previous retained period" in findings:
            score += 6
        return self.score_with_recency(score, last_seen_epoch, cap=95)

    def noaa_period_summary_text(self, data):
        """Return compact NOAA period summary."""
        parts = [
            self.pws_period_label(data),
            self.noaa_period_counts_text(data),
            self.noaa_period_tropical_text(data),
            self.noaa_period_hazard_text(data),
            self.noaa_period_tsunami_text(data),
            self.noaa_period_change_text(data),
        ]
        return "{}.".format("; ".join(str(part) for part in parts if part))

    def noaa_period_counts_text(self, data):
        """Return compact NOAA period count text."""
        count = self.to_int(data.get("event_count"))
        if not count:
            return ""
        return "{} unique NOAA subject(s)".format(count)

    def noaa_period_tropical_text(self, data):
        """Return NOAA tropical-system period text."""
        count = self.to_int(data.get("tropical_system_count"))
        if not count:
            return ""
        systems = data.get("tropical_systems") or []
        basins = data.get("basins") or []
        parts = ["{} tropical system(s)".format(count)]
        if systems:
            parts.append(", ".join(systems[:4]))
        if basins:
            parts.append("basins {}".format(", ".join(basins[:4])))
        return ", ".join(parts)

    def noaa_period_hazard_text(self, data):
        """Return NOAA/NWS hazard period text."""
        count = self.to_int(data.get("nws_hazard_count"))
        if not count:
            return ""
        events = data.get("hazard_events") or []
        areas = data.get("hazard_areas") or []
        severities = data.get("hazard_severities") or []
        parts = ["{} NWS hazard subject(s)".format(count)]
        if events:
            parts.append("events {}".format(", ".join(events[:4])))
        if severities:
            parts.append("severity {}".format(", ".join(severities[:4])))
        if areas:
            parts.append("areas {}".format(", ".join(areas[:3])))
        return "; ".join(parts)

    def noaa_period_tsunami_text(self, data):
        """Return NOAA tsunami period text."""
        incidents = self.to_int(data.get("tsunami_incident_count"))
        messages = self.to_int(data.get("tsunami_message_count"))
        if not incidents and not messages:
            return ""
        parts = []
        if incidents:
            parts.append("{} tsunami incident(s)".format(incidents))
        if messages:
            parts.append("{} tsunami message(s)".format(messages))
        values = data.get("tsunami_incidents") or []
        if values:
            parts.append(", ".join(values[:4]))
        return ", ".join(parts)

    def noaa_period_change_text(self, data):
        """Return retained previous-period comparison text."""
        delta = self.to_number(data.get("event_count_delta"))
        previous = self.to_number(data.get("previous_event_count"))
        if delta is None or previous is None:
            return ""
        if delta == 0:
            return "same subject count as previous retained period"
        direction = "more" if delta > 0 else "fewer"
        return "{} {} than previous retained period".format(int(abs(delta)), direction)

    def noaa_period_latest_text(self, data):
        """Return the latest NOAA subject folded into the period."""
        parts = [
            data.get("latest_source") or "",
            data.get("latest_alert_kind") or "",
            data.get("latest_event") or data.get("latest_headline") or "",
        ]
        return "; ".join(str(part) for part in parts if part)

    def score_noaa_alert(self, data, findings, last_seen_epoch):
        """Return attention score for a NOAA alert/advisory."""
        score = 35
        if "Tsunami hazard" in findings:
            score += 45
        if "Tropical cyclone advisory" in findings:
            score += 30
        if "High NOAA severity" in findings:
            score += 30
        if "Warning present" in findings:
            score += 20
        if "Precipitation likely soon" in findings:
            score += 10
        if "Breezy forecast" in findings:
            score += 5
        if "Forecast deterioration" in findings:
            score += 10
        if any(
            str(item or "").startswith("Forecast hazard text added")
            for item in findings
        ):
            score += 8
        if str(data.get("urgency") or "").lower() == "immediate":
            score += 15
        return self.score_with_recency(score, last_seen_epoch, cap=98)

    def noaa_report_title(self, data):
        """Return NOAA report title."""
        if data.get("alert_kind") == "tropical":
            return "NOAA tropical advisory"
        if data.get("alert_kind") == "tropical_outlook":
            return "NOAA tropical outlook"
        if data.get("alert_kind") == "forecast":
            return "NOAA point forecast"
        if data.get("alert_kind") == "tsunami":
            return (
                "NOAA tsunami alert"
                if tsunami_is_alertworthy(data)
                else "NOAA tsunami information"
            )
        return "NOAA weather alert"

    def noaa_summary_text(self, data):
        """Return compact NOAA report summary."""
        parts = [
            data.get("severity") or "",
            data.get("area_desc") or "",
            data.get("magnitude")
            and data.get("alert_kind") == "tsunami"
            and "M{:.1f}".format(float(data.get("magnitude"))),
            data.get("depth_km")
            and data.get("alert_kind") == "tsunami"
            and "depth {:.1f} km".format(float(data.get("depth_km"))),
            data.get("message_number")
            and data.get("alert_kind") == "tsunami"
            and "message {}".format(data.get("message_number")),
            data.get("headline") if data.get("alert_kind") == "forecast" else "",
            (
                data.get("forecast_delta_summary")
                if data.get("alert_kind") == "forecast"
                else ""
            ),
            (
                data.get("forecast_change_direction")
                if data.get("alert_kind") == "forecast"
                else ""
            ),
            (
                data.get("headline")
                if data.get("alert_kind") != "forecast"
                and data.get("headline") != data.get("event")
                else ""
            ),
            data.get("expires")
            and data.get("alert_kind") != "forecast"
            and "expires {}".format(data.get("expires")),
        ]
        return "{}.".format("; ".join(str(part) for part in parts if part))

    def noaa_subject(self, data):
        """Return NOAA report subject."""
        label = (
            data.get("event") or data.get("headline") or data.get("event_id") or "NOAA"
        )
        return label

    def usgs_reports(self, events, timestamp):
        """Return USGS earthquake report rows."""
        reports = []
        earthquake_entries = []
        period_entries = []
        for event in events or []:
            data = clean_usgs_data((event or {}).get("data") or {})
            event_type = (event or {}).get("type") or ""
            if event_type == "usgs_collector_summary":
                report = self.usgs_collector_report(data, event, timestamp)
                if report:
                    reports.append(report)
            elif event_type == "usgs_earthquake_period_summary":
                period_entries.append((data, event))
            else:
                earthquake_entries.append((data, event))
        reports.extend(self.usgs_population_reports(earthquake_entries, timestamp))
        for data, event in period_entries:
            report = self.usgs_period_report(data, event, timestamp)
            if report:
                reports.append(report)
        for data, event in earthquake_entries:
            report = self.usgs_earthquake_report(data, event, timestamp)
            if report:
                reports.append(report)
        return reports

    def usgs_population_reports(self, entries, timestamp):
        """Return cross-earthquake USGS rows before event rows."""
        quakes = [
            (data, event) for data, event in entries or [] if data.get("event_id")
        ]
        if len(quakes) < 2:
            return []
        return [self.usgs_earthquake_population_report(quakes, timestamp)]

    def usgs_earthquake_population_report(self, entries, timestamp):
        """Return a population report for seismic activity in the window."""
        datasets = [data for data, _event in entries or []]
        first_seen, last_seen, last_seen_epoch = self.population_time_range(entries)
        magnitudes = [self.to_number(data.get("magnitude")) for data in datasets]
        magnitudes = [value for value in magnitudes if value is not None]
        distances = [self.to_number(data.get("distance_km")) for data in datasets]
        distances = [value for value in distances if value is not None]
        depths = [self.to_number(data.get("depth_km")) for data in datasets]
        depths = [value for value in depths if value is not None]
        alert_colors = self.population_values(datasets, "alert_color")
        event_ids = self.population_values(datasets, "event_id", limit=10)
        notable = sum(
            1
            for data in datasets
            if self.usgs_warning_findings(self.usgs_findings(data))
        )
        findings = ["USGS earthquake population"]
        if notable:
            findings.append("{} notable earthquake(s)".format(notable))
        summary_parts = ["{} earthquake(s)".format(len(datasets))]
        if magnitudes:
            summary_parts.append(
                "magnitude {:.1f}-{:.1f}".format(min(magnitudes), max(magnitudes))
            )
        if distances:
            summary_parts.append("nearest {:.1f} km".format(min(distances)))
        if depths:
            summary_parts.append("shallowest {:.1f} km".format(min(depths)))
        evidence = self.clean_evidence(
            {
                "findings": findings,
                "population_kind": "usgs_earthquakes",
                "event_count": len(datasets),
                "event_ids": event_ids,
                "magnitude_min": min(magnitudes) if magnitudes else None,
                "magnitude_max": max(magnitudes) if magnitudes else None,
                "nearest_distance_km": min(distances) if distances else None,
                "shallowest_depth_km": min(depths) if depths else None,
                "notable_count": notable,
                "alert_colors": alert_colors,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "last_seen_epoch": last_seen_epoch,
            }
        )
        return self.report(
            timestamp,
            "warning" if notable else "info",
            "usgs",
            "usgs_earthquake_population",
            "USGS seismic activity pattern",
            "; ".join(summary_parts) + ".",
            evidence,
            self.score_with_recency(
                45 + min(len(datasets) * 4, 20) + min(notable * 10, 30),
                last_seen_epoch,
                cap=95,
            ),
            last_seen,
            subject="USGS earthquakes",
            report_scope="population",
        )

    def usgs_period_report(self, data, event, timestamp):
        """Return one weekly/monthly/yearly USGS seismic-pattern row."""
        kind = data.get("period_kind") or ""
        if kind not in ("weekly", "monthly", "yearly"):
            return None
        last_seen = data.get("last_seen") or event.get("timestamp") or ""
        last_seen_epoch = self.to_number(
            data.get("last_seen_epoch")
        ) or record_time_epoch(event, "timestamp")
        findings = self.usgs_period_findings(data)
        warning = self.usgs_warning_findings(findings)
        evidence = self.clean_evidence(
            {
                "findings": findings,
                "period": self.pws_period_label(data),
                "counts": self.usgs_period_counts_text(data),
                "magnitude": self.usgs_period_magnitude_text(data),
                "distance_depth": self.usgs_period_distance_depth_text(data),
                "event_ids": data.get("event_ids") or [],
                "alert_colors": data.get("alert_colors") or [],
                "scopes": data.get("scopes") or [],
                "feeds": data.get("feeds") or [],
                "latest": self.usgs_period_latest_text(data),
                "first_seen": data.get("first_seen") or "",
                "last_seen": last_seen,
                "last_seen_epoch": last_seen_epoch,
            }
        )
        return self.report(
            timestamp,
            "warning" if warning else "info",
            "usgs",
            "usgs_earthquake_{}_pattern".format(kind),
            "USGS {} seismic pattern".format(kind),
            self.usgs_period_summary_text(data),
            evidence,
            self.score_usgs_period(data, findings, last_seen_epoch),
            last_seen,
            subject="USGS earthquakes",
            report_scope="population",
        )

    def usgs_collector_report(self, data, event, timestamp):
        """Return USGS collector-health row only when not healthy."""
        state = str(data.get("collector_state") or "").upper()
        if state not in ("OFFLINE", "RETRYING"):
            return None
        last_seen = data.get("last_seen") or event.get("timestamp") or ""
        last_seen_epoch = self.to_number(
            data.get("last_seen_epoch")
        ) or record_time_epoch(event, "timestamp")
        evidence = self.clean_evidence(
            {
                "findings": ["USGS collector offline"],
                "collector_state": state,
                "reason": data.get("reason") or "",
                "last_seen": last_seen,
                "last_seen_epoch": last_seen_epoch,
            }
        )
        return self.report(
            timestamp,
            "warning",
            "usgs",
            "usgs_collector_offline",
            "USGS feed offline",
            data.get("reason") or "USGS feed is offline.",
            evidence,
            self.score_with_recency(75, last_seen_epoch),
            last_seen,
            subject="USGS collector",
        )

    def usgs_earthquake_report(self, data, event, timestamp):
        """Return one USGS earthquake report row."""
        event_id = data.get("event_id") or ""
        if not event_id:
            return None
        last_seen = data.get("last_seen") or event.get("timestamp") or ""
        last_seen_epoch = self.to_number(
            data.get("last_seen_epoch")
        ) or record_time_epoch(event, "timestamp")
        findings = self.usgs_findings(data)
        score = self.score_usgs_earthquake(data, findings, last_seen_epoch)
        severity = "warning" if self.usgs_warning_findings(findings) else "info"
        evidence = self.clean_evidence(
            {
                "findings": findings,
                "event_id": event_id,
                "magnitude": data.get("magnitude"),
                "place": data.get("place") or "",
                "latitude": data.get("latitude"),
                "longitude": data.get("longitude"),
                "depth_km": data.get("depth_km"),
                "distance_km": data.get("distance_km"),
                "event_time": data.get("event_time") or "",
                "updated": data.get("updated") or "",
                "status": data.get("status") or "",
                "feed": data.get("feed") or "",
                "scope": data.get("scope") or "",
                "feed_label": data.get("feed_label") or "",
                "global_major": data.get("global_major"),
                "felt": data.get("felt"),
                "cdi": data.get("cdi"),
                "mmi": data.get("mmi"),
                "alert_color": data.get("alert_color") or "",
                "tsunami": data.get("tsunami"),
                "detail_url": data.get("detail_url") or "",
                "update_count": data.get("update_count") or 0,
                "first_seen": data.get("first_seen") or "",
                "first_seen_epoch": data.get("first_seen_epoch"),
                "last_seen": last_seen,
                "last_seen_epoch": last_seen_epoch,
                "internet_fed": True,
            }
        )
        return self.report(
            timestamp,
            severity,
            "usgs",
            "usgs_earthquake",
            "USGS earthquake",
            self.usgs_summary_text(data),
            evidence,
            score,
            last_seen,
            subject=self.usgs_subject(data),
        )

    def usgs_findings(self, data):
        """Return deterministic USGS report findings."""
        if data.get("global_major") or "global" in str(data.get("scope") or ""):
            findings = ["Global major earthquake"]
        else:
            findings = ["Earthquake in configured query area"]
        magnitude = self.to_number(data.get("magnitude")) or 0
        distance = self.to_number(data.get("distance_km"))
        if distance is not None and distance <= float(
            self.config.get("usgs_nearby_radius_km", 100)
        ):
            findings.append("Nearby earthquake")
        if magnitude >= float(self.config.get("usgs_warning_magnitude", 4.0)):
            findings.append("Notable magnitude")
        if data.get("tsunami"):
            findings.append("Tsunami flag")
        if data.get("alert_color"):
            findings.append("USGS alert color {}".format(data.get("alert_color")))
        return self.unique_ordered(findings)

    def usgs_warning_findings(self, findings):
        """Return True for USGS findings that should sort as warnings."""
        return any(
            str(item or "").startswith(
                (
                    "Nearby earthquake",
                    "Notable magnitude",
                    "Tsunami flag",
                    "USGS alert color",
                )
            )
            or str(item or "") == "Global major earthquake"
            for item in findings or []
        )

    def usgs_period_findings(self, data):
        """Return deterministic USGS period findings."""
        kind = data.get("period_kind") or "period"
        findings = ["USGS {} seismic pattern".format(kind)]
        if self.to_int(data.get("global_major_count")):
            findings.append("Global major earthquake")
        if self.to_int(data.get("local_count")):
            findings.append("Earthquake in configured query area")
        if self.to_int(data.get("notable_count")):
            findings.append("Notable magnitude")
        if self.to_int(data.get("tsunami_count")):
            findings.append("Tsunami flag")
        for color in data.get("alert_colors") or []:
            findings.append("USGS alert color {}".format(color))
        return self.unique_ordered(findings)

    def score_usgs_period(self, data, findings, last_seen_epoch):
        """Return attention score for a USGS period report."""
        magnitude = self.to_number(data.get("magnitude_max")) or 0
        score = 35 + int(max(0, magnitude) * 5)
        score += min(self.to_int(data.get("event_count")) * 3, 25)
        score += min(self.to_int(data.get("global_major_count")) * 20, 35)
        score += min(self.to_int(data.get("tsunami_count")) * 25, 40)
        score += min(self.to_int(data.get("notable_count")) * 8, 30)
        return self.score_with_recency(score, last_seen_epoch, cap=98)

    def usgs_period_summary_text(self, data):
        """Return compact USGS period summary."""
        parts = [
            self.pws_period_label(data),
            self.usgs_period_counts_text(data),
            self.usgs_period_magnitude_text(data),
            self.usgs_period_distance_depth_text(data),
            self.usgs_period_tsunami_text(data),
        ]
        return "{}.".format("; ".join(str(part) for part in parts if part))

    def usgs_period_counts_text(self, data):
        """Return compact USGS period count text."""
        parts = []
        total = self.to_int(data.get("event_count"))
        local_count = self.to_int(data.get("local_count"))
        global_count = self.to_int(data.get("global_major_count"))
        notable = self.to_int(data.get("notable_count"))
        if total:
            parts.append("{} earthquake(s)".format(total))
        if local_count:
            parts.append("{} local".format(local_count))
        if global_count:
            parts.append("{} global major".format(global_count))
        if notable:
            parts.append("{} notable".format(notable))
        return ", ".join(parts)

    def usgs_period_magnitude_text(self, data):
        """Return USGS period magnitude range text."""
        minimum = self.to_number(data.get("magnitude_min"))
        maximum = self.to_number(data.get("magnitude_max"))
        if minimum is not None and maximum is not None:
            return "magnitude {:.1f}-{:.1f}".format(minimum, maximum)
        if maximum is not None:
            return "max magnitude {:.1f}".format(maximum)
        return ""

    def usgs_period_distance_depth_text(self, data):
        """Return nearest/shallowest USGS period text."""
        parts = []
        nearest = self.to_number(data.get("nearest_distance_km"))
        shallowest = self.to_number(data.get("shallowest_depth_km"))
        if nearest is not None:
            parts.append("nearest {:.1f} km".format(nearest))
        if shallowest is not None:
            parts.append("shallowest {:.1f} km".format(shallowest))
        return ", ".join(parts)

    def usgs_period_tsunami_text(self, data):
        """Return USGS tsunami-count text."""
        count = self.to_int(data.get("tsunami_count"))
        return "{} tsunami-flagged".format(count) if count else ""

    def usgs_period_latest_text(self, data):
        """Return latest USGS event folded into the period."""
        parts = []
        magnitude = self.to_number(data.get("latest_magnitude"))
        if magnitude is not None:
            parts.append("M{:.1f}".format(magnitude))
        if data.get("latest_place"):
            parts.append(data.get("latest_place"))
        if data.get("latest_event_time"):
            parts.append("event {}".format(data.get("latest_event_time")))
        if data.get("latest_alert_color"):
            parts.append("alert {}".format(data.get("latest_alert_color")))
        return "; ".join(parts)

    def score_usgs_earthquake(self, data, findings, last_seen_epoch):
        """Return attention score for a USGS earthquake."""
        magnitude = self.to_number(data.get("magnitude")) or 0
        score = 25 + int(max(0, magnitude) * 10)
        if "Nearby earthquake" in findings:
            score += 20
        if "Tsunami flag" in findings:
            score += 35
        alert = str(data.get("alert_color") or "").lower()
        if alert == "yellow":
            score += 20
        elif alert == "orange":
            score += 35
        elif alert == "red":
            score += 45
        return self.score_with_recency(score, last_seen_epoch, cap=98)

    def usgs_summary_text(self, data):
        """Return compact USGS report summary."""
        parts = []
        distance = self.to_number(data.get("distance_km"))
        if distance is not None:
            parts.append("{:.1f} km from configured point".format(distance))
        if data.get("global_major") or "global" in str(data.get("scope") or ""):
            parts.append("global major feed")
        if data.get("depth_km") is not None:
            parts.append("depth {} km".format(data.get("depth_km")))
        if data.get("event_time"):
            parts.append("event {}".format(data.get("event_time")))
        if data.get("alert_color"):
            parts.append("alert {}".format(data.get("alert_color")))
        if data.get("tsunami"):
            parts.append("tsunami flag")
        return "{}.".format("; ".join(str(part) for part in parts if part))

    def usgs_subject(self, data):
        """Return USGS report subject."""
        label = data.get("place") or data.get("event_id") or "earthquake"
        magnitude = self.to_number(data.get("magnitude"))
        if magnitude is not None:
            return "M{:.1f} {}".format(magnitude, label)
        return label

    def swpc_reports(self, events, timestamp):
        """Return SWPC space-weather report rows."""
        reports = []
        swpc_entries = []
        period_entries = []
        for event in events or []:
            data = clean_swpc_data((event or {}).get("data") or {})
            event_type = (event or {}).get("type") or ""
            if event_type == "swpc_collector_summary":
                report = self.swpc_collector_report(data, event, timestamp)
                if report:
                    reports.append(report)
            elif event_type == "swpc_event_period_summary":
                period_entries.append((data, event))
            else:
                swpc_entries.append((data, event))
        reports.extend(self.swpc_population_reports(swpc_entries, timestamp))
        for data, event in period_entries:
            report = self.swpc_period_report(data, event, timestamp)
            if report:
                reports.append(report)
        for data, event in swpc_entries:
            report = self.swpc_event_report(data, event, timestamp)
            if report:
                reports.append(report)
        return reports

    def swpc_population_reports(self, entries, timestamp):
        """Return cross-product SWPC rows before event rows."""
        products = [
            (data, event)
            for data, event in entries or []
            if data.get("event_id") or data.get("event") or data.get("summary")
        ]
        if len(products) < 2:
            return []
        return [self.swpc_space_weather_population_report(products, timestamp)]

    def swpc_space_weather_population_report(self, entries, timestamp):
        """Return a population report for related space-weather products."""
        datasets = [data for data, _event in entries or []]
        first_seen, last_seen, last_seen_epoch = self.population_time_range(entries)
        kind_counts = Counter(data.get("event_kind") or "unknown" for data in datasets)
        alert_count = sum(
            1
            for data in datasets
            if swpc_event_is_alert(data, self.swpc_report_thresholds())
        )
        critical_count = sum(1 for data in datasets if swpc_event_is_critical(data))
        max_kp = self.max_numeric(datasets, "kp_index")
        highest_xray = self.highest_xray_class(datasets)
        scale_labels = self.population_values(datasets, "scale_label")
        events = self.population_values(datasets, "event", limit=8)
        findings = ["SWPC space-weather product set"]
        if alert_count:
            findings.append("{} alert-threshold product(s)".format(alert_count))
        if critical_count:
            findings.append("{} critical SWPC product(s)".format(critical_count))
        summary_parts = [
            "{} SWPC product(s)".format(len(datasets)),
            "kinds {}".format(", ".join(self.counter_labels(kind_counts, limit=5))),
        ]
        if highest_xray:
            summary_parts.append("highest flare {}".format(highest_xray))
        if max_kp is not None:
            summary_parts.append("max Kp {:.1f}".format(max_kp))
        evidence = self.clean_evidence(
            {
                "findings": findings,
                "population_kind": "swpc_space_weather",
                "event_count": len(datasets),
                "events": events,
                "kind_counts": self.counter_labels(kind_counts, limit=8),
                "alert_count": alert_count,
                "critical_count": critical_count,
                "highest_xray_class": highest_xray,
                "max_kp": max_kp,
                "scale_labels": scale_labels,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "last_seen_epoch": last_seen_epoch,
            }
        )
        return self.report(
            timestamp,
            "warning" if alert_count else "info",
            "swpc",
            "swpc_space_weather_population",
            "SWPC space-weather episode",
            "; ".join(part for part in summary_parts if part) + ".",
            evidence,
            self.score_with_recency(
                45 + min(len(datasets) * 3, 20) + min(alert_count * 15, 35),
                last_seen_epoch,
                cap=98,
            ),
            last_seen,
            subject="SWPC space weather",
            report_scope="population",
        )

    def swpc_period_report(self, data, event, timestamp):
        """Return one weekly/monthly/yearly SWPC space-weather row."""
        kind = data.get("period_kind") or ""
        if kind not in ("weekly", "monthly", "yearly"):
            return None
        last_seen = data.get("last_seen") or event.get("timestamp") or ""
        last_seen_epoch = self.to_number(
            data.get("last_seen_epoch")
        ) or record_time_epoch(event, "timestamp")
        findings = self.swpc_period_findings(data)
        warning = self.swpc_warning_findings(findings)
        evidence = self.clean_evidence(
            {
                "findings": findings,
                "period": self.pws_period_label(data),
                "counts": self.swpc_period_counts_text(data),
                "scale": self.swpc_period_scale_text(data),
                "kinds": data.get("kind_counts") or [],
                "events": data.get("events") or [],
                "scale_labels": data.get("scale_labels") or [],
                "latest": self.swpc_period_latest_text(data),
                "first_seen": data.get("first_seen") or "",
                "last_seen": last_seen,
                "last_seen_epoch": last_seen_epoch,
            }
        )
        return self.report(
            timestamp,
            "warning" if warning else "info",
            "swpc",
            "swpc_space_weather_{}_pattern".format(kind),
            "SWPC {} space-weather pattern".format(kind),
            self.swpc_period_summary_text(data),
            evidence,
            self.score_swpc_period(data, findings, last_seen_epoch),
            last_seen,
            subject="SWPC space weather",
            report_scope="population",
        )

    def swpc_collector_report(self, data, event, timestamp):
        """Return SWPC collector-health row only when not healthy."""
        state = str(data.get("collector_state") or "").upper()
        if state not in ("OFFLINE", "RETRYING"):
            return None
        last_seen = data.get("last_seen") or event.get("timestamp") or ""
        last_seen_epoch = self.to_number(
            data.get("last_seen_epoch")
        ) or record_time_epoch(event, "timestamp")
        evidence = self.clean_evidence(
            {
                "findings": ["SWPC collector offline"],
                "collector_state": state,
                "reason": data.get("reason") or "",
                "last_seen": last_seen,
                "last_seen_epoch": last_seen_epoch,
            }
        )
        return self.report(
            timestamp,
            "warning",
            "swpc",
            "swpc_collector_offline",
            "SWPC feed offline",
            data.get("reason") or "SWPC feed is offline.",
            evidence,
            self.score_with_recency(75, last_seen_epoch),
            last_seen,
            subject="SWPC collector",
        )

    def swpc_event_report(self, data, event, timestamp):
        """Return one SWPC event report row."""
        event_id = data.get("event_id") or ""
        if not event_id and not data.get("summary"):
            return None
        last_seen = data.get("last_seen") or event.get("timestamp") or ""
        last_seen_epoch = self.to_number(
            data.get("last_seen_epoch")
        ) or record_time_epoch(event, "timestamp")
        findings = self.swpc_findings(data)
        warning = self.swpc_warning_findings(findings)
        evidence = self.clean_evidence(
            {
                "findings": findings,
                "event_id": event_id,
                "event_kind": data.get("event_kind") or "",
                "event": data.get("event") or "",
                "summary": data.get("summary") or "",
                "scale_family": data.get("scale_family") or "",
                "scale_value": data.get("scale_value"),
                "scale_label": data.get("scale_label") or "",
                "kp_index": data.get("kp_index"),
                "xray_class": data.get("xray_class") or "",
                "xray_flux_peak": data.get("xray_flux_peak"),
                "event_time": data.get("event_time") or "",
                "start_time": data.get("start_time") or "",
                "end_time": data.get("end_time") or "",
                "peak_time": data.get("peak_time") or "",
                "issue_time": data.get("issue_time") or "",
                "product_id": data.get("product_id") or "",
                "source": data.get("source") or "",
                "source_url": data.get("source_url") or "",
                "update_count": data.get("update_count") or 0,
                "first_seen": data.get("first_seen") or "",
                "first_seen_epoch": data.get("first_seen_epoch"),
                "last_seen": last_seen,
                "last_seen_epoch": last_seen_epoch,
            }
        )
        return self.report(
            timestamp,
            "warning" if warning else "info",
            "swpc",
            "swpc_space_weather",
            self.swpc_report_title(data),
            self.swpc_summary_text(data),
            evidence,
            self.score_swpc_event(data, findings, last_seen_epoch),
            last_seen,
            subject=self.swpc_subject(data),
        )

    def swpc_findings(self, data):
        """Return deterministic SWPC report findings."""
        findings = []
        kind = data.get("event_kind") or ""
        if kind == "xray_flare":
            findings.append("X-class solar flare")
        elif kind == "radio_blackout":
            findings.append("Radio blackout")
        elif kind == "solar_radiation_storm":
            findings.append("Solar radiation storm")
        elif kind == "geomagnetic_storm":
            findings.append("Geomagnetic storm")
        elif kind == "cme_watch":
            findings.append("CME watch/update")
        else:
            findings.append("SWPC product")
        if swpc_event_is_alert(data, self.swpc_report_thresholds()):
            findings.append("Alert threshold crossed")
        if swpc_event_is_critical(data):
            findings.append("Critical SWPC level")
        return self.unique_ordered(findings)

    def swpc_report_thresholds(self):
        """Return threshold config using the names expected by SWPC helpers."""
        return {
            "alert_min_xray_class": self.config.get("swpc_report_xray_class", "X1.0"),
            "alert_min_radio_blackout": self.config.get(
                "swpc_report_radio_blackout", "R3"
            ),
            "alert_min_solar_radiation_storm": self.config.get(
                "swpc_report_solar_radiation_storm", "S3"
            ),
            "alert_min_geomagnetic_storm": self.config.get(
                "swpc_report_geomagnetic_storm", "G3"
            ),
            "alert_min_kp": self.config.get("swpc_report_kp", 7),
        }

    def swpc_warning_findings(self, findings):
        """Return True for SWPC findings that should sort as warnings."""
        return "Alert threshold crossed" in set(findings or [])

    def swpc_period_findings(self, data):
        """Return deterministic SWPC period findings."""
        kind = data.get("period_kind") or "period"
        findings = ["SWPC {} space-weather pattern".format(kind)]
        if self.to_int(data.get("xray_flare_count")):
            findings.append("X-class solar flare")
        if self.to_int(data.get("radio_blackout_count")):
            findings.append("Radio blackout")
        if self.to_int(data.get("solar_radiation_storm_count")):
            findings.append("Solar radiation storm")
        if self.to_int(data.get("geomagnetic_storm_count")):
            findings.append("Geomagnetic storm")
        if self.to_int(data.get("alert_count")):
            findings.append("Alert threshold crossed")
        if self.to_int(data.get("critical_count")):
            findings.append("Critical SWPC level")
        return self.unique_ordered(findings)

    def score_swpc_period(self, data, findings, last_seen_epoch):
        """Return attention score for a SWPC period report."""
        score = 35 + min(self.to_int(data.get("event_count")) * 3, 25)
        score += min(self.to_int(data.get("alert_count")) * 15, 40)
        score += min(self.to_int(data.get("critical_count")) * 12, 35)
        kp = self.to_number(data.get("max_kp"))
        if kp is not None:
            score += int(max(0, kp - 4) * 5)
        if data.get("highest_xray_class"):
            score += 10
        return self.score_with_recency(score, last_seen_epoch, cap=98)

    def swpc_period_summary_text(self, data):
        """Return compact SWPC period summary."""
        parts = [
            self.pws_period_label(data),
            self.swpc_period_counts_text(data),
            self.swpc_period_scale_text(data),
        ]
        return "{}.".format("; ".join(str(part) for part in parts if part))

    def swpc_period_counts_text(self, data):
        """Return compact SWPC product count text."""
        parts = []
        total = self.to_int(data.get("event_count"))
        alerts = self.to_int(data.get("alert_count"))
        critical = self.to_int(data.get("critical_count"))
        if total:
            parts.append("{} SWPC event(s)".format(total))
        if alerts:
            parts.append("{} alert-threshold".format(alerts))
        if critical:
            parts.append("{} critical".format(critical))
        return ", ".join(parts)

    def swpc_period_scale_text(self, data):
        """Return strongest SWPC scale/flare/Kp text for a period."""
        parts = []
        xray = data.get("highest_xray_class") or ""
        kp = self.to_number(data.get("max_kp"))
        radio = data.get("max_radio_blackout_label") or ""
        radiation = data.get("max_solar_radiation_storm_label") or ""
        geomagnetic = data.get("max_geomagnetic_storm_label") or ""
        if xray:
            parts.append("highest flare {}".format(xray))
        if kp is not None:
            parts.append("max Kp {:.1f}".format(kp))
        if radio:
            parts.append("max {}".format(radio))
        if radiation:
            parts.append("max {}".format(radiation))
        if geomagnetic:
            parts.append("max {}".format(geomagnetic))
        return ", ".join(parts)

    def swpc_period_latest_text(self, data):
        """Return latest SWPC event folded into the period."""
        parts = [
            data.get("latest_event") or "",
            data.get("latest_scale_label") or "",
            data.get("latest_xray_class") or "",
        ]
        kp = self.to_number(data.get("latest_kp_index"))
        if kp is not None:
            parts.append("Kp {:.1f}".format(kp))
        return "; ".join(str(part) for part in parts if part)

    def score_swpc_event(self, data, findings, last_seen_epoch):
        """Return attention score for an SWPC event."""
        score = 30
        if "X-class solar flare" in findings:
            score += 35
        if "Radio blackout" in findings:
            score += 30
        if "Solar radiation storm" in findings:
            score += 25
        if "Geomagnetic storm" in findings:
            score += 25
        if "CME watch/update" in findings:
            score += 15
        if "Alert threshold crossed" in findings:
            score += 20
        if "Critical SWPC level" in findings:
            score += 15
        kp = self.to_number(data.get("kp_index"))
        if kp is not None:
            score += int(max(0, kp - 4) * 5)
        return self.score_with_recency(score, last_seen_epoch, cap=98)

    def swpc_report_title(self, data):
        """Return compact SWPC report title."""
        return "SWPC {}".format(data.get("event") or "space-weather event")

    def swpc_summary_text(self, data):
        """Return compact SWPC report summary."""
        parts = [
            data.get("summary") or "",
            data.get("xray_class") or "",
            data.get("scale_label") or "",
        ]
        kp = number_or_none(data.get("kp_index"))
        if kp is not None:
            parts.append("Kp {:.1f}".format(kp))
        if data.get("event_time"):
            parts.append("event {}".format(data.get("event_time")))
        if data.get("source"):
            parts.append(data.get("source"))
        return "{}.".format("; ".join(str(part) for part in parts if part))

    def swpc_subject(self, data):
        """Return SWPC report subject."""
        parts = [
            data.get("event") or "SWPC event",
            data.get("xray_class") or data.get("scale_label") or "",
        ]
        kp = number_or_none(data.get("kp_index"))
        if kp is not None:
            parts.append("Kp {:.1f}".format(kp))
        return " ".join(str(part) for part in parts if part)

    def pws_reports(self, events, timestamp):
        """Return PWS weather station report rows."""
        reports = []
        station_entries = []
        period_entries = []
        for event in events or []:
            data = clean_pws_data((event or {}).get("data") or {})
            event_type = (event or {}).get("type") or ""
            if event_type == "pws_collector_summary":
                report = self.pws_collector_report(data, event, timestamp)
                if report:
                    reports.append(report)
            elif event_type == "pws_weather_period_summary":
                period_entries.append((data, event))
            elif event_type == "pws_weather_summary":
                station_entries.append((data, event))
            else:
                station_entries.append((data, event))
        if len(station_entries) >= 2:
            reports.append(self.pws_population_report(station_entries, timestamp))
        for data, event in period_entries:
            report = self.pws_period_report(data, event, timestamp)
            if report:
                reports.append(report)
        for data, event in station_entries:
            report = self.pws_station_report(data, event, timestamp)
            if report:
                reports.append(report)
        return [report for report in reports if report]

    def pws_population_report(self, entries, timestamp):
        """Return a population report when multiple PWS stations are configured."""
        datasets = [data for data, _event in entries or []]
        first_seen, last_seen, last_seen_epoch = self.population_time_range(entries)
        station_ids = self.population_values(datasets, "station_id", limit=8)
        max_rain = self.max_numeric(datasets, "rain_1h_max_in")
        max_gust = self.max_numeric(datasets, "wind_gust_max_mph")
        findings = ["PWS station population"]
        summary_parts = ["{} PWS station(s)".format(len(datasets))]
        if max_rain is not None:
            summary_parts.append("max 1h rain rate {:.2f} in/hr".format(max_rain))
        if max_gust is not None:
            summary_parts.append("max gust {:.0f} mph".format(max_gust))
        evidence = self.clean_evidence(
            {
                "findings": findings,
                "population_kind": "pws_stations",
                "station_count": len(datasets),
                "stations": station_ids,
                "max_rain_1h_in": max_rain,
                "max_gust_mph": max_gust,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "last_seen_epoch": last_seen_epoch,
            }
        )
        return self.report(
            timestamp,
            (
                "warning"
                if self.to_number(max_rain) is not None
                and max_rain
                >= float(self.config.get("pws_weather_high_rain_1h_in", 0.25))
                else "info"
            ),
            "pws",
            "pws_weather_population",
            "PWS weather station pattern",
            "; ".join(summary_parts) + ".",
            evidence,
            self.score_with_recency(45 + min(len(datasets) * 4, 20), last_seen_epoch),
            last_seen,
            subject="PWS stations",
            report_scope="population",
        )

    def pws_collector_report(self, data, event, timestamp):
        """Return PWS collector-health row only when not healthy."""
        state = str(data.get("collector_state") or "").upper()
        if state not in ("OFFLINE", "RETRYING"):
            return None
        last_seen = data.get("last_seen") or event.get("timestamp") or ""
        last_seen_epoch = self.to_number(
            data.get("last_seen_epoch")
        ) or record_time_epoch(event, "timestamp")
        evidence = self.clean_evidence(
            {
                "findings": ["PWS collector offline"],
                "collector_state": state,
                "reason": data.get("reason") or "",
                "last_seen": last_seen,
                "last_seen_epoch": last_seen_epoch,
            }
        )
        return self.report(
            timestamp,
            "warning",
            "pws",
            "pws_collector_offline",
            "PWS feed offline",
            data.get("reason") or "PWS feed is offline.",
            evidence,
            self.score_with_recency(75, last_seen_epoch),
            last_seen,
            subject="PWS collector",
        )

    def pws_period_report(self, data, event, timestamp):
        """Return one weekly/monthly/yearly PWS pattern row."""
        station = data.get("station_id") or data.get("station_name") or ""
        kind = data.get("period_kind") or ""
        if not station or kind not in ("weekly", "monthly", "yearly"):
            return None
        last_seen = data.get("last_seen") or event.get("timestamp") or ""
        last_seen_epoch = self.to_number(
            data.get("last_seen_epoch")
        ) or record_time_epoch(event, "timestamp")
        findings = self.pws_period_findings(data)
        warning = self.pws_warning_findings(findings)
        evidence = self.clean_evidence(
            {
                "findings": findings,
                "period": self.pws_period_label(data),
                "station_id": station,
                "coverage": self.pws_period_coverage_text(data),
                "temperature": self.pws_period_temperature_text(data),
                "rain": self.pws_period_rain_text(data),
                "wind": self.pws_period_wind_text(data),
                "pressure": self.pws_period_pressure_text(data),
                "solar": self.pws_period_solar_text(data),
                "first_seen": data.get("first_seen") or "",
                "last_seen": last_seen,
                "last_seen_epoch": last_seen_epoch,
            }
        )
        title = "PWS {} weather pattern".format(kind)
        return self.report(
            timestamp,
            "warning" if warning else "info",
            "pws",
            "pws_weather_{}_pattern".format(kind),
            title,
            self.pws_period_summary_text(data),
            evidence,
            self.score_pws_period(data, findings, last_seen_epoch),
            last_seen,
            subject=station,
        )

    def pws_station_report(self, data, event, timestamp):
        """Return one PWS station report row."""
        station = data.get("station_id") or data.get("station_name") or ""
        if not station:
            return None
        last_seen = data.get("last_seen") or event.get("timestamp") or ""
        last_seen_epoch = self.to_number(
            data.get("last_seen_epoch")
        ) or record_time_epoch(event, "timestamp")
        findings = self.pws_findings(data)
        warning = self.pws_warning_findings(findings)
        evidence = self.clean_evidence(
            {
                "findings": findings,
                "station_id": station,
                "station_name": data.get("station_name") or "",
                "mac_address": data.get("mac_address") or "",
                "model": data.get("model") or "",
                "location": self.pws_location_text(data),
                "sample_time": self.pws_sample_time_text(data),
                "weather": self.pws_weather_text(data),
                "wind": self.pws_wind_text(data),
                "rain": self.pws_rain_text(data),
                "pressure": self.pws_pressure_text(data),
                "solar": self.pws_solar_text(data),
                "rain_transition": self.pws_rain_transition_text(data),
                "battery": data.get("battery") or "",
                "observations": data.get("observation_count") or 0,
                "first_seen": data.get("first_seen") or "",
                "last_seen": last_seen,
                "last_seen_epoch": last_seen_epoch,
                "source": self.pws_source_text(data),
            }
        )
        return self.report(
            timestamp,
            "warning" if warning else "info",
            "pws",
            "pws_weather_station",
            "PWS weather station",
            self.pws_summary_text(data),
            evidence,
            self.score_pws_station(data, findings, last_seen_epoch),
            last_seen,
            subject=station,
        )

    def pws_findings(self, data):
        """Return deterministic PWS report findings."""
        findings = ["PWS weather station"]
        temp_change = self.to_number(data.get("temperature_change_f"))
        if temp_change is not None and abs(temp_change) >= float(
            self.config.get("pws_weather_temp_change_f", 5)
        ):
            findings.append("Temperature changed {:+.0f} F".format(temp_change))
        rain_max = self.to_number(data.get("rain_1h_max_in"))
        if rain_max is not None and rain_max >= float(
            self.config.get("pws_weather_high_rain_1h_in", 0.25)
        ):
            findings.append("High 1h rain rate")
        wind_max = self.to_number(data.get("wind_speed_max_mph"))
        gust_max = self.to_number(data.get("wind_gust_max_mph"))
        if wind_max is not None and wind_max >= float(
            self.config.get("pws_weather_high_wind_mph", 25)
        ):
            findings.append("High wind")
        if gust_max is not None and gust_max >= float(
            self.config.get("pws_weather_high_gust_mph", 35)
        ):
            findings.append("High gust")
        if data.get("rain_last_transition"):
            findings.append("Rain {}".format(data.get("rain_last_transition")))
        return self.unique_ordered(findings)

    def pws_period_findings(self, data):
        """Return deterministic PWS period findings."""
        kind = data.get("period_kind") or "period"
        findings = ["PWS {} pattern".format(kind)]
        temp_min = self.to_number(data.get("temperature_min_f"))
        temp_max = self.to_number(data.get("temperature_max_f"))
        if temp_min is not None and temp_max is not None:
            temp_range = temp_max - temp_min
            if temp_range >= float(self.config.get("pws_weather_temp_change_f", 5)):
                findings.append("Temperature range {:.0f} F".format(temp_range))
        temp_change = self.to_number(data.get("temperature_change_f"))
        if temp_change is not None and abs(temp_change) >= float(
            self.config.get("pws_weather_temp_change_f", 5)
        ):
            findings.append("Temperature changed {:+.0f} F".format(temp_change))
        rain_max = self.to_number(data.get("rain_1h_max_in"))
        if rain_max is not None and rain_max >= float(
            self.config.get("pws_weather_high_rain_1h_in", 0.25)
        ):
            findings.append("High 1h rain rate")
        rain_total = self.to_number(data.get("rain_period_total_in"))
        if rain_total is not None and rain_total > 0:
            findings.append("Rain observed")
        episodes = self.to_number(data.get("rain_episode_count"))
        if episodes is not None and episodes >= 2:
            findings.append("{} rain episode(s)".format(int(episodes)))
        wind_max = self.to_number(data.get("wind_speed_max_mph"))
        gust_max = self.to_number(data.get("wind_gust_max_mph"))
        if wind_max is not None and wind_max >= float(
            self.config.get("pws_weather_high_wind_mph", 25)
        ):
            findings.append("High wind")
        if gust_max is not None and gust_max >= float(
            self.config.get("pws_weather_high_gust_mph", 35)
        ):
            findings.append("High gust")
        pressure_change = self.to_number(data.get("pressure_rel_change_inhg"))
        if pressure_change is not None and abs(pressure_change) >= 0.03:
            findings.append(
                "Pressure {} {:.2f} inHg".format(
                    "rose" if pressure_change > 0 else "fell",
                    abs(pressure_change),
                )
            )
        return self.unique_ordered(findings)

    def pws_warning_findings(self, findings):
        """Return True for PWS findings that should sort as warnings."""
        return any(
            str(item or "").startswith(("High 1h rain", "High wind", "High gust"))
            for item in findings or []
        )

    def score_pws_station(self, data, findings, last_seen_epoch):
        """Return attention score for a PWS station report."""
        score = 35
        if "High 1h rain rate" in findings:
            score += 30
        if "High wind" in findings:
            score += 18
        if "High gust" in findings:
            score += 22
        if any(str(item or "").startswith("Temperature changed") for item in findings):
            score += 8
        if data.get("rain_last_transition"):
            score += 8
        return self.score_with_recency(score, last_seen_epoch, cap=95)

    def score_pws_period(self, data, findings, last_seen_epoch):
        """Return attention score for a PWS period report."""
        score = 38
        kind = data.get("period_kind")
        if kind == "weekly":
            score += 5
        elif kind == "monthly":
            score += 3
        if "High 1h rain rate" in findings:
            score += 28
        if "High wind" in findings:
            score += 16
        if "High gust" in findings:
            score += 20
        if "Rain observed" in findings:
            score += 5
        if any(str(item or "").startswith("Pressure ") for item in findings):
            score += 6
        if any(str(item or "").startswith("Temperature ") for item in findings):
            score += 6
        return self.score_with_recency(score, last_seen_epoch, cap=95)

    def pws_summary_text(self, data):
        """Return compact PWS report summary."""
        parts = [
            self.pws_weather_text(data),
            self.pws_wind_text(data),
            self.pws_rain_text(data),
            self.pws_rain_transition_text(data),
            data.get("event_time") and "sample {}".format(data.get("event_time")),
        ]
        return "{}.".format("; ".join(str(part) for part in parts if part))

    def pws_period_summary_text(self, data):
        """Return compact PWS period summary."""
        parts = [
            self.pws_period_label(data),
            self.pws_period_temperature_text(data),
            self.pws_period_rain_text(data),
            self.pws_period_wind_text(data),
            self.pws_period_pressure_text(data),
            self.pws_period_coverage_text(data),
        ]
        return "{}.".format("; ".join(str(part) for part in parts if part))

    def pws_period_label(self, data):
        """Return one compact PWS period label."""
        return (
            data.get("period_label")
            or data.get("period_key")
            or data.get("period_kind")
            or ""
        )

    def pws_period_temperature_text(self, data):
        """Return period temperature range/average/change text."""
        parts = []
        temp_min = self.to_number(data.get("temperature_min_f"))
        temp_max = self.to_number(data.get("temperature_max_f"))
        temp_avg = self.to_number(data.get("temperature_avg_f"))
        temp_change = self.to_number(data.get("temperature_change_f"))
        humidity_avg = self.to_number(data.get("humidity_avg_percent"))
        if temp_min is not None and temp_max is not None:
            parts.append("temp {:.0f}-{:.0f} F".format(temp_min, temp_max))
        if temp_avg is not None:
            parts.append("avg {:.0f} F".format(temp_avg))
        if temp_change is not None:
            parts.append("change {:+.0f} F".format(temp_change))
        if humidity_avg is not None:
            parts.append("humidity avg {:.0f}%".format(humidity_avg))
        return ", ".join(parts)

    def pws_period_rain_text(self, data):
        """Return period rain total/rate/episode text."""
        parts = []
        total = self.to_number(data.get("rain_period_total_in"))
        rate = self.to_number(data.get("rain_1h_max_in"))
        episodes = self.to_number(data.get("rain_episode_count"))
        active_min = self.to_number(data.get("rain_active_span_min"))
        if total is not None:
            parts.append("rain {:.2f} in".format(total))
        if rate is not None:
            parts.append("max 1h rate {:.2f} in/hr".format(rate))
        if episodes is not None and episodes:
            parts.append("{} episode(s)".format(int(episodes)))
        if active_min is not None and active_min:
            parts.append("active span {:.0f} min".format(active_min))
        return ", ".join(parts)

    def pws_period_wind_text(self, data):
        """Return period wind/gust text."""
        parts = []
        wind = self.to_number(data.get("wind_speed_max_mph"))
        gust = self.to_number(data.get("wind_gust_max_mph"))
        direction = self.to_number(data.get("wind_direction_avg_deg"))
        if direction is not None:
            parts.append("avg dir {:.0f} deg".format(direction))
        if wind is not None:
            parts.append("max wind {:.0f} mph".format(wind))
        if gust is not None:
            parts.append("max gust {:.0f} mph".format(gust))
        return ", ".join(parts)

    def pws_period_pressure_text(self, data):
        """Return period pressure range/change text."""
        parts = []
        pressure_min = self.to_number(data.get("pressure_rel_min_inhg"))
        pressure_max = self.to_number(data.get("pressure_rel_max_inhg"))
        pressure_change = self.to_number(data.get("pressure_rel_change_inhg"))
        if pressure_min is not None and pressure_max is not None:
            parts.append(
                "pressure {:.2f}-{:.2f} inHg".format(pressure_min, pressure_max)
            )
        if pressure_change is not None:
            parts.append("change {:+.2f} inHg".format(pressure_change))
        return ", ".join(parts)

    def pws_period_solar_text(self, data):
        """Return period solar/UV maxima text."""
        parts = []
        solar = self.to_number(data.get("solar_max_w_m2"))
        uv = self.to_number(data.get("uv_max_index"))
        if solar is not None:
            parts.append("max solar {:.0f} W/m2".format(solar))
        if uv is not None:
            parts.append("max UV {:.1f}".format(uv))
        return ", ".join(parts)

    def pws_period_coverage_text(self, data):
        """Return period sample coverage text."""
        samples = self.to_number(data.get("sample_count"))
        days = self.to_number(data.get("coverage_days") or data.get("day_count"))
        parts = []
        if samples is not None:
            parts.append("{} sample(s)".format(int(samples)))
        if days is not None:
            parts.append("{} day(s)".format(int(days)))
        return ", ".join(parts)

    def pws_weather_text(self, data):
        """Return temperature/humidity text."""
        parts = []
        temp = self.to_number(data.get("temperature_f"))
        if temp is not None:
            parts.append("temp {:.0f} F".format(temp))
        feels = self.to_number(data.get("feels_like_f"))
        if feels is not None:
            parts.append("feels {:.0f} F".format(feels))
        dew = self.to_number(data.get("dewpoint_f"))
        if dew is not None:
            parts.append("dew {:.0f} F".format(dew))
        temp_min = self.to_number(data.get("temperature_min_f"))
        temp_max = self.to_number(data.get("temperature_max_f"))
        if temp_min is not None and temp_max is not None and temp_min != temp_max:
            parts.append("range {:.0f}-{:.0f} F".format(temp_min, temp_max))
        humidity = self.to_number(data.get("humidity_percent"))
        if humidity is not None:
            parts.append("humidity {:.0f}%".format(humidity))
        indoor = self.pws_indoor_text(data)
        if indoor:
            parts.append("indoor {}".format(indoor))
        return ", ".join(parts)

    def pws_indoor_text(self, data):
        """Return indoor temperature/humidity text."""
        parts = []
        temp = self.to_number(data.get("indoor_temperature_f"))
        humidity = self.to_number(data.get("indoor_humidity_percent"))
        feels = self.to_number(data.get("indoor_feels_like_f"))
        dew = self.to_number(data.get("indoor_dewpoint_f"))
        if temp is not None:
            parts.append("{:.0f} F".format(temp))
        if humidity is not None:
            parts.append("{:.0f}%".format(humidity))
        if feels is not None:
            parts.append("feels {:.0f} F".format(feels))
        if dew is not None:
            parts.append("dew {:.0f} F".format(dew))
        return ", ".join(parts)

    def pws_wind_text(self, data):
        """Return wind/gust text."""
        parts = []
        wind = self.to_number(data.get("wind_speed_mph"))
        gust = self.to_number(data.get("wind_gust_mph"))
        gust_max = self.to_number(data.get("wind_gust_max_mph"))
        direction = self.to_number(data.get("wind_direction_deg"))
        avg_dir = self.to_number(data.get("wind_direction_avg_10m_deg"))
        avg_speed = self.to_number(data.get("wind_speed_avg_10m_mph"))
        if direction is not None:
            parts.append("dir {:.0f} deg".format(direction))
        if wind is not None:
            parts.append("wind {:.0f} mph".format(wind))
        if avg_dir is not None or avg_speed is not None:
            avg_parts = []
            if avg_dir is not None:
                avg_parts.append("{:.0f} deg".format(avg_dir))
            if avg_speed is not None:
                avg_parts.append("{:.1f} mph".format(avg_speed))
            parts.append("10m avg {}".format(" ".join(avg_parts)))
        if gust is not None:
            parts.append("gust {:.0f} mph".format(gust))
        if gust_max is not None and (gust is None or gust_max != gust):
            parts.append("max gust {:.0f} mph".format(gust_max))
        return ", ".join(parts)

    def pws_rain_text(self, data):
        """Return rain-rate/total text."""
        parts = []
        rain = self.to_number(data.get("rain_1h_in"))
        rain_max = self.to_number(data.get("rain_1h_max_in"))
        event = self.to_number(data.get("rain_event_in"))
        day = self.to_number(data.get("rain_day_in"))
        week = self.to_number(data.get("rain_week_in"))
        month = self.to_number(data.get("rain_month_in"))
        year = self.to_number(data.get("rain_year_in"))
        if rain is not None:
            parts.append("1h rain rate {:.2f} in/hr".format(rain))
        if rain_max is not None and (rain is None or rain_max != rain):
            parts.append("max rate {:.2f} in/hr".format(rain_max))
        if event is not None:
            parts.append("event {:.2f} in".format(event))
        if day is not None:
            parts.append("daily rain {:.2f} in".format(day))
        if week is not None:
            parts.append("week {:.2f} in".format(week))
        if month is not None:
            parts.append("month {:.2f} in".format(month))
        if year is not None:
            parts.append("year {:.2f} in".format(year))
        last_rain = self.pws_last_rain_text(data)
        if last_rain:
            parts.append("last rain {}".format(last_rain))
        return ", ".join(parts)

    def pws_pressure_text(self, data):
        """Return pressure text."""
        rel = self.to_number(data.get("pressure_rel_inhg"))
        abs_value = self.to_number(data.get("pressure_abs_inhg"))
        parts = []
        if rel is not None:
            parts.append("rel {:.2f} inHg".format(rel))
        if abs_value is not None:
            parts.append("abs {:.2f} inHg".format(abs_value))
        return ", ".join(parts)

    def pws_solar_text(self, data):
        """Return solar/UV text."""
        parts = []
        solar = self.to_number(data.get("solar_w_m2"))
        uv = self.to_number(data.get("uv_index"))
        if solar is not None:
            parts.append("{:.0f} W/m2".format(solar))
        if uv is not None:
            parts.append("UV {:.1f}".format(uv))
        return ", ".join(parts)

    def pws_location_text(self, data):
        """Return coordinate text."""
        parts = []
        if data.get("location_name"):
            parts.append(data.get("location_name"))
        lat = self.to_number(data.get("latitude"))
        lon = self.to_number(data.get("longitude"))
        if lat is not None and lon is not None:
            parts.append("{:.5f}, {:.5f}".format(lat, lon))
        elevation_ft = self.to_number(data.get("elevation_ft"))
        elevation_m = self.to_number(data.get("elevation_m"))
        if elevation_ft is not None:
            parts.append("elev {:.0f} ft".format(elevation_ft))
        elif elevation_m is not None:
            parts.append("elev {:.0f} m".format(elevation_m))
        return "; ".join(parts)

    def pws_sample_time_text(self, data):
        """Return sample time and source timezone text."""
        sample_time = data.get("event_time") or self.pws_epoch_text(
            data, "event_time_epoch"
        )
        return "; ".join(
            item
            for item in (
                sample_time,
                data.get("timezone") and "tz {}".format(data.get("timezone")),
            )
            if item
        )

    def pws_rain_transition_text(self, data):
        """Return last PWS rain transition text."""
        transition = data.get("rain_last_transition")
        when = data.get("rain_last_transition_at")
        if not transition:
            return ""
        if str(transition).lower() == "stopped":
            stopped = data.get("rain_episode_stopped_at") or when or ""
            started = data.get("rain_episode_started_at") or ""
            if stopped and started:
                return "rain stopped {}; episode started {}".format(stopped, started)
        return "rain {}{}".format(transition, " {}".format(when) if when else "")

    def pws_last_rain_text(self, data):
        """Return last-rain timestamp in Skannr local display format."""
        return self.pws_epoch_text(data, "last_rain_epoch", "last_rain_time")

    def pws_epoch_text(self, data, epoch_key, fallback_key=None):
        """Return a timestamp field in Skannr local display format."""
        epoch = self.to_number((data or {}).get(epoch_key))
        if epoch:
            return local_now(epoch)
        return (data or {}).get(fallback_key) if fallback_key else ""

    def pws_source_text(self, data):
        """Return source and URL as one compact evidence row."""
        return "; ".join(
            item
            for item in (
                data.get("source") or "",
                data.get("source_url") or "",
            )
            if item
        )

    def adsb_reports(self, events, timestamp):
        """Return ADS-B aircraft reports from materialized subject history."""
        aircraft = [
            clean_adsb_data((event or {}).get("data") or {})
            for event in events or []
            if (event or {}).get("type") == "adsb_aircraft_summary"
        ]
        collector_entries = [
            (clean_adsb_data((event or {}).get("data") or {}), event)
            for event in events or []
            if (event or {}).get("type") == "adsb_collector_summary"
        ]
        reports = []
        for data, event in collector_entries:
            report = self.adsb_collector_report(data, event, timestamp)
            if report:
                reports.append(report)
        if aircraft:
            positioned = sum(1 for item in aircraft if item.get("position_count"))
            low_nearby = [item for item in aircraft if self.adsb_is_low_nearby(item)]
            emergency = [item for item in aircraft if item.get("emergency")]
            closest = min(
                [
                    item
                    for item in aircraft
                    if number_or_none(item.get("min_distance_km")) is not None
                ],
                key=lambda item: number_or_none(item.get("min_distance_km")),
                default=None,
            )
            findings = ["ADS-B aircraft observed"]
            if emergency:
                findings.append("Emergency squawk observed")
            if low_nearby:
                findings.append("Low nearby aircraft")
            summary = "{} aircraft observed; {} with position".format(
                len(aircraft), positioned
            )
            if closest:
                summary += "; closest {} at {:.1f} km".format(
                    self.adsb_aircraft_label(closest),
                    number_or_none(closest.get("min_distance_km")),
                )
            reports.append(
                self.report(
                    timestamp,
                    "warning" if emergency or low_nearby else "info",
                    "adsb",
                    "adsb_aircraft_population",
                    "ADS-B local aircraft activity",
                    summary + ".",
                    {
                        "findings": findings,
                        "aircraft_count": len(aircraft),
                        "positioned_count": positioned,
                        "emergency_count": len(emergency),
                        "low_nearby_count": len(low_nearby),
                        "closest_aircraft": (
                            self.adsb_aircraft_label(closest) if closest else ""
                        ),
                        "closest_km": closest.get("min_distance_km") if closest else "",
                        "last_seen": max(
                            number_or_none(item.get("last_seen_epoch")) or 0
                            for item in aircraft
                        ),
                    },
                    82 if emergency else (68 if low_nearby else 35),
                    "",
                    report_scope="population",
                )
            )
        for data in aircraft:
            seen = self.to_int(data.get("seen_count")) or 0
            if (
                not data.get("emergency")
                and not self.adsb_is_low_nearby(data)
                and seen < int(self.config.get("adsb_report_min_seen", 3))
            ):
                continue
            findings = []
            if data.get("emergency"):
                findings.append("Emergency squawk")
            if self.adsb_is_low_nearby(data):
                findings.append("Low nearby aircraft")
            if seen:
                findings.append("{} update(s)".format(seen))
            path_span = number_or_none(data.get("path_span_km"))
            if path_span and path_span >= 1:
                findings.append("Moved through area")
            if data.get("session_count") and self.to_int(data.get("session_count")) > 1:
                findings.append("Multiple local passes")
            if data.get("approach_context"):
                findings.append(data.get("approach_context"))
            reports.append(
                self.report(
                    timestamp,
                    (
                        "warning"
                        if data.get("emergency") or self.adsb_is_low_nearby(data)
                        else "info"
                    ),
                    "adsb",
                    "adsb_aircraft_profile",
                    "ADS-B aircraft profile",
                    self.adsb_aircraft_summary_text(data),
                    {
                        "icao": data.get("icao") or "",
                        "callsign": data.get("callsign") or "",
                        "airline_icao": data.get("airline_icao") or "",
                        "squawk": data.get("squawk") or "",
                        "air_ground": data.get("air_ground") or "",
                        "cpr_type": data.get("cpr_type") or "",
                        "position_source": data.get("position_source") or "",
                        "altitude_ft": data.get("altitude_ft"),
                        "altitude_baro_ft": data.get("altitude_baro_ft"),
                        "altitude_geom_ft": data.get("altitude_geom_ft"),
                        "min_altitude_ft": data.get("min_altitude_ft"),
                        "distance_km": data.get("distance_km"),
                        "min_distance_km": data.get("min_distance_km"),
                        "speed_kt": data.get("ground_speed_kt"),
                        "track_deg": data.get("track_deg"),
                        "path_span_km": data.get("path_span_km"),
                        "seen_count": seen,
                        "position_count": data.get("position_count"),
                        "session_count": data.get("session_count"),
                        "pass_count": data.get("pass_count"),
                        "session_spans": data.get("session_spans") or [],
                        "route_samples": data.get("route_samples") or [],
                        "approach_context": data.get("approach_context") or "",
                        "approach_distance_km": data.get("approach_distance_km"),
                        "approach_altitude_ft": data.get("approach_altitude_ft"),
                        "approach_vertical_rate_fpm": data.get(
                            "approach_vertical_rate_fpm"
                        ),
                        "observed": self.adsb_observed_text(data),
                        "last_seen": data.get("last_seen_epoch"),
                        "findings": findings,
                    },
                    (
                        90
                        if data.get("emergency")
                        else (70 if self.adsb_is_low_nearby(data) else 32)
                    ),
                    data.get("last_seen") or "",
                    subject=self.adsb_aircraft_label(data),
                )
            )
        return reports

    def adsb_collector_report(self, data, event, timestamp):
        """Return ADS-B decoder health guidance when the collector is not simply online."""
        state = str(data.get("collector_state") or "").upper()
        if state == "ONLINE":
            return None
        last_seen = data.get("last_seen") or event.get("timestamp") or ""
        last_seen_epoch = self.to_number(
            data.get("last_seen_epoch")
        ) or record_time_epoch(event, "timestamp")
        reason = (
            data.get("reason")
            or data.get("decoder_health")
            or "ADS-B decoder is not online."
        )
        evidence = self.clean_evidence(
            {
                "findings": ["ADS-B decoder health issue"],
                "collector_state": state,
                "reason": reason,
                "decoder": data.get("decoder") or "",
                "source": data.get("source") or "",
                "device_index": data.get("device_index"),
                "decoder_health": data.get("decoder_health") or "",
                "rtlsdr_scheduling": data.get("rtlsdr_scheduling") or "",
                "last_seen": last_seen,
                "last_seen_epoch": last_seen_epoch,
            }
        )
        return self.report(
            timestamp,
            "warning",
            "adsb",
            "adsb_decoder_health",
            "ADS-B decoder health",
            reason,
            evidence,
            self.score_with_recency(70, last_seen_epoch),
            last_seen,
            subject="ADS-B decoder",
        )

    def adsb_is_low_nearby(self, data):
        """Return True when an aircraft is low and near the observer."""
        altitude = number_or_none(
            data.get("min_altitude_ft") or data.get("altitude_ft")
        )
        distance = number_or_none(
            data.get("min_distance_km") or data.get("distance_km")
        )
        if altitude is None or distance is None:
            return False
        return altitude <= float(
            self.config.get("adsb_low_altitude_ft", 1500)
        ) and distance <= float(self.config.get("adsb_nearby_radius_km", 10))

    def adsb_aircraft_label(self, data):
        """Return compact aircraft subject label."""
        if not data:
            return ""
        return (
            "{} {}".format(data.get("callsign") or "", data.get("icao") or "").strip()
            or "ADS-B aircraft"
        )

    def adsb_aircraft_summary_text(self, data):
        """Return compact ADS-B subject report summary."""
        parts = [self.adsb_aircraft_label(data)]
        if data.get("squawk"):
            parts.append("squawk {}".format(data.get("squawk")))
        if data.get("altitude_ft") not in (None, ""):
            parts.append("latest alt {} ft".format(data.get("altitude_ft")))
        if data.get("min_altitude_ft") not in (None, ""):
            parts.append("min alt {} ft".format(data.get("min_altitude_ft")))
        if data.get("min_distance_km") not in (None, ""):
            parts.append(
                "closest {:.1f} km".format(number_or_none(data.get("min_distance_km")))
            )
        if data.get("path_span_km") not in (None, ""):
            parts.append(
                "path span {:.1f} km".format(number_or_none(data.get("path_span_km")))
            )
        if data.get("seen_count"):
            parts.append("{} update(s)".format(data.get("seen_count")))
        if data.get("session_count"):
            parts.append("{} local pass(es)".format(data.get("session_count")))
        if data.get("approach_context"):
            parts.append(data.get("approach_context"))
        return "; ".join(parts) + "."

    def adsb_observed_text(self, data):
        """Return the retained first/latest ADS-B observation range."""
        first = data.get("first_seen") or ""
        last = data.get("last_seen") or ""
        if first and last and first != last:
            return "{} to {}".format(first, last)
        return first or last

    def rtl433_reports(self, events, timestamp):
        """Return rtl_433 decoded-device Reports from Subject History."""
        devices = [
            clean_rtl433_data((event or {}).get("data") or {})
            for event in events or []
            if (event or {}).get("type") == "rtl433_subject_summary"
        ]
        reports = []
        if devices:
            by_category = Counter(item.get("category") or "device" for item in devices)
            findings = ["RTL-433 decoded devices observed"]
            for category in ("tpms", "security", "weather", "utility"):
                if by_category.get(category):
                    findings.append(
                        "{} {} subject(s)".format(by_category[category], category)
                    )
            summary = "{} rtl_433 subject(s): {}".format(
                len(devices),
                ", ".join(
                    "{} {}".format(count, category)
                    for category, count in sorted(by_category.items())
                ),
            )
            reports.append(
                self.report(
                    timestamp,
                    (
                        "warning"
                        if by_category.get("tpms") or by_category.get("security")
                        else "info"
                    ),
                    "rtl433",
                    "rtl433_device_population",
                    "RTL-433 decoded device activity",
                    summary + ".",
                    {
                        "findings": findings,
                        "device_count": len(devices),
                        "tpms_count": by_category.get("tpms", 0),
                        "security_count": by_category.get("security", 0),
                        "weather_count": by_category.get("weather", 0),
                        "utility_count": by_category.get("utility", 0),
                        "last_seen": max(
                            number_or_none(item.get("last_seen_epoch")) or 0
                            for item in devices
                        ),
                    },
                    (
                        62
                        if by_category.get("tpms") or by_category.get("security")
                        else 30
                    ),
                    "",
                    report_scope="population",
                )
            )
            cluster_report = self.rtl433_tpms_cluster_report(devices, timestamp)
            if cluster_report:
                reports.append(cluster_report)
        min_events = int(self.config.get("rtl433_report_min_events", 2))
        for data in devices:
            count = self.to_int(data.get("event_count")) or 0
            category = data.get("category") or "device"
            if count < min_events and category not in ("tpms", "security"):
                continue
            findings = [self.rtl433_category_label(category)]
            if count:
                findings.append("{} decode event(s)".format(count))
            if self.to_int(data.get("burst_count")):
                findings.append("Clustered transmissions")
            if category == "tpms":
                if data.get("tpms_interpretation"):
                    findings.append(data.get("tpms_interpretation"))
                if count >= 2:
                    findings.append("Repeated TPMS sensor ID")
            day_night = data.get("day_night_counts") or {}
            if day_night.get("night") and not day_night.get("day"):
                findings.append("Night-only decodes")
            elif day_night.get("night") and day_night.get("day"):
                findings.append("Day/night decodes")
            reports.append(
                self.report(
                    timestamp,
                    "warning" if category in ("tpms", "security") else "info",
                    "rtl433",
                    "rtl433_device_profile",
                    "RTL-433 decoded device profile",
                    self.rtl433_summary_text(data),
                    {
                        "subject_key": data.get("subject_key") or "",
                        "model": data.get("model") or "",
                        "id": data.get("id") or "",
                        "channel": data.get("channel") or "",
                        "protocol": data.get("protocol") or "",
                        "category": category,
                        "events": count,
                        "bursts": data.get("burst_count") or 0,
                        "frequencies_mhz": data.get("frequencies_mhz") or [],
                        "frequency_counts": data.get("frequency_counts") or {},
                        "latest_signal": self.rtl433_signal_text(data),
                        "observed": self.observed_text(data),
                        "first_seen": data.get("first_seen") or "",
                        "first_seen_epoch": data.get("first_seen_epoch"),
                        "last_seen": data.get("last_seen") or "",
                        "last_seen_epoch": data.get("last_seen_epoch"),
                        "sample_times": data.get("sample_times") or [],
                        "hour_histogram": data.get("hour_histogram") or {},
                        "weekday_histogram": data.get("weekday_histogram") or {},
                        "day_night_counts": data.get("day_night_counts") or {},
                        "burst_gaps_sec": data.get("burst_gaps_sec") or [],
                        "burst_gap_min_sec": data.get("burst_gap_min_sec"),
                        "burst_gap_max_sec": data.get("burst_gap_max_sec"),
                        "burst_gap_avg_sec": data.get("burst_gap_avg_sec"),
                        "recent_observations": data.get("recent_observations") or [],
                        "pressure_psi": data.get("pressure_psi"),
                        "pressure_psi_min": data.get("pressure_psi_min"),
                        "pressure_psi_max": data.get("pressure_psi_max"),
                        "pressure_kpa": data.get("pressure_kpa"),
                        "temperature_f": data.get("temperature_f"),
                        "temperature_f_min": data.get("temperature_f_min"),
                        "temperature_f_max": data.get("temperature_f_max"),
                        "temperature_c": data.get("temperature_c"),
                        "battery_status": data.get("battery_status") or "",
                        "tpms_status": data.get("tpms_status") or "",
                        "tpms_position": data.get("tpms_position") or "",
                        "tpms_interpretation": data.get("tpms_interpretation") or "",
                        "tpms_samples": data.get("tpms_samples") or [],
                        "tpms_statuses": data.get("tpms_statuses") or [],
                        "tpms_battery_statuses": data.get("tpms_battery_statuses")
                        or [],
                        "latest_fields": data.get("latest_raw") or {},
                        "findings": findings,
                    },
                    66 if category in ("tpms", "security") else 28,
                    data.get("last_seen") or "",
                    subject=self.rtl433_label(data),
                )
            )
        return reports

    def rtl433_tpms_cluster_report(self, devices, timestamp):
        """Return a conservative TPMS cluster report for nearby pass-through review."""
        tpms = [
            item for item in devices or [] if (item.get("category") or "") == "tpms"
        ]
        if len(tpms) < 2:
            return None
        recent = [
            item
            for item in tpms
            if number_or_none(item.get("last_seen_epoch")) is not None
        ]
        if len(recent) < 2:
            return None
        recent.sort(
            key=lambda item: number_or_none(item.get("last_seen_epoch")) or 0,
            reverse=True,
        )
        latest = number_or_none(recent[0].get("last_seen_epoch")) or 0
        clustered = [
            item
            for item in recent
            if latest - (number_or_none(item.get("last_seen_epoch")) or 0) <= 600
        ]
        if len(clustered) < 2:
            return None
        sensors = [self.rtl433_label(item) for item in clustered[:8]]
        summary = "{} TPMS sensor IDs seen within 10 minutes; possible vehicle/pass-through cluster.".format(
            len(clustered)
        )
        evidence = self.clean_evidence(
            {
                "findings": [
                    "Short-window TPMS cluster",
                    "Possible vehicle/pass-through activity",
                ],
                "sensor_count": len(clustered),
                "sensors": sensors,
                "pressure_samples": [
                    "{} {} psi".format(
                        self.rtl433_label(item), item.get("pressure_psi")
                    )
                    for item in clustered[:8]
                    if item.get("pressure_psi") not in (None, "")
                ],
                "frequency_counts": self.rtl433_merge_counter_maps(
                    item.get("frequency_counts") or {} for item in clustered
                ),
                "first_seen": min(
                    number_or_none(item.get("last_seen_epoch")) or latest
                    for item in clustered
                ),
                "last_seen": latest,
                "interpretation": "possible vehicle/pass-through TPMS cluster",
            }
        )
        return self.report(
            timestamp,
            "warning",
            "rtl433",
            "rtl433_tpms_cluster",
            "TPMS vehicle/pass-through cluster",
            summary,
            evidence,
            min(82, 60 + len(clustered) * 4),
            clustered[0].get("last_seen") or "",
            subject="TPMS cluster",
            report_scope="population",
        )

    def rtl433_merge_counter_maps(self, maps):
        """Merge string counter maps for compact cluster evidence."""
        counts = Counter()
        for mapping in maps or []:
            for key, value in (mapping or {}).items():
                try:
                    counts[str(key)] += int(value)
                except (TypeError, ValueError):
                    continue
        return dict(counts.most_common(8))

    def rtl433_label(self, data):
        """Return compact rtl_433 report subject label."""
        parts = [
            data.get("model") or "",
            data.get("id") or "",
            data.get("channel") or "",
        ]
        return " ".join(part for part in parts if part).strip() or "RTL-433 device"

    def rtl433_category_label(self, category):
        """Return operator-facing rtl_433 category text."""
        labels = {
            "tpms": "TPMS-like signal",
            "security": "Garage/security/remote-like signal",
            "weather": "Weather/sensor signal",
            "utility": "Utility/meter signal",
        }
        return labels.get(category, "Decoded ISM-band signal")

    def rtl433_summary_text(self, data):
        """Return conservative rtl_433 subject report summary."""
        parts = [self.rtl433_label(data)]
        category = data.get("category") or "device"
        parts.append(self.rtl433_category_label(category))
        interpretation = data.get("tpms_interpretation") or ""
        if interpretation:
            parts.append(interpretation)
        pattern = self.rtl433_pattern_text(data)
        if pattern:
            parts.append(pattern)
        if data.get("event_count"):
            parts.append("{} event(s)".format(data.get("event_count")))
        if data.get("burst_count"):
            parts.append("{} clustered repeat(s)".format(data.get("burst_count")))
        gap = self.rtl433_repeat_gap_text(data)
        if gap:
            parts.append(gap)
        tpms = self.rtl433_tpms_text(data, include_interpretation=False)
        if tpms:
            parts.append(tpms)
        signal = self.rtl433_signal_text(data)
        if signal:
            parts.append(signal)
        observed = self.observed_text(data)
        if observed:
            parts.append("observed {}".format(observed))
        if category == "security":
            parts.append("state not inferred unless decoded payload provides it")
        return "; ".join(parts) + "."

    def rtl433_tpms_text(self, data, include_interpretation=True):
        """Return compact TPMS pressure/status text when available."""
        if (data.get("category") or "") != "tpms":
            return ""
        parts = []
        if data.get("pressure_psi") not in (None, ""):
            parts.append("pressure {} psi".format(data.get("pressure_psi")))
        elif data.get("pressure_kpa") not in (None, ""):
            parts.append("pressure {} kPa".format(data.get("pressure_kpa")))
        if data.get("temperature_f") not in (None, ""):
            parts.append("temp {} F".format(data.get("temperature_f")))
        if data.get("battery_status"):
            parts.append("battery {}".format(data.get("battery_status")))
        if data.get("tpms_status"):
            parts.append("status {}".format(data.get("tpms_status")))
        if include_interpretation and data.get("tpms_interpretation"):
            parts.append(data.get("tpms_interpretation"))
        return "; ".join(parts)

    def rtl433_pattern_text(self, data):
        """Return compact rtl_433 presence-pattern text."""
        parts = []
        weekday_histogram = data.get("weekday_histogram") or {}
        if weekday_histogram:
            summary = self.rtl433_weekday_summary(weekday_histogram, limit=3)
            if summary:
                parts.append(summary)
        hour_histogram = data.get("hour_histogram") or {}
        if hour_histogram:
            summary = self.rtl433_hour_summary(hour_histogram, limit=3)
            if summary:
                parts.append(summary)
        day_night = data.get("day_night_counts") or {}
        if day_night:
            summary = self.rtl433_day_night_summary(day_night)
            if summary:
                parts.append(summary)
        return "; ".join(parts)

    def rtl433_day_night_summary(self, counts):
        """Return human-readable day/night activity summary."""
        day = int(counts.get("day") or 0)
        night = int(counts.get("night") or 0)
        if night and not day:
            return "nighttime only"
        if day and not night:
            return "daytime only"
        if day or night:
            return "seen during the day and at night"
        return ""

    def rtl433_hour_summary(self, values, limit=3):
        """Return a plain-language summary of the most common hours."""
        rows = []
        for key, _value in list(values.items())[:limit]:
            try:
                hour = int(key)
                label = self.rtl433_hour_label(hour)
            except Exception:
                label = str(key)
            rows.append(label)
        if not rows:
            return ""
        return "usually active {}".format(self.rtl433_join_list(rows))

    def rtl433_weekday_summary(self, values, limit=3):
        """Return a plain-language summary of the active weekdays."""
        rows = []
        for key, _value in list(values.items())[:limit]:
            rows.append(str(key))
        if not rows:
            return ""
        return "seen {}".format(self.rtl433_join_list(rows))

    def rtl433_hour_label(self, hour):
        """Return 12-hour clock labels for report text."""
        suffix = "am" if hour < 12 else "pm"
        display = hour % 12 or 12
        return "{}{}".format(display, suffix)

    def rtl433_repeat_gap_text(self, data):
        """Return repeat-gap wording for the subject summary."""
        value = data.get("burst_gap_avg_sec")
        if value in (None, ""):
            return ""
        return "avg repeat gap {}s".format(value)

    def rtl433_join_list(self, values):
        """Join a short list in plain English."""
        items = [str(value) for value in values if value]
        if not items:
            return ""
        if len(items) == 1:
            return items[0]
        if len(items) == 2:
            return "{} and {}".format(items[0], items[1])
        return "{}, and {}".format(", ".join(items[:-1]), items[-1])

    def rtl433_signal_text(self, data):
        """Return compact latest rtl_433 RF signal text."""
        parts = []
        band = self.rtl433_band_label(data.get("latest_frequency_mhz"))
        if band:
            parts.append(band)
        if data.get("latest_rssi_db") not in (None, ""):
            parts.append("RSSI {}".format(data.get("latest_rssi_db")))
        if data.get("latest_snr_db") not in (None, ""):
            parts.append("SNR {}".format(data.get("latest_snr_db")))
        return ", ".join(parts)

    def rtl433_band_label(self, frequency):
        """Return a rounded reporting band label for rtl_433 decodes."""
        try:
            value = float(frequency)
        except Exception:
            return ""
        return "{} MHz band".format(int(round(value)))

    def observed_text(self, data):
        """Return a retained first/latest observation range."""
        first = data.get("first_seen") or ""
        last = data.get("last_seen") or ""
        if first and last and first != last:
            return "{} to {}".format(first, last)
        return first or last

    def lan_reports(self, events, timestamp):
        """Return LAN device and gateway report rows."""
        reports = []
        gateway_entries = []
        device_entries = []
        for event in events or []:
            data = clean_lan_data((event or {}).get("data") or {})
            event_type = (event or {}).get("type") or ""
            if event_type == "lan_collector_summary":
                report = self.lan_collector_report(data, event, timestamp)
                if report:
                    reports.append(report)
            elif event_type == "lan_gateway_summary":
                gateway_entries.append((data, event))
            else:
                device_entries.append((data, event))
        reports.extend(
            self.lan_population_reports(gateway_entries, device_entries, timestamp)
        )
        for data, event in gateway_entries:
            report = self.lan_gateway_report(data, event, timestamp)
            if report:
                reports.append(report)
        for data, event in device_entries:
            report = self.lan_device_report(data, event, timestamp)
            if report:
                reports.append(report)
        return reports

    def lan_population_reports(self, gateways, devices, timestamp):
        """Return a LAN population row before device/gateway rows."""
        entries = list(gateways or []) + list(devices or [])
        if len(entries) < 2:
            return []
        datasets = [data for data, _event in entries]
        first_seen, last_seen, last_seen_epoch = self.population_time_range(entries)
        device_count = len(devices or [])
        gateway_count = len(gateways or [])
        changed = sum(1 for data in datasets if self.to_int(data.get("change_count")))
        vendors = self.population_values(datasets, "vendor_name", limit=8)
        services = sorted(
            set(
                value
                for data in datasets
                for value in self.list_values(data.get("services"))
                if value
            )
        )[:8]
        interfaces = sorted(
            set(
                value
                for data in datasets
                for value in self.list_values(data.get("interfaces"))
                + self.list_values(data.get("interface"))
                if value
            )
        )[:8]
        findings = ["LAN subject population"]
        if changed:
            findings.append("{} LAN subject(s) changed".format(changed))
        summary_parts = [
            "{} LAN device(s)".format(device_count),
            "{} gateway subject(s)".format(gateway_count) if gateway_count else "",
            "{} changed".format(changed) if changed else "",
        ]
        evidence = self.clean_evidence(
            {
                "findings": findings,
                "population_kind": "lan_subjects",
                "subject_count": len(entries),
                "device_count": device_count,
                "gateway_count": gateway_count,
                "changed_count": changed,
                "vendors": vendors,
                "services": services,
                "interfaces": interfaces,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "last_seen_epoch": last_seen_epoch,
            }
        )
        return [
            self.report(
                timestamp,
                "warning" if changed else "info",
                "lan",
                "lan_subject_population",
                "LAN subject population",
                "; ".join(part for part in summary_parts if part) + ".",
                evidence,
                self.score_with_recency(
                    45 + min(len(entries) * 3, 25), last_seen_epoch
                ),
                last_seen,
                subject="LAN subjects",
                report_scope="population",
            )
        ]

    def lan_collector_report(self, data, event, timestamp):
        """Return LAN collector-health row only when not healthy."""
        state = str(data.get("collector_state") or "").upper()
        if state not in ("OFFLINE", "RETRYING"):
            return None
        last_seen = data.get("last_seen") or event.get("timestamp") or ""
        last_seen_epoch = self.to_number(
            data.get("last_seen_epoch")
        ) or record_time_epoch(event, "timestamp")
        evidence = self.clean_evidence(
            {
                "findings": ["LAN collector offline"],
                "collector_state": state,
                "reason": data.get("reason") or "",
                "last_seen": last_seen,
                "last_seen_epoch": last_seen_epoch,
            }
        )
        return self.report(
            timestamp,
            "warning",
            "lan",
            "lan_collector_offline",
            "LAN collector offline",
            data.get("reason") or "LAN collector is offline.",
            evidence,
            self.score_with_recency(75, last_seen_epoch),
            last_seen,
            subject="LAN collector",
        )

    def lan_gateway_report(self, data, event, timestamp):
        """Return default-gateway LAN report rows."""
        if not self.config.get("lan_report_gateway_changes", True):
            return None
        last_seen = data.get("last_seen") or event.get("timestamp") or ""
        last_seen_epoch = self.to_number(
            data.get("last_seen_epoch")
        ) or record_time_epoch(event, "timestamp")
        findings = ["Default gateway observed"]
        if self.to_int(data.get("change_count")):
            findings.append("Default gateway changed")
        evidence = self.clean_evidence(
            {
                "findings": findings,
                "subject_key": data.get("subject_key") or "",
                "gateway_ip": data.get("gateway_ip") or "",
                "gateway_ips": data.get("gateway_ips") or [],
                "family": data.get("family") or "",
                "families": data.get("families") or [],
                "interface": data.get("interface") or "",
                "interfaces": data.get("interfaces") or [],
                "mac": data.get("mac") or "",
                "vendor": data.get("vendor_name") or data.get("vendor_prefix") or "",
                "change_count": data.get("change_count") or 0,
                "first_seen": data.get("first_seen") or "",
                "first_seen_epoch": data.get("first_seen_epoch"),
                "last_seen": last_seen,
                "last_seen_epoch": last_seen_epoch,
            }
        )
        score = 85 if "Default gateway changed" in findings else 55
        return self.report(
            timestamp,
            "warning" if "Default gateway changed" in findings else "info",
            "lan",
            "lan_gateway_profile",
            "LAN default gateway",
            self.lan_gateway_summary_text(data, findings),
            evidence,
            self.score_with_recency(score, last_seen_epoch),
            last_seen,
            subject=self.lan_gateway_subject(data),
        )

    def lan_device_report(self, data, event, timestamp):
        """Return LAN device report rows."""
        if not self.config.get("lan_report_new_devices", True):
            return None
        last_seen = data.get("last_seen") or event.get("timestamp") or ""
        last_seen_epoch = self.to_number(
            data.get("last_seen_epoch")
        ) or record_time_epoch(event, "timestamp")
        findings = ["LAN device observed"]
        if data.get("gateway"):
            findings.append("Gateway device")
        if self.to_int(data.get("change_count")):
            findings.append("LAN identity changed")
        if self.to_int(data.get("identify_count")):
            findings.append("LAN Identify enrichment")
        evidence = self.clean_evidence(
            {
                "findings": findings,
                "subject_key": data.get("subject_key") or "",
                "mac": data.get("mac") or "",
                "ips": data.get("ips") or [],
                "hostnames": data.get("hostnames") or [],
                "interfaces": data.get("interfaces") or [],
                "states": data.get("states") or [],
                "sources": data.get("sources") or [],
                "mac_aliases": data.get("mac_aliases") or [],
                "services": data.get("services") or [],
                "locations": data.get("locations") or [],
                "servers": data.get("servers") or [],
                "open_ports": data.get("open_ports") or [],
                "http_titles": data.get("http_titles") or [],
                "http_scripts": data.get("http_scripts") or [],
                "http_hints": data.get("http_hints") or [],
                "service_banners": data.get("service_banners") or [],
                "vendor": data.get("vendor_name") or data.get("vendor_prefix") or "",
                "gateway": data.get("gateway"),
                "gateways": data.get("gateways") or [],
                "observation_count": data.get("observation_count") or 0,
                "identify_count": data.get("identify_count") or 0,
                "change_count": data.get("change_count") or 0,
                "first_seen": data.get("first_seen") or "",
                "first_seen_epoch": data.get("first_seen_epoch"),
                "last_seen": last_seen,
                "last_seen_epoch": last_seen_epoch,
                "last_identified": data.get("last_identified") or "",
                "last_identified_epoch": data.get("last_identified_epoch"),
            }
        )
        score = 45 + min(self.to_int(data.get("observation_count")), 15)
        if "Gateway device" in findings:
            score += 20
        if "LAN identity changed" in findings:
            score += 25
        return self.report(
            timestamp,
            "warning" if "LAN identity changed" in findings else "info",
            "lan",
            "lan_device_profile",
            "LAN device profile",
            self.lan_device_summary_text(data, findings),
            evidence,
            self.score_with_recency(score, last_seen_epoch, cap=95),
            last_seen,
            subject=self.lan_device_subject(data),
        )

    def lan_gateway_summary_text(self, data, findings):
        """Return compact LAN gateway summary."""
        parts = [
            ", ".join(data.get("families") or []) or data.get("family") or "",
            (
                "via {}".format(", ".join(data.get("interfaces") or []))
                if data.get("interfaces")
                else data.get("interface") and "via {}".format(data.get("interface"))
            ),
            data.get("vendor_name") or data.get("vendor_prefix") or "",
            "changed" if "Default gateway changed" in findings else "",
        ]
        return "{}.".format("; ".join(str(part) for part in parts if part))

    def lan_device_summary_text(self, data, findings):
        """Return compact LAN device summary."""
        parts = [
            ", ".join(data.get("ips") or []),
            data.get("vendor_name") or data.get("vendor_prefix") or "",
            (
                "services {}".format(", ".join(data.get("services")[:3]))
                if data.get("services")
                else ""
            ),
            (
                "http {}".format(", ".join(data.get("http_titles")[:2]))
                if data.get("http_titles")
                else ""
            ),
            (
                "ports {}".format(", ".join(data.get("open_ports")[:3]))
                if data.get("open_ports")
                else ""
            ),
            "gateway" if data.get("gateway") else "",
            "{} observation(s)".format(data.get("observation_count") or 0),
            (
                "{} identify".format(data.get("identify_count"))
                if data.get("identify_count")
                else ""
            ),
            "changed" if "LAN identity changed" in findings else "",
        ]
        return "{}.".format("; ".join(str(part) for part in parts if part))

    def lan_gateway_subject(self, data):
        """Return LAN gateway report subject."""
        original = "LAN gateway {}".format(
            data.get("mac")
            or data.get("gateway_ip")
            or ", ".join(data.get("gateway_ips") or [])
            or data.get("subject_key")
            or ""
        )
        return self.annotated_subject(data, original)

    def lan_device_subject(self, data):
        """Return LAN device report subject."""
        label = (
            data.get("hostname")
            or data.get("mac")
            or data.get("ip")
            or data.get("subject_key")
            or "device"
        )
        return self.annotated_subject(data, "LAN {}".format(label))

    def privacy_reports(self, wifi, bluetooth, timestamp):
        """Return aggregate privacy-exposure rows inside Reports."""
        aps = (wifi or {}).get("access_points") or []
        devices = (bluetooth or {}).get("devices") or []
        named_ble = [
            device
            for device in devices
            if any(
                self.valid_bluetooth_name(name) for name in device.get("names") or []
            )
        ]
        uuid_ble = [
            device
            for device in devices
            if self.list_values(device.get("service_uuids"))
        ]
        stable_ble = [
            device
            for device in devices
            if not self.low_confidence_stale_ble_noise(self.ble_context(device))
        ]
        weak_wifi = [
            ap
            for ap in aps
            if set(self.normalized_wifi_encryption_values(ap.get("encryption") or []))
            & {"open", "WEP/unknown", "WPA"}
        ]
        if not named_ble and not uuid_ble and not weak_wifi:
            return []
        findings = []
        if named_ble:
            findings.append(
                "{} named BLE device(s) advertise identity".format(len(named_ble))
            )
        if uuid_ble:
            findings.append(
                "{} BLE device(s) advertise service UUIDs".format(len(uuid_ble))
            )
        if weak_wifi:
            findings.append(
                "{} weak/open Wi-Fi profile(s) visible".format(len(weak_wifi))
            )
        evidence = {
            "findings": findings,
            "named_ble_devices": len(named_ble),
            "service_uuid_ble_devices": len(uuid_ble),
            "stable_ble_devices": len(stable_ble),
            "weak_wifi_profiles": len(weak_wifi),
        }
        score = min(85, 35 + len(named_ble) * 2 + len(uuid_ble) + len(weak_wifi) * 8)
        return [
            self.report(
                timestamp,
                "warning" if weak_wifi else "info",
                "privacy",
                "privacy_exposure_summary",
                "Privacy exposure summary",
                "; ".join(findings) + ".",
                evidence,
                score,
                timestamp,
                subject="Local RF privacy exposure",
            )
        ]

    def ble_reports(self, devices, timestamp):
        """Summarize Bluetooth presence as one profile row per device/cluster."""
        reports = []
        contexts = [self.ble_context(device) for device in devices]
        private_groups = defaultdict(list)
        private_group_min = int(
            self.config.get("ble_private_address_group_min_count", 3)
        )
        for context in contexts:
            if context["private_candidate"]:
                # Many unnamed Apple/Microsoft/etc. BLE addresses in one window
                # are often address rotation, not dozens of stable devices. Use
                # manufacturer plus advertised UUID/name hints to avoid merging
                # unrelated devices that happen to share one company id.
                private_groups[self.ble_private_cluster_key(context)].append(context)

        grouped_private_macs = set()
        for cluster_key, members in sorted(private_groups.items()):
            if len(members) < private_group_min:
                continue
            grouped_private_macs.update(member["mac"] for member in members)
            cluster_label = self.ble_private_cluster_label(cluster_key)
            reports.append(
                self.ble_private_address_group_report(timestamp, cluster_label, members)
            )

        for context in contexts:
            device = context["device"]
            mac = context["mac"]
            sessions = context["sessions"]
            days = context["days"]
            hours = context["hours"]
            start_hours = context["start_hours"]
            longest = context["longest"]
            signal_max = context["signal_max"]
            spans = context["presence_spans"]
            private_grouped = mac in grouped_private_macs
            finding_labels = []
            if not private_grouped and self.low_confidence_stale_ble_noise(context):
                continue

            if len(sessions) >= 2 and len(days) >= int(
                self.config["ble_recurring_min_days"]
            ):
                finding_labels.append("Recurring presence")

            if longest >= float(self.config["ble_long_presence_sec"]):
                finding_labels.append("Long presence")

            if (
                not private_grouped
                and signal_max is not None
                and signal_max >= float(self.config["ble_strong_rssi"])
            ):
                finding_labels.append("Strong nearby signal")

            if (
                self.is_new_recent(device, timestamp)
                and not private_grouped
                and not context["private_candidate"]
            ):
                finding_labels.append("New named/static device")
            if not finding_labels:
                continue

            score = self.score_ble_profile(context, finding_labels)
            severity = self.severity_for_score(score)
            evidence = self.with_evidence(
                self.ble_evidence(
                    device,
                    sessions,
                    spans,
                    context["pattern"],
                ),
                {
                    "findings": finding_labels,
                    "longest_session_sec": int(longest),
                },
            )
            reports.append(
                self.report(
                    timestamp,
                    severity,
                    "bluetooth",
                    "ble_device_profile",
                    "Bluetooth device profile",
                    self.ble_profile_summary(context, finding_labels),
                    evidence,
                    score,
                    device.get("last_seen"),
                    subject=self.bluetooth_subject(device, mac),
                )
            )
        return reports

    def score_ble_profile(self, context, finding_labels):
        """Return 0-100 attention score for one stable Bluetooth profile.

        Score is an "operator attention" rank, not a probability that the
        device is malicious. BLE profiles become more important when a device
        stays nearby for a long time, repeats across days, follows a predictable
        schedule, is still active, is physically close by RSSI, or is newly seen.
        The weights are additive so combined weak signals can outrank a single
        low-value rule, while the final cap keeps the scale readable.
        """
        score = 0
        longest = float(context.get("longest") or 0)
        days_seen = len(context.get("days") or [])
        signal_max = context.get("signal_max")
        active = bool((context.get("device") or {}).get("active_session"))

        # Duration is the strongest BLE signal because a long nearby presence is
        # usually more actionable than a brief advertisement burst.
        if longest >= 8 * 3600:
            score += 50
        elif longest >= 4 * 3600:
            score += 40
        elif longest >= float(self.config["ble_long_presence_sec"]):
            score += 25

        # Recurrence scoring requires separate visits across the configured
        # number of calendar dates; one long session spanning days is not a
        # recurring arrival pattern.
        recurring = "Recurring presence" in finding_labels
        if recurring:
            if days_seen >= 5:
                score += 35
            elif days_seen >= 3:
                score += 25
            else:
                score += 15

        # Stable start/activity windows make the row more intelligence-like:
        # "shows up around this time" is more useful than just "seen before".
        if recurring:
            if context.get("start_hours"):
                score += 10
            if context.get("hours"):
                score += 10

        # Active devices should float up because the operator can still act on
        # them now, while stale rows can stay lower unless other factors matter.
        if active:
            score += 15

        # RSSI is treated as proximity. Very strong BLE is rare enough to rank
        # highly, but weak far-away devices should not dominate the report.
        if signal_max is not None:
            if signal_max >= -45:
                score += 30
            elif signal_max >= -55:
                score += 20
            elif signal_max >= -70:
                score += 10

        # A new named/static device gets attention because it is more likely to
        # represent one physical device than an unnamed private address.
        if "New named/static device" in finding_labels:
            score += 30

        return self.score_with_recency(
            score,
            record_time_epoch(context.get("device") or {}, "last_seen"),
        )

    def ble_context(self, device):
        """Precompute Bluetooth fields used by several report policies."""
        mac = device.get("mac") or "unknown"
        sessions = self.sessions_in_window(self.device_sessions(device))
        pattern = self.presence_pattern_evidence(sessions)
        days = pattern["days_seen"]
        hours = pattern["common_hours"]
        start_hours = pattern["common_start_hours"]
        longest = max(
            [float(session.get("duration_sec") or 0) for session in sessions] or [0]
        )
        signal_max = self.to_number(device.get("signal_max"))
        manufacturer = bluetooth_manufacturer_label(device)
        return {
            "device": device,
            "mac": mac,
            "label": self.bluetooth_label(device, mac),
            "identity_bucket": self.ble_private_identity_bucket(device, manufacturer),
            "sessions": sessions,
            "days": days,
            "hours": hours,
            "start_hours": start_hours,
            "pattern": pattern,
            "presence_spans": self.session_spans(sessions),
            "longest": longest,
            "signal_max": signal_max,
            "manufacturer": manufacturer,
            "private_candidate": self.is_private_ble_candidate(device, mac, sessions),
        }

    def low_confidence_stale_ble_noise(self, context):
        """Suppress stale one-off anonymous BLE privacy addresses from Reports."""
        device = context.get("device") or {}
        if not context.get("private_candidate"):
            return False
        if len(context.get("days") or []) > 1:
            return False
        if self.list_values(device.get("service_uuids")):
            return False
        if any(
            self.valid_bluetooth_name(name)
            for name in self.list_values(device.get("names"))
        ):
            return False
        observations = (
            int(device.get("seen_count") or 0)
            + int(device.get("update_count") or 0)
            + int(device.get("lost_count") or 0)
        )
        if observations > 1:
            return False
        last_seen = record_time_epoch(device, "last_seen")
        if last_seen is None:
            return False
        return self.generated_at_epoch() - last_seen > 3600

    def ble_profile_summary(self, context, finding_labels):
        """Return a readable one-line summary for a stable BLE device."""
        parts = []
        longest = float(context.get("longest") or 0)
        signal_max = context.get("signal_max")
        sessions = context.get("sessions") or []
        active = bool((context.get("device") or {}).get("active_session"))
        if "New named/static device" in finding_labels:
            visits = len(sessions)
            if visits > 1:
                parts.append("New Bluetooth device, seen in {} visits".format(visits))
            else:
                parts.append("New Bluetooth device")
        if "Recurring presence" in finding_labels:
            days = len(context.get("days") or [])
            parts.append("recurring presence across {} day(s)".format(days))
        if "Long presence" in finding_labels:
            phrase = "nearby for about {}".format(self.duration_text(longest))
            if active:
                phrase += " and still present"
            parts.append(phrase)
        if "Strong nearby signal" in finding_labels and signal_max is not None:
            parts.append("strong signal reached {} dBm".format(int(signal_max)))
        summary = "; ".join(parts)
        return summary[:1].upper() + summary[1:] + "." if summary else ""

    def ble_private_cluster_summary(self, manufacturer, count, active):
        """Return a readable one-line summary for a BLE private-address group."""
        summary = "{} private/randomized BLE address(es)".format(count)
        if active:
            summary += "; {} still active".format(len(active))
        if manufacturer:
            summary = summary[0].upper() + summary[1:]
        return summary + "."

    def ble_private_cluster_key(self, context):
        """Return a coarse BLE identity fingerprint for private-address churn."""
        device = context.get("device") or {}
        bucket = context.get("identity_bucket") or ("manufacturer", "Unknown")
        names = tuple(
            sorted(
                name.lower()
                for name in self.list_values(device.get("names"))
                if self.valid_bluetooth_name(name)
            )[:2]
        )
        services = tuple(
            sorted(
                self.short_bluetooth_uuid(value)
                for value in self.list_values(device.get("service_uuids"))
                if self.short_bluetooth_uuid(value)
            )[:4]
        )
        return (bucket, names, services)

    def ble_private_identity_bucket(self, device, manufacturer):
        """Classify low-identity BLE rows consistently across history/report views."""
        if (device or {}).get("findmy_accessory"):
            return ("findmy", findmy_identity_label(device))
        return ("manufacturer", manufacturer or "Unknown")

    def ble_private_cluster_label(self, cluster_key):
        """Return a concise label for a BLE private-address fingerprint."""
        bucket, names, services = cluster_key
        bucket_kind, bucket_label = bucket
        if bucket_kind == "findmy":
            base = bucket_label or "Apple Find My accessory"
        elif bucket_kind == "manufacturer":
            base = (
                bluetooth_visible_manufacturer_label(bucket_label)
                or "Unknown manufacturer"
            )
        else:
            base = bucket_label or "Unknown"
        parts = [base]
        if names:
            parts.append("/".join(names))
        if services and bucket_kind != "findmy":
            parts.append(
                "UUID {}".format(",".join(value.upper() for value in services))
            )
        return " | ".join(part for part in parts if part)

    def short_bluetooth_uuid(self, value):
        """Normalize a Bluetooth UUID to a compact uppercase-ish key."""
        text = str(value or "").strip().lower()
        compact = "".join(char for char in text if char in "0123456789abcdef")
        if len(compact) == 4:
            return compact
        if compact.startswith("0000") and len(compact) >= 8:
            return compact[4:8]
        return compact[:8] if compact else ""

    def bluetooth_subject(self, device, mac):
        """Return the identity string shown once in the Reports Subject column."""
        parts = []
        names = [
            str(name).strip()
            for name in (device.get("names") or [])
            if str(name).strip()
        ]
        if names:
            parts.append(names[0])
        manufacturer = bluetooth_visible_manufacturer_label(device)
        if parts:
            if mac:
                parts.append(mac)
            if manufacturer:
                parts.append(manufacturer)
        elif manufacturer:
            parts.append(manufacturer)
            if mac:
                parts.append(mac)
        elif mac:
            parts.append(mac)
        return self.annotated_subject(device, " - ".join(parts))

    def bluetooth_cluster_subject(self, label, count):
        """Return the subject for a private/randomized BLE address cluster."""
        if label:
            return "{} - {} private/randomized addresses".format(label, count)
        return "{} private/randomized addresses".format(count)

    def ble_private_address_group_report(self, timestamp, cluster_label, members):
        """Summarize likely BLE privacy-address churn as one report row."""
        macs = sorted(member["mac"] for member in members)
        manufacturers = sorted(
            set(member["manufacturer"] for member in members if member["manufacturer"])
        )
        active = [
            member["mac"]
            for member in members
            if member["device"].get("active_session")
        ]
        sessions = []
        signal_values = []
        service_uuids = set()
        for member in members:
            sessions.extend(member["sessions"])
            service_uuids.update(
                self.list_values(member["device"].get("service_uuids"))
            )
            value = member["signal_max"]
            if value is not None:
                signal_values.append(value)
        signal_max = max(signal_values) if signal_values else None
        first_seen_member = min(
            members,
            key=lambda member: record_time_epoch(member["device"], "first_seen")
            or float("inf"),
            default={},
        )
        first_seen_device = first_seen_member.get("device") or {}
        last_seen_member = max(
            members,
            key=lambda member: record_time_epoch(member["device"], "last_seen") or 0,
            default={},
        )
        last_seen_device = last_seen_member.get("device") or {}
        last_seen = last_seen_device.get("last_seen") or ""
        merged_sessions = self.merge_overlapping_sessions(sessions)
        pattern = self.presence_pattern_evidence(merged_sessions)
        evidence = {
            "cluster": cluster_label,
            "manufacturer": ", ".join(manufacturers),
            "address_count": len(members),
            "active_addresses": len(active),
            "findings": ["Private/randomized address cluster", "BLE presence cluster"],
            "sample_macs": macs[:12],
            "service_uuids": sorted(service_uuids),
            **pattern,
            "presence_spans": self.session_spans(merged_sessions),
            "signal_max": int(signal_max) if signal_max is not None else "",
            "first_seen": self.display_time(first_seen_device, "first_seen"),
            "first_seen_epoch": record_time_epoch(first_seen_device, "first_seen"),
            "last_seen": last_seen,
            "last_seen_epoch": record_time_epoch(last_seen_device, "last_seen"),
        }
        score = self.score_ble_private_cluster(
            len(members),
            len(active),
            signal_max,
            evidence.get("last_seen_epoch"),
        )
        return self.report(
            timestamp,
            self.severity_for_score(score),
            "bluetooth",
            "ble_private_address_cluster",
            "Bluetooth private-address cluster",
            self.ble_private_cluster_summary(cluster_label, len(members), active),
            evidence,
            score,
            last_seen,
            subject=self.bluetooth_cluster_subject(cluster_label, len(members)),
        )

    def score_ble_private_cluster(
        self, address_count, active_count, signal_max, last_seen_epoch
    ):
        """Return attention score for a BLE private/randomized address cluster.

        Private-address clusters are summarized by manufacturer because each
        individual address is weak identity evidence. The cluster still deserves
        attention when address churn is large, some addresses are active now, or
        the strongest signal is nearby. The cap is slightly below stable devices
        because the row is less specific unless proximity/activity is strong.
        """
        score = 0
        # Large address counts indicate churn density in the selected window.
        if address_count >= 100:
            score += 35
        elif address_count >= 50:
            score += 25
        elif address_count >= 10:
            score += 15
        # Currently active rotating addresses are more actionable than a purely
        # historical cluster.
        if active_count:
            score += 10
        # Strong cluster RSSI suggests at least one nearby physical device.
        if signal_max is not None:
            if signal_max >= -45:
                score += 30
            elif signal_max >= -55:
                score += 20
        return self.score_with_recency(score, last_seen_epoch, cap=95)

    def wifi_ap_profile_summary(self, ap, findings, signal_max):
        """Return the final summary sentence for one Wi-Fi AP profile."""
        parts = []
        if "New access point" in findings:
            parts.append("new access point")
        if "Strong signal" in findings:
            if signal_max is not None:
                parts.append("strong signal reached {} dBm".format(int(signal_max)))
            else:
                parts.append("strong signal")
        if "Signal variation" in findings:
            parts.append("signal varied during the report window")
        if "Recurring AP presence" in findings:
            parts.append("recurring AP presence")
        if "Long AP presence" in findings:
            parts.append("long AP presence")
        if "Intermittent AP presence" in findings:
            parts.append("multiple AP presence windows")
        if "Wi-Fi AP encryption varied" in findings:
            parts.append("security changed during the report window")
        if "Wi-Fi AP security detail varied" in findings:
            parts.append("security detail varied during the report window")
        if "Multiple channels" in findings:
            parts.append("seen on multiple channels")
        if not parts:
            return "Access point activity summarized."
        sentence = "; ".join(parts)
        return sentence[:1].upper() + sentence[1:] + "."

    def wifi_ssid_profile_summary(self, ssid, bssids, vendors, encryption):
        """Return the final summary sentence for an SSID-level Wi-Fi profile."""
        vendor_text = ""
        if vendors:
            vendor_text = " from {}".format(", ".join(vendors[:3]))
            if len(vendors) > 3:
                vendor_text += " and {} more".format(len(vendors) - 3)
        security_text = ""
        if encryption:
            security_text = " using {}".format(", ".join(encryption))
        return "Observed on {} BSSID(s){}{}.".format(
            len(bssids),
            vendor_text,
            security_text,
        )

    def annotated_subject(self, record, original):
        """Return annotation plus original identity without renaming the subject."""
        custom = self.annotation_name(record)
        original = str(original or "")
        return "{} ({})".format(custom, original) if custom else original

    def annotation_name(self, record):
        """Return optional user annotation attached by Subject History."""
        annotation = (record or {}).get("annotation")
        if not isinstance(annotation, dict):
            annotation = {}
        return str(
            (record or {}).get("custom_name") or annotation.get("custom_name") or ""
        ).strip()

    def wifi_ap_subject(self, ap):
        """Return identity for the Reports Subject column."""
        ssid = ap.get("ssid") or "blank SSID"
        bssid = ap.get("bssid") or ""
        vendor = ap.get("vendor_name") or ap.get("vendor_prefix") or ""
        original = " - ".join(part for part in (ssid, bssid, vendor) if part)
        return self.annotated_subject(ap, original)

    def wifi_ap_reports(self, aps, timestamp):
        """Summarize Wi-Fi as AP profiles plus SSID-level profiles."""
        reports = []
        by_ssid = defaultdict(list)
        for ap in aps:
            by_ssid[ap.get("ssid") or "(blank)"].append(ap)

        many_bssid_count = int(self.config["wifi_many_bssid_count"])
        for ap in aps:
            signal_max = self.to_number(ap.get("signal_max"))
            evidence = self.wifi_ap_evidence(ap)
            findings = []
            forced_warning = False
            sessions = self.sessions_in_window(self.device_sessions(ap))
            days = self.presence_days(sessions)
            longest = self.longest_session_seconds(sessions)
            if self.is_new_recent(ap, timestamp):
                findings.append("New access point")
            if len(sessions) >= 2 and len(days) >= int(
                self.config.get("wifi_recurring_min_days", 2)
            ):
                findings.append("Recurring AP presence")
            if longest >= float(self.config.get("wifi_long_presence_sec", 4 * 3600)):
                findings.append("Long AP presence")
            if len(sessions) >= int(self.config.get("wifi_intermit_min_sessions", 3)):
                findings.append("Intermittent AP presence")
            if signal_max is not None and signal_max >= float(
                self.config["wifi_strong_rssi"]
            ):
                findings.append("Strong signal")
            signal_min = self.to_number(ap.get("signal_min"))
            if signal_min is not None and signal_max is not None:
                if signal_max - signal_min >= float(
                    self.config.get("wifi_signal_swing_db", 15)
                ):
                    findings.append("Signal variation")
            encryptions = self.normalized_wifi_encryption_values(
                ap.get("encryption") or []
            )
            variation = self.wifi_encryption_variation(encryptions)
            if variation:
                # Report security drift only after canonicalization suppresses
                # parser wording differences such as WPA2 versus WPA2/RSN.
                findings.append(variation["title"])
                forced_warning = variation["severity"] == "warning"
                evidence = self.with_evidence(evidence, {"encryption": encryptions})
            if len(ap.get("channels") or []) > 1:
                findings.append("Multiple channels")
            if findings:
                ssid = ap.get("ssid") or "(blank)"
                ssid_group = by_ssid.get(ssid) or []
                ssid_profile_covers_ap = (
                    ssid != "(blank)" and len(ssid_group) >= many_bssid_count
                )
                if ssid_profile_covers_ap and not forced_warning:
                    continue
                score = self.score_wifi_ap_profile(
                    ap, findings, signal_max, encryptions
                )
                severity = (
                    "warning" if forced_warning else self.severity_for_score(score)
                )
                reports.append(
                    self.report(
                        timestamp,
                        severity,
                        "wifi",
                        "wifi_ap_profile",
                        "Wi-Fi access point profile",
                        self.wifi_ap_profile_summary(ap, findings, signal_max),
                        self.with_evidence(evidence, {"findings": findings}),
                        score,
                        ap.get("last_seen"),
                        subject=self.wifi_ap_subject(ap),
                    )
                )

        for ssid, ssid_aps in by_ssid.items():
            if ssid == "(blank)" or len(ssid_aps) < many_bssid_count:
                continue
            bssids = [ap.get("bssid") for ap in ssid_aps if ap.get("bssid")]
            last_seen_ap = max(
                ssid_aps,
                key=lambda ap: record_time_epoch(ap, "last_seen") or 0,
            )
            vendors = sorted(
                set(
                    ap.get("vendor_name") or ap.get("vendor_prefix") or ""
                    for ap in ssid_aps
                    if ap.get("vendor_name") or ap.get("vendor_prefix")
                )
            )
            encryption = sorted(
                set(
                    value
                    for ap in ssid_aps
                    for value in self.normalized_wifi_encryption_values(
                        ap.get("encryption") or []
                    )
                    if value
                )
            )
            findings = ["Multiple BSSIDs"]
            if any("locally administered" in vendor.lower() for vendor in vendors):
                findings.append("Locally administered/randomized BSSIDs")
            channels = self.sorted_channel_values(
                v for ap in ssid_aps for v in (ap.get("channels") or [])
            )
            ssid_sessions = [
                session
                for ap in ssid_aps
                for session in self.sessions_in_window(self.device_sessions(ap))
            ]
            ssid_sessions = self.merge_overlapping_sessions(ssid_sessions)
            ssid_pattern = self.presence_pattern_evidence(ssid_sessions)
            if len(ssid_sessions) >= 2 and ssid_pattern[
                "distinct_dates_seen"
            ] >= int(self.config.get("wifi_recurring_min_days", 2)):
                findings.append("Recurring SSID presence")
            bands = sorted(
                set(
                    self.band_for_channel(channel)
                    for channel in channels
                    if self.band_for_channel(channel)
                )
            )
            strongest = max(
                (
                    self.to_number(ap.get("signal_max"))
                    for ap in ssid_aps
                    if self.to_number(ap.get("signal_max")) is not None
                ),
                default=None,
            )
            score = self.score_wifi_ssid_profile(
                ssid_aps,
                bssids,
                vendors,
                encryption,
                findings,
                record_time_epoch(last_seen_ap, "last_seen"),
            )
            reports.append(
                self.report(
                    timestamp,
                    self.severity_for_score(score),
                    "wifi",
                    "wifi_ssid_profile",
                    "Wi-Fi SSID profile",
                    self.wifi_ssid_profile_summary(ssid, bssids, vendors, encryption),
                    {
                        "ssid": ssid,
                        "findings": findings,
                        "bssid_count": len(bssids),
                        "channels": channels,
                        "bands": bands,
                        "vendors": vendors,
                        "encryption": encryption,
                        **ssid_pattern,
                        "presence_spans": self.session_spans(ssid_sessions),
                        "strongest_signal": (
                            int(strongest) if strongest is not None else ""
                        ),
                    },
                    score,
                    last_seen_ap.get("last_seen"),
                    subject="{} - {} BSSIDs".format(ssid, len(bssids)),
                )
            )
        return reports

    def score_wifi_ap_profile(self, ap, findings, signal_max, encryptions):
        """Return 0-100 attention score for one Wi-Fi AP/BSSID profile.

        Wi-Fi AP score combines novelty, proximity, security posture, radio
        drift, and persistence. It is intentionally not an "evil twin" score:
        normal strong home APs may rank high as important context, while weak
        security or security drift can independently push severity to warning.
        """
        score = 0
        # New APs deserve attention, but not as much as weak security or very
        # strong physical proximity.
        if "New access point" in findings:
            score += 25
        if "Recurring AP presence" in findings:
            score += 15
        if "Long AP presence" in findings:
            score += 20
        if "Intermittent AP presence" in findings:
            score += 10
        # Stronger RSSI means the AP is likely nearby. Very strong APs are
        # pushed up because they are physically relevant to the observer.
        if signal_max is not None:
            if signal_max >= -25:
                score += 45
            elif signal_max >= -40:
                score += 35
            elif signal_max >= -55:
                score += 20
            elif signal_max >= -70:
                score += 10
        if "Signal variation" in findings:
            score += 10
        values = set(encryptions or [])
        # Weak security dominates AP score. Meaningful encryption variation is
        # also important; generic WPA2/WPA3 parser detail is filtered earlier.
        if values & {"open", "WEP/unknown", "WPA"}:
            score += 50
        elif "Wi-Fi AP encryption varied" in findings:
            score += 35
        elif "Wi-Fi AP security detail varied" in findings:
            score += 20
        # A BSSID appearing on multiple channels is unusual enough to note, but
        # not enough by itself to make a high-priority report.
        if "Multiple channels" in findings:
            score += 15
        active = bool(ap.get("active_session"))
        if active:
            score += 10
        # APs continuously observed for hours are useful context and should
        # sort above brief appearances with the same other findings.
        longest = self.longest_session_seconds(self.device_sessions(ap))
        if longest >= 8 * 3600:
            score += 25
        elif longest >= 4 * 3600:
            score += 15
        return self.score_with_recency(
            score,
            record_time_epoch(ap, "last_seen"),
        )

    def score_wifi_ssid_profile(
        self, ssid_aps, bssids, vendors, encryption, findings, last_seen_epoch=None
    ):
        """Return 0-100 attention score for an SSID-level Wi-Fi profile.

        SSID score is about network-name behavior, not one radio. Multiple
        BSSIDs are normal for mesh/extender systems, so same-vendor/same-security
        SSIDs stay moderate. Scores rise when there are many BSSIDs, vendor
        diversity, locally administered/randomized BSSIDs, mixed security, broad
        channel/band spread, or a very strong member.
        """
        score = 0
        count = len(bssids)
        # More BSSIDs means more network surface, but this is intentionally
        # moderate so normal multi-band mesh systems do not look alarming.
        if count >= 6:
            score += 30
        elif count >= 3:
            score += 20
        elif count >= 2:
            score += 10
        if "Recurring SSID presence" in (findings or []):
            score += 15
        # Multiple vendors for one SSID is more suspicious than same-vendor
        # multi-BSSID behavior.
        if len(vendors) > 1:
            score += 25
        # Locally administered/randomized BSSIDs are worth surfacing for SSIDs,
        # especially when combined with many BSSIDs or vendor diversity.
        if any("locally administered" in vendor.lower() for vendor in vendors):
            score += 15
        values = set(encryption or [])
        # Mixed security on one SSID is a higher-value signal than uniform WPA2.
        if values & {"open", "WEP/unknown", "WPA"} and len(values) > 1:
            score += 35
        elif len(values) > 1:
            score += 20
        channels = self.sorted_channel_values(
            channel for ap in ssid_aps for channel in (ap.get("channels") or [])
        )
        bands = {self.band_for_channel(channel) for channel in channels}
        bands.discard("")
        # A spread across bands/channels is normal for mesh, but helps rank the
        # SSID profile when combined with other signals.
        if len(bands) > 1:
            score += 15
        elif len(channels) > 1:
            score += 10
        strongest = max(
            (
                self.to_number(ap.get("signal_max"))
                for ap in ssid_aps
                if self.to_number(ap.get("signal_max")) is not None
            ),
            default=None,
        )
        # Very strong members make the SSID physically relevant nearby.
        if strongest is not None:
            if strongest >= -40:
                score += 25
            elif strongest >= -55:
                score += 15
        return self.score_with_recency(score, last_seen_epoch)

    def score_with_recency(self, score, last_seen_epoch, cap=100):
        """Apply last-seen age to a report attention score.

        Reports are sorted as an operator work queue. Base scoring captures how
        interesting the behavior was in the selected window, but old activity
        should not keep outranking fresh activity forever. This adjustment keeps
        current and recent rows near the top while still allowing older rows
        with strong behavioral signals to remain visible.
        """
        return self.clamp_score(
            score + self.recency_score_adjustment(last_seen_epoch), cap
        )

    def recency_score_adjustment(self, last_seen_epoch):
        """Return the score delta for how recently the profile was observed."""
        if last_seen_epoch is None:
            return 0
        age_sec = max(0, self.generated_at_epoch() - int(last_seen_epoch))
        if age_sec <= 24 * 3600:
            return 15
        if age_sec <= 3 * 24 * 3600:
            return 5
        if age_sec <= 7 * 24 * 3600:
            return -15
        return -30

    def generated_at_epoch(self):
        """Return the report build timestamp used for age calculations."""
        return self._generated_at_epoch or now_epoch()

    def clamp_score(self, score, cap=100):
        """Keep report scores inside the visible 0..cap range."""
        return max(0, min(int(score or 0), int(cap)))

    def wifi_client_reports(self, clients, timestamp):
        """Summarize monitor-mode client/probe/deauth activity when present."""
        reports = []
        for client in clients:
            # These rows are sourced to wifi_monitor because managed Wi-Fi scan
            # does not observe clients, probes, or disconnect management frames.
            evidence = self.wifi_client_evidence(client)
            total_monitor = sum(
                int(client.get(key) or 0)
                for key in (
                    "probe_count",
                    "association_count",
                    "deauth_count",
                    "disassoc_count",
                )
            )
            mac = client.get("mac") or "unknown"
            if int(client.get("probe_count") or 0) >= int(
                self.config["wifi_monitor_event_count"]
            ):
                reports.append(
                    self.report(
                        timestamp,
                        "info",
                        "wifi_monitor",
                        "wifi_client_probe_activity",
                        "Wi-Fi client probe activity in report window",
                        "{} probe request(s)".format(client.get("probe_count")),
                        evidence,
                        62,
                        client.get("last_seen"),
                        subject=self.annotated_subject(client, mac),
                    )
                )
            if int(client.get("deauth_count") or 0) or int(
                client.get("disassoc_count") or 0
            ):
                reports.append(
                    self.report(
                        timestamp,
                        "warning",
                        "wifi_monitor",
                        "wifi_client_disconnect_activity",
                        "Wi-Fi disconnect activity in report window",
                        "deauth={}; disassoc={}".format(
                            client.get("deauth_count") or 0,
                            client.get("disassoc_count") or 0,
                        ),
                        evidence,
                        80,
                        client.get("last_seen"),
                        subject=self.annotated_subject(client, mac),
                    )
                )
            if total_monitor and self.is_new_recent(client, timestamp):
                reports.append(
                    self.report(
                        timestamp,
                        "info",
                        "wifi_monitor",
                        "wifi_client_new_recent",
                        "New Wi-Fi client activity",
                        "First seen recently at {}".format(
                            self.display_time(client, "first_seen") or "unknown time",
                        ),
                        evidence,
                        55,
                        client.get("last_seen"),
                        subject=self.annotated_subject(client, mac),
                    )
                )
        return reports

    def scanner_quality_reports(self, history, timestamp):
        """Report collection gaps that affect intelligence confidence."""
        wifi = (history or {}).get("wifi") or {}
        bluetooth = (history or {}).get("bluetooth") or (history or {}).get("ble") or {}
        reports = []
        reports.extend(
            self.collector_quality_report(
                timestamp,
                "wifi",
                "Wi-Fi scan coverage",
                "wifi_scan_quality",
                wifi.get("access_points") or [],
                "APs",
            )
        )
        reports.extend(
            self.collector_quality_report(
                timestamp,
                "bluetooth",
                "Bluetooth scan coverage",
                "bluetooth_scan_quality",
                bluetooth.get("devices") or [],
                "Bluetooth devices",
            )
        )
        return reports

    def collector_quality_report(
        self, timestamp, source, title, report_type, records, noun
    ):
        """Return a scanner-quality row only when coverage looks stale or empty."""
        records = [record for record in records or [] if isinstance(record, dict)]
        newest = max(
            (record_time_epoch(record, "last_seen") for record in records),
            default=None,
        )
        generated = self.generated_at_epoch()
        findings = []
        severity = "info"
        score = 25
        if not records:
            findings.append("No retained {} in selected view".format(noun))
            severity = "warning"
            score = 75
        elif newest is not None and generated - newest > 2 * 3600:
            findings.append(
                "{} stale for {}".format(noun, self.duration_text(generated - newest))
            )
            severity = "warning"
            score = 70
        if not findings:
            return []
        evidence = {
            "findings": findings,
            "record_count": len(records),
            "last_seen": format_epoch(newest) if newest is not None else "",
            "last_seen_epoch": newest,
        }
        return [
            self.report(
                timestamp,
                severity,
                source,
                report_type,
                title,
                "; ".join(findings) + ".",
                evidence,
                self.score_with_recency(score, newest),
                evidence.get("last_seen"),
                subject=title,
            )
        ]

    def report(
        self,
        timestamp,
        severity,
        source,
        report_type,
        title,
        summary,
        evidence,
        score,
        last_seen,
        subject="",
        report_scope=None,
    ):
        """Build one normalized report row."""
        self._counter += 1
        last_seen_epoch = record_time_epoch(evidence or {}, "last_seen")
        last_seen_display = (
            format_epoch(last_seen_epoch)
            if last_seen_epoch is not None
            else last_seen or ""
        )
        return {
            "id": "{}-{}".format(timestamp, self._counter),
            "timestamp": timestamp,
            "timestamp_epoch": self._generated_at_epoch or timestamp_epoch(timestamp),
            "severity": severity,
            "source": source,
            "type": report_type,
            "title": title,
            "subject": subject or self.default_report_subject(source, evidence or {}),
            "summary": summary,
            "evidence": evidence or {},
            "score": score,
            "last_seen": last_seen_display,
            "last_seen_epoch": last_seen_epoch,
            "report_scope": report_scope
            or self.inferred_report_scope(source, report_type),
        }

    def inferred_report_scope(self, source, report_type):
        """Classify a report as population, collector/quality, or subject."""
        report_type = str(report_type or "").lower()
        population_types = {
            "ble_private_address_cluster",
            "privacy_exposure_summary",
            "wifi_ssid_profile",
        }
        if (
            report_type in population_types
            or report_type.endswith("_population")
            or report_type.endswith("_episode")
        ):
            return "population"
        if "collector" in report_type:
            return "collector"
        if "quality" in report_type:
            return "quality"
        if str(source or "").lower() == "privacy":
            return "population"
        return "subject"

    def enrich_report_metadata(self, report):
        """Attach display-oriented confidence, reason tags, and alert cross-refs."""
        report["reason_tags"] = self.report_reason_tags(report)
        report["confidence"] = self.report_confidence(report)
        self._attach_alert_context(report)

    def report_reason_tags(self, report):
        """Return compact reason tags from normalized report evidence."""
        evidence = (report or {}).get("evidence") or {}
        report_type = str((report or {}).get("type") or "").lower()
        report_scope = str((report or {}).get("report_scope") or "").lower()
        findings = " ".join(str(item or "") for item in evidence.get("findings") or [])
        text = "{} {}".format(report_type, findings).lower()
        tags = []
        if report_scope == "population":
            tags.append("pattern")
        candidates = [
            ("pattern", ("pattern",)),
            ("recurring", ("recurring",)),
            ("long", ("long",)),
            ("intermittent", ("intermittent",)),
            ("strong", ("strong", "signal")),
            ("new", ("new",)),
            ("security", ("security", "encryption", "open", "wep", "wpa")),
            ("multi-BSSID", ("multiple bssids", "wifi_ssid_profile")),
            ("channel", ("multiple channels", "channel")),
            ("RSSI swing", ("signal variation", "rssi")),
            ("randomized", ("randomized", "private-address", "private_address")),
            ("cluster", ("cluster",)),
            ("scanner", ("scanner", "collector", "quality")),
            ("privacy", ("privacy", "exposure")),
            ("mobile", ("mobile",)),
            ("movement", ("moved", "movement")),
            ("weather", ("weather",)),
            ("rain", ("rain",)),
            ("wind", ("wind", "gust")),
            ("message", ("message",)),
            ("object", ("object",)),
            ("hazard", ("hazard", "warning present", "noaa_alert")),
            ("earthquake", ("earthquake", "usgs_earthquake")),
            ("tsunami", ("tsunami",)),
            ("tropical", ("tropical", "hurricane", "cyclone")),
            ("space weather", ("space_weather", "space-weather", "swpc")),
            ("solar", ("solar", "flare")),
            ("LAN", ("lan_", "gateway", "default gateway")),
        ]
        for label, needles in candidates:
            if any(needle in text for needle in needles):
                tags.append(label)
        return self.unique_ordered(tags)

    def report_confidence(self, report):
        """Return High/Medium/Low evidence quality for operator triage."""
        evidence = (report or {}).get("evidence") or {}
        source = str((report or {}).get("source") or "").lower()
        report_type = str((report or {}).get("type") or "").lower()
        sessions = int(evidence.get("sessions") or 0)
        days = int(
            evidence.get("distinct_dates_seen")
            or len(evidence.get("days_seen") or [])
        )
        if (report or {}).get("report_scope") == "population":
            if source in ("aprsis", "noaa", "usgs", "swpc"):
                return "High"
            return "Medium"
        if source == "wifi":
            if report_type == "wifi_ssid_profile":
                if days >= 2 and int(evidence.get("bssid_count") or 0) >= 2:
                    return "High"
                return "Medium"
            if evidence.get("bssid") and (days >= 2 or sessions >= 2):
                return "High"
            return "Medium" if evidence.get("bssid") or evidence.get("ssid") else "Low"
        if source == "bluetooth":
            if report_type == "ble_private_address_cluster":
                if evidence.get("service_uuids") and days >= 2:
                    return "Medium"
                return "Low"
            if (
                evidence.get("names")
                or evidence.get("model_number")
                or evidence.get("serial_number")
            ):
                return "High"
            if days >= 2 or sessions >= 2:
                return "Medium"
            if evidence.get("service_uuids") or evidence.get("manufacturer"):
                return "Medium"
            return "Low"
        if source == "wifi_monitor":
            return "Medium"
        if source == "system":
            return "High" if (report or {}).get("severity") == "warning" else "Medium"
        if source == "privacy":
            return "Medium"
        if source == "rayhunter":
            return "High" if evidence.get("warning_count") else "Medium"
        if source == "aprsis":
            if evidence.get("period") and evidence.get("callsign"):
                return "High"
            if evidence.get("weather_count") or evidence.get("position_count"):
                return "High" if evidence.get("packet_count") else "Medium"
            return "Medium"
        if source in ("noaa", "usgs"):
            return "High"
        if source == "swpc":
            return "High" if evidence.get("event_id") else "Medium"
        if source == "pws":
            if evidence.get("period") and evidence.get("station_id"):
                return "High"
            return "Medium" if evidence.get("station_id") else "Low"
        if source == "lan":
            if evidence.get("mac") or evidence.get("gateway_ip"):
                return "Medium"
            return "Low"
        return "Medium"

    def _attach_alert_context(self, report):
        """Add active_alert / alert_acked to evidence when an active alert matches."""
        alerts = getattr(self, "_active_alerts", None)
        if not alerts:
            return
        source = str((report or {}).get("source") or "").lower()
        report_type = str((report or {}).get("type") or "").lower()
        title = str((report or {}).get("title") or "").lower()
        summary = str((report or {}).get("summary") or "").lower()
        combined = "{} {} {}".format(report_type, title, summary)
        best = None
        for alert in alerts:
            alert_type = str(alert.get("alert_type") or "").lower()
            entry = ALERT_REPORT_CROSSREF.get(alert_type)
            if entry is None:
                entry = ALERT_REPORT_CROSSREF.get(alert_type.replace("_", " "))
            if entry is None:
                continue
            alert_source, keyword = entry
            if source != alert_source:
                continue
            if keyword and keyword not in combined:
                continue
            level_rank = LEVEL_RANK.get(alert.get("level"), 0)
            if best is None or level_rank > best[0]:
                best = (level_rank, alert)
        if best is None:
            return
        alert = best[1]
        evidence = report.setdefault("evidence", {})
        evidence["active_alert"] = True
        evidence["alert_acked"] = bool(alert.get("acked"))
        evidence["alert_level"] = alert.get("level", "warning")
        evidence["alert_type"] = alert.get("alert_type", "")

    def unique_ordered(self, values):
        """Return values once, preserving first occurrence."""
        output = []
        seen = set()
        for value in values or []:
            if value in seen:
                continue
            seen.add(value)
            output.append(value)
        return output

    def default_report_subject(self, source, evidence):
        """Return a concise subject for report rows without custom subjects."""
        if source == "wifi":
            if evidence.get("ssid") and evidence.get("bssid"):
                return "{} - {}".format(evidence["ssid"], evidence["bssid"])
            if evidence.get("ssid"):
                return evidence["ssid"]
            if evidence.get("bssid"):
                return evidence["bssid"]
        if source == "wifi_monitor" and evidence.get("mac"):
            return evidence["mac"]
        return ""

    def ble_evidence(self, device, sessions, spans, pattern):
        """Return compact Bluetooth report evidence."""
        return {
            "mac": device.get("mac") or "",
            "names": device.get("names") or [],
            "manufacturer": device.get("manufacturer_name")
            or device.get("manufacturer")
            or device.get("vendor_name")
            or "",
            "custom_name": self.annotation_name(device),
            "service_uuids": self.list_values(device.get("service_uuids")),
            "findmy_accessory": bool(device.get("findmy_accessory")),
            "findmy_label": device.get("findmy_label") or "",
            "findmy_payload_type": device.get("findmy_payload_type") or "",
            "findmy_status": device.get("findmy_status") or "",
            "findmy_hint": device.get("findmy_hint") or "",
            "first_seen": self.display_time(device, "first_seen"),
            "first_seen_epoch": record_time_epoch(device, "first_seen"),
            "last_seen": self.display_time(device, "last_seen"),
            "last_seen_epoch": record_time_epoch(device, "last_seen"),
            "sessions": len(sessions),
            "active_session": bool(device.get("active_session")),
            **pattern,
            "presence_spans": spans,
            "signal_max": device.get("signal_max"),
            "signal_min": device.get("signal_min"),
        }

    def wifi_ap_evidence(self, ap):
        """Return compact AP report evidence."""
        sessions = self.sessions_in_window(self.device_sessions(ap))
        pattern = self.presence_pattern_evidence(sessions)
        return {
            "ssid": ap.get("ssid") or "",
            "bssid": ap.get("bssid") or "",
            "vendor": ap.get("vendor_name") or ap.get("vendor_prefix") or "",
            "custom_name": self.annotation_name(ap),
            "first_seen": self.display_time(ap, "first_seen"),
            "first_seen_epoch": record_time_epoch(ap, "first_seen"),
            "last_seen": self.display_time(ap, "last_seen"),
            "last_seen_epoch": record_time_epoch(ap, "last_seen"),
            "channels": self.sorted_channel_values(ap.get("channels") or []),
            "encryption": ap.get("encryption") or [],
            "signal_max": ap.get("signal_max"),
            "sessions": len(sessions),
            "active_session": bool(ap.get("active_session")),
            **pattern,
            "presence_spans": self.session_spans(sessions),
        }

    def wifi_client_evidence(self, client):
        """Return compact Wi-Fi client report evidence."""
        return {
            "mac": client.get("mac") or "",
            "vendor": client.get("vendor_name") or client.get("vendor_prefix") or "",
            "custom_name": self.annotation_name(client),
            "first_seen": self.display_time(client, "first_seen"),
            "first_seen_epoch": record_time_epoch(client, "first_seen"),
            "last_seen": self.display_time(client, "last_seen"),
            "last_seen_epoch": record_time_epoch(client, "last_seen"),
            "probed_ssids": client.get("ssids") or [],
            "probe_count": client.get("probe_count") or 0,
            "association_count": client.get("association_count") or 0,
            "deauth_count": client.get("deauth_count") or 0,
            "disassoc_count": client.get("disassoc_count") or 0,
        }

    def with_evidence(self, evidence, extra):
        """Return a report evidence copy with normalized rule-specific fields."""
        merged = dict(evidence or {})
        merged.update(extra or {})
        return merged

    def list_values(self, value):
        """Normalize stored scalar/list fields into clean report strings."""
        if value is None:
            return []
        if isinstance(value, list):
            return [str(item).strip() for item in value if str(item).strip()]
        text = str(value).strip()
        return [text] if text else []

    def sorted_channel_values(self, values):
        """Return de-duplicated Wi-Fi channels with numeric ordering."""
        cleaned = {str(value).strip() for value in values or [] if str(value).strip()}
        return sorted(cleaned, key=self.channel_sort_key)

    def channel_sort_key(self, value):
        """Sort channel labels numerically when possible, then lexically."""
        text = str(value).strip()
        try:
            return (0, int(text))
        except (TypeError, ValueError):
            return (1, text)

    def display_time(self, record, field):
        """Format a history timestamp from its epoch companion when present."""
        epoch = record_time_epoch(record, field)
        if epoch is not None:
            return format_epoch(epoch)
        return (record or {}).get(field) or ""

    def device_sessions(self, device):
        """Return closed sessions plus the current open session, if any."""
        sessions = list((device or {}).get("sessions") or [])
        active = (device or {}).get("active_session")
        if isinstance(active, dict):
            active_copy = dict(active)
            active_copy["active"] = True
            sessions.append(active_copy)
        if not sessions and (device or {}).get("first_seen"):
            # Older summaries did not store explicit sessions. Keep reports
            # useful by exposing one approximate span from first_seen to last_seen.
            sessions.append(
                {
                    "start": device.get("first_seen"),
                    "end": device.get("last_seen") or device.get("first_seen"),
                    "duration_sec": None,
                    "approximate": True,
                }
            )
        return sessions

    def sessions_in_window(self, sessions):
        """Return BLE sessions that overlap the selected report window.

        The returned copy clips duration_sec to the selected window. That keeps a
        last-24-hours report from counting hours that happened before the window.
        """
        since = window_since_epoch(self.window_days)
        if since is None:
            return [self.session_with_duration(session) for session in sessions or []]
        output = []
        for session in sessions or []:
            clipped = self.clip_session_to_window(session, since)
            if clipped:
                output.append(clipped)
        return output

    def clip_session_to_window(self, session, since):
        """Return a session copy if any observed portion overlaps the window."""
        start, end = self.session_bounds(session)
        if start is None or end is None or end < since:
            return None
        clipped = dict(session)
        clipped_start = max(start, since)
        clipped["duration_sec"] = max(0, int(end - clipped_start))
        clipped["window_clipped"] = start < since
        if start < since:
            clipped["start_epoch"] = clipped_start
            clipped["start"] = format_epoch(clipped_start)
        return clipped

    def session_with_duration(self, session):
        """Return a session copy with duration filled when older data omitted it."""
        copied = dict(session or {})
        if copied.get("duration_sec") is None:
            start, end = self.session_bounds(copied)
            if start is not None and end is not None:
                copied["duration_sec"] = max(0, int(end - start))
        return copied

    def presence_days(self, sessions):
        """Return distinct local calendar dates touched by presence sessions."""
        return sorted(
            {
                day
                for session in sessions or []
                for day in self.session_days(session)
            }
        )

    def presence_pattern_evidence(self, sessions):
        """Build date-, weekday-, and visit-supported presence pattern fields."""
        sessions = list(sessions or [])
        days_seen = self.presence_days(sessions)
        weekday_counts = Counter(
            datetime.strptime(day, "%Y-%m-%d").strftime("%a")
            for day in days_seen
        )
        weekday_order = {
            (datetime(2000, 1, 3) + timedelta(days=offset)).strftime("%a"): offset
            for offset in range(7)
        }
        total_dates = len(days_seen)
        weekday_support = [
            {"weekday": weekday, "count": count, "total": total_dates}
            for weekday, count in sorted(
                weekday_counts.items(),
                key=lambda item: (-item[1], weekday_order.get(item[0], 7)),
            )
        ]

        hours_by_date = defaultdict(set)
        start_hours = Counter()
        for session in sessions:
            start, end = self.session_bounds(session)
            if start is None or end is None:
                continue
            start_dt = datetime.fromtimestamp(start)
            start_hours[start_dt.hour] += 1
            current = start_dt.replace(minute=0, second=0, microsecond=0)
            final = datetime.fromtimestamp(end).replace(
                minute=0,
                second=0,
                microsecond=0,
            )
            while current <= final:
                hours_by_date[current.date().isoformat()].add(current.hour)
                current += self.one_hour()

        active_hour_support = Counter()
        for date_hours in hours_by_date.values():
            active_hour_support.update(date_hours)
        visit_count = sum(start_hours.values())
        return {
            # Existing consumers use this field's length as the recurrence
            # count. Its values are now actual dates, not weekday categories.
            "days_seen": days_seen,
            "distinct_dates_seen": total_dates,
            "weekday_support": weekday_support,
            "presence_hours": self.hour_labels(active_hour_support),
            "common_hours": self.common_hours(active_hour_support),
            "common_hour_support": self.common_hour_patterns(
                active_hour_support, total_dates, "days"
            ),
            "common_start_hours": self.common_hours(start_hours),
            "common_start_hour_support": self.common_hour_patterns(
                start_hours, visit_count, "visits"
            ),
        }

    def session_days(self, session):
        """Return local calendar dates touched by one session."""
        start, end = self.session_bounds(session)
        if start is None or end is None:
            return []
        days = []
        current = datetime.fromtimestamp(start).replace(
            hour=0,
            minute=0,
            second=0,
            microsecond=0,
        )
        final = datetime.fromtimestamp(end).replace(
            hour=0,
            minute=0,
            second=0,
            microsecond=0,
        )
        while current <= final:
            days.append(current.date().isoformat())
            current = current + self.one_day()
        return days

    def session_hour_counts(self, sessions):
        """Count each local hour overlapped by BLE presence sessions."""
        counts = Counter()
        for session in sessions or []:
            start, end = self.session_bounds(session)
            if start is None or end is None:
                continue
            current = datetime.fromtimestamp(start).replace(
                minute=0,
                second=0,
                microsecond=0,
            )
            final = datetime.fromtimestamp(end).replace(
                minute=0,
                second=0,
                microsecond=0,
            )
            while current <= final:
                counts[current.hour] += 1
                current = current + self.one_hour()
        return counts

    def session_spans(self, sessions, limit=8):
        """Return recent local presence spans for report evidence."""
        spans = []
        sessions = self.merge_overlapping_sessions(sessions)
        ordered = sorted(
            sessions or [],
            key=lambda item: self.session_bounds(item)[1] or 0,
            reverse=True,
        )
        for session in ordered[:limit]:
            span = self.session_span_text(session)
            if span:
                spans.append(span)
        return spans

    def merge_overlapping_sessions(self, sessions):
        """Collapse overlapping sessions before rendering report evidence.

        Device History keeps active sessions separate from closed sessions, and
        randomized BLE reports group multiple addresses together. Both cases can
        otherwise produce several evidence spans with the same end time. Reports
        should show the covered presence intervals, not every overlapping
        internal session fragment.
        """
        normalized = []
        for session in sessions or []:
            start, end = self.session_bounds(session)
            if start is None or end is None:
                continue
            item = dict(session)
            item["_start_epoch"] = start
            item["_end_epoch"] = end
            normalized.append(item)
        normalized.sort(key=lambda item: (item["_start_epoch"], item["_end_epoch"]))

        merged = []
        for session in normalized:
            if not merged or session["_start_epoch"] > merged[-1]["_end_epoch"]:
                merged.append(session)
                continue
            current = merged[-1]
            if session["_end_epoch"] > current["_end_epoch"]:
                current["_end_epoch"] = session["_end_epoch"]
                current["end_epoch"] = session["_end_epoch"]
                current["end"] = format_epoch(session["_end_epoch"])
            current["active"] = bool(current.get("active") or session.get("active"))
            current["approximate"] = bool(
                current.get("approximate") or session.get("approximate")
            )
        for session in merged:
            session.pop("_start_epoch", None)
            session.pop("_end_epoch", None)
        return merged

    def session_span_text(self, session):
        """Format one BLE session as a compact local date/time span."""
        start, end = self.session_bounds(session)
        if start is None or end is None:
            return ""
        start_dt = datetime.fromtimestamp(start)
        end_dt = datetime.fromtimestamp(end)
        if start_dt.date() == end_dt.date():
            text = "{} {}-{}".format(
                start_dt.strftime("%a"),
                start_dt.strftime("%H:%M"),
                end_dt.strftime("%H:%M"),
            )
        else:
            text = "{}-{}".format(
                start_dt.strftime("%a %H:%M"),
                end_dt.strftime("%a %H:%M"),
            )
        if session.get("active"):
            text += " active"
        if session.get("approximate"):
            text += " approximate"
        return text

    def session_bounds(self, session):
        """Return epoch start/end for one session, tolerating missing end."""
        start = record_time_epoch(session, "start")
        end = record_time_epoch(session, "end") or start
        if start is None or end is None:
            return None, None
        if end < start:
            end = start
        return start, end

    def one_day(self):
        """Return one day as a timedelta for Python 3.6 compatibility."""
        return timedelta(days=1)

    def one_hour(self):
        """Return one hour as a timedelta for Python 3.6 compatibility."""
        return timedelta(hours=1)

    def is_new_recent(self, item, timestamp):
        """Return True when first_seen is recent relative to report generation.

        The selected report window can be 7 or 30 days, so using it as the
        definition of "new" makes stable devices look new after a rebuild. Keep
        "new" tied to a short explicit threshold instead.
        """
        threshold = float(self.config.get("new_device_window_sec", 3600))
        if threshold <= 0:
            return False
        first = record_time_epoch(item, "first_seen")
        generated = self._generated_at_epoch or timestamp_epoch(timestamp)
        generated = generated or now_epoch()
        return first is not None and 0 <= generated - first <= threshold

    def normalized_wifi_encryption_values(self, values):
        """Collapse equivalent Wi-Fi security labels before report rules."""
        normalized = []
        for value in values or []:
            item = self.normalize_wifi_encryption(value)
            if item and item not in normalized:
                normalized.append(item)
        return normalized

    def normalize_wifi_encryption(self, value):
        """Match Device History's Wi-Fi encryption canonicalization."""
        text = str(value or "").strip()
        if not text:
            return ""
        lowered = text.lower()
        if lowered in ("open", "none"):
            return "open"
        if "wep" in lowered:
            return "WEP/unknown"
        parts = set(
            part.strip().upper()
            for part in text.replace(",", "/").split("/")
            if part.strip()
        )
        if "SAE" in parts or "WPA3" in parts:
            return "WPA2/WPA3" if "WPA2" in parts or "RSN" in parts else "WPA3"
        if "WPA2" in parts or "RSN" in parts:
            return "WPA2"
        if "WPA" in parts:
            return "WPA"
        return text

    def wifi_encryption_variation(self, encryptions):
        """Classify Wi-Fi encryption variation after parser normalization.

        WPA2 and WPA2/WPA3 frequently differ only because one scan path parsed
        SAE detail and another saw a generic RSN block. Suppress that parser
        detail drift; warn only on real weak/strong mixtures.
        """
        values = set(encryptions or [])
        if len(values) <= 1:
            return None
        if values <= {"WPA2", "WPA2/WPA3"}:
            return None
        weak = {"open", "WEP/unknown", "WPA"}
        if values & weak:
            return {
                "severity": "warning",
                "type": "wifi_ap_encryption_varied",
                "title": "Wi-Fi AP encryption varied",
                "score": 82,
            }
        return {
            "severity": "info",
            "type": "wifi_ap_security_detail_varied",
            "title": "Wi-Fi AP security detail varied",
            "score": 45,
        }

    def hour_counts(self, timestamps):
        """Count local hour buckets for recurring-presence summaries."""
        counts = Counter()
        for value in timestamps:
            epoch = timestamp_epoch(value)
            if epoch is None:
                continue
            counts[datetime.fromtimestamp(epoch).hour] += 1
        return counts

    def common_hours(self, counts):
        """Return compact labels for the most common local hour buckets."""
        return [
            self.hour_group_label(group)
            for group in self.common_hour_groups(counts)
        ]

    def common_hour_patterns(self, counts, total, unit):
        """Return frequent time ranges with the sessions or days supporting them."""
        patterns = []
        for group in self.common_hour_groups(counts):
            support = min(int(counts.get(hour) or 0) for hour in group)
            if support <= 0:
                continue
            patterns.append(
                {
                    "range": self.hour_group_label(group),
                    "count": support,
                    "total": int(total or 0),
                    "unit": unit,
                }
            )
        return patterns

    def common_hour_groups(self, counts):
        """Group adjacent hours from the three strongest supported buckets."""
        selected = [
            hour
            for hour, _count in sorted(
                counts.items(), key=lambda item: (-item[1], int(item[0]))
            )[:3]
        ]
        return self.hour_range_groups(selected)

    def hour_labels(self, counts):
        """Return compact local hour ranges touched by presence sessions."""
        return self.hour_range_labels(counts.keys())

    def hour_range_labels(self, hours):
        """Collapse adjacent hour buckets into readable local ranges.

        Presence summaries count activity by hour bucket. Showing every bucket
        separately is noisy for long sessions, so adjacent buckets such as
        04:00-05:00, 05:00-06:00, 06:00-07:00 are rendered as 04:00-07:00.
        """
        return [self.hour_group_label(group) for group in self.hour_range_groups(hours)]

    def hour_range_groups(self, hours):
        """Return adjacent local-hour groups, including midnight wraparound."""
        normalized = sorted({int(hour) % 24 for hour in hours if hour is not None})
        if not normalized:
            return []

        groups = []
        start = previous = normalized[0]
        group = [start]
        for hour in normalized[1:]:
            if hour == previous + 1:
                previous = hour
                group.append(hour)
                continue
            groups.append(group)
            start = previous = hour
            group = [hour]
        groups.append(group)

        # If activity crosses midnight, merge the leading 00:00 run with the
        # trailing 23:00 run into one wraparound range, e.g. 22:00-02:00.
        if len(groups) > 1 and groups[0][0] == 0 and groups[-1][-1] == 23:
            first = groups.pop(0)
            last = groups.pop()
            groups.append(last + first)
        return groups

    def hour_group_label(self, group):
        """Format one (possibly midnight-wrapping) hour group."""
        if not group:
            return ""
        return "{:02d}:00-{:02d}:00".format(group[0], (group[-1] + 1) % 24)

    def common_hour_text(self, counts):
        """Return a readable phrase for the most common activity hours."""
        hours = self.common_hours(counts)
        return ", ".join(hours) if hours else "no consistent hour"

    def day_name(self, timestamp):
        """Return a local weekday label for one timestamp."""
        epoch = timestamp_epoch(timestamp)
        if epoch is None:
            return ""
        return datetime.fromtimestamp(epoch).strftime("%a")

    def bluetooth_label(self, device, mac):
        """Prefer a known name, then a visible manufacturer, then MAC."""
        names = [
            name
            for name in (device.get("names") or [])
            if self.valid_bluetooth_name(name)
        ]
        if names:
            return "{} ({})".format(", ".join(names[:2]), mac)
        manufacturer = bluetooth_visible_manufacturer_label(device)
        if manufacturer:
            return "{} ({})".format(manufacturer, mac)
        return mac

    def is_private_ble_candidate(self, device, mac, sessions):
        """Return True for BLE records that look like privacy-address churn.

        BLE devices commonly rotate private addresses while still advertising a
        manufacturer ID. Without names, identity reads, Classic data, or
        recurring sessions, those addresses are better reported as a
        manufacturer/address cluster than as many separate physical devices.
        """
        transports = set(device.get("transports") or [])
        names = [
            name
            for name in (device.get("names") or [])
            if self.valid_bluetooth_name(name)
        ]
        has_identity = any(
            device.get(field)
            for field in (
                "model_number",
                "firmware_revision",
                "hardware_revision",
                "software_revision",
                "classic_class",
            )
        )
        if names or has_identity or "classic" in transports:
            return False
        if len(sessions or []) > 1:
            return False
        return self.is_ble_private_address(mac) or bool(
            device.get("manufacturer_name") or device.get("manufacturer")
        )

    def valid_bluetooth_name(self, value):
        """Reject command diagnostics that older summaries may contain."""
        text = str(value or "").strip()
        if not text:
            return False
        lowered = text.lower()
        bad_fragments = (
            "command '['",
            "timed out after",
            "operation already in progress",
            "failed to connect",
            "input/output error",
        )
        return not any(fragment in lowered for fragment in bad_fragments)

    def is_ble_private_address(self, mac):
        """Detect BLE random/private-looking addresses from the first octet.

        BLE address type is not always preserved by Linux user-space APIs, but
        the top bits of the displayed address are still useful weak evidence.
        This is intentionally only one signal; manufacturer/name/session context
        decides whether a report is grouped.
        """
        try:
            first_octet = int(str(mac).split(":", 1)[0], 16)
        except (TypeError, ValueError):
            return False
        return (first_octet & 0xC0) in (0x00, 0x40, 0xC0) or bool(first_octet & 0x02)

    def ap_label(self, ap):
        """Return a concise AP label."""
        ssid = ap.get("ssid") or "(blank)"
        bssid = ap.get("bssid") or "unknown"
        return "{} ({})".format(ssid, bssid)

    def duration_text(self, seconds):
        """Format seconds as an approximate human duration."""
        seconds = int(seconds or 0)
        hours = seconds // 3600
        minutes = (seconds % 3600) // 60
        if hours and minutes:
            return "{}h {}m".format(hours, minutes)
        if hours:
            return "{}h".format(hours)
        return "{}m".format(max(1, minutes))

    def longest_session_seconds(self, sessions):
        """Return longest observed session duration for scoring."""
        return max(
            [
                float(self.session_with_duration(session).get("duration_sec") or 0)
                for session in sessions or []
            ]
            or [0]
        )

    def band_for_channel(self, channel):
        """Return a coarse Wi-Fi band label for report scoring."""
        try:
            number = int(str(channel).strip())
        except (TypeError, ValueError):
            return ""
        if 1 <= number <= 14:
            return "2.4"
        if number >= 30:
            return "5"
        return ""

    def severity_for_score(self, score):
        """Promote high-attention profiles to warning severity.

        A warning here means "high attention" rather than confirmed malicious
        behavior. Specific security rules can still force warning before this
        helper is used.
        """
        return "warning" if int(score or 0) >= 75 else "info"

    def counts(self, reports):
        """Compute report counters for the UI."""
        return {
            "total": len(reports),
            "warning": sum(1 for item in reports if item.get("severity") == "warning"),
            "info": sum(1 for item in reports if item.get("severity") == "info"),
        }

    def severity_rank(self, severity):
        """Sort warnings before informational reports."""
        return {"warning": 2, "error": 3, "alert": 3, "info": 1}.get(severity, 0)

    def report_scope_rank(self, report):
        """Sort cross-subject rows ahead of per-subject detail rows."""
        return {
            "population": 3,
            "collector": 2,
            "quality": 2,
            "subject": 1,
        }.get(str((report or {}).get("report_scope") or "").lower(), 1)

    def to_number(self, value):
        """Parse numeric fields while tolerating blanks."""
        try:
            return float(value)
        except (TypeError, ValueError):
            return None

    def to_int(self, value):
        """Parse integer-like fields while tolerating blanks."""
        number = self.to_number(value)
        return int(number) if number is not None else 0


def save_reports(path, reports):
    """Persist generated reports for cheap startup/page loads."""
    save_json_atomic(path, reports)
