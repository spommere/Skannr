"""Project common identity and location evidence from normalized events."""

import ipaddress
import math
import re


PRIMARY_IDENTIFIER_FIELDS = {
    "wifi": ("bssid", "mac", "client_mac"),
    "wifi_monitor": ("mac", "client_mac", "bssid", "ap_bssid"),
    "ble": ("mac",),
    "ble_identify": ("mac",),
    "bt_classic": ("mac",),
    "aprsis": ("callsign", "object_name"),
    "rayhunter": ("endpoint",),
    "rtl433": ("subject_key", "device_id", "id"),
    "adsb": ("icao",),
    "remote_id": ("uas_id", "subject_key", "transmitter"),
    "noaa": ("subject_key", "event_id", "id"),
    "usgs": ("event_id",),
    "swpc": ("subject_key", "event_id", "id"),
    "pws": ("station_id", "station_name"),
    "lan": ("subject_key", "mac", "ip", "gateway_ip"),
    "lan_identify": ("subject_key", "mac", "ip", "target"),
}

IDENTIFIER_FIELDS = {
    "mac": "mac",
    "bssid": "mac",
    "client_mac": "mac",
    "ap_bssid": "mac",
    "callsign": "callsign",
    "object_name": "aprs_object",
    "icao": "icao",
    "uas_id": "uas_id",
    "ip": "ip",
    "gateway_ip": "ip",
    "subject_key": "subject_key",
    "event_id": "event_id",
    "device_id": "device_id",
    "station_id": "station_id",
    "station_name": "station_name",
    "endpoint": "endpoint",
    "transmitter": "mac",
    "target": "target",
    "id": "id",
}

SOURCE_SCOPED_NAMESPACES = {
    "subject_key",
    "event_id",
    "device_id",
    "station_id",
    "station_name",
    "endpoint",
    "target",
    "id",
    "aprs_object",
}

LOCATION_ROLE_BY_COLLECTOR = {
    "gpsd": "observer",
    "aprsis": "reported",
    "adsb": "reported",
    "remote_id": "reported",
    "usgs": "event",
    "noaa": "event",
    "pws": "station",
}


def project_identifiers(event):
    """Return namespaced identifier evidence from one normalized event."""
    if not isinstance(event, dict):
        return []
    collector = str(event.get("collector") or "system").lower()
    data = event.get("data") or {}
    if not isinstance(data, dict):
        return []

    primary = None
    for field in PRIMARY_IDENTIFIER_FIELDS.get(collector, ()):
        value = data.get(field)
        normalized = normalize_identifier(field, value)
        if normalized:
            primary = (namespace_for(field, collector), normalized)
            break

    identifiers = []
    seen = set()
    for field, namespace in IDENTIFIER_FIELDS.items():
        normalized = normalize_identifier(field, data.get(field))
        if not normalized:
            continue
        namespace = namespace_for(field, collector, namespace)
        role = "primary" if primary == (namespace, normalized) else "related"
        key = (namespace, normalized, role)
        if key in seen:
            continue
        seen.add(key)
        identifiers.append(
            {"namespace": namespace, "value": normalized, "role": role}
        )
    return identifiers


def namespace_for(field, collector, namespace=None):
    """Return a globally comparable namespace only where semantics agree."""
    namespace = namespace or IDENTIFIER_FIELDS.get(field, field)
    if namespace == "mac":
        return "mac"
    if namespace in SOURCE_SCOPED_NAMESPACES:
        return "{}:{}".format(namespace, collector)
    return namespace


def normalize_identifier(field, value):
    """Normalize exact identifiers without inferring cross-address identity."""
    if value is None or isinstance(value, (dict, list, tuple, bool)):
        return None
    text = str(value).strip()
    if not text or text.casefold() in {"unknown", "none", "null", "n/a", "-"}:
        return None
    if field in ("mac", "bssid", "client_mac", "ap_bssid", "transmitter"):
        compact = re.sub(r"[:-]", "", text.lower())
        if len(compact) != 12 or not re.fullmatch(r"[0-9a-f]{12}", compact):
            return None
        text = ":".join(compact[index : index + 2] for index in range(0, 12, 2))
    elif field in ("callsign", "icao"):
        text = text.upper()
    elif field in ("ip", "gateway_ip"):
        try:
            text = str(ipaddress.ip_address(text))
        except ValueError:
            return None
    return text


def project_locations(event):
    """Return validated positions with explicit source/meaning roles."""
    if not isinstance(event, dict):
        return []
    data = event.get("data") or {}
    if not isinstance(data, dict):
        return []
    collector = str(event.get("collector") or "system").lower()
    timestamp = number_or_none(data.get("position_time_epoch"))
    if timestamp is None:
        timestamp = number_or_none(data.get("event_time_epoch"))
    if timestamp is None:
        timestamp = number_or_none(event.get("timestamp_epoch"))

    locations = []
    observer = coordinate_pair(data, "observer_latitude", "observer_longitude")
    if observer:
        locations.append(
            location_record(
                "observer",
                observer,
                data,
                timestamp,
            )
        )

    reported = coordinate_pair(data, "latitude", "longitude")
    if not reported:
        reported = coordinate_pair(data, "lat", "lon")
    if reported:
        locations.append(
            location_record(
                LOCATION_ROLE_BY_COLLECTOR.get(collector, "reported"),
                reported,
                data,
                timestamp,
            )
        )
    return locations


def coordinate_pair(data, lat_key, lon_key):
    latitude = number_or_none(data.get(lat_key))
    longitude = number_or_none(data.get(lon_key))
    if latitude is None or longitude is None:
        return None
    if not (-90 <= latitude <= 90 and -180 <= longitude <= 180):
        return None
    return latitude, longitude


def location_record(role, coordinates, data, timestamp):
    accuracy = None
    accuracy_fields = (
        ("observer_accuracy_m", "accuracy_m", "precision_m", "gps_accuracy_m", "precision")
        if role == "observer"
        else ("accuracy_m", "precision_m", "gps_accuracy_m", "precision")
    )
    for field in accuracy_fields:
        accuracy = number_or_none(data.get(field))
        if accuracy is not None and accuracy >= 0:
            break
        accuracy = None
    location_time = number_or_none(
        data.get("observer_time_epoch") if role == "observer" else None
    )
    if location_time is None:
        location_time = number_or_none(data.get("position_time_epoch"))
    if location_time is None:
        location_time = timestamp
    return {
        "role": role,
        "latitude": coordinates[0],
        "longitude": coordinates[1],
        "accuracy_m": accuracy,
        "timestamp_epoch": location_time,
    }


def number_or_none(value):
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None
