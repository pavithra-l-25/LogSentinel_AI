"""Tiny geo helpers: country centroids for impossible-travel maths and IP classification."""
import ipaddress
import math

# Approximate country centroids (lat, lon) - enough for country-level travel-speed checks.
COUNTRY_COORDS = {
    "IN": (22.0, 79.0), "US": (39.8, -98.6), "GB": (54.0, -2.0), "DE": (51.2, 10.4),
    "FR": (46.6, 2.5), "NL": (52.1, 5.3), "RU": (61.5, 105.3), "CN": (35.9, 104.2),
    "BR": (-14.2, -51.9), "VN": (14.1, 108.3), "ID": (-0.8, 113.9), "UA": (48.4, 31.2),
    "RO": (45.9, 24.9), "SG": (1.35, 103.8), "AU": (-25.3, 133.8), "JP": (36.2, 138.3),
    "AE": (23.4, 53.8), "ZA": (-30.6, 22.9), "NG": (9.1, 8.7), "TR": (39.0, 35.2),
}


def haversine_km(a: str, b: str):
    """Great-circle distance in km between two country codes (None if unknown)."""
    if a not in COUNTRY_COORDS or b not in COUNTRY_COORDS:
        return None
    lat1, lon1 = map(math.radians, COUNTRY_COORDS[a])
    lat2, lon2 = map(math.radians, COUNTRY_COORDS[b])
    h = math.sin((lat2 - lat1) / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin((lon2 - lon1) / 2) ** 2
    return 2 * 6371.0 * math.asin(math.sqrt(h))


def is_private_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False
