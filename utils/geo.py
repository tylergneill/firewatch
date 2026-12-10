"""
Where an IP address is, from the GeoLite2-City database.

The database file is mounted into the container (see GEOIP_DATABASE_PATH in
utils/constants.py). If it isn't there, every lookup returns an error entry and the page
shows "Error" in the location column instead of failing.
"""

import functools

import geoip2.database
import geoip2.errors

from utils.constants import GEOIP_DATABASE_PATH

try:
    _reader = geoip2.database.Reader(GEOIP_DATABASE_PATH)
except (FileNotFoundError, ValueError):
    _reader = None


@functools.lru_cache(maxsize=50_000)
def geo_for_ip(ip):
    """Return {country, country_iso, city, state} for an IP, or {error: ...}."""
    if _reader is None:
        return {"error": f"GeoIP database not found at {GEOIP_DATABASE_PATH}"}
    try:
        info = _reader.city(ip)
    except (geoip2.errors.AddressNotFoundError, ValueError):
        return {"error": f"Address {ip} not found in database."}
    return {
        "country": info.country.name or "N/A",
        "country_iso": info.country.iso_code or "N/A",
        "city": info.city.name or "N/A",
        "state": info.subdivisions[0].name if info.subdivisions else "N/A",
    }
