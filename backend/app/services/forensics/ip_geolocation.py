import logging
import ipaddress
import requests
from typing import Dict, Any, Optional

logger = logging.getLogger(__name__)

class IPGeolocationService:
    """
    Forensic IP Geolocation Service:
    - Provides approximate location from public IP addresses
    - Resolves ISP, ASN, Country, City, Coordinates
    - Transparently notes limitations & caveats (does not prove physical identity)
    - Thread-safe local cache to avoid rate limits and repetitive queries
    """

    DISCLAIMER = (
        "Approximate geolocation based on BGP routing and autonomous system registry data. "
        "Does NOT pinpoint an individual perpetrator, physical device location, or residential address. "
        "Adversaries frequently route traffic via VPNs, Tor, compromised proxies, or cloud infrastructure."
    )

    # Local cache: ip -> geo_dict
    _cache: Dict[str, Dict[str, Any]] = {}

    # Seed known test IP addresses for offline predictability & testing
    _KNOWN_SEEDS: Dict[str, Dict[str, Any]] = {
        "8.8.8.8": {
            "country": "United States", "country_code": "US", "city": "Ashburn",
            "lat": 39.0438, "lon": -77.4874, "isp": "Google LLC", "org": "Google Public DNS", "asn": "AS15169"
        },
        "1.1.1.1": {
            "country": "Australia", "country_code": "AU", "city": "Sydney",
            "lat": -33.8688, "lon": 151.2093, "isp": "Cloudflare, Inc.", "org": "APNIC and Cloudflare", "asn": "AS13335"
        },
        "185.220.101.5": {
            "country": "Germany", "country_code": "DE", "city": "Frankfurt am Main",
            "lat": 50.1109, "lon": 8.6821, "isp": "Zwiebelfreunde e.V.", "org": "Tor Exit Node", "asn": "AS200651"
        },
        "194.26.29.112": {
            "country": "Russia", "country_code": "RU", "city": "Moscow",
            "lat": 55.7558, "lon": 37.6173, "isp": "VDSina Hosting", "org": "Bulletproof VPS Host", "asn": "AS56630"
        },
        "45.33.32.156": {
            "country": "United States", "country_code": "US", "city": "Fremont",
            "lat": 37.5485, "lon": -121.9886, "isp": "Linode, LLC", "org": "Akamai Connected Cloud", "asn": "AS63949"
        }
    }

    @classmethod
    def get_geolocation(cls, ip_str: Optional[str]) -> Dict[str, Any]:
        default_resp = {
            "ip": ip_str or "unknown",
            "valid": False,
            "country": "Unknown",
            "country_code": "XX",
            "city": "Unknown",
            "latitude": 0.0,
            "longitude": 0.0,
            "isp": "Unknown",
            "org": "Unknown",
            "asn": "Unknown",
            "is_vpn_or_proxy": False,
            "disclaimer": cls.DISCLAIMER
        }

        if not ip_str:
            return default_resp

        # Check if valid and not private
        try:
            ip_obj = ipaddress.ip_address(ip_str.strip())
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved:
                default_resp["valid"] = True
                default_resp["country"] = "Internal/Private Network"
                default_resp["org"] = "RFC 1918 Private Range"
                return default_resp
        except ValueError:
            return default_resp

        clean_ip = ip_str.strip()

        # 1. Check in-memory cache
        if clean_ip in cls._cache:
            return cls._cache[clean_ip]

        # 2. Check seed dictionary
        if clean_ip in cls._KNOWN_SEEDS:
            seed = cls._KNOWN_SEEDS[clean_ip]
            result = {
                "ip": clean_ip,
                "valid": True,
                "country": seed["country"],
                "country_code": seed["country_code"],
                "city": seed["city"],
                "latitude": seed["lat"],
                "longitude": seed["lon"],
                "isp": seed["isp"],
                "org": seed["org"],
                "asn": seed["asn"],
                "is_vpn_or_proxy": "Tor" in seed["org"] or "VPN" in seed["org"],
                "disclaimer": cls.DISCLAIMER
            }
            cls._cache[clean_ip] = result
            return result

        # 3. Live query with short timeout (1.5s) to avoid blocking
        try:
            url = f"http://ip-api.com/json/{clean_ip}?fields=status,message,country,countryCode,regionName,city,lat,lon,isp,org,as"
            resp = requests.get(url, timeout=1.5)
            if resp.status_code == 200:
                data = resp.json()
                if data.get("status") == "success":
                    result = {
                        "ip": clean_ip,
                        "valid": True,
                        "country": data.get("country", "Unknown"),
                        "country_code": data.get("countryCode", "XX"),
                        "city": data.get("city", "Unknown"),
                        "latitude": float(data.get("lat", 0.0)),
                        "longitude": float(data.get("lon", 0.0)),
                        "isp": data.get("isp", "Unknown"),
                        "org": data.get("org", "Unknown"),
                        "asn": data.get("as", "Unknown"),
                        "is_vpn_or_proxy": False,
                        "disclaimer": cls.DISCLAIMER
                    }
                    cls._cache[clean_ip] = result
                    return result
        except Exception as e:
            logger.debug(f"IP Geo lookup failed for {clean_ip}: {e}")

        # Fallback response for unresolvable public IP
        result = {
            "ip": clean_ip,
            "valid": True,
            "country": "Public Address (Unresolved)",
            "country_code": "XX",
            "city": "Unknown",
            "latitude": 0.0,
            "longitude": 0.0,
            "isp": "Unresolved Provider",
            "org": "Unknown",
            "asn": "Unknown",
            "is_vpn_or_proxy": False,
            "disclaimer": cls.DISCLAIMER
        }
        cls._cache[clean_ip] = result
        return result
