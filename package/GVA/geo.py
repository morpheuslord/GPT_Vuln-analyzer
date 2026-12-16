import os
from typing import Any, Optional

import requests


class geo_ip_recon():
    @staticmethod
    def provider() -> str:
        """The geo provider picked with GEOIP_PROVIDER, or "" for the default behaviour."""
        return (os.getenv("GEOIP_PROVIDER") or "").strip().lower()

    @staticmethod
    def geoip(key: Optional[str], target: str) -> Any:
        if target is None:
            raise ValueError("InvalidTarget: Target Not Provided")
        if geo_ip_recon.provider() == "ip2location":
            # IP2Location.io works without a key (1,000 lookups a day); IP2LOCATION_API_KEY raises the limit.
            params = {"ip": target}
            ip2location_key = os.getenv("IP2LOCATION_API_KEY")
            if ip2location_key:
                params["key"] = ip2location_key
            response = requests.get("https://api.ip2location.io/", params=params, timeout=30)
            return response.text
        if key:
            url = f"https://api.ipgeolocation.io/ipgeo?apiKey={key}&ip={target}"
        else:
            # Without an ipgeolocation.io key, InternetData answers the country, ASN and owner with no key.
            url = f"https://api.internetdata.io/{target}"
        response = requests.get(url, timeout=30)
        return response.text
