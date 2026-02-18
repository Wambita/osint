"""IP address passive intelligence lookups."""

from __future__ import annotations

from dataclasses import dataclass, asdict
import json
from typing import Any
from urllib.error import URLError
from urllib.request import Request, urlopen


@dataclass
class IPLookupResult:
    ip: str
    isp: str | None
    city: str | None
    region: str | None
    country: str | None
    asn: str | None
    abuse_confidence_score: int | None
    total_reports: int | None
    known_issues: str
    sources: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _safe_get(url: str, timeout: int = 10) -> dict[str, Any]:
    request = Request(url, headers={"User-Agent": "osint-master/1.0"})
    with urlopen(request, timeout=timeout) as response:  # nosec B310
        return json.loads(response.read().decode("utf-8"))


def lookup_ip(ip: str) -> IPLookupResult:
    geo_data = _safe_get(f"http://ip-api.com/json/{ip}?fields=status,message,query,country,regionName,city,as,isp")

    if geo_data.get("status") != "success":
        message = geo_data.get("message", "Unknown lookup failure")
        raise ValueError(f"IP lookup failed: {message}")

    abuse_score: int | None = None
    total_reports: int | None = None
    known_issues = "No reported abuse"

    try:
        abuse_data = _safe_get(f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90")
        data = abuse_data.get("data", {})
        abuse_score = data.get("abuseConfidenceScore")
        total_reports = data.get("totalReports")
        if total_reports and total_reports > 0:
            known_issues = f"Reported {total_reports} times (confidence score: {abuse_score})"
    except (URLError, ValueError, KeyError, TimeoutError):
        known_issues = "Abuse data unavailable (API key/rate limit may apply)"

    return IPLookupResult(
        ip=geo_data.get("query", ip),
        isp=geo_data.get("isp"),
        city=geo_data.get("city"),
        region=geo_data.get("regionName"),
        country=geo_data.get("country"),
        asn=geo_data.get("as"),
        abuse_confidence_score=abuse_score,
        total_reports=total_reports,
        known_issues=known_issues,
        sources=["ip-api.com", "abuseipdb.com"],
    )
