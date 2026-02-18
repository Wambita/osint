"""Domain and subdomain enumeration plus takeover heuristics."""

from __future__ import annotations

from dataclasses import dataclass, asdict
from datetime import datetime, timezone
import json
import socket
import ssl
import subprocess
from typing import Any
from urllib.request import Request, urlopen

COMMON_SUBDOMAINS = ["www", "mail", "dev", "test", "staging", "api", "blog", "cdn", "app"]

TAKEOVER_FINGERPRINTS = {
    "amazonaws.com": "Possible dangling AWS S3/CloudFront target",
    "github.io": "Possible unclaimed GitHub Pages site",
    "herokudns.com": "Possible dangling Heroku app",
    "azurewebsites.net": "Possible dangling Azure app",
    "fastly.net": "Possible dangling Fastly service",
}


@dataclass
class SubdomainRecord:
    host: str
    ips: list[str]
    cname: str | None
    ssl_valid_until: str | None
    ssl_issuer: str | None
    notes: str | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DomainEnumResult:
    domain: str
    subdomains: list[SubdomainRecord]
    potential_takeovers: list[dict[str, str]]
    sources: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "subdomains": [s.to_dict() for s in self.subdomains],
            "potential_takeovers": self.potential_takeovers,
            "sources": self.sources,
        }


def _resolve_a_records(host: str) -> list[str]:
    try:
        _, _, ips = socket.gethostbyname_ex(host)
        return sorted(set(ips))
    except socket.gaierror:
        return []


def _resolve_cname(host: str) -> str | None:
    result = subprocess.run(["nslookup", "-type=CNAME", host], capture_output=True, text=True, check=False)
    if result.returncode != 0:
        return None

    for line in result.stdout.splitlines():
        if "canonical name" in line:
            return line.split("=", maxsplit=1)[-1].strip().rstrip(".")
    return None


def _ssl_info(host: str) -> tuple[str | None, str | None]:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        not_after = cert.get("notAfter")
        issuer = cert.get("issuer")
        issuer_name = None
        if issuer:
            pairs = [entry for part in issuer for entry in part]
            org = [value for key, value in pairs if key == "organizationName"]
            common = [value for key, value in pairs if key == "commonName"]
            issuer_name = org[0] if org else (common[0] if common else None)
        if not_after:
            dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            return dt.date().isoformat(), issuer_name
    except Exception:
        return None, None
    return None, None


def _crtsh_subdomains(domain: str) -> set[str]:
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    request = Request(url, headers={"User-Agent": "osint-master/1.0"})
    with urlopen(request, timeout=15) as response:  # nosec B310
        data = json.loads(response.read().decode("utf-8"))

    found: set[str] = set()
    for entry in data:
        names = entry.get("name_value", "").split("\n")
        for name in names:
            clean = name.strip().lower()
            if clean.startswith("*."):
                clean = clean[2:]
            if clean.endswith(domain.lower()):
                found.add(clean)
    return found


def _takeover_note(host: str, cname: str | None) -> dict[str, str] | None:
    if not cname:
        return None

    lower_cname = cname.lower()
    for pattern, explanation in TAKEOVER_FINGERPRINTS.items():
        if pattern in lower_cname and not _resolve_a_records(cname):
            return {
                "subdomain": host,
                "cname": cname,
                "risk": explanation,
                "recommendation": "Remove stale DNS record or reclaim referenced resource.",
            }
    return None


def enumerate_domain(domain: str) -> DomainEnumResult:
    domain = domain.lower().strip()
    discovered: set[str] = {domain}

    try:
        discovered |= _crtsh_subdomains(domain)
    except Exception:
        pass

    for prefix in COMMON_SUBDOMAINS:
        candidate = f"{prefix}.{domain}"
        if _resolve_a_records(candidate) or _resolve_cname(candidate):
            discovered.add(candidate)

    subdomains: list[SubdomainRecord] = []
    risks: list[dict[str, str]] = []

    for host in sorted(discovered):
        ips = _resolve_a_records(host)
        cname = _resolve_cname(host)
        ssl_valid_until, ssl_issuer = _ssl_info(host)

        note = None
        if not ips and not cname:
            note = "No active DNS A/CNAME records"

        risk = _takeover_note(host, cname)
        if risk:
            risks.append(risk)

        subdomains.append(
            SubdomainRecord(
                host=host,
                ips=ips,
                cname=cname,
                ssl_valid_until=ssl_valid_until,
                ssl_issuer=ssl_issuer,
                notes=note,
            )
        )

    return DomainEnumResult(
        domain=domain,
        subdomains=subdomains,
        potential_takeovers=risks,
        sources=["crt.sh certificate transparency", "Public DNS records", "TLS certificate metadata"],
    )
