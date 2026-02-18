# osint-master

`osint-master` is a passive reconnaissance CLI tool that gathers public information for:
- IP addresses
- Usernames
- Domains/subdomains (including basic subdomain takeover risk heuristics)

> **Educational use only.** You are responsible for complying with applicable laws, platform terms, and authorization requirements.

## Project Overview

This project demonstrates custom OSINT logic (without wrapping existing OSINT CLI tools) by combining:
- API-based enrichment
- DNS and TLS metadata inspection
- Profile presence checks across multiple public platforms
- Structured output management

## Features

### 1) IP lookup (`-i`)
Collects:
- Geolocation (city, region, country)
- ISP/ASN data
- Abuse telemetry (best effort; limited without AbuseIPDB API key)

Sources used:
- `ip-api.com`
- `abuseipdb.com` (public endpoint behavior may vary)

### 2) Username lookup (`-u`)
Checks username presence on at least five platforms:
- GitHub
- GitLab
- Reddit
- Twitter/X
- Instagram
- PyPI

Also retrieves GitHub profile metadata when available:
- Bio
- Follower count
- Last profile update timestamp

### 3) Domain enumeration (`-d`)
Performs passive discovery and inspection:
- Pulls candidate subdomains from `crt.sh`
- Adds dictionary-based common subdomain probing
- Resolves A and CNAME records
- Pulls TLS certificate expiration/issuer when HTTPS is available
- Flags potential takeover risks for common dangling CNAME providers

## Repository Structure

```text
osint-master/
├── src/
│   ├── __init__.py
│   ├── ip_lookup.py
│   ├── username_lookup.py
│   ├── domain_enum.py
│   └── main.py
├── tests/
│   ├── test_main.py
│   └── test_username_lookup.py
├── output/
├── resources/
├── README.md
├── requirements.txt
└── .gitignore
```


## Repository Asset Policy

- This repository intentionally avoids committing binary files.
- Keep `resources/` text-only in version control; add optional media locally for demos/audits if needed.

## Prerequisites

- Python 3.10+
- Internet connectivity for external API/DNS lookups

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

Run with one target type at a time.

```bash
python -m src.main --help
```

### CLI options

- `-i`, `--ip`: Search information by IP address
- `-u`, `--username`: Search information by username
- `-d`, `--domain`: Enumerate subdomains and check for takeover risks
- `-o`, `--output`: File name to save output (default: `output/result.json`)

### Examples

#### IP lookup

```bash
python -m src.main -i 8.8.8.8 -o output/result-ip.json
```

#### Username lookup

```bash
python -m src.main -u "@torvalds" -o output/result-user.json
```

#### Domain and subdomain enumeration

```bash
python -m src.main -d "example.com" -o output/result-domain.json
```

## Output Format

Results are saved as JSON:

```json
{
  "type": "ip_lookup | username_lookup | domain_enumeration",
  "data": {
    "...": "feature-specific fields"
  }
}
```

## API Configuration and Rate Limits

- Current implementation uses unauthenticated public requests where possible.
- Some providers (especially abuse databases) may enforce stricter limits or require API keys.
- If an upstream source is unavailable or rate-limited, the tool continues where possible and marks partial data.

## Ethical and Legal Guidelines

- Obtain explicit permission before reconnaissance.
- Respect privacy and data minimization principles.
- Follow local/international law (e.g., GDPR, CFAA, local cybercrime regulations).
- Follow service Terms of Use for each data source.
- Report discovered issues responsibly and privately.
- Store outputs securely and avoid exposing sensitive findings.

## Troubleshooting

- **DNS errors/timeouts:** Verify network/DNS access in your environment.
- **Missing abuse data:** Abuse endpoint may require API key or be rate-limited.
- **Empty subdomain list:** Target may have minimal CT footprint; try again later.
- **SSL fields empty:** Host may not expose HTTPS on 443 or certificate retrieval failed.

## Known Limitations

- Passive sources are incomplete by nature.
- Username checks are heuristic and may have false positives/negatives due to redirects or anti-bot behavior.
- Takeover detection uses provider pattern matching and DNS checks; manual validation is still required.
- No persistent API key configuration file yet (could be added as enhancement).

## Audit/Role-Play Preparation Notes

Be prepared to explain:
- Why passive OSINT reduces scanning risk but may miss data.
- How each module works and where data comes from.
- Why subdomain takeover occurs (dangling CNAME/resources) and mitigations:
  - remove stale DNS records,
  - reclaim cloud resources referenced by DNS,
  - continuous DNS inventory monitoring,
  - CI/CD checks for orphaned records.

## Disclaimer

This repository is for educational and defensive security training purposes. Misuse is strictly discouraged.
