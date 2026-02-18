"""CLI entrypoint for osint-master."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from .domain_enum import enumerate_domain
from .ip_lookup import lookup_ip
from .username_lookup import lookup_username


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="osintmaster",
        description="Welcome to osintmaster multi-function Tool",
    )
    parser.add_argument("-i", "--ip", help="Search information by IP address")
    parser.add_argument("-u", "--username", help="Search information by username")
    parser.add_argument("-d", "--domain", help="Enumerate subdomains and check for takeover risks")
    parser.add_argument("-o", "--output", default="output/result.json", help="File name to save output")
    return parser


def _persist_result(path: str, payload: dict[str, Any]) -> Path:
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return out_path


def main() -> int:
    parser = _build_parser()
    args = parser.parse_args()

    selected = [bool(args.ip), bool(args.username), bool(args.domain)]
    if sum(selected) != 1:
        parser.error("Please provide exactly one of: --ip, --username, or --domain")

    if args.ip:
        result = lookup_ip(args.ip).to_dict()
        result_type = "ip_lookup"
    elif args.username:
        result = lookup_username(args.username).to_dict()
        result_type = "username_lookup"
    else:
        result = enumerate_domain(args.domain).to_dict()
        result_type = "domain_enumeration"

    payload = {"type": result_type, "data": result}
    output_file = _persist_result(args.output, payload)

    print(json.dumps(payload, indent=2))
    print(f"Data saved in {output_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
