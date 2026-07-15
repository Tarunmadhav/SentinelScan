#!/usr/bin/env python3
"""
SentinelScan — Nmap-based vulnerability scanner with NVD/CVE lookup.

Usage:
    python sentinelscan.py --target 192.168.1.10
    python sentinelscan.py --target 192.168.1.0/24 --ports 1-1000
    python sentinelscan.py --target scanme.nmap.org --output json --out report.json
    python sentinelscan.py --target 192.168.1.10 --no-cve   # port scan only, skip NVD lookups
    python sentinelscan.py --target 192.168.1.10 --api-key YOUR_NVD_KEY
"""

import argparse
import sys

from scanner import scan_target, NmapNotFoundError
from cve_lookup import lookup_cves
from utils import report


def main():
    parser = argparse.ArgumentParser(
        description="SentinelScan — scan a target for open ports/services and cross-reference known CVEs."
    )
    parser.add_argument("--target", required=True, help="IP, hostname, or CIDR range to scan")
    parser.add_argument("--ports", default=None, help="Port range, e.g. '1-1000' or '22,80,443' (default: nmap default)")
    parser.add_argument(
        "--nmap-args", default="-sV",
        help="Raw nmap arguments (default: '-sV' for service/version detection)"
    )
    parser.add_argument("--no-cve", action="store_true", help="Skip NVD CVE lookups, port scan only")
    parser.add_argument("--api-key", default=None, help="NVD API key (raises rate limit from 5 to 50 req/30s)")
    parser.add_argument("--output", choices=["console", "json"], default="console")
    parser.add_argument("--out", default=None, help="Output file path (required for json output)")
    args = parser.parse_args()

    if args.output == "json" and not args.out:
        parser.error("--out PATH is required when --output=json")

    print(f"SentinelScan — scanning {args.target}...\n")

    try:
        scan_results = scan_target(args.target, ports=args.ports, arguments=args.nmap_args)
    except NmapNotFoundError as e:
        print(f"ERROR: {e}")
        sys.exit(2)

    if not scan_results:
        print("No open ports found.")
        sys.exit(0)

    if not args.no_cve:
        total_ports = sum(len(ports) for ports in scan_results.values())
        print(f"Found {total_ports} open port(s). Querying NVD for known CVEs "
              f"(this can take a while without an API key)...\n")
        for host, ports in scan_results.items():
            for p in ports:
                p["cves"] = lookup_cves(p["service"] or p["product"], p["version"], api_key=args.api_key)
    else:
        for host, ports in scan_results.items():
            for p in ports:
                p["cves"] = []

    if args.output == "console":
        report.print_console(scan_results)
    else:
        report.export_json(scan_results, args.out)

    critical_found = any(
        c["severity"] in ("CRITICAL", "HIGH")
        for ports in scan_results.values() for p in ports for c in p.get("cves", [])
    )
    sys.exit(1 if critical_found else 0)


if __name__ == "__main__":
    main()
