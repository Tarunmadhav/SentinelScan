"""
Report formatting for SentinelScan: CLI output, JSON export.
"""

import json
from datetime import datetime, timezone

SEVERITY_COLOR = {
    "CRITICAL": "\033[91m",
    "HIGH": "\033[91m",
    "MEDIUM": "\033[93m",
    "LOW": "\033[94m",
    "UNKNOWN": "\033[90m",
}
RESET = "\033[0m"
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}


def print_console(scan_results):
    """
    scan_results: { host: [ {port, protocol, service, product, version, cves: [...]}, ... ] }
    """
    total_open_ports = sum(len(ports) for ports in scan_results.values())
    total_cves = sum(len(p.get("cves", [])) for ports in scan_results.values() for p in ports)

    print(f"\n{'='*70}")
    print(f"SentinelScan Report — {len(scan_results)} host(s), "
          f"{total_open_ports} open port(s), {total_cves} potential CVE(s)")
    print(f"{'='*70}\n")

    if not scan_results:
        print("No open ports found on any target.\n")
        return

    for host, ports in scan_results.items():
        print(f"Host: {host}")
        print("-" * 70)
        for p in ports:
            svc = p["service"]
            product = f" ({p['product']} {p['version']})".rstrip() if p.get("product") else ""
            print(f"  Port {p['port']}/{p['protocol']}  [{svc}]{product}")

            cves = sorted(p.get("cves", []), key=lambda c: SEVERITY_ORDER.get(c["severity"], 9))
            if not cves:
                print("      No known CVEs matched.")
            for cve in cves:
                color = SEVERITY_COLOR.get(cve["severity"], "")
                score_str = f"CVSS {cve['score']}" if cve["score"] is not None else "CVSS N/A"
                desc = cve["description"][:100] + ("..." if len(cve["description"]) > 100 else "")
                print(f"      [{color}{cve['severity']}{RESET}] {cve['id']} ({score_str})")
                if desc:
                    print(f"          {desc}")
        print()


def export_json(scan_results, path):
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "hosts_scanned": len(scan_results),
        "results": scan_results,
    }
    with open(path, "w") as f:
        json.dump(payload, f, indent=2)
    print(f"JSON report written to {path}")
