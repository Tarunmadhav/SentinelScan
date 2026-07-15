"""
Nmap scanning wrapper for SentinelScan.

Wraps python-nmap to run service/version detection scans and return
a clean, structured list of open ports with detected service info.
"""

import shutil
import nmap


class NmapNotFoundError(Exception):
    pass


def check_nmap_installed():
    if shutil.which("nmap") is None:
        raise NmapNotFoundError(
            "nmap binary not found on PATH. Install it first:\n"
            "  Debian/Ubuntu: sudo apt install nmap\n"
            "  macOS:         brew install nmap\n"
            "  Windows:       https://nmap.org/download.html"
        )


def scan_target(target, ports=None, arguments="-sV"):
    """
    Scans a target host/range for open ports and service/version info.

    Args:
        target: IP, hostname, or CIDR range (e.g. "192.168.1.0/24")
        ports: port range string, e.g. "1-1000" or "22,80,443". None = nmap default.
        arguments: extra nmap arguments. -sV enables service/version detection.

    Returns:
        dict: { host: [ {port, protocol, service, product, version, state}, ... ] }
    """
    check_nmap_installed()

    scanner = nmap.PortScanner()
    scan_kwargs = {"hosts": target, "arguments": arguments}
    if ports:
        scan_kwargs["ports"] = ports

    scanner.scan(**scan_kwargs)

    results = {}
    for host in scanner.all_hosts():
        host_results = []
        for proto in scanner[host].all_protocols():
            ports_dict = scanner[host][proto]
            for port, info in sorted(ports_dict.items()):
                if info.get("state") != "open":
                    continue
                host_results.append({
                    "port": port,
                    "protocol": proto,
                    "state": info.get("state"),
                    "service": info.get("name", "unknown"),
                    "product": info.get("product", ""),
                    "version": info.get("version", ""),
                })
        if host_results:
            results[host] = host_results

    return results
