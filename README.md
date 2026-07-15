# SentinelScan

An Nmap-based vulnerability scanner that runs service/version detection against a target and cross-references every detected service against the NVD (National Vulnerability Database) to surface known CVEs — turning a raw port scan into an actionable vulnerability report.

## What it does

1. Runs an Nmap service/version detection scan (`-sV`) against a target host, hostname, or CIDR range
2. For every open port, extracts the detected service name, product, and version
3. Queries the public NVD CVE API for vulnerabilities matching that product/version
4. Outputs a severity-ranked report (console or JSON) with CVE IDs, CVSS scores, and descriptions

## Why

A plain port scan tells you *what's* open. SentinelScan tells you *whether that matters* — by mapping detected service versions directly to known, scored vulnerabilities, the same first step a pentester or security analyst takes during reconnaissance.

## Installation

```bash
git clone https://github.com/<your-username>/sentinelscan.git
cd sentinelscan
pip install -r requirements.txt
```

**Requires the `nmap` binary to be installed separately** (this project wraps it, it doesn't bundle it):

```bash
# Debian/Ubuntu
sudo apt install nmap

# macOS
brew install nmap

# Windows
# Download from https://nmap.org/download.html
```

Python 3.8+ required.

## Usage

```bash
# Basic scan against a single host
python sentinelscan.py --target 192.168.1.10

# Scan a specific port range
python sentinelscan.py --target 192.168.1.10 --ports 1-1000

# Scan a subnet
python sentinelscan.py --target 192.168.1.0/24

# Port scan only, skip NVD lookups (fast)
python sentinelscan.py --target 192.168.1.10 --no-cve

# Export JSON report
python sentinelscan.py --target 192.168.1.10 --output json --out report.json

# Use an NVD API key for faster lookups (50 req/30s instead of 5 req/30s)
python sentinelscan.py --target 192.168.1.10 --api-key YOUR_NVD_KEY
```

> Get a free NVD API key at https://nvd.nist.gov/developers/request-an-api-key — not required, but recommended for scans with many open ports since the public rate limit is slow.

Exit code is `1` if any HIGH or CRITICAL severity CVE is found, `0` otherwise.

## ⚠️ Legal / ethical use

Only scan systems you own or have explicit written authorization to test. Unauthorized port scanning and vulnerability probing against systems you don't control may violate the Computer Fraud and Abuse Act (US), the Computer Misuse Act (UK), or equivalent laws elsewhere. `scanme.nmap.org` is provided by the Nmap project for safe, legal scan testing.

## Sample output

```
Host: scanme.nmap.org
----------------------------------------------------------------------
  Port 22/tcp  [ssh] (OpenSSH 6.6.1p1)
      [MEDIUM] CVE-2016-20012 (CVSS 5.3)
          OpenSSH through 7.7 allows remote attackers to detect existence
          of users on a target system...
  Port 80/tcp  [http] (Apache httpd 2.4.7)
      No known CVEs matched.

Summary -> 1 host(s), 2 open port(s), 1 potential CVE(s)
```

## Roadmap

- [ ] Concurrent CVE lookups with proper rate-limit-aware batching
- [ ] CPE-based matching instead of keyword search (more precise CVE matches)
- [ ] HTML report export
- [ ] Optional Slack/webhook alerting for CI integration

## License

MIT
