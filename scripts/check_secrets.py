#!/usr/bin/env python3
"""Generic secret & credential hygiene scanner for Kuroshio repository.

Checks all tracked/workspace source files (excluding .git, target/, dist/, backups/) for:
  - Embedded PEM private keys
  - Hardcoded personal home paths (/Users/<name>/ or /home/<name>/)
  - Real-looking webhook secret keys or API tokens
  - Non-RFC5737 / non-allowlisted public IPv4 literals
"""

import ipaddress
import re
import sys
from pathlib import Path
from typing import List, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", "target", "dist", "release", "backups", "__pycache__", ".venv", "node_modules", ".wrangler", "binaries"}
SKIP_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".icns", ".enc", ".gz", ".bin", ".dat", ".mmdb", ".metadb", ".dll", ".exe"}

# Well-known public infrastructure IPs legitimately referenced in docs/configs:
# - RFC 5737 TEST-NET-1/2/3 (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
# - Public DNS resolvers (1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4, 9.9.9.9)
# - Official Cloudflare IPv4 CIDRs & WARP endpoint (162.159.192.1)
# - Public China 3-ISP well-known DNS ping targets (202.96.134.133, 221.12.1.227, 211.136.192.6)
ALLOWED_NETS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),  # RFC 6598 Shared CGNAT / Tailscale
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.18.0.0/15"),  # RFC 2544 benchmark / fake-ip
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),  # RFC 5771 IPv4 multicast
    # Official Cloudflare CIDRs
    ipaddress.ip_network("173.245.48.0/20"),
    ipaddress.ip_network("103.21.244.0/22"),
    ipaddress.ip_network("103.22.200.0/22"),
    ipaddress.ip_network("103.31.4.0/22"),
    ipaddress.ip_network("141.101.64.0/18"),
    ipaddress.ip_network("108.162.192.0/18"),
    ipaddress.ip_network("190.93.240.0/20"),
    ipaddress.ip_network("188.114.96.0/20"),
    ipaddress.ip_network("197.234.240.0/22"),
    ipaddress.ip_network("198.41.128.0/17"),
    ipaddress.ip_network("162.158.0.0/15"),
    ipaddress.ip_network("104.16.0.0/13"),
    ipaddress.ip_network("104.24.0.0/14"),
    ipaddress.ip_network("172.64.0.0/13"),
    ipaddress.ip_network("131.0.72.0/22"),
]

ALLOWED_SINGLE_IPS = {
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9",
    "223.5.5.5", "119.29.29.29",
    "162.159.192.1",
    "202.96.134.133", "221.12.1.227", "211.136.192.6",
    # Google public WebRTC/STUN/TURN CIDR base addresses (74.125.0.0/16, 142.250.0.0/15)
    "74.125.0.0", "142.250.0.0",
}

PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("PEM private key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("Hardcoded macOS/Linux user home path", re.compile(r"/(?:Users|home)/[a-zA-Z0-9._-]+/")),
    ("Real WeCom webhook key", re.compile(r"qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?key=[0-9a-fA-F-]{20,}")),
    ("Cloudflare API token literal", re.compile(r"\bcfk_[A-Za-z0-9_]{20,}\b")),
    ("Telegram bot token literal", re.compile(r"\b\d{8,11}:AA[A-Za-z0-9_-]{30,}\b")),
]

IPV4_RE = re.compile(r"(?<![0-9.])(\d{1,3}(?:\.\d{1,3}){3})(?![0-9.])")


def is_allowed_ip(ip_str: str) -> bool:
    if ip_str in ALLOWED_SINGLE_IPS:
        return True
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True  # Not a valid IP (e.g. dotted label)
    return any(ip in net for net in ALLOWED_NETS)


def scan_file(path: Path) -> List[str]:
    findings: List[str] = []
    rel = path.relative_to(REPO_ROOT)
    try:
        text = path.read_text(encoding="utf-8")
    except Exception:
        return findings

    for lineno, line in enumerate(text.splitlines(), 1):
        for label, pat in PATTERNS:
            if pat.search(line):
                findings.append(f"{rel}:{lineno}: [{label}]")
        for m in IPV4_RE.finditer(line):
            ip_s = m.group(1)
            # Ignore non-IP dotted version strings
            if not is_allowed_ip(ip_s):
                findings.append(f"{rel}:{lineno}: [Non-RFC5737 public IPv4 literal: {ip_s}]")
    return findings


def main() -> int:
    all_findings: List[str] = []
    for p in sorted(REPO_ROOT.rglob("*")):
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if not p.is_file() or p.suffix.lower() in SKIP_SUFFIXES:
            continue
        if p.name in ("Cargo.lock", "worker-configuration.d.ts", "package-lock.json"):
            continue
        all_findings.extend(scan_file(p))

    if all_findings:
        print("SECRET HYGIENE CHECK FAILED:", file=sys.stderr)
        for f in all_findings:
            print("  -", f, file=sys.stderr)
        return 1

    print("Secret hygiene check passed (0 findings).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
