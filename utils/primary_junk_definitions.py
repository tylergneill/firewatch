"""
The junk rules: requests that count as junk even when they reached an app.

Nginx already fast-fails the most obvious probes (they land in the junk logs). These rules
catch what still gets through to the access logs: probe-like paths, and whole networks
we have decided to block.

Changing a rule here is all it takes. The ingester notices that the rules changed
(it keeps a fingerprint of them in the database) and relabels every stored request
against the new rules, in place. No log file is ever rewritten.

Matching is done on the route, which is the request path without its query string.
"""

import hashlib
import ipaddress
import re

# Networks whose traffic is treated as junk.
BLOCKED_CIDRS = [
    "146.174.0.0/16",
    "202.76.0.0/16",
    "8.160.0.0/16",
    "47.82.0.0/16",
    "47.79.51.0/24",
    "66.249.75.0/24",
]

# Paths that only scanners and probes ask for.
JUNK_PROBE_PATTERNS = [
    r"\.git(/|$)",
    r"(^|/)\.env",
    r"/(env|git|config|configs|conf|settings|production|app|home)\.zip$",
    r"\.php$",
    r"/cgi-bin/",
]

BLOCKED_NETWORKS = [ipaddress.ip_network(cidr) for cidr in BLOCKED_CIDRS]
JUNK_PROBE_REGEXES = [re.compile(p, re.IGNORECASE) for p in JUNK_PROBE_PATTERNS]


def is_junk_probe(route: str) -> bool:
    """True if the route looks like a security probe."""
    if not route:
        return False
    return any(regex.search(route) for regex in JUNK_PROBE_REGEXES)


def is_blocked_ip(ip_str: str) -> bool:
    """True if the IP falls inside one of the blocked networks."""
    try:
        ip_addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip_addr in network for network in BLOCKED_NETWORKS)


def rules_fingerprint() -> str:
    """A short hash of the current rules, so the ingester can tell when they change."""
    text = repr((BLOCKED_CIDRS, JUNK_PROBE_PATTERNS))
    return hashlib.sha1(text.encode()).hexdigest()[:16]
