"""
The abuse report: which IPs and networks misbehave, worked out from the Firewatch database.

Run it inside the container (it only reads the database, so it's safe while the
importer is running):

    docker exec firewatch python -m utils.analyze [options]

What it counts, per IP, over everything in the database:
  total        requests (access logs and nginx junk logs)
  junk probes  access-log requests for routes that match JUNK_PROBE_PATTERNS
               (utils/primary_junk_definitions.py); the junk logs are kept only as
               counts, so their routes can't be checked
  restricted   requests that the app's robots.txt disallows for that user agent
               (robots files live in static/robots/<app>.robots.txt; apps without one
               never count as restricted)

and sorts IPs into three groups, as the old report did:
  already banned   IPs that turned up in an nginx junk log and are inside BLOCKED_CIDRS,
                   grouped by the blocked network
  not yet banned   IPs that turned up in an nginx junk log but aren't blocked yet
  access only      IPs that never turned up in a junk log

The last two are shown as lone IPs and as /24 (IPv4) or /64 (IPv6) networks holding
more than one of them, busiest offenders first.

Options:
  --top-n N        rows per table (default 10)
  --ratios         also show how restricted-path ratios are spread over access-only IPs
  --write-tags     also write the two tag files (junk probers, restricted-path violators)
                   to static/cache, compressed to /24 networks where many IPs share one
  --threshold X    restricted-path ratio above which an access-only IP is a violator
                   (default 0.8)
  --json FILE      also write the full grouped figures as JSON

The tag files are lists to read and copy into nginx or BLOCKED_CIDRS by hand; Firewatch
itself doesn't read them back.
"""

import argparse
import datetime
import ipaddress
import json
import pathlib
import sqlite3
import sys
from collections import Counter, defaultdict
from urllib.robotparser import RobotFileParser

from utils.constants import DB_PATH
from utils.primary_junk_definitions import BLOCKED_NETWORKS, is_junk_probe

ROBOTS_DIR = pathlib.Path(__file__).resolve().parent.parent / "static" / "robots"
TAGS_DIR = DB_PATH.parent

HEADERS = ["Entity", "IPs", "Total Reqs", "Junk Probes", "Restricted",
           "Combined Violations", "Avg Violations/IP", "Violation Ratio"]
ROW = "{:<20} | {:>5} | {:>10} | {:>11} | {:>10} | {:>19} | {:>17} | {:>15}"
RULE = "-" * 132


# --- Gathering the figures ----------------------------------------------------------

def load_robots(robots_dir):
    """{app name: RobotFileParser} from <app>.robots.txt files."""
    parsers = {}
    for path in sorted(pathlib.Path(robots_dir).glob("*.robots.txt")):
        parser = RobotFileParser()
        parser.parse(path.read_text(encoding="utf-8", errors="replace").splitlines())
        parsers[path.name[: -len(".robots.txt")]] = parser
    return parsers


def per_ip_counts(conn, robots):
    """
    {ip: {"total", "junk_probe", "restricted", "seen_in_junk_log"}} over all requests.

    Rather than test every request, each distinct route is tested once against the probe
    patterns, and each distinct (app, route, user agent) once against robots.txt; the
    results go into temporary tables that the counting query joins against.
    """
    conn.execute("CREATE TEMP TABLE probe_routes (route_id INTEGER PRIMARY KEY)")
    conn.executemany("INSERT INTO probe_routes VALUES (?)",
                     ((rid,) for rid, route in conn.execute("SELECT id, route FROM routes")
                      if is_junk_probe(route)))

    conn.execute("CREATE TEMP TABLE restricted (app_id, route_id, ua_id, PRIMARY KEY (app_id, route_id, ua_id))")
    apps = dict(conn.execute("SELECT name, id FROM apps"))
    for app, parser in robots.items():
        if app not in apps:
            continue
        triples = conn.execute("""
            SELECT DISTINCT r.route_id, r.ua_id, routes.route, uas.ua FROM requests r
            JOIN routes ON routes.id = r.route_id LEFT JOIN uas ON uas.id = r.ua_id
            WHERE r.app_id = ?""", (apps[app],))
        conn.executemany("INSERT INTO restricted VALUES (?, ?, ?)",
                         ((apps[app], route_id, ua_id) for route_id, ua_id, route, ua in triples
                          if not parser.can_fetch(ua or "*", route)))

    out = {}
    for ip, total, probes, restricted in conn.execute("""
            SELECT ips.ip, COUNT(*), COUNT(p.route_id), COUNT(x.app_id)
            FROM requests r
            JOIN ips ON ips.id = r.ip_id
            LEFT JOIN probe_routes p ON p.route_id = r.route_id
            LEFT JOIN restricted x ON x.app_id = r.app_id AND x.route_id = r.route_id
                                  AND x.ua_id IS r.ua_id
            GROUP BY r.ip_id"""):
        out[ip] = {"total": total, "junk_probe": probes, "restricted": restricted,
                   "seen_in_junk_log": False}
    # The junk logs are stored only as counts per IP and day: they add to an IP's total
    # and mark it as seen there, but say nothing about its routes.
    for ip, total in conn.execute("""
            SELECT ips.ip, SUM(j.n) FROM junk_log_counts j JOIN ips ON ips.id = j.ip_id
            GROUP BY j.ip_id"""):
        figures = out.setdefault(ip, {"total": 0, "junk_probe": 0, "restricted": 0})
        figures["total"] += total
        figures["seen_in_junk_log"] = True
    return out


def blocked_network(ip):
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return next((str(net) for net in BLOCKED_NETWORKS if address in net), None)


def split_categories(counts):
    """The three groups described at the top of this file."""
    already, not_yet, access_only = defaultdict(lambda: {"counts": Counter(), "ips": []}), {}, {}
    for ip, c in counts.items():
        figures = {k: c[k] for k in ("total", "junk_probe", "restricted")}
        if not c["seen_in_junk_log"]:
            access_only[ip] = figures
        elif (net := blocked_network(ip)):
            already[net]["counts"].update(figures)
            already[net]["ips"].append(ip)
        else:
            not_yet[ip] = figures
    return dict(already), not_yet, access_only


def network_of(ip):
    """The /24 (IPv4) or /64 (IPv6) network an IP belongs to."""
    address = ipaddress.ip_address(ip)
    return str(ipaddress.ip_network(f"{ip}/{24 if address.version == 4 else 64}", strict=False))


def group_by_network(flat):
    """Split IPs into networks holding more than one of them, and lone IPs."""
    groups = defaultdict(dict)
    for ip, figures in flat.items():
        try:
            groups[network_of(ip)][ip] = figures
        except ValueError:
            groups["invalid"][ip] = figures
    networks, lone = {}, {}
    for net, members in groups.items():
        if len(members) > 1:
            summary = Counter()
            for figures in members.values():
                summary.update(figures)
            summary["ips"] = len(members)
            networks[net] = {"summary": dict(summary), "ips": members}
        else:
            (ip, figures), = members.items()
            lone[ip] = figures
    return networks, lone


# --- Printing -----------------------------------------------------------------------

def violations(figures):
    return figures.get("junk_probe", 0) + figures.get("restricted", 0)


def table_row(name, ip_count, figures):
    total, combined = figures.get("total", 0), violations(figures)
    return ROW.format(name, f"{ip_count:,}", f"{total:,}", f"{figures.get('junk_probe', 0):,}",
                      f"{figures.get('restricted', 0):,}", f"{combined:,}",
                      f"{combined / ip_count if ip_count else 0:.2f}",
                      f"{combined / total if total else 0:.2%}")


def print_table(title, rows, top_n, noun):
    """rows: [(name, ip count, figures)], printed busiest offenders first."""
    rows = sorted(rows, key=lambda r: violations(r[2]), reverse=True)
    print(f"\n--- {title} ---")
    print(ROW.format(*HEADERS))
    print(RULE)
    for name, ip_count, figures in rows[:top_n]:
        print(table_row(name, ip_count, figures))
    print(RULE)
    for label, subset in (("Total (Displayed)", rows[:top_n]), ("Grand Total (All)", rows)):
        summed = Counter()
        for _, _, figures in subset:
            summed.update(figures)
        print(table_row(label, sum(r[1] for r in subset), summed))
    print(f"\nDisplayed top {min(top_n, len(rows))} of {len(rows):,} {noun}.")


def print_category(name, flat, top_n):
    print(f"\n{name.upper()}")
    networks, lone = group_by_network(flat)
    print_table(f"Top {top_n} Individual IPs by Combined Violations ({name})",
                [(ip, 1, f) for ip, f in lone.items()], top_n, "lone IPs")
    print_table(f"Network Group Summary ({name})",
                [(net, g["summary"]["ips"], g["summary"]) for net, g in networks.items()], top_n, "networks")
    print(f"\n{RULE}")
    return {**networks, **lone}


def print_ratios(access_only):
    """How access-only IPs spread over restricted-path ratios, in 10% bins."""
    bins = [[0, 0] for _ in range(10)]
    for figures in access_only.values():
        if figures["total"]:
            b = bins[min(9, int(figures["restricted"] / figures["total"] * 10))]
            b[0] += 1
            b[1] += figures["total"]
    print("\n--- Distribution of Restricted Path Violation Ratios (access-only IPs) ---")
    print("-" * 80)
    scale = 50 / max(1, max(b[0] for b in bins))
    for i, (ips, reqs) in enumerate(bins):
        print(f"{i * 10:2d}%-{(i + 1) * 10:3d}% | {'█' * int(ips * scale)} ({ips:,} IPs, {reqs:,} Reqs)")
    print("-" * 80)
    print(f"Total IPs analyzed: {sum(b[0] for b in bins):,}")


# --- Tag files ----------------------------------------------------------------------

def compress_to_networks(ips):
    """Replace IPv4 addresses by their /24 where more than 5 of them share it."""
    by_net = defaultdict(list)
    for ip in ips:
        try:
            by_net[network_of(ip) if ipaddress.ip_address(ip).version == 4 else ip].append(ip)
        except ValueError:
            continue
    out = []
    for net, members in by_net.items():
        out.extend([net] if len(members) > 5 else members)
    return sorted(out)


def write_tags(path, description, flat_subset):
    entries = compress_to_networks(flat_subset)
    header = (f"# {description}\n"
              f"# Written by utils/analyze.py at {datetime.datetime.now().isoformat(timespec='seconds')}\n"
              f"# Unique IPs: {len(flat_subset):,}\n"
              f"# Their requests: {sum(f['total'] for f in flat_subset.values()):,}\n"
              f"# Compressed to {len(entries):,} entries.\n#\n")
    path.write_text(header + "\n".join(entries) + "\n", encoding="utf-8")
    print(f"Wrote {path}")


# --- Main ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Print the Firewatch abuse report.")
    parser.add_argument("--db", default=str(DB_PATH))
    parser.add_argument("--robots-dir", default=str(ROBOTS_DIR))
    parser.add_argument("--top-n", type=int, default=10)
    parser.add_argument("--ratios", action="store_true")
    parser.add_argument("--write-tags", action="store_true")
    parser.add_argument("--threshold", type=float, default=0.8)
    parser.add_argument("--json", default=None)
    args = parser.parse_args()

    if not pathlib.Path(args.db).exists():
        sys.exit(f"No database at {args.db} yet: the importer creates it on its first pass.")
    # Read-only connection; the temporary tables live in memory, not in the database.
    conn = sqlite3.connect(f"file:{args.db}?mode=ro", uri=True, timeout=30)
    conn.execute("PRAGMA temp_store = MEMORY")

    robots = load_robots(args.robots_dir)
    print(f"robots.txt rules loaded for: {', '.join(robots) or 'no apps'}")
    already, not_yet, access_only = split_categories(per_ip_counts(conn, robots))

    print("\nALREADY BANNED")
    print_table("Already Banned Summary",
                [(net, len(d["ips"]), d["counts"]) for net, d in already.items()], args.top_n, "blocked networks")
    print(f"\n{RULE}")
    grouped = {
        "already_banned": {net: {"counts": dict(d["counts"]), "ips": d["ips"]} for net, d in already.items()},
        "not_yet_banned": print_category("Not Yet Banned", not_yet, args.top_n),
        "access_only": print_category("Access Only", access_only, args.top_n),
    }

    if args.json:
        pathlib.Path(args.json).write_text(json.dumps(grouped, indent=2), encoding="utf-8")
        print(f"Wrote {args.json}")
    if args.ratios:
        print_ratios(access_only)
    if args.write_tags:
        write_tags(TAGS_DIR / "junk_prober_junk_tags.txt",
                   "IPs seen in nginx junk logs that aren't blocked yet.", not_yet)
        violators = {ip: f for ip, f in access_only.items()
                     if f["total"] and f["restricted"] / f["total"] > args.threshold}
        write_tags(TAGS_DIR / "restricted_path_violator_junk_tags.txt",
                   f"Access-only IPs with more than {args.threshold:.0%} of requests on paths robots.txt disallows.",
                   violators)


if __name__ == "__main__":
    main()
