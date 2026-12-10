"""
The ingester: reads nginx logs into the Firewatch database, a little at a time.

It runs inside the Firewatch container next to the web app (see the Dockerfile), wakes
up every minute, and reads only the bytes that were added to the logs since its last
pass. The log files themselves are never modified, moved or copied.

    python -m utils.ingest --watch            # keep running, one pass a minute
    python -m utils.ingest                    # one pass, then exit

On a fresh database the first pass imports the whole history, newest files first, so
recent days show up in the UI while older ones are still loading.

How a log file is recognized across rotations
---------------------------------------------
logrotate renames (or copies and truncates) the live log, may move it into an archive
folder, and may gzip it. A path or inode therefore doesn't identify a file for long.
Its first line does: it holds a timestamp, an IP and a request, so no two log files
share it. Each file is identified by a hash of its first line, and the database
remembers how many bytes of it have been read. Wherever that file turns up next, and
under whatever name, reading resumes where it stopped.

If a file turns up shorter than what was already read from it, it was rewritten (the
old reshard and junk-moving scripts did this), so its rows are dropped and it is read
again from the start.

Lines that appear in more than one file (the old download/reshard/upload cycle left
some on disk) are stored only once: a line is skipped if an identical line from a
different file was already stored for the same app and second.
"""

import argparse
import datetime
import fcntl
import gzip
import hashlib
import os
import re
import sys
import time
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from utils import db
from utils.constants import DB_PATH, IGNORED_APPS, LOG_FILE_PATH, base_name
from utils import primary_junk_definitions as rules

# --- Recognizing log files by name -------------------------------------------------

# e.g. "hansel-stg-app.access.log", "hansel-app.junk.log-2025-11-13",
#      "skrutable-app.access.log-20251116.gz"
LOG_NAME_RE = re.compile(r"^(?P<app>.+?)-app\.(?P<source>access|junk)\.log(?P<suffix>.*)$")
SOURCE_ACCESS, SOURCE_JUNK = 0, 1
DAY = 86400  # seconds


def classify_log_name(name):
    """Return (app, source, suffix) for a log file name, or None for anything else,
    including the logs of apps in IGNORED_APPS."""
    m = LOG_NAME_RE.match(name)
    if not m or m.group("app") in IGNORED_APPS:
        return None
    suffix = m.group("suffix")
    if suffix and suffix[0] not in "-.":
        return None
    if suffix.endswith(".tmp"):
        return None
    source = SOURCE_JUNK if m.group("source") == "junk" else SOURCE_ACCESS
    return m.group("app"), source, suffix


# --- Parsing a log line -----------------------------------------------------------

# The nginx log format used by every app:
#   $host $server_port $remote_addr - $remote_user [$time_local] "$request" $status
#   $body_bytes_sent "$http_referer" "$http_user_agent" $request_time
# The request is taken whole and split afterwards, so malformed requests (common in
# junk logs) still parse. nginx escapes quotes inside fields as \x22, but a stray
# backslash-quote is tolerated too.
_Q = rb'"((?:[^"\\]|\\.)*)"'
LINE_RE = re.compile(
    rb"^(\S+)\s+\S+\s+(\S+)\s+-\s+\S+\s+\[([^\]]+)\]\s+" + _Q
    + rb"\s+(\d{3})\s+\S+\s+" + _Q + rb"\s+" + _Q + rb"(?:\s+(\S+))?"
)
# Fallback for lines that don't fit the full format: just IP and time.
MINIMAL_RE = re.compile(rb"^\S+\s+\S+\s+(\S+)\s+-\s+\S+\s+\[([^\]]+)\]")

_MONTHS = {m: i for i, m in enumerate(
    [b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun",
     b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec"], start=1)}
_EPOCH = datetime.date(1970, 1, 1)
_day_cache = {}


def parse_time(t):
    """
    Turn nginx's time_local (b"14/Nov/2025:00:00:06 +0000") into Unix seconds.
    Done by hand because strptime is the slowest part of parsing a line.
    """
    try:
        base = _day_cache.get(t[:11])
        if base is None:
            day = datetime.date(int(t[7:11]), _MONTHS[t[3:6]], int(t[0:2]))
            base = (day - _EPOCH).days * 86400
            _day_cache[t[:11]] = base
        seconds = base + int(t[12:14]) * 3600 + int(t[15:17]) * 60 + int(t[18:20])
        tz = t[21:26]
        offset = int(tz[1:3]) * 3600 + int(tz[3:5]) * 60
        return seconds - offset if tz[:1] == b"+" else seconds + offset
    except (KeyError, ValueError, IndexError):
        return None


def parse_line(line):
    """
    Parse one raw log line (bytes, without its newline) into
    (ts, ip, route, ua, status, req_ms, ref), or None if not even IP and time can be read.
    route, ua and req_ms may be None; status is 0 when unknown; ref says where the
    referer points (rules.REF_NONE / REF_SAME_SITE / REF_OTHER_SITE).
    """
    m = LINE_RE.match(line)
    if m:
        host, ip, t, request, status, referer, ua, req_time = m.groups()
        ts = parse_time(t)
        if ts is None:
            return None
        parts = request.split()
        path = parts[1] if len(parts) >= 2 else None
        route = path.split(b"?", 1)[0].decode("utf-8", "replace") if path else None
        try:
            req_ms = round(float(req_time) * 1000) if req_time else None
        except ValueError:
            req_ms = None
        ref = rules.referer_kind(host.decode("ascii", "replace"), referer.decode("utf-8", "replace"))
        return (ts, ip.decode("ascii", "replace"), route,
                ua.decode("utf-8", "replace"), int(status), req_ms, ref)
    m = MINIMAL_RE.match(line)
    if m:
        ts = parse_time(m.group(2))
        if ts is None:
            return None
        return ts, m.group(1).decode("ascii", "replace"), None, None, 0, None, rules.REF_NONE
    return None


def line_hash(line):
    """
    A stable 32-bit hash of a raw line (Python's own hash() changes from run to run).
    It is only ever compared among lines of the same app and second, so 32 bits are plenty.
    """
    return int.from_bytes(hashlib.blake2b(line, digest_size=4).digest(), "big", signed=True)


# --- Reading files ---------------------------------------------------------------

def open_log(path):
    return gzip.open(path, "rb") if path.name.endswith(".gz") else path.open("rb")


def fingerprint(path):
    """Hash of the file's first complete line, or None if it has no complete line yet."""
    try:
        with open_log(path) as f:
            first = f.readline(65536)
    except (OSError, EOFError):
        return None
    if not first.endswith(b"\n"):
        return None
    return hashlib.sha1(first).hexdigest()


INSERT_SQL = """
INSERT INTO requests(ts, app_id, ip_id, route_id, ua_id, status, req_ms, junk, file_id, offset, h, ref)
SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12
WHERE NOT EXISTS (
    SELECT 1 FROM requests WHERE app_id = ?2 AND ts = ?1 AND h = ?11 AND file_id != ?9
)
"""

CHUNK_BYTES = 8 * 1024 * 1024
_MISSING = object()  # marks a value not yet in a cache (None and False are real values)


class Ingester:
    def __init__(self, conn, data_dir):
        self.conn = conn
        self.data_dir = Path(data_dir)
        self.apps = db.Lookup(conn, "apps", "name")
        self.ips = db.Lookup(conn, "ips", "ip")
        self.routes = db.Lookup(conn, "routes", "route")
        self.uas = db.Lookup(conn, "uas", "ua")
        self._ip_blocked, self._route_probe, self._ua_bot, self._robots, self._ua_stale = {}, {}, {}, {}, {}
        self.robots, self.robots_texts = rules.load_robots()

    # -- junk rules --
    # The rules themselves are in primary_junk_definitions.py. Each check is cached by
    # the value it looks at (IP, route, user agent), because the same few values make up
    # most lines.

    def _cached(self, cache, key, compute):
        value = cache.get(key, _MISSING)
        if value is _MISSING:
            if len(cache) > 300_000:
                cache.clear()
            value = cache[key] = compute()
        return value

    def junk_label(self, app, ip, route, ua, ref, ts, status):
        """The junk label for one access-log line (see primary_junk_definitions.py)."""
        if (self._cached(self._ip_blocked, ip, lambda: rules.is_blocked_ip(ip))
                or self._cached(self._route_probe, route, lambda: rules.is_junk_probe(route))):
            return rules.PROBE
        label = self._cached(self._ua_bot, ua, lambda: rules.ua_label(ua))
        if label is not None:
            return label
        if ref == rules.REF_SAME_SITE:
            return rules.TRAFFIC  # someone clicking around the site
        parser = self.robots.get(base_name(app))
        if parser and self._cached(self._robots, (app, route, ua),
                                   lambda: rules.robots_forbid(parser, route, ua)):
            return rules.ROBOTS
        limit = self._cached(self._ua_stale, ua, lambda: rules.stale_after(ua))
        if limit is not None and ts > limit:
            return rules.OLD_BROWSER
        if status == rules.NOT_FOUND_STATUS:
            return rules.NOT_FOUND
        return rules.TRAFFIC

    def relabel_if_rules_changed(self):
        """
        Re-apply the junk rules to every stored access-log request if they changed.

        Rather than test every request, each distinct IP, route and user agent (and each
        distinct app, route and user agent for robots.txt) is tested once in Python, the
        answers go into temporary tables, and one UPDATE joins against them.
        """
        current = rules.rules_fingerprint(self.robots_texts)
        if db.get_meta(self.conn, "rules_fingerprint") == current:
            return
        log("Junk rules changed: relabelling stored requests...")
        conn = self.conn
        conn.executescript("""
            DROP TABLE IF EXISTS temp.bad_routes; CREATE TEMP TABLE bad_routes(id INTEGER PRIMARY KEY);
            DROP TABLE IF EXISTS temp.bad_ips;    CREATE TEMP TABLE bad_ips(id INTEGER PRIMARY KEY);
            DROP TABLE IF EXISTS temp.bot_uas;    CREATE TEMP TABLE bot_uas(id INTEGER PRIMARY KEY, label INTEGER);
            DROP TABLE IF EXISTS temp.stale_uas;  CREATE TEMP TABLE stale_uas(id INTEGER PRIMARY KEY, after INTEGER);
            DROP TABLE IF EXISTS temp.forbidden;
            CREATE TEMP TABLE forbidden(app_id INTEGER, route_id INTEGER, ua_id INTEGER,
                                        PRIMARY KEY (app_id, route_id, ua_id));
        """)
        # forbidden's columns need the INTEGER type, like requests' columns. Without it,
        # SQLite can't use forbidden's key to match them and scans the whole table for
        # every request, which on millions of requests never finishes.
        conn.executemany("INSERT INTO bad_routes VALUES (?)",
                         ((i,) for i, r in conn.execute("SELECT id, route FROM routes").fetchall()
                          if rules.is_junk_probe(r)))
        conn.executemany("INSERT INTO bad_ips VALUES (?)",
                         ((i,) for i, ip in conn.execute("SELECT id, ip FROM ips").fetchall()
                          if rules.is_blocked_ip(ip)))
        uas = conn.execute("SELECT id, ua FROM uas").fetchall()
        conn.executemany("INSERT INTO bot_uas VALUES (?, ?)",
                         ((i, label) for i, ua in uas if (label := rules.ua_label(ua)) is not None))
        conn.executemany("INSERT INTO stale_uas VALUES (?, ?)",
                         ((i, after) for i, ua in uas if (after := rules.stale_after(ua)) is not None))
        for app_id, app in conn.execute("SELECT id, name FROM apps").fetchall():
            parser = self.robots.get(base_name(app))
            if not parser:
                continue
            triples = conn.execute("""
                SELECT DISTINCT r.route_id, r.ua_id, routes.route, uas.ua FROM requests r
                JOIN routes ON routes.id = r.route_id LEFT JOIN uas ON uas.id = r.ua_id
                WHERE r.app_id = ? AND r.junk != 1 AND r.ref != 1""", (app_id,)).fetchall()
            conn.executemany("INSERT INTO forbidden VALUES (?, ?, ?)",
                             ((app_id, route_id, ua_id) for route_id, ua_id, route, ua in triples
                              if rules.robots_forbid(parser, route, ua)))
        # The CASE checks the rules in the same order as junk_label().
        conn.execute(f"""
            UPDATE requests SET junk = CASE
                WHEN route_id IN (SELECT id FROM bad_routes) OR ip_id IN (SELECT id FROM bad_ips)
                    THEN {rules.PROBE}
                WHEN ua_id IN (SELECT id FROM bot_uas) THEN (SELECT label FROM bot_uas WHERE id = ua_id)
                WHEN ref = {rules.REF_SAME_SITE} THEN {rules.TRAFFIC}
                WHEN ref != {rules.REF_SAME_SITE} AND EXISTS (
                        SELECT 1 FROM forbidden f WHERE f.app_id = requests.app_id
                        AND f.route_id = requests.route_id AND f.ua_id IS requests.ua_id)
                    THEN {rules.ROBOTS}
                WHEN ts > (SELECT after FROM stale_uas WHERE id = requests.ua_id) THEN {rules.OLD_BROWSER}
                WHEN status = {rules.NOT_FOUND_STATUS} THEN {rules.NOT_FOUND}
                ELSE {rules.TRAFFIC}
            END""")
        db.set_meta(conn, "rules_fingerprint", current)
        conn.commit()
        for cache in (self._ip_blocked, self._route_probe, self._ua_bot, self._robots, self._ua_stale):
            cache.clear()
        counts = dict(conn.execute("SELECT junk, COUNT(*) FROM requests GROUP BY junk").fetchall())
        log("  now: " + ", ".join(
            f"{counts.get(code, 0):,} {name}" for code, name in rules.REASONS.items() if code != rules.NGINX
        ) + f", {counts.get(rules.TRAFFIC, 0):,} real traffic")

    # -- scanning --

    def find_log_files(self):
        """All log files under the data dir: live logs first, then archives newest first."""
        found = []
        for dirpath, _dirnames, filenames in os.walk(self.data_dir):
            for name in filenames:
                info = classify_log_name(name)
                if info:
                    found.append((Path(dirpath) / name, *info))
        # suffix "" (a live log) sorts first; dated suffixes sort newest first
        found.sort(key=lambda item: (item[3] != "", [-ord(c) for c in item[3]]))
        return found

    def run_once(self):
        """One pass over all log files. Returns the number of new rows stored."""
        self.relabel_if_rules_changed()
        known = {p: (s, m) for p, s, m in self.conn.execute("SELECT path, size, mtime_ns FROM paths")}
        files = self.find_log_files()
        pending = []
        for path, app, source, _suffix in files:
            try:
                st = path.stat()
            except FileNotFoundError:
                continue
            rel = str(path.relative_to(self.data_dir))
            if known.get(rel) != (st.st_size, st.st_mtime_ns):
                pending.append((path, rel, app, source, st))

        total_new = 0
        for i, (path, rel, app, source, st) in enumerate(pending):
            db.set_meta(self.conn, "files_pending", len(pending) - i)
            total_new += self.ingest_file(path, rel, app, source)
            self.conn.execute(
                "INSERT INTO paths(path, size, mtime_ns) VALUES (?, ?, ?) "
                "ON CONFLICT(path) DO UPDATE SET size = excluded.size, mtime_ns = excluded.mtime_ns",
                (rel, st.st_size, st.st_mtime_ns),
            )
            self.conn.commit()

        # Forget paths that no longer exist, so the table doesn't grow forever.
        seen = {str(p.relative_to(self.data_dir)) for p, *_ in files}
        gone = [(p,) for p in known if p not in seen]
        self.conn.executemany("DELETE FROM paths WHERE path = ?", gone)
        db.set_meta(self.conn, "files_pending", 0)
        db.set_meta(self.conn, "last_ingest", int(time.time()))
        self.conn.commit()
        return total_new

    def ingest_file(self, path, rel, app, source):
        """Read whatever is new in one file. Returns the number of rows stored."""
        fp = fingerprint(path)
        if fp is None:
            return 0
        conn = self.conn
        row = conn.execute("SELECT id, bytes_read FROM files WHERE fingerprint = ?", (fp,)).fetchone()
        if row:
            file_id, bytes_read = row
            conn.execute("UPDATE files SET path = ? WHERE id = ?", (rel, file_id))
        else:
            file_id = conn.execute(
                "INSERT INTO files(fingerprint, app_id, source, path) VALUES (?, ?, ?, ?)",
                (fp, self.apps.id_for(app), source, rel),
            ).lastrowid
            bytes_read = 0
        app_id = self.apps.id_for(app)

        stored = 0
        with open_log(path) as f:
            f.seek(bytes_read)
            if f.tell() < bytes_read or (not rel.endswith(".gz") and path.stat().st_size < bytes_read):
                # The file is shorter than what we read before: it was rewritten.
                log(f"  {rel} was rewritten; reading it again from the start.")
                conn.execute("DELETE FROM requests WHERE file_id = ?", (file_id,))
                conn.execute("DELETE FROM junk_log_counts WHERE file_id = ?", (file_id,))
                bytes_read = 0
                f.seek(0)
            leftover = b""
            pos = bytes_read  # file offset of the first byte of `leftover`
            while True:
                chunk = f.read(CHUNK_BYTES)
                if not chunk:
                    break
                data = leftover + chunk
                end = data.rfind(b"\n")
                if end < 0:
                    leftover = data
                    continue
                stored += self._store_lines(data[:end + 1], pos, app, app_id, source, file_id)
                pos += end + 1
                leftover = data[end + 1:]
                conn.execute("UPDATE files SET bytes_read = ? WHERE id = ?", (pos, file_id))
                conn.commit()
        if stored >= QUIET_BELOW:
            log(f"  {rel}: {stored:,} new lines")
        return stored

    def _store_lines(self, block, start_offset, app, app_id, source, file_id):
        """Store a block of complete lines. Returns how many were stored (or counted)."""
        if source == SOURCE_JUNK:
            return self._count_junk_lines(block, app_id, file_id)
        rows = []
        offset = start_offset
        for line in block.split(b"\n")[:-1]:
            line_offset = offset
            offset += len(line) + 1
            parsed = parse_line(line.rstrip(b"\r"))
            if parsed is None:
                continue
            ts, ip, route, ua, status, req_ms, ref = parsed
            rows.append((
                ts, app_id, self.ips.id_for(ip), self.routes.id_for(route), self.uas.id_for(ua),
                status, req_ms, self.junk_label(app, ip, route, ua, ref, ts, status), file_id,
                line_offset, line_hash(line), ref,
            ))
        before = self.conn.total_changes
        self.conn.executemany(INSERT_SQL, rows)
        return self.conn.total_changes - before


    def _count_junk_lines(self, block, app_id, file_id):
        """
        Add a block of nginx junk-log lines to junk_log_counts: one count per day and IP.

        Unlike access-log lines, these are not checked for duplicates in other files
        (that check needs every line stored). A junk log copied into two files would
        therefore be counted twice.
        """
        counts = {}
        for line in block.split(b"\n")[:-1]:
            parsed = parse_line(line.rstrip(b"\r"))
            if parsed is None:
                continue
            key = (parsed[0] // DAY, self.ips.id_for(parsed[1]))
            counts[key] = counts.get(key, 0) + 1
        self.conn.executemany(
            "INSERT INTO junk_log_counts(file_id, app_id, day, ip_id, n) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(file_id, day, ip_id) DO UPDATE SET n = n + excluded.n",
            ((file_id, app_id, day, ip_id, n) for (day, ip_id), n in counts.items()))
        return sum(counts.values())


# The every-minute passes only print when there's a lot to report (a first import or a
# burst of traffic), so the container's log isn't filled with one line a minute.
QUIET_BELOW = 10_000


def log(message):
    print(f"[ingest {datetime.datetime.now():%Y-%m-%d %H:%M:%S}] {message}", flush=True)


def main():
    parser = argparse.ArgumentParser(description="Read nginx logs into the Firewatch database.")
    parser.add_argument("--data-dir", default=str(LOG_FILE_PATH), help="Folder holding the nginx logs.")
    parser.add_argument("--db", default=str(DB_PATH), help="Path of the Firewatch database.")
    parser.add_argument("--watch", action="store_true", help="Keep running, one pass every --interval seconds.")
    parser.add_argument("--interval", type=int, default=60, help="Seconds between passes (default 60).")
    args = parser.parse_args()

    # Only one ingester may write at a time. A one-off run gives up if another is busy;
    # a --watch run waits, so that if two containers share the database (prod and stg),
    # the second takes over whenever the first stops.
    lock_file = open(f"{args.db}.lock", "w")
    try:
        fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        if not args.watch:
            log("Another ingester is already running; exiting.")
            return
        log("Another ingester is running; waiting for it to stop.")
        fcntl.flock(lock_file, fcntl.LOCK_EX)

    if db.discard_if_old(args.db):
        log("The database layout changed: deleted the old database, reading every log again.")
    conn = db.connect(args.db)
    ingester = Ingester(conn, args.data_dir)
    while True:
        try:
            started = time.time()
            new = ingester.run_once()
            if new >= QUIET_BELOW or not args.watch:
                log(f"Pass done: {new:,} new lines in {time.time() - started:.1f}s")
        except Exception:
            traceback.print_exc()
            conn.rollback()
        if not args.watch:
            break
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
