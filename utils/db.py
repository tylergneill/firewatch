"""
The Firewatch database: one SQLite file that holds every log line as a compact row.

Why a database instead of the old per-file cache
------------------------------------------------
The old design kept a shelve cache with one entry per log file, and each entry carried
full Counters of IPs, user agents and routes, plus a list of every response time. Any
filter (by IP, user agent or status) bypassed the cache and re-read the raw files.

Here every request becomes one row of small integers. Repeated text (IP addresses,
routes, user agents, app names) is stored once in a lookup table and referred to by
number, so a row costs a few dozen bytes instead of the ~250 bytes of the raw line.
All views, filtered or not, are then ordinary SQL queries.

Tables
------
- apps, ips, routes, uas: lookup tables (text -> small integer id).
- files: one row per distinct log file, identified by a fingerprint of its first line
  (see ingest.py for why), with how many bytes of it have been read so far.
- paths: the last size and modification time seen at each path on disk, so a scan can
  skip files that haven't changed without opening them.
- junk_log_counts: the nginx junk logs, as counts rather than lines: how many lines
  each IP had in each junk log file on each day. nginx already called these lines junk,
  and they are most of all lines, so storing each one would make the database several
  times bigger for detail nobody looks at. The counts still feed the junk column, the
  junk charts, the IP filter and the abuse report (utils/analyze.py).
- requests: one row per access-log line. Columns:
    ts        Unix time of the request (seconds, UTC)
    app_id    which app (prod and stg are separate apps, e.g. "hansel-stg")
    ip_id     client IP
    route_id  path without its query string (NULL for lines we couldn't fully parse)
    ua_id     user agent (NULL when unknown)
    status    HTTP status code
    req_ms    nginx $request_time in milliseconds (NULL when missing)
    junk      0 = real traffic, anything else = junk, and why: 2 probe or blocked
              network, 3 bot, 4 ignored robots.txt, 5 outdated browser, 6 search
              engine (see
              primary_junk_definitions.py; 1, the nginx junk log, lives in junk_log_counts)
    ref       where the referer pointed: 0 nowhere, 1 the same site, 2 another site
              (kept because the robots.txt rule needs it)
    file_id   which log file the line came from
    offset    byte offset of the line in that file, so the logs view can show the
              original line exactly
    h         32-bit hash of the raw line, used to skip lines that were already read
              from another file (the old reshard/sync cycle left duplicates on disk)

Indexes
- (app_id, ts, junk): finds an app's date range, and counts junk per day without
  touching the table itself.
- requests_traffic: the same, but holding only real traffic (junk = 0) and carrying
  every column the Requests view counts. Most lines are junk, so the Requests view
  reads this much smaller index instead of the whole table. (SQLite uses it only when
  a query says "junk = 0" literally, which queries.py always does.)
- (ip_id, ts): makes "show me this IP" instant.
- meta: small key/value settings (layout version, rules fingerprint, ingest progress,
  last run time).

Changing the layout
-------------------
The database only ever holds what the logs say, so when its layout changes (a new
column), the importer throws the stored requests away and reads every log again, rather
than patching old rows that lack the new information. SCHEMA_VERSION says which layout
the code expects; discard_if_old() does the rest.
"""

import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS apps   (id INTEGER PRIMARY KEY, name  TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS ips    (id INTEGER PRIMARY KEY, ip    TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS routes (id INTEGER PRIMARY KEY, route TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS uas    (id INTEGER PRIMARY KEY, ua    TEXT NOT NULL UNIQUE);

CREATE TABLE IF NOT EXISTS files (
    id          INTEGER PRIMARY KEY,
    fingerprint TEXT    NOT NULL UNIQUE,
    app_id      INTEGER NOT NULL,
    source      INTEGER NOT NULL,          -- 0 access log, 1 junk log
    path        TEXT    NOT NULL,          -- where it was last seen, relative to the data dir
    bytes_read  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS paths (
    path     TEXT PRIMARY KEY,
    size     INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS requests (
    ts       INTEGER NOT NULL,
    app_id   INTEGER NOT NULL,
    ip_id    INTEGER NOT NULL,
    route_id INTEGER,
    ua_id    INTEGER,
    status   INTEGER NOT NULL,
    req_ms   INTEGER,
    junk     INTEGER NOT NULL,
    ref      INTEGER NOT NULL DEFAULT 0,
    file_id  INTEGER NOT NULL,
    offset   INTEGER NOT NULL,
    h        INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS requests_app_ts_junk ON requests(app_id, ts, junk);
CREATE INDEX IF NOT EXISTS requests_traffic ON requests(app_id, ts, status, req_ms, ip_id, ua_id, route_id)
    WHERE junk = 0;
CREATE INDEX IF NOT EXISTS requests_ip_ts ON requests(ip_id, ts);

CREATE TABLE IF NOT EXISTS junk_log_counts (
    file_id INTEGER NOT NULL,
    app_id  INTEGER NOT NULL,
    day     INTEGER NOT NULL,              -- days since 1970-01-01 (UTC)
    ip_id   INTEGER NOT NULL,
    n       INTEGER NOT NULL,
    PRIMARY KEY (file_id, day, ip_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS junk_log_app_day ON junk_log_counts(app_id, day, ip_id, n);

CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""


def connect(db_path, readonly=False):
    """
    Open the database. The web app opens it read-only; only the ingester writes.

    WAL mode lets the web app read while the ingester writes, without either waiting.
    Opening it for writing first throws away a database made by an older layout (see
    discard_if_old), so the caller always gets the current layout.
    """
    db_path = Path(db_path)
    if readonly:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=30)
    else:
        discard_if_old(db_path)
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(db_path, timeout=30)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.executescript(SCHEMA)
        if get_meta(conn, "schema_version") is None:  # a new file
            set_meta(conn, "schema_version", SCHEMA_VERSION)
            conn.commit()
    conn.execute("PRAGMA cache_size=-65536")  # 64 MB page cache
    return conn


SCHEMA_VERSION = "3"  # 2: added requests.ref; 3: junk logs stored as counts


def discard_if_old(db_path):
    """
    If the database file was made by an older layout, delete it (with its -wal and -shm
    files), so that the importer starts a new one and reads every log again. Returns
    True if it deleted one. Only the ingester calls this, while holding its lock.

    Deleting the files, rather than emptying the tables inside, needs no free disk
    space: SQLite writes every change to a page into the WAL first, so emptying a big
    table on a nearly full disk fails with "database or disk is full". The web app opens
    the database afresh for each page, so it simply finds the new file.
    """
    db_path = Path(db_path)
    if not db_path.exists():
        return False
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=30)
        try:
            version = get_meta(conn, "schema_version")
        finally:
            conn.close()
    except sqlite3.OperationalError:  # no meta table: older than any layout version
        version = None
    if version == SCHEMA_VERSION:
        return False
    for suffix in ("", "-wal", "-shm"):
        Path(f"{db_path}{suffix}").unlink(missing_ok=True)
    return True


def get_meta(conn, key, default=None):
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return row[0] if row else default


def set_meta(conn, key, value):
    conn.execute(
        "INSERT INTO meta(key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, str(value)),
    )


class Lookup:
    """
    Maps text values (an IP, a route, a user agent, an app name) to their integer ids,
    inserting new values as needed. Keeps an in-memory cache so most lookups never
    touch the database. The cache is emptied when it grows past `max_cached` entries,
    which bounds memory when a crawler floods us with millions of distinct IPs.
    """

    def __init__(self, conn, table, column, max_cached=300_000):
        self.conn = conn
        self.table = table
        self.column = column
        self.max_cached = max_cached
        self.cache = {}

    def id_for(self, value):
        if value is None:
            return None
        cached = self.cache.get(value)
        if cached is not None:
            return cached
        row = self.conn.execute(
            f"SELECT id FROM {self.table} WHERE {self.column} = ?", (value,)
        ).fetchone()
        if row:
            value_id = row[0]
        else:
            value_id = self.conn.execute(
                f"INSERT INTO {self.table}({self.column}) VALUES (?)", (value,)
            ).lastrowid
        if len(self.cache) >= self.max_cached:
            self.cache.clear()
        self.cache[value] = value_id
        return value_id
