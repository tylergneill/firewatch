"""
Read-only queries behind the web UI.

Every function takes a `Scope`, which says which apps, which days and which filters
(IP, user agent, status) the page is looking at, and turns it into SQL conditions.

Junk vs. traffic: rows with junk = 0 are real traffic and feed every table and chart;
rows with junk > 0 only feed the junk column and the junk chart (and the logs view when
"include junk" is ticked). The nginx junk logs are kept only as counts per day and IP
(junk_log_counts), so they add to the junk column and charts but have no lines to show.

Days are UTC days, as in the log timestamps.
"""

import datetime
import gzip
from dataclasses import dataclass, field
from pathlib import Path

from utils.primary_junk_definitions import NGINX, REASONS

DAY = 86400
_EPOCH = datetime.date(1970, 1, 1)


def day_start(d: datetime.date) -> int:
    return (d - _EPOCH).days * DAY


def day_from_number(n: int) -> datetime.date:
    return _EPOCH + datetime.timedelta(days=n)


@dataclass
class Scope:
    apps: list                 # app names
    start: datetime.date       # first day, inclusive
    end: datetime.date         # last day, inclusive
    ip: str = None
    ua: str = None
    status: int = None
    _app_ids: dict = field(default_factory=dict)

    def resolve(self, conn):
        """Look up the ids of the selected apps (apps never seen in the logs get none)."""
        if self.apps:
            marks = ",".join("?" * len(self.apps))
            self._app_ids = dict(conn.execute(
                f"SELECT name, id FROM apps WHERE name IN ({marks})", self.apps).fetchall())
        return self

    @property
    def app_names_by_id(self):
        return {v: k for k, v in self._app_ids.items()}

    def where(self, junk=False, use_filters=True):
        """
        SQL conditions and parameters for this scope.
        junk=False: only real traffic; junk=True: only junk; junk=None: both.
        """
        ids = list(self._app_ids.values()) or [-1]
        clauses = [f"app_id IN ({','.join('?' * len(ids))})", "ts >= ?", "ts < ?"]
        params = ids + [day_start(self.start), day_start(self.end) + DAY]
        if junk is False:
            clauses.append("junk = 0")
        elif junk is True:
            clauses.append("junk > 0")
        if use_filters:
            if self.ip:
                clauses.append("ip_id = (SELECT id FROM ips WHERE ip = ?)")
                params.append(self.ip)
            if self.ua:
                clauses.append("ua_id = (SELECT id FROM uas WHERE ua = ?)")
                params.append(self.ua)
            if self.status is not None:
                clauses.append("status = ?")
                params.append(self.status)
        return " AND ".join(clauses), params

    def junk_log_where(self):
        """
        SQL conditions and parameters for junk_log_counts, or None when a user agent or
        status filter is set: the junk logs are kept only as counts per day and IP, so
        those two filters can't be applied to them.
        """
        if self.ua or self.status is not None:
            return None
        ids = list(self._app_ids.values()) or [-1]
        clauses = [f"app_id IN ({','.join('?' * len(ids))})", "day >= ?", "day <= ?"]
        params = ids + [day_start(self.start) // DAY, day_start(self.end) // DAY]
        if self.ip:
            clauses.append("ip_id = (SELECT id FROM ips WHERE ip = ?)")
            params.append(self.ip)
        return " AND ".join(clauses), params


def per_app_per_day(conn, scope, count_junk=True):
    """
    Per app and per day: requests, 2xx, 5xx, and junk requests.
    Feeds the Uptime bars, the Per App Per Day charts and the junk column.
    Returns {app: {date: {"total", "2xx", "5xx", "junk"}}}.

    "5xx" leaves out 503s. On these servers a 503 is nginx's rate limit turning a busy
    visitor away before the app sees the request, so it says nothing about the app's
    health.

    Two queries, so that each reads only an index: traffic from the traffic index,
    junk from the (app_id, ts, junk) index. Junk is the bulk of the lines, so the Uptime
    view, which doesn't show it, passes count_junk=False.
    """
    names = scope.app_names_by_id
    out = {app: {} for app in scope.apps}
    empty = {"total": 0, "2xx": 0, "5xx": 0, "junk": 0}

    where, params = scope.where(junk=False)
    for app_id, d, total, ok, err in conn.execute(f"""
            SELECT app_id, ts / {DAY} AS d, COUNT(*),
                   SUM(status BETWEEN 200 AND 299), SUM(status BETWEEN 500 AND 599 AND status != 503)
            FROM requests WHERE {where} GROUP BY app_id, d""", params):
        out[names[app_id]][day_from_number(d)] = {**empty, "total": total, "2xx": ok, "5xx": err}

    if not count_junk:
        return out
    where, params = scope.where(junk=True)
    for app_id, d, junk in conn.execute(
            f"SELECT app_id, ts / {DAY} AS d, COUNT(*) FROM requests WHERE {where} GROUP BY app_id, d", params):
        out[names[app_id]].setdefault(day_from_number(d), dict(empty))["junk"] = junk
    if (junk_log := scope.junk_log_where()):
        where, params = junk_log
        for app_id, d, junk in conn.execute(
                f"SELECT app_id, day, SUM(n) FROM junk_log_counts WHERE {where} GROUP BY app_id, day", params):
            out[names[app_id]].setdefault(day_from_number(d), dict(empty))["junk"] += junk
    return out


def junk_by_reason(conn, scope):
    """
    Per app, how many junk requests fall under each junk rule.
    Returns {app: {label: count}}, labels as in primary_junk_definitions.REASONS.
    Reads only the (app_id, ts, junk) index when no filter is set.
    """
    names = scope.app_names_by_id
    out = {app: {} for app in scope.apps}
    where, params = scope.where(junk=True)
    for app_id, label, count in conn.execute(
            f"SELECT app_id, junk, COUNT(*) FROM requests WHERE {where} GROUP BY app_id, junk", params):
        out[names[app_id]][label] = count
    if (junk_log := scope.junk_log_where()):
        where, params = junk_log
        for app_id, count in conn.execute(
                f"SELECT app_id, SUM(n) FROM junk_log_counts WHERE {where} GROUP BY app_id", params):
            out[names[app_id]][NGINX] = count
    return out


def status_counts(conn, scope):
    """{app: {status: count}} for real traffic."""
    where, params = scope.where()
    names = scope.app_names_by_id
    out = {app: {} for app in scope.apps}
    for app_id, status, n in conn.execute(
            f"SELECT app_id, status, COUNT(*) FROM requests WHERE {where} GROUP BY app_id, status", params):
        out[names[app_id]][str(status)] = n
    return out


def response_time_percentiles(conn, scope, percentiles):
    """
    {app: {p: milliseconds}}. Exact: the database counts how many requests took each
    whole number of milliseconds, and the percentiles are read off those counts.
    """
    where, params = scope.where()
    names = scope.app_names_by_id
    histograms = {app: [] for app in scope.apps}
    for app_id, ms, n in conn.execute(
            f"SELECT app_id, req_ms, COUNT(*) FROM requests WHERE {where} AND req_ms IS NOT NULL "
            f"GROUP BY app_id, req_ms ORDER BY app_id, req_ms", params):
        histograms[names[app_id]].append((ms, n))
    out = {}
    for app, hist in histograms.items():
        total = sum(n for _, n in hist)
        result = {}
        for p in percentiles:
            if not total:
                result[p] = 0
                continue
            # Same definition as before: the value at index int(p/100 * (n-1)) of the sorted list.
            target = int(p / 100 * (total - 1))
            seen = 0
            for ms, n in hist:
                seen += n
                if seen > target:
                    result[p] = ms
                    break
        out[app] = result
    return out


def unique_visitors(conn, scope):
    """{app: number of distinct IPs} for real traffic."""
    where, params = scope.where()
    names = scope.app_names_by_id
    out = {app: 0 for app in scope.apps}
    for app_id, n in conn.execute(
            f"SELECT app_id, COUNT(DISTINCT ip_id) FROM requests WHERE {where} GROUP BY app_id", params):
        out[names[app_id]] = n
    return out


def top_ips(conn, scope, n):
    """[(ip, count, {status: count})] for the n busiest IPs, busiest first."""
    where, params = scope.where()
    top = conn.execute(
        f"SELECT ip_id, COUNT(*) AS c FROM requests WHERE {where} GROUP BY ip_id ORDER BY c DESC LIMIT ?",
        params + [n]).fetchall()
    if not top:
        return []
    ids = [ip_id for ip_id, _ in top]
    marks = ",".join("?" * len(ids))
    text = dict(conn.execute(f"SELECT id, ip FROM ips WHERE id IN ({marks})", ids))
    statuses = {ip_id: {} for ip_id in ids}
    for ip_id, status, c in conn.execute(
            f"SELECT ip_id, status, COUNT(*) AS c FROM requests WHERE {where} AND ip_id IN ({marks}) "
            f"GROUP BY ip_id, status ORDER BY c DESC", params + ids):
        statuses[ip_id][str(status)] = c
    return [(text[ip_id], c, statuses[ip_id]) for ip_id, c in top]


def top_user_agents(conn, scope, n):
    """[(user agent, count)], busiest first."""
    where, params = scope.where()
    return conn.execute(f"""
        SELECT uas.ua, t.c FROM (
            SELECT ua_id, COUNT(*) AS c FROM requests WHERE {where} AND ua_id IS NOT NULL
            GROUP BY ua_id ORDER BY c DESC LIMIT ?) t
        JOIN uas ON uas.id = t.ua_id ORDER BY t.c DESC""", params + [n]).fetchall()


def top_routes(conn, scope, n):
    """
    The n busiest routes (counted over all selected apps), each split by app:
    [(route, app, count)], busiest route first, then busiest app within it.
    """
    where, params = scope.where()
    names = scope.app_names_by_id
    rows = conn.execute(f"""
        WITH per_app AS (
            SELECT route_id, app_id, COUNT(*) AS c FROM requests
            WHERE {where} AND route_id IS NOT NULL GROUP BY route_id, app_id),
        top AS (
            SELECT route_id, SUM(c) AS total FROM per_app GROUP BY route_id ORDER BY total DESC LIMIT ?)
        SELECT routes.route, per_app.app_id, per_app.c
        FROM per_app JOIN top USING (route_id) JOIN routes ON routes.id = per_app.route_id
        ORDER BY top.total DESC, per_app.c DESC""", params + [n]).fetchall()
    return [(route, names[app_id], c) for route, app_id, c in rows]


def log_lines(conn, scope, data_dir, limit, include_junk=False):
    """
    The most recent `limit` matching lines per app, oldest first, read back from the
    original log files. Returns ({app: [line, ...]}, {app: total matching}).
    """
    data_dir = Path(data_dir)
    names = scope.app_names_by_id
    lines, totals = {}, {}
    paths = dict(conn.execute("SELECT id, path FROM files"))
    for app in scope.apps:
        app_id = scope._app_ids.get(app)
        if app_id is None:
            lines[app], totals[app] = [], 0
            continue
        single = Scope([app], scope.start, scope.end, scope.ip, scope.ua, scope.status, {app: app_id})
        where, params = single.where(junk=None if include_junk else False)
        totals[app] = conn.execute(f"SELECT COUNT(*) FROM requests WHERE {where}", params).fetchone()[0]
        rows = conn.execute(
            f"SELECT file_id, offset, ts, junk FROM requests WHERE {where} "
            f"ORDER BY ts DESC, rowid DESC LIMIT ?", params + [limit]).fetchall()
        rows.reverse()
        lines[app] = _read_lines(data_dir, paths, rows)
    return lines, totals


def _read_lines(data_dir, paths, rows):
    """Fetch raw lines by (file, offset), opening each file once."""
    by_file = {}
    for i, (file_id, offset, _ts, _junk) in enumerate(rows):
        by_file.setdefault(file_id, []).append((offset, i))
    out = [None] * len(rows)
    for file_id, wanted in by_file.items():
        path = data_dir / paths.get(file_id, "")
        try:
            opener = gzip.open if path.name.endswith(".gz") else open
            with opener(path, "rb") as f:
                for offset, i in sorted(wanted):
                    f.seek(offset)
                    out[i] = f.readline().rstrip(b"\r\n").decode("utf-8", "replace")
        except OSError:
            pass
    for i, (_f, _o, ts, junk) in enumerate(rows):
        if out[i] is None:
            when = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc)
            out[i] = f"[{when:%d/%b/%Y:%H:%M:%S +0000}] (log file no longer on disk)"
        if junk:
            out[i] = f"JUNK ({REASONS.get(junk, junk)})  " + out[i]
    return out


def known_apps(conn):
    return [name for (name,) in conn.execute("SELECT name FROM apps ORDER BY name")]


def data_range(conn):
    """The UTC days of the oldest and newest stored requests, or None if there are none.

    One MIN and one MAX per app in each of requests and junk_log_counts, so each is a
    single step down an index rather than a scan of a whole table.
    """
    first, last = conn.execute(
        "SELECT MIN((SELECT MIN(ts) FROM requests WHERE app_id = apps.id)),"
        "       MAX((SELECT MAX(ts) FROM requests WHERE app_id = apps.id)) FROM apps"
    ).fetchone()
    first_day, last_day = conn.execute(
        "SELECT MIN((SELECT MIN(day) FROM junk_log_counts WHERE app_id = apps.id)),"
        "       MAX((SELECT MAX(day) FROM junk_log_counts WHERE app_id = apps.id)) FROM apps"
    ).fetchone()
    days = [ts // DAY for ts in (first, last) if ts is not None] + [d for d in (first_day, last_day) if d is not None]
    if not days:
        return None
    return day_from_number(min(days)), day_from_number(max(days))


def ingest_status(conn):
    """When the ingester last finished a pass, and how many files it still has to read."""
    meta = dict(conn.execute("SELECT key, value FROM meta"))
    last = int(meta["last_ingest"]) if "last_ingest" in meta else None
    return {"last_ingest": last, "files_pending": int(meta.get("files_pending", 0))}
