"""
The Firewatch web UI.

Everything the page shows comes from the Firewatch database (see utils/db.py), which the
ingester keeps up to date in the background (see utils/ingest.py). This module only reads.

All page state lives in the URL: which apps, which days, which view, filters, Top N and
Tail N. There is no server-side session, so every link, bookmark and reload shows the
same thing, whichever gunicorn worker answers.

URL parameters
--------------
apps        comma-separated app names (default: all prod apps; the apps in IGNORED_APPS
            are never shown)
start_date  first day, YYYY-MM-DD, UTC (default: today; at most MAX_DAYS before end_date)
end_date    last day, YYYY-MM-DD, UTC (default: today)
view_mode   uptime | requests | logs (default: uptime)
top_n       rows in the Top N tables (default 20)
num_lines   lines per app in the Logs view (default 20)
ip, ua, status   filters, applied to every view
junk        1 to include junk lines in the Logs view
"""

import dataclasses
import datetime
import json
import os
import sqlite3
import time
from urllib.parse import urlencode

from flask import Flask, render_template, request

from utils import queries
from utils.constants import (
    DB_PATH, EXTRA_KINDS, HTTP_STATUS_CODES, IGNORED_APPS, LOG_FILE_PATH, app_kind, app_names as CONFIGURED_APPS,
    base_name,
)
from utils.geo import geo_for_ip
from utils.primary_junk_definitions import REASONS
from utils.queries import Scope

app = Flask(__name__)
app.debug = os.environ.get("FLASK_DEBUG") == "1"

PERCENTILES = [50, 75, 90, 95, 99]
MAX_DAYS = 3 * 366  # longest date range a page will show
STALE_DAYS = 31  # longest range opened on when there's no data for today (see index())
UPTIME_COLORS = {
    "no-activity": "No activity",
    "red": "Activity, but no 200s",
    "yellow": "High 5xx/2xx error ratio (>= 10%)",
    "green": "Healthy (5xx/2xx < 10%)",
    "blue": "Activity, 200s, and no 5xx errors (503s from the rate limit don't count)",
}


def find_app_version():
    with open(os.path.join(os.path.dirname(__file__), "VERSION"), encoding="utf8") as f:
        return f.readline().split("=")[1].strip().strip("'\"")


APP_VERSION = find_app_version()


@app.template_filter("commify")
def commify_filter(value):
    return "{:,}".format(value)


def bounded_int(text, default, low, high):
    try:
        value = int(text)
    except (TypeError, ValueError):
        return default
    return value if low <= value <= high else default


def parse_date(text, default):
    try:
        return datetime.date.fromisoformat(text)
    except (TypeError, ValueError):
        return default


def uptime_color(counts):
    """Colour of one day in the Uptime bars (same thresholds as before)."""
    if not counts or counts["total"] == 0:
        return "no-activity"
    if counts["2xx"] == 0:
        return "red"
    if counts["5xx"] == 0:
        return "blue"
    return "yellow" if counts["5xx"] / counts["2xx"] >= 0.1 else "green"


def open_db():
    """Open the database read-only, or return None if the ingester hasn't created it yet."""
    if not DB_PATH.exists():
        return None
    try:
        return sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=30)
    except sqlite3.OperationalError:
        return None


@app.route("/")
def index():
    args = request.args
    today = datetime.datetime.now(datetime.timezone.utc).date()

    conn = open_db()
    try:
        seen_apps = queries.known_apps(conn) if conn else []
    except sqlite3.OperationalError:  # the ingester has created the file but not the tables yet
        conn.close()
        conn, seen_apps = None, []
    # IGNORED_APPS are filtered here too, in case a database still holds their rows from
    # before they were ignored.
    all_apps = list(CONFIGURED_APPS) + [
        a for a in seen_apps if a not in CONFIGURED_APPS and a not in IGNORED_APPS
    ]
    prod_apps = sorted(a for a in all_apps if app_kind(a) == "prd")

    # Apps come either from the selector's checkboxes (apps=a&apps=b) or from links (apps=a,b).
    asked = [a for value in args.getlist("apps") for a in value.split(",")]
    selected = sorted({a for a in asked if a in all_apps}) or prod_apps
    # With no dates in the URL the page opens on today, unless the newest stored request
    # is older than that (a local run on the sample logs, or an importer that has stopped).
    # Then it opens on the stored data instead, up to its last STALE_DAYS days so that a
    # big database doesn't make the first page slow, and says so.
    opening = (today, today)
    if conn and not args.get("start_date") and not args.get("end_date"):
        stored = queries.data_range(conn)
        if stored and stored[1] < today:
            first, last = stored
            opening = (max(first, last - datetime.timedelta(days=STALE_DAYS - 1)), last)
    start = parse_date(args.get("start_date"), opening[0])
    end = parse_date(args.get("end_date"), opening[1])
    if end < start:
        start, end = end, start
    start = max(start, end - datetime.timedelta(days=MAX_DAYS - 1))
    view_mode = args.get("view_mode") if args.get("view_mode") in ("uptime", "requests", "logs") else "uptime"
    top_n = bounded_int(args.get("top_n"), 20, 1, 1000)
    num_lines = bounded_int(args.get("num_lines"), 20, 1, 10000)
    filter_ip = args.get("ip") or None
    filter_ua = args.get("ua") or None
    filter_status = args.get("status") if (args.get("status") or "").isdigit() else None
    include_junk = args.get("junk") == "1"

    # The current state, as it goes into links. link(**changes) builds a URL that keeps
    # everything else as it is; a change to None drops that parameter.
    state = {
        "apps": ",".join(selected), "start_date": start.isoformat(), "end_date": end.isoformat(),
        "view_mode": view_mode, "top_n": top_n, "num_lines": num_lines,
        "ip": filter_ip, "ua": filter_ua, "status": filter_status, "junk": "1" if include_junk else None,
    }

    def link(**changes):
        merged = {**state, **changes}
        return "/?" + urlencode({k: v for k, v in merged.items() if v not in (None, "")})

    # The selector table: one column per app, one row per kind (prod first, then the
    # kinds in EXTRA_KINDS that have any apps). Each cell holds that app's name for that
    # kind, or None where it has none (e.g. splitter-server has no staging).
    bases = sorted({base_name(a) for a in all_apps})
    app_rows = [
        {"kind": kind, "label": label,
         "cells": [(b if kind == "prd" else f"{b}-{kind}") if (b if kind == "prd" else f"{b}-{kind}") in all_apps else None
                   for b in bases]}
        for kind, label in [("prd", "Prod"), *EXTRA_KINDS]
    ]
    app_rows = [row for row in app_rows if any(row["cells"])]

    days = [start + datetime.timedelta(days=i) for i in range((end - start).days + 1)]
    context = dict(
        app_version=APP_VERSION, link=link, hidden_state=state,
        start_date=start.isoformat(), end_date=end.isoformat(),
        quick_dates=quick_date_links(link, start, end, today),
        app_rows=app_rows, selected_apps=selected,
        extras_label=" & ".join(label.lower() for kind, label in EXTRA_KINDS
                                 if any(row["kind"] == kind for row in app_rows)),
        extras_shown=any(app_kind(a) != "prd" for a in selected), selected_apps_json=json.dumps(selected),
        view_mode=view_mode, top_n=top_n, num_lines=num_lines,
        filter_ip=filter_ip, filter_ua=filter_ua, filter_status=filter_status, include_junk=include_junk,
        http_status_codes=HTTP_STATUS_CODES, percentiles_to_calculate=PERCENTILES,
        uptime_color_explanations=UPTIME_COLORS, ingest=None, now=int(time.time()),
        opened_on_stored=opening if opening != (today, today) else None,
    )
    if conn is None:
        return render_template("index.html", **context)

    # Only the selected view is computed, so switching to Uptime doesn't pay for the
    # Top N tables, and the Logs view doesn't pay for the charts.
    started = time.perf_counter()
    try:
        scope = Scope(selected, start, end, ip=filter_ip, ua=filter_ua,
                      status=int(filter_status) if filter_status else None).resolve(conn)
        context["ingest"] = queries.ingest_status(conn)
        if view_mode == "uptime":
            # The colours are about the mix of status codes, so a status filter would
            # leave only that one code and paint every active day blue. Uptime ignores it.
            daily = queries.per_app_per_day(conn, dataclasses.replace(scope, status=None), count_junk=False)
            context["uptime_data"] = {a: [(d, uptime_color(daily[a].get(d))) for d in days] for a in selected}
        elif view_mode == "requests":
            context.update(requests_view(conn, scope, days, top_n))
        else:
            app_logs, log_totals = queries.log_lines(conn, scope, LOG_FILE_PATH, num_lines, include_junk)
            context.update(app_logs=app_logs, log_totals=log_totals)
    finally:
        conn.close()
    context["query_seconds"] = time.perf_counter() - started
    return render_template("index.html", **context)


def requests_view(conn, scope, days, top_n):
    """Everything the Requests view shows."""
    selected = scope.apps
    daily = queries.per_app_per_day(conn, scope)
    requests_by_day = {a: [daily[a].get(d, {}).get("total", 0) for d in days] for a in selected}
    junk_by_day = {a: [daily[a].get(d, {}).get("junk", 0) for d in days] for a in selected}
    junk_counts = {a: sum(junk_by_day[a]) for a in selected}

    by_status = queries.status_counts(conn, scope)
    all_codes = sorted({code for counts in by_status.values() for code in counts}, key=int)
    app_counts = [{"name": a, "total": sum(by_status[a].values()), "statuses": by_status[a]} for a in selected]
    totals = {"total": sum(r["total"] for r in app_counts)}
    for code in all_codes:
        totals[code] = sum(r["statuses"].get(code, 0) for r in app_counts)

    # Junk broken down by the rule that caught it, with a column only for rules that
    # caught something.
    by_reason = queries.junk_by_reason(conn, scope)
    reasons = [(label, name) for label, name in REASONS.items()
               if any(by_reason[a].get(label) for a in selected)]
    junk_reason_rows = [{"name": a, "counts": by_reason[a]} for a in selected]
    junk_reason_totals = {label: sum(r["counts"].get(label, 0) for r in junk_reason_rows)
                          for label, _ in reasons}

    percentiles = queries.response_time_percentiles(conn, scope, PERCENTILES)
    visitors = queries.unique_visitors(conn, scope)
    return dict(
        requests_by_day_labels=json.dumps([d.isoformat() for d in days]),
        requests_by_day_data=json.dumps(requests_by_day),
        junk_requests_by_day_data=json.dumps(junk_by_day),
        junk_counts=junk_counts, total_junk_count=sum(junk_counts.values()),
        junk_reasons=reasons, junk_reason_rows=junk_reason_rows, junk_reason_totals=junk_reason_totals,
        app_counts=app_counts, app_counts_totals=totals, all_status_codes=all_codes,
        app_percentile_stats=[{"name": a, "percentiles": percentiles[a]} for a in selected],
        unique_visitor_counts=sorted(({"app": a, "count": visitors[a]} for a in selected),
                                     key=lambda x: x["count"], reverse=True),
        ip_counts=[{"ip": ip, "count": c, "status_summary": s, "geo": geo_for_ip(ip)}
                   for ip, c, s in queries.top_ips(conn, scope, top_n)],
        ua_counts=queries.top_user_agents(conn, scope, top_n),
        route_counts_list=[{"route": r, "app": a, "count": c} for r, a, c in queries.top_routes(conn, scope, top_n)],
    )


def quick_date_links(link, start, end, today):
    """
    Links for the Day / Week / Month buttons, worked out here in UTC so that the browser's
    own time zone can't shift them. "<" and ">" move the current range back or forward;
    the middle button jumps to today, this week (Sunday to Saturday) or this month.
    """
    def dates(a, b):
        return link(start_date=a.isoformat(), end_date=b.isoformat())

    def shift(days):
        step = datetime.timedelta(days=days)
        return dates(start + step, end + step)

    def month(year, mon):
        first = datetime.date(year + (mon - 1) // 12, (mon - 1) % 12 + 1, 1)
        following = datetime.date(first.year + first.month // 12, first.month % 12 + 1, 1)
        return dates(first, following - datetime.timedelta(days=1))

    sunday = today - datetime.timedelta(days=(today.weekday() + 1) % 7)
    return {
        "previous_day": shift(-1), "today": dates(today, today), "next_day": shift(1),
        "previous_week": shift(-7), "this_week": dates(sunday, sunday + datetime.timedelta(days=6)),
        "next_week": shift(7),
        "previous_month": month(start.year, start.month - 1), "this_month": month(today.year, today.month),
        "next_month": month(start.year, start.month + 1),
    }


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5071, debug=app.debug)
