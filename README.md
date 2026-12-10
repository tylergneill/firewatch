# Firewatch

Firewatch is a traffic-analysis and defense tool layered on top of detailed Nginx access logs. It gives quick visibility into both human and non-human traffic and helps surface abusive crawlers early enough to block them before they drag an app down.

## Conceptual Overview

Everything starts at the Nginx + logrotate layer. Nginx fast-fails obviously irrelevant or hostile requests (e.g. `.php`, `.git`, `.env`) as 444s, so each app produces **two** log streams:
- an **access** log for traffic that reached the app, and
- a **junk** log for traffic fast-failed at the Nginx boundary.

Firewatch runs on the server next to those logs. A background importer reads them into one SQLite database, and the web UI answers every question from that database.

When abusive crawlers are active, access logs inflate and become harder to interpret. The UI still highlights the worst offenders quickly, since crawler behavior tends to cluster in related IP networks. Once those networks are identified, adding their CIDR ranges to Nginx (deny with 403) protects the app going forward, and adding them to `BLOCKED_CIDRS` in `utils/primary_junk_definitions.py` makes Firewatch count their past requests as junk too.

## How it works

```
/var/log/nginx  ──(importer, every minute)──►  firewatch.db  ──►  web UI
  *-app.access.log                               one row per          Uptime
  *-app.junk.log                                 log line             Requests
  *-archive/…/*.log-YYYY-MM-DD(.gz)                                   Logs
```

**The importer** (`utils/ingest.py`) runs inside the container, at low priority, once a minute.

- It reads only what's new: for each log file it remembers how many bytes it has read, and it skips files whose size and modification time haven't changed without opening them. A pass with nothing new takes milliseconds.
- It recognises a file by its first line, not its name, so logrotate renaming `x.log` to `archive/…/x.log-2025-11-14`, compressing it, or copy-truncating it doesn't make it read anything twice. Lines that appear in two files (left over from the old reshard/sync cycle) are counted once.
- The log files are never changed. Everything Firewatch knows is in the database.

**Junk** is either:
- a line from an Nginx junk log. These are most of all lines, so they are kept only as counts per day and IP: they show in the junk column, the junk chart and the abuse report, but the Logs view can't list them and their routes and user agents aren't kept. Lines repeated across two junk-log files are counted twice;
- or an access-log line that one of the rules in `utils/primary_junk_definitions.py` catches: probe paths and blocked networks, search engines' crawlers (counted on their own, so you can see whether they reach the apps), other bot user agents, and robots.txt-forbidden paths, browsers about a year out of date and 404s, all three only when visited without a link from the same site (a 404 reached from the site's own page is a broken link, so it stays traffic). The Requests view shows how much each rule caught. When you change the rules (or a robots.txt file) and restart, the importer relabels the stored requests to match, past ones included.

Everything else is real traffic.

**The database** (`utils/db.py`) stores each access-log line as a row of small numbers, with IPs, routes and user agents kept once in lookup tables. On the sample logs it comes to about an eighth of their size; how much it is on the server depends mostly on how big the access logs are. It lives on the server only, in the mounted cache folder (`static/cache/firewatch.db`). Nothing needs to be downloaded or synced. When its layout changes, the importer deletes it and reads every log again.

**The web UI** (`flask_app.py`, `utils/queries.py`) only reads. All of its state (apps, dates, view, filters, Top N, Tail N) is in the URL, so links, bookmarks and reloads always show the same thing. Days are UTC days.

## The abuse report

The old offline analytics (`generate_traffic_analytics` + `summarize_traffic_analytics`) are now one command that reads the database:

```bash
docker exec firewatch python -m utils.analyze                # the tables
docker exec firewatch python -m utils.analyze --ratios       # + restricted-path ratio spread
docker exec firewatch python -m utils.analyze --write-tags   # + the two tag files, in the cache folder
```

It groups IPs into already banned, not yet banned (seen in a junk log) and access only, with lone IPs and /24 or /64 networks ranked by junk probes plus robots.txt violations. robots.txt rules are read from `static/robots/<app>.robots.txt`; apps without a file there never count as restricted. See the top of `utils/analyze.py` for every option.

## Running it

### On the server

The container needs three folders mounted:

| In the container | On the server | |
|---|---|---|
| `/app/static/data` | `/var/log/nginx` | the logs (read only) |
| `/app/static/cache` | a folder of its own | where `firewatch.db` lives (writable by the container's user) |
| `/data/geoip` | the folder with `GeoLite2-City.mmdb` | with `-e GEOIP_DATABASE_PATH=/data/geoip/GeoLite2-City.mmdb` |

On first start the importer reads every log on disk; the page shows "importing: N files left" until it has caught up, and is usable meanwhile. After that it keeps up on its own.

If prod and stg containers share one cache folder, only one of them imports at a time; the other waits and takes over if the first stops.

### Locally

```bash
make run        # builds and runs the stg image against the sample logs in static/data
./launch.sh     # the same without Docker (importer + Flask dev server) on port 5071
```

To look at other logs locally, point `LOCAL_DATA_PATH` (for `make run`) or `FIREWATCH_DATA_DIR` (for `launch.sh`) at a folder laid out like `/var/log/nginx`.

### GeoIP database

IP locations come from the free MaxMind GeoLite2 City database. Sign up at [MaxMind](https://www.maxmind.com/en/geolite2/signup), download `GeoLite2-City.mmdb`, and put it in `../firewatch-data-geoip-db/` next to this project (the Makefile mounts that folder). Without it, the location column shows "Error" and everything else works.

## Files

- `flask_app.py`: the web UI.
- `templates/index.html`, `static/web/`: the page, its script and styles.
- `utils/ingest.py`: the importer.
- `utils/db.py`: the database layout.
- `utils/queries.py`: the queries behind each part of the page.
- `utils/analyze.py`: the abuse report.
- `utils/primary_junk_definitions.py`: the junk rules.
- `utils/geo.py`: IP locations.
- `utils/constants.py`: paths, app list, HTTP status names.
