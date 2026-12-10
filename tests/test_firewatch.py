"""
Tests for the importer and the web page.

Run with:  make test   (or: python -m unittest discover tests)

The importer tests build small logs in a temporary folder and walk them through what
logrotate does to files on the server (appends, half-written lines, renaming, gzip,
copytruncate, rewrites), checking after each step that every line is counted once.
The page tests import the sample logs in static/data and render every view.
"""

import datetime
import gzip
import os
import re
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

from utils import db
from utils.ingest import Ingester

REPO = Path(__file__).resolve().parent.parent


def line(i, ip="1.2.3.4", route="/x"):
    """One access-log line; i makes it unique (it sets the time and query string)."""
    return (f'a.info 443 {ip} - - [14/Nov/2025:00:{i // 60 % 60:02d}:{i % 60:02d} +0000] '
            f'"GET {route}?q={i} HTTP/1.1" 200 12 "-" "UA {i % 3}" 0.0{i % 10}\n')


def lines(numbers):
    return "".join(line(i) for i in numbers)


class ImporterTest(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.data = self.tmp / "data"
        (self.data / "app1-archive" / "access").mkdir(parents=True)
        self.live = self.data / "app1-app.access.log"
        self.archive = self.data / "app1-archive" / "access"
        self.db_path = self.tmp / "firewatch.db"

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def ingest(self):
        """Run one importer pass and return how many requests the database holds."""
        conn = db.connect(self.db_path)
        Ingester(conn, self.data).run_once()
        count = conn.execute("SELECT COUNT(*) FROM requests").fetchone()[0]
        conn.close()
        return count

    def test_appends_and_half_written_lines(self):
        self.live.write_text(lines(range(100)))
        self.assertEqual(self.ingest(), 100)
        with self.live.open("a") as f:
            f.write(lines(range(100, 150)))
            f.write(line(150)[:20])           # nginx mid-write
        self.assertEqual(self.ingest(), 150)
        with self.live.open("a") as f:
            f.write(line(150)[20:])
        self.assertEqual(self.ingest(), 151)

    def test_rename_then_gzip(self):
        self.live.write_text(lines(range(10)))
        self.assertEqual(self.ingest(), 10)
        rotated = self.archive / "app1-app.access.log-2025-11-14"
        os.rename(self.live, rotated)
        with rotated.open("a") as f:           # nginx still writing to the old file
            f.write(line(10))
        self.live.write_text(lines(range(20, 25)))
        self.assertEqual(self.ingest(), 16)
        with rotated.open("rb") as src, gzip.open(f"{rotated}.gz", "wb") as dst:
            shutil.copyfileobj(src, dst)
        rotated.unlink()
        self.assertEqual(self.ingest(), 16)

    def test_copytruncate(self):
        self.live.write_text(lines(range(10)))
        self.assertEqual(self.ingest(), 10)
        shutil.copy(self.live, self.archive / "app1-app.access.log-2025-11-14")
        self.live.write_text("")
        self.assertEqual(self.ingest(), 10)
        self.live.write_text(line(50))
        self.assertEqual(self.ingest(), 11)

    def test_same_lines_in_two_files_count_once(self):
        self.live.write_text(lines(range(10)))
        (self.archive / "app1-app.access.log-old-copy").write_text(line(5) + line(6) + line(99))
        self.assertEqual(self.ingest(), 11)

    def test_rewritten_file_is_read_again(self):
        archived = self.archive / "app1-app.access.log-2025-11-14"
        archived.write_text(lines(range(10)))
        self.assertEqual(self.ingest(), 10)
        archived.write_text(line(0) + line(1))  # same first line, now shorter
        self.assertEqual(self.ingest(), 2)

    def test_offsets_point_at_the_original_lines(self):
        self.live.write_text(lines(range(30)))
        self.ingest()
        conn = sqlite3.connect(self.db_path)
        for path, offset, ts in conn.execute(
                "SELECT files.path, offset, ts FROM requests JOIN files ON files.id = file_id"):
            with open(self.data / path, "rb") as f:
                f.seek(offset)
                raw = f.readline().decode()
            when = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc)
            self.assertIn(f"[{when:%d/%b/%Y:%H:%M:%S} +0000]", raw)
        conn.close()

    def test_junk_logs_are_kept_as_counts(self):
        # A junk log adds counts per day and IP, never rows; a rewritten one is counted afresh.
        junk = self.data / "app1-app.junk.log"
        junk.write_text(lines(range(5)) + line(5, ip="5.6.7.8"))
        self.assertEqual(self.ingest(), 0)
        conn = sqlite3.connect(self.db_path)
        counts = lambda: conn.execute(
            "SELECT ips.ip, j.n FROM junk_log_counts j JOIN ips ON ips.id = j.ip_id ORDER BY ips.ip").fetchall()
        self.assertEqual(counts(), [("1.2.3.4", 5), ("5.6.7.8", 1)])
        junk.write_text(line(0) + line(1))  # same first line, shorter: rewritten
        self.ingest()
        self.assertEqual(counts(), [("1.2.3.4", 2)])
        conn.close()

    def test_ignored_apps_are_not_imported(self):
        (self.data / "firewatch-app.access.log").write_text(lines(range(5)))
        self.live.write_text(lines(range(3)))
        self.assertEqual(self.ingest(), 3)

    def test_junk_rules_beyond_probes(self):
        from utils import primary_junk_definitions as rules
        robots = self.tmp / "robots"
        robots.mkdir()
        (robots / "app1.robots.txt").write_text("User-agent: *\nDisallow: /private\n")
        chrome = lambda v: f"Mozilla/5.0 (Macintosh) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{v}.0.0.0 Safari/537.36"
        def entry(i, route="/x", ua=chrome(142), ref="-", status=200):
            return (f'app1.info 443 1.2.3.4 - - [14/Nov/2025:00:00:{i:02d} +0000] '
                    f'"GET {route} HTTP/1.1" {status} 12 "{ref}" "{ua}" 0.01\n')
        self.live.write_text(
            entry(1)                                                    # a person
            + entry(2, ua="Mozilla/5.0 (compatible; SERankingBacklinksBot/1.0)")
            + entry(3, ua="-")
            + entry(4, route="/private")                                # robots.txt, no referer
            + entry(5, route="/private", ref="https://www.app1.info/page")  # clicked a link
            + entry(6, route="/private", ref="https://elsewhere.org/")
            + entry(7, ua=chrome(108))                                  # three years old
            + entry(8, ua="Mozilla/5.0 (iPhone; CPU iPhone OS 13_2_3 like Mac OS X) AppleWebKit/605.1.15 "
                          "(KHTML, like Gecko) Version/13.0.3 Mobile/15E148 Safari/604.1")
            + entry(9, ua=chrome(109), ref="https://app1.info/page")      # Windows 7, clicking around
            + entry(10, ua="Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
            + entry(11, status=404)                                     # a missing page
            + entry(12, status=404, ref="https://app1.info/page"))      # a broken link on the site
        old_dir = rules.ROBOTS_DIR
        rules.ROBOTS_DIR = robots
        try:
            self.ingest()
            conn = db.connect(self.db_path)
            labels = [j for (j,) in conn.execute("SELECT junk FROM requests ORDER BY ts")]
            # Relabelling after a rule change must give the same labels as reading afresh.
            db.set_meta(conn, "rules_fingerprint", "old")
            conn.execute("UPDATE requests SET junk = 0")
            conn.commit()
            Ingester(conn, self.data).run_once()
            relabelled = [j for (j,) in conn.execute("SELECT junk FROM requests ORDER BY ts")]
            conn.close()
        finally:
            rules.ROBOTS_DIR = old_dir
        self.assertEqual(relabelled, labels)
        self.assertEqual(labels, [rules.TRAFFIC, rules.BOT, rules.BOT, rules.ROBOTS, rules.TRAFFIC,
                                  rules.ROBOTS, rules.OLD_BROWSER, rules.OLD_BROWSER, rules.TRAFFIC,
                                  rules.SEARCH_ENGINE, rules.NOT_FOUND, rules.TRAFFIC])

    def test_relabelling_matches_labelling_on_import(self):
        # Change the rules after import: the stored labels must come out the same as if the
        # lines had been read under the new rules.
        from utils import primary_junk_definitions as rules
        self.live.write_text(lines(range(5)) + line(9, route="/.env"))
        self.ingest()
        conn = db.connect(self.db_path)
        db.set_meta(conn, "rules_fingerprint", "old")
        conn.execute("UPDATE requests SET junk = 0")
        conn.commit()
        Ingester(conn, self.data).run_once()
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM requests WHERE junk = ?", (rules.PROBE,)).fetchone()[0], 1)
        conn.close()

    def test_an_old_database_is_read_again(self):
        # A database from before requests.ref existed is emptied and every log read again.
        self.live.write_text(lines(range(3)))
        conn = sqlite3.connect(self.db_path)
        conn.executescript("""
            CREATE TABLE requests (ts, app_id, ip_id, route_id, ua_id, status, req_ms, junk, file_id, offset, h);
            CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
            INSERT INTO requests VALUES (1, 1, 1, 1, 1, 200, 1, 0, 1, 0, 0);
        """)
        conn.close()
        self.assertEqual(self.ingest(), 3)

    def test_junk_rules_label_access_lines(self):
        self.live.write_text(line(1) + line(2, route="/.env") + line(3, route="/wp-login.php"))
        self.ingest()
        conn = sqlite3.connect(self.db_path)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM requests WHERE junk = 2").fetchone()[0], 2)
        conn.close()


    def test_probe_paths_and_script_user_agents(self):
        from utils import primary_junk_definitions as rules
        for route in ("/credentials.json", "/appsettings.Production.json", "/config.yaml", "/database.sql",
                      "/wp-config.php.bak", "/.s3cfg", "/.docker/config.json", "/docker-compose.yml",
                      "/_profiler/phpinfo", "/wp/", "/wordpress/", "/.aws/credentials", "/env.js"):
            self.assertTrue(rules.is_junk_probe(route), route)
        for route in ("/", "/docExplore", "/assets/config.json", "/textView"):
            self.assertFalse(rules.is_junk_probe(route), route)
        for ua in ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36", "WordPress/6.4.3; https://x.org",
                   "Mozilla/5.0 (compatible; pathscan/1.0)", "crusader-worker/1.0"):
            self.assertEqual(rules.ua_label(ua), rules.BOT, ua)
        chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
        self.assertIsNone(rules.ua_label(chrome))

    def test_503s_are_not_errors(self):
        # nginx's rate limit answers 503; Uptime shouldn't count that against the app.
        from utils import queries
        self.live.write_text(line(1) + line(2).replace(" 200 ", " 503 ") + line(3).replace(" 200 ", " 502 "))
        self.ingest()
        conn = db.connect(self.db_path)
        day = datetime.date(2025, 11, 14)
        scope = queries.Scope(["app1"], day, day).resolve(conn)
        counts = queries.per_app_per_day(conn, scope, count_junk=False)["app1"][day]
        conn.close()
        self.assertEqual((counts["total"], counts["2xx"], counts["5xx"]), (3, 1, 1))


class PageTest(unittest.TestCase):
    """Every view renders from the sample logs, and filters and links behave."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        db_path = cls.tmp / "firewatch.db"
        conn = db.connect(db_path)
        Ingester(conn, REPO / "static" / "data").run_once()
        conn.close()
        os.environ["FIREWATCH_DB_PATH"] = str(db_path)
        import importlib
        import utils.constants
        import flask_app
        importlib.reload(utils.constants)
        cls.flask_app = importlib.reload(flask_app)
        cls.client = cls.flask_app.app.test_client()
        cls.base = "start_date=2025-11-13&end_date=2025-11-16&apps=hansel,panditya"

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def get(self, query):
        response = self.client.get("/?" + query)
        self.assertEqual(response.status_code, 200, query)
        return response.get_data(as_text=True)

    def test_every_view_renders(self):
        for view in ("uptime", "requests", "logs"):
            self.get(f"view_mode={view}&{self.base}")
        self.get("")

    def test_bad_parameters_fall_back_to_defaults(self):
        self.get("view_mode=nonsense&start_date=garbage&top_n=abc&num_lines=-4&apps=nope")

    def test_counts_match_the_log_file(self):
        # Every line of the day's access log is either traffic (the Total column) or junk
        # caught by a rule (every junk reason but the nginx junk log).
        page = self.get(f"view_mode=requests&start_date=2025-11-14&end_date=2025-11-14&apps=hansel")
        text = re.sub(r"\s+", " ", re.sub("<[^>]+>", " ", page))
        on_disk = (REPO / "static/data/hansel-archive/access/hansel-app.access.log-2025-11-14").read_text()
        expected = sum(1 for l in on_disk.splitlines() if "14/Nov/2025" in l)
        total = int(re.search(r"Junk hansel ([\d,]+) ", text).group(1).replace(",", ""))
        headers = re.search(r"Junk by reason App (.*?) hansel", text).group(1)
        counts = re.search(r"Junk by reason App .*? hansel ([\d, ]+?) Per app", text).group(1).split()
        from utils.primary_junk_definitions import REASONS
        names = re.findall("|".join(re.escape(n) for n in REASONS.values()), headers)
        self.assertEqual(len(names), len(counts))
        by_rule = sum(int(c.replace(",", "")) for name, c in zip(names, counts) if name != "nginx junk log")
        self.assertEqual(total + by_rule, expected)

    def test_uptime_ignores_the_status_filter(self):
        # Filtered to one status, every active day would come out blue.
        days = lambda page: re.findall(r'class="status-day status-([a-z-]+)" title', page)
        unfiltered = days(self.get(f"view_mode=uptime&{self.base}"))
        self.assertTrue(unfiltered)
        self.assertEqual(days(self.get(f"view_mode=uptime&status=200&{self.base}")), unfiltered)

    def test_links_keep_the_view_and_filters(self):
        page = self.get(f"view_mode=requests&status=404&{self.base}")
        ua_link = re.search(r'href="(/\?[^"]*ua=[^"]+)"', page).group(1).replace("&amp;", "&")
        self.assertIn("view_mode=requests", ua_link)
        self.assertIn("status=404", ua_link)

    def test_opens_on_the_stored_data_when_there_is_none_for_today(self):
        # The sample logs run from Nov 13 to Nov 16, 2025, so with no dates the page opens on those days.
        page = self.get("view_mode=requests")
        self.assertIn('id="start_date" name="start_date" value="2025-11-13"', page)
        self.assertIn('id="end_date" name="end_date" value="2025-11-16"', page)
        self.assertIn("No data after Nov 16, 2025", page)
        # Dates in the URL are taken as they are, with no notice.
        page = self.get("start_date=2025-11-14&end_date=2025-11-14")
        self.assertNotIn("No data after", page)

    def test_staging_row_is_hidden_unless_a_staging_app_is_shown(self):
        self.assertIn('<tr class="extra-row" hidden>', self.get(self.base))
        self.assertNotIn('<tr class="extra-row" hidden>', self.get("apps=hansel-stg&start_date=2025-11-14"))

    def test_dev_apps_are_not_prod(self):
        from utils.constants import app_kind, base_name
        self.assertEqual((app_kind("skrutable-dev"), base_name("skrutable-dev")), ("dev", "skrutable"))
        self.assertEqual((app_kind("hansel-stg"), base_name("hansel-stg")), ("stg", "hansel"))
        self.assertEqual((app_kind("splitter-server"), base_name("splitter-server")), ("prd", "splitter-server"))

    def test_logs_are_capped(self):
        page = self.get(f"view_mode=logs&num_lines=5&{self.base}")
        self.assertRegex(page, r"latest 5 of [\d,]+ lines")


if __name__ == "__main__":
    unittest.main()
