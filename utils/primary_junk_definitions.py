"""
The junk rules: which requests count as junk, meaning they weren't made by a person
using one of the apps.

Each request gets one label (the requests.junk column), the first of these that fits,
in this order:

  1 NGINX         nginx already sent the line to the app's junk log
  2 PROBE         a path only scanners ask for (.env, .git, .php, ...), or an IP inside
                  one of the networks we have decided to block
  6 SEARCH_ENGINE the user agent names a search engine's crawler (Googlebot, Bingbot,
                  ...). Kept apart from other bots so you can see whether the search
                  engines reach the apps. The user agent isn't checked against the
                  search engine's own addresses, so a fake Googlebot counts here too.
  3 BOT           the user agent says it's any other bot, crawler or script
                  (SERankingBacklinksBot, python-requests, curl, ...), or is empty
  4 ROBOTS        a path the app's robots.txt forbids, requested without a referer from
                  the same site. A person reaches such a page by clicking a link on the
                  site, which sends one; a crawler that ignores robots.txt doesn't.
  5 OLD_BROWSER   a browser version about a year or more out of date at the time of the
                  request, requested without a referer from the same site. Chrome, Edge
                  and Firefox update themselves, so few people run a year-old version;
                  scrapers copy old user agent strings and keep them for years. Some
                  people do, though (Chrome 109 is the last for Windows 7, and Android
                  in-app browsers lag behind), and a person clicking around the site
                  sends a same-site referer, so those requests stay traffic.
  7 NOT_FOUND     a 404, requested without a referer from the same site. Mostly
                  scanners guessing at pages and links to pages that no longer exist. A
                  404 reached by clicking a link on the site stays traffic, because that
                  is a broken link worth fixing.

Changing a rule here (or a robots file in static/robots) is all it takes. The ingester
notices that the rules changed (it keeps a fingerprint of them in the database) and
relabels every stored request against the new rules, in place. No log file is ever
rewritten.

Paths are matched without their query string.
"""

import datetime
import hashlib
import ipaddress
import pathlib
import re
from urllib.robotparser import RobotFileParser

# --- The labels -----------------------------------------------------------------------

TRAFFIC, NGINX, PROBE, BOT, ROBOTS, OLD_BROWSER, SEARCH_ENGINE, NOT_FOUND = 0, 1, 2, 3, 4, 5, 6, 7

# Short names, for the page and the logs view.
REASONS = {
    NGINX: "nginx junk log",
    PROBE: "probes",
    SEARCH_ENGINE: "search engines",
    BOT: "bots",
    ROBOTS: "ignored robots.txt",
    OLD_BROWSER: "outdated browsers",
    NOT_FOUND: "not found",
}

# The status code of a page that doesn't exist (rule 7).
NOT_FOUND_STATUS = 404

# --- 2: probes and blocked networks ---------------------------------------------------

# Networks whose traffic is treated as junk.
BLOCKED_CIDRS = [
    "146.174.0.0/16",
    "202.76.0.0/16",
    "8.160.0.0/16",
    "47.82.0.0/16",
    "47.79.51.0/24",
]

# Paths that only scanners and probes ask for.
JUNK_PROBE_PATTERNS = [
    r"\.git(/|$)",
    r"(^|/)\.env",
    r"/(env|git|config|configs|conf|settings|production|app|home)\.zip$",
    r"\.php$",
    r"/cgi-bin/",
    r"phpinfo",
    r"^/(wp|wordpress)(/|-(admin|content|includes|json))",  # WordPress, which none of the apps run
    # Secrets and backups left lying around: config files, credentials, database dumps.
    r"^/(credentials|config|settings|appsettings(\.[\w-]+)?)\.(json|ya?ml)$",
    r"^/credentials$",
    r"^/env\.js$",
    r"\.(sql|bak)$",
    r"(^|/)\.s3cfg$",
    r"(^|/)\.aws/",
    r"(^|/)\.docker/",
    r"(^|/)docker-compose\.ya?ml$",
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


# --- 3: bots that say so --------------------------------------------------------------

# Words that only appear in the user agents of bots, crawlers and scripts. Matched
# anywhere in the user agent, ignoring case. "bot" alone covers most crawlers
# (Googlebot, bingbot, GPTBot, ClaudeBot, AhrefsBot, SERankingBacklinksBot, ...).
BOT_UA_PATTERNS = [
    r"bot(?!tom)",          # ...bot, but not "Bottom"
    r"crawl", r"spider", r"slurp", r"scrap", r"archiver", r"indexer",
    r"facebookexternalhit", r"meta-externalagent", r"bytespider", r"semrush",
    r"python", r"curl/", r"wget", r"httpx", r"http-?client", r"okhttp", r"go-http",
    r"java/", r"libwww", r"perl", r"ruby", r"axios", r"node-fetch", r"undici",
    r"powershell", r"headless", r"phantomjs", r"selenium", r"playwright", r"puppeteer",
    r"zgrab", r"masscan", r"nmap", r"nuclei", r"censys", r"xpanse", r"l9explore",
    r"scanner", r"scanning", r"survey", r"ntrip", r"pathscan", r"crusader",
    r"^wordpress/",         # another WordPress site fetching a page (pingbacks, previews)
    r"^node(/|$)",          # Node.js's own fetch
    r"^mozilla/5\.0$",      # "Mozilla/5.0" and nothing else: a script pretending
    r"^\\x22",              # starts with an escaped quote: a broken script
    r"applewebkit/[\d.]+\s*$",  # cut off after AppleWebKit: every real browser goes on
                                # with "(KHTML, like Gecko)" and its own name
]
# Phones whose name contains "bot" (the Cubot brand) are people.
NOT_BOT_UA_PATTERNS = [r"cubot"]

BOT_UA_REGEX = re.compile("|".join(BOT_UA_PATTERNS), re.IGNORECASE)
NOT_BOT_UA_REGEX = re.compile("|".join(NOT_BOT_UA_PATTERNS), re.IGNORECASE)


# Search engines' crawlers, by the names in their user agents.
SEARCH_ENGINE_UA_PATTERNS = [
    r"googlebot", r"google-inspectiontool", r"storebot-google", r"adsbot-google",
    r"bingbot", r"bingpreview", r"msnbot", r"duckduckbot", r"applebot", r"yandex(bot|\.com/bots)",
    r"baiduspider", r"petalbot", r"qwantbot", r"seznambot", r"yeti/",  # Yeti: Naver
]
SEARCH_ENGINE_UA_REGEX = re.compile("|".join(SEARCH_ENGINE_UA_PATTERNS), re.IGNORECASE)


def ua_label(ua):
    """SEARCH_ENGINE or BOT for a crawler's or script's user agent, else None."""
    if ua is not None and SEARCH_ENGINE_UA_REGEX.search(ua):
        return SEARCH_ENGINE
    return BOT if is_bot_ua(ua) else None


def is_bot_ua(ua) -> bool:
    """True if the user agent names a bot or a script, or is missing."""
    if ua is None:
        return False  # the line couldn't be parsed far enough to know
    ua = ua.strip()
    if ua in ("", "-"):
        return True
    return bool(BOT_UA_REGEX.search(ua)) and not NOT_BOT_UA_REGEX.search(ua)


# --- 4: crawlers that ignore robots.txt -----------------------------------------------

# One robots file per prod app, named <app>.robots.txt. Staging and dev copies of an
# app use the prod app's file.
ROBOTS_DIR = pathlib.Path(__file__).resolve().parent.parent / "static" / "robots"


def load_robots(robots_dir=None):
    """({app name: RobotFileParser}, the files' names and text) from <app>.robots.txt files
    in robots_dir (default: ROBOTS_DIR, read at call time so tests can point it elsewhere)."""
    parsers, texts = {}, []
    for path in sorted(pathlib.Path(robots_dir or ROBOTS_DIR).glob("*.robots.txt")):
        text = path.read_text(encoding="utf-8", errors="replace")
        parser = RobotFileParser()
        parser.parse(text.splitlines())
        parsers[path.name[: -len(".robots.txt")]] = parser
        texts.append((path.name, text))
    return parsers, texts


def robots_forbid(parser, route, ua) -> bool:
    """True if this robots file forbids this user agent to fetch this path."""
    if parser is None or not route:
        return False
    return not parser.can_fetch(ua or "*", route)


# Where a request's referer points (the requests.ref column).
REF_NONE, REF_SAME_SITE, REF_OTHER_SITE = 0, 1, 2


def referer_kind(host: str, referer: str) -> int:
    """REF_SAME_SITE if the referer is a page on the host that was asked for (ignoring
    "www." and ports), REF_OTHER_SITE for any other referer, REF_NONE for none."""
    if not referer or referer == "-":
        return REF_NONE
    m = re.match(r"^[a-z][a-z0-9+.-]*://([^/?#]+)", referer, re.IGNORECASE)
    if not m:
        return REF_OTHER_SITE
    plain = lambda h: h.lower().split("@")[-1].split(":")[0].removeprefix("www.")
    return REF_SAME_SITE if plain(m.group(1)) == plain(host or "") else REF_OTHER_SITE


# --- 5: outdated browsers -------------------------------------------------------------

# Chrome (and Edge, Opera, Brave, which carry Chrome's number) and Firefox both release a
# new major version every 4 weeks. From one known release we can tell roughly which
# version was current on any day, and so how far behind a user agent's version is.
RELEASE_DAYS = 28
CHROME_ANCHOR = (133, datetime.date(2025, 2, 4))   # Chrome 133 came out Feb 4, 2025
FIREFOX_ANCHOR = (135, datetime.date(2025, 2, 4))  # and so did Firefox 135
# How many releases behind still counts as a person: 12 releases is about 11 months.
# The release calendar slips a little over the years, which this easily absorbs.
SLACK_RELEASES = 12
# Firefox's extended-support versions stay in use for over a year on purpose.
FIREFOX_ESR = {91, 102, 115, 128, 140, 153}
# Safari only updates with the operating system. Versions before 14 (2020) are scrapers'
# favourite fake iPhones ("iPhone OS 13_2_3 ... Version/13.0.3").
SAFARI_MIN = 14

_CHROME = re.compile(r"(?:Chrome|CriOS)/(\d+)\.")
_FIREFOX = re.compile(r"(?:Firefox|FxiOS)/(\d+)\.")
_SAFARI = re.compile(r"Version/(\d+)[.\d]* (?:Mobile/\S+ )?Safari/")
_EPOCH = datetime.date(1970, 1, 1)


def _seconds(d: datetime.date) -> int:
    return (d - _EPOCH).days * 86400


def stale_after(ua):
    """
    The Unix time after which this user agent's browser version counts as outdated, or
    None if it never does (not a browser we can date, or a version kept on purpose).
    0 means it is outdated whenever it's seen.
    """
    if not ua:
        return None
    m = _CHROME.search(ua)
    anchor = CHROME_ANCHOR if m else None
    if not m:
        m = _FIREFOX.search(ua)
        if m and int(m.group(1)) in FIREFOX_ESR:
            return None
        anchor = FIREFOX_ANCHOR if m else None
    if anchor:
        anchor_major, anchor_day = anchor
        # Outdated once the current version is more than SLACK_RELEASES ahead of it.
        releases_until_stale = int(m.group(1)) + SLACK_RELEASES - anchor_major
        return _seconds(anchor_day) + releases_until_stale * RELEASE_DAYS * 86400
    m = _SAFARI.search(ua)
    if m and int(m.group(1)) < SAFARI_MIN:
        return 0
    if "MSIE " in ua or "Trident/" in ua:  # Internet Explorer, retired in 2022
        return 0
    return None


def is_outdated(ua, ts) -> bool:
    limit = stale_after(ua)
    return limit is not None and ts > limit


# --- All rules together ---------------------------------------------------------------

def rules_fingerprint(robots_texts=None) -> str:
    """A short hash of the current rules, so the ingester can tell when they change."""
    if robots_texts is None:
        robots_texts = load_robots()[1]
    text = repr((
        BLOCKED_CIDRS, JUNK_PROBE_PATTERNS, SEARCH_ENGINE_UA_PATTERNS, BOT_UA_PATTERNS,
        NOT_BOT_UA_PATTERNS, robots_texts, "old browsers only without same-site referer",
        NOT_FOUND_STATUS,
        RELEASE_DAYS, CHROME_ANCHOR, FIREFOX_ANCHOR, SLACK_RELEASES, sorted(FIREFOX_ESR), SAFARI_MIN,
    ))
    return hashlib.sha1(text.encode()).hexdigest()[:16]
