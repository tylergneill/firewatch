import pathlib
import os

# Where the nginx logs are (the container mounts /var/log/nginx here).
LOG_FILE_PATH = pathlib.Path(os.environ.get("FIREWATCH_DATA_DIR", "static/data"))
# The Firewatch database (the container mounts a host folder at static/cache so it survives redeploys).
DB_PATH = pathlib.Path(os.environ.get("FIREWATCH_DB_PATH", "static/cache/firewatch.db"))
# The path to the GeoLite2-City.mmdb file. This path should be mounted as a volume.
GEOIP_DATABASE_PATH = os.environ.get("GEOIP_DATABASE_PATH", "../firewatch-data-geoip-db/GeoLite2-City.mmdb")

# Apps shown in the selector, in this order. Apps found in the logs but missing here are
# shown too, after these, unless they are in IGNORED_APPS.
app_names = [
    "skrutable",
    "splitter-server",
    "vatayana",
    "panditya",
    "hansel",
    "kalpataru-grove",
]
app_names += [
    app_name + '-stg'
    for app_name in app_names
    if app_name != "splitter-server"
]

# Apps whose name ends in "-stg" or "-dev" are staging or dev copies of a prod app. They
# sit in their own rows of the app selector, hidden until asked for, are never selected
# by default, and use their prod app's robots.txt for the junk rules.
EXTRA_KINDS = [("stg", "Staging"), ("dev", "Dev")]


def app_kind(name):
    """'stg' or 'dev' for a staging or dev app, 'prd' for anything else."""
    for kind, _label in EXTRA_KINDS:
        if name.endswith(f"-{kind}"):
            return kind
    return "prd"


def base_name(name):
    """The prod app a staging or dev app belongs to: 'hansel-dev' -> 'hansel'."""
    kind = app_kind(name)
    return name if kind == "prd" else name[: -len(kind) - 1]


# Apps whose logs are never imported or shown. Firewatch's own traffic is mostly its
# owner looking at it, so it would only clutter the picker and the database.
IGNORED_APPS = {"firewatch", "firewatch-stg"}

HTTP_STATUS_CODES = {
    '200': 'OK',
    '201': 'Created',
    '202': 'Accepted',
    '204': 'No Content',
    '206': 'Partial Content',
    '301': 'Moved Permanently',
    '302': 'Found',
    '304': 'Not Modified',
    '400': 'Bad Request',
    '401': 'Unauthorized',
    '403': 'Forbidden',
    '404': 'Not Found',
    '405': 'Method Not Allowed',
    '444': 'No Response',
    '499': 'Client Closed Request',
    '500': 'Internal Server Error',
    '502': 'Bad Gateway',
    '503': 'Service Unavailable',
    '504': 'Gateway Timeout',
}
