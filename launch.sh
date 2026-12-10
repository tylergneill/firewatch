#!/bin/bash
# Local development: the log importer in the background and Flask's dev server in front.
# By default it reads the sample logs in static/data and writes static/cache/firewatch.db;
# set FIREWATCH_DATA_DIR / FIREWATCH_DB_PATH to point elsewhere.
export FLASK_APP=flask_app.py
export FLASK_DEBUG=1
python -m utils.ingest --watch &
trap "kill $!" EXIT
flask run -p 5071
