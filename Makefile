LOCAL_DATA_PATH = $(shell realpath $(dir $(lastword $(MAKEFILE_LIST)))static/data)
LOCAL_CACHE_PATH = $(shell realpath $(dir $(lastword $(MAKEFILE_LIST)))static/cache)
LOCAL_GEOIP_DB_PATH = $(shell realpath $(dir $(lastword $(MAKEFILE_LIST)))../firewatch-data-geoip-db)

# The logs default to the small sample in static/data; to look at other logs,
# e.g. LOCAL_DATA_PATH=/path/to/logs make run

# for temporary local builds
run:
	docker build . -f Dockerfile.stg -t firewatch-dev:debug
	docker run \
	  --rm \
	  -it \
	  -p 5071:5071 \
	  -v $(LOCAL_DATA_PATH):/app/static/data \
	  -v $(LOCAL_CACHE_PATH):/app/static/cache \
	  -v $(LOCAL_GEOIP_DB_PATH):/data/geoip \
	  -e GEOIP_DATABASE_PATH=/data/geoip/GeoLite2-City.mmdb \
	  --name firewatch-dev \
	  firewatch-dev:debug

# for official stg and prod builds uploaded to Docker Hub
# to use: VERSION={version} make run-official
run-official:
	docker run \
	  --rm \
	  -it \
	  -p 5070:5070 \
	  -v $(LOCAL_DATA_PATH):/app/static/data \
	  -v $(LOCAL_CACHE_PATH):/app/static/cache \
	  -v $(LOCAL_GEOIP_DB_PATH):/data/geoip \
	  -e GEOIP_DATABASE_PATH=/data/geoip/GeoLite2-City.mmdb \
	  tylergneill/firewatch-app:$(VERSION)

# runs the tests in tests/
test:
	python -m unittest discover tests
