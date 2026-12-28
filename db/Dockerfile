# PostgreSQL with current fixes. It runs as its own user from the start, so the root helper is not needed.
FROM postgres:16-alpine
RUN apk upgrade --no-cache && rm -f /usr/local/bin/gosu
USER postgres
