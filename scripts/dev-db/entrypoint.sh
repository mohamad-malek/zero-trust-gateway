#!/bin/sh
# Container entrypoint wrapper for the local development database.
# Runs as root inside the container, before the official image entrypoint:
# installs the private files (see install-files.sh), then the official
# entrypoint drops to the "postgres" user and starts the server.
set -eu

/bin/sh /zt/config/install-files.sh

exec docker-entrypoint.sh "$@"
