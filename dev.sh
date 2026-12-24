#!/bin/sh
# Runs a command in the dev container: ./dev.sh ctest --test-dir build
set -eu
cd "$(dirname "$0")"
docker build -q -t canwhy-dev -f Dockerfile.dev . >/dev/null
exec docker run --rm --init -v "$PWD":/src canwhy-dev "$@"
