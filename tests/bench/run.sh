#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
CGO_ENABLED=1 go test -tags wbbench -run '^$' -bench '^BenchmarkMMT$' -benchmem -benchtime 200ms -cpu 1 -count 5 ./internal/native "$@"
