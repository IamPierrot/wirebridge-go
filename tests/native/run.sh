#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
"${CC:-cc}" -std=gnu23 -O1 -g -fno-omit-frame-pointer -Wall -Wextra -Werror \
    -fsanitize=address,undefined -fno-sanitize-recover=all -Iinternal/native \
    tests/native/validate.c internal/native/validate.c -o "$tmp/validate"
ASAN_OPTIONS=detect_leaks=1 "$tmp/validate"
