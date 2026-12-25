#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export CGO_ENABLED=1 GOWORK=off
for example in minimal external-consumer; do
    plugin=$work/$example.so
    (cd "examples/$example" && go build -mod=readonly -buildmode=c-shared -o "$plugin" .)
    nm -D --defined-only "$plugin" > "$work/symbols"
    for symbol in plugin_register plugin_describe plugin_version plugin_want_major plugin_want_minor; do
        grep -E " [TRD] $symbol$" "$work/symbols"
    done
    readelf -d "$plugin" > "$work/dynamic"
    grep -E 'NEEDED.*libwirebridge\.so\.1\]' "$work/dynamic"
    ldd "$plugin" > "$work/libs"
    grep 'libwireshark\.' "$work/libs"
    grep 'libwsutil\.' "$work/libs"
    if grep -E 'libzmq|not found' "$work/libs"; then exit 1; fi
done
