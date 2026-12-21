#!/bin/sh
# Run from the repository root on an ARM64 Mac with Clang and SM8550Kit.
set -eu
kit=${SM8550KIT_DIR:-../SM8550Kit}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for test in wake log; do
    clang -O2 -fdeclspec -fshort-wchar -Wno-ignored-attributes -Wl,-dead_strip \
        -I"$kit/include" -Isrc "tests/${test}_host.c" -o "$tmp/$test"
    "$tmp/$test"
done
