#!/usr/bin/env bash
# build.sh - plain external-cheat build for Linux/macOS. No third-party libs.
# Requires a C++20 compiler (g++ 10+ or clang++ 13+).
set -eu
cd "$(dirname "$0")"

CXX="${CXX:-c++}"
if ! command -v "$CXX" >/dev/null 2>&1; then
    echo "[build] $CXX is not on PATH. Install g++ or clang++, or set CXX."
    exit 1
fi

echo "[build] $CXX -std=c++20 -O2 -Wall -Wextra -> external-cheat"
"$CXX" -std=c++20 -O2 -Wall -Wextra -Wpedantic -D_GNU_SOURCE \
    -o external-cheat main.cpp proc.cpp

echo "[build] ok: $(pwd)/external-cheat"
