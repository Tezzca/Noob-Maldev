#!/bin/bash
# Usage: ./scripts/build.sh modules/04_process_injection/01_classic/classic_inject.cpp
set -e
FILE="$1"
NAME=$(basename "$FILE" .cpp)
OUT="build/debug/${NAME}.exe"

x86_64-w64-mingw32-g++ "$FILE" \
    -I common/include \
    -o "$OUT" \
    -static \
    -lws2_32 -lntdll \
    -Wall 2>&1

echo "[+] Built → $OUT"
