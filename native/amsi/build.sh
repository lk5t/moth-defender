#!/usr/bin/env bash
# Cross-compile the AMSI provider with MinGW-w64 (used for local checks; CI builds with MSVC).
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p ../../build/amsi
x86_64-w64-mingw32-g++ -O2 -shared -std=c++17 -municode -static -static-libgcc -static-libstdc++ \
  -o ../../build/amsi/MothAmsi.dll MothAmsi.cpp MothAmsi.def -lws2_32 -lole32 -luuid -ladvapi32
echo "built build/amsi/MothAmsi.dll"
