#!/usr/bin/env bash
# Builds web/rsa-wasm.js from rsa.cpp + rsa_web.cpp.
# Requires Emscripten: https://emscripten.org/docs/getting_started/downloads.html
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v em++ >/dev/null 2>&1; then
  echo "em++ not found. Install Emscripten and source its emsdk_env.sh first." >&2
  exit 1
fi

em++ -std=c++17 -O2 -fexceptions -I.. \
  ../rsa.cpp rsa_web.cpp \
  --no-entry \
  -sMODULARIZE=1 \
  -sEXPORT_NAME=createCipherVault \
  -sSINGLE_FILE=1 \
  -sENVIRONMENT=web,node \
  -sFILESYSTEM=0 \
  -sEXPORTED_FUNCTIONS='["_cv_keygen","_cv_encrypt","_cv_decrypt"]' \
  -sEXPORTED_RUNTIME_METHODS='["ccall"]' \
  -o rsa-wasm.js

echo "Built web/rsa-wasm.js"
