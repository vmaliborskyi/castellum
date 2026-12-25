#!/bin/bash
# Runs the timing check on the VM, AOT, dart2js and dart2wasm; writes everything to stdout.
# Usage: tool/timing/run_all.sh [samples] [dart] [node]
set -u
cd "$(dirname "$0")/../.."
N=${1:-100000}; D=${2:-dart}; NODE=${3:-node}
O=$(mktemp -d)
echo "Dart: $($D --version 2>&1)"; echo "Node: $($NODE --version)"
echo "CPU: $(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2)"
echo "== VM (JIT)"; $D run tool/timing/ct_timing.dart $N
echo "== AOT"; $D compile exe tool/timing/ct_timing.dart -o $O/ct >/dev/null && $O/ct $N
echo "== dart2js -O2 (Node)"; $D compile js -O2 tool/timing/ct_timing.dart -o $O/ct.js >/dev/null && $NODE $O/ct.js
echo "== dart2wasm -O2 (Node)"; $D compile wasm -O2 tool/timing/ct_timing.dart -o $O/ct.wasm >/dev/null && $NODE tool/timing/run_wasm.mjs $O $N
rm -rf "$O"
