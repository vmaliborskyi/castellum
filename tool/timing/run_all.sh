#!/bin/bash
# Runs the timing check on the VM, AOT, dart2js and dart2wasm; writes everything to stdout.
# Usage: tool/timing/run_all.sh [scale] [dart] [node] [only: run the checks whose name contains it]
set -u
cd "$(dirname "$0")/../.."
N=${1:-1}; D=${2:-dart}; NODE=${3:-node}; ONLY=${4:-}
DEF=(); [ -n "$ONLY" ] && DEF=("-DCT_ONLY=$ONLY")
O=$(mktemp -d)
echo "Dart: $($D --version 2>&1)"; echo "Node: $($NODE --version)"
echo "CPU: $(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2)"
echo "== VM (JIT)"; $D run "${DEF[@]}" tool/timing/ct_timing.dart $N
echo "== AOT"; $D compile exe "${DEF[@]}" tool/timing/ct_timing.dart -o $O/ct >/dev/null && $O/ct $N
# dart2js output expects `self` (browsers, workers); in Node it is defined the way the test runner's preamble does
echo "== dart2js -O2 (Node)"; $D compile js -O2 "${DEF[@]}" tool/timing/ct_timing.dart -o $O/ct.js >/dev/null && { echo 'globalThis.self ??= globalThis;'; cat $O/ct.js; } > $O/ct_node.js && $NODE $O/ct_node.js
echo "== dart2wasm -O2 (Node)"; $D compile wasm -O2 "${DEF[@]}" tool/timing/ct_timing.dart -o $O/ct.wasm >/dev/null && $NODE tool/timing/run_wasm.mjs $O $N
rm -rf "$O"
