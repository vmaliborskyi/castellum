#!/bin/bash
# Runs ct_timing in headless Chrome, dart2js and dart2wasm builds, from a
# local server with COOP/COEP (cross-origin isolated: finest timer).
# Usage: tool/timing/browser/run_chrome.sh [dart] [chrome] [only]; output on stdout.
set -u
cd "$(dirname "$0")/../../.."
D=${1:-dart}; CHROME=${2:-google-chrome}; ONLY=${3:-}
DEF=(); [ -n "$ONLY" ] && DEF=("-DCT_ONLY=$ONLY")
O=$(mktemp -d); PORT=18431
cp tool/timing/browser/js.html tool/timing/browser/wasm.html "$O/"
$D compile js -O2 "${DEF[@]}" tool/timing/ct_timing.dart -o "$O/ct.js" > /dev/null || exit 2
$D compile wasm -O2 "${DEF[@]}" tool/timing/ct_timing.dart -o "$O/ct.wasm" > /dev/null || exit 2
python3 tool/timing/browser/serve.py "$O" $PORT & SRV=$!
sleep 1
echo "Chrome: $($CHROME --version)"
for page in js wasm; do
  echo "== Chrome $page"
  LOG="$O/$page.log"
  "$CHROME" --headless=new --no-sandbox --disable-gpu --user-data-dir="$O/profile-$page" \
    --enable-logging=stderr --v=0 --remote-debugging-port=0 \
    "http://127.0.0.1:$PORT/$page.html" > /dev/null 2> "$LOG" & CH=$!
  for i in $(seq 1 1800); do
    grep -q 'CT-TIMING DONE' "$LOG" && break
    sleep 2
  done
  kill $CH 2>/dev/null; wait $CH 2>/dev/null
  # Console lines: ... CONSOLE(n)] "text", source: ...
  grep -a 'CONSOLE' "$LOG" | sed -E 's/.*CONSOLE[^"]*"(.*)", source:.*/\1/'
done
kill $SRV 2>/dev/null
rm -rf "$O"
