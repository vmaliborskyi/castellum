# Benchmarks: Composite ML-DSA

Timings of the two composite signatures Archy uses (RFC 10073):
`MLDSA65-Ed25519-SHA512` (0x0501, every participant, till and owner) and
`MLDSA87-Ed448-SHAKE256` (0x0502, the registry roots). Castellum's pure-Dart
provider only; no platform crypto.

- **Version:** 1.0.0-dev.1 (commit 218c1b0), Dart 3.14.5, 2026-12-24.
- **Machine:** Intel Xeon server, 28 threads (other jobs were running; load
  average 5–10 out of 28). Every operation is single-threaded.
- **Method:** 5 warm-up runs, then 100 runs of each operation; median and
  95th percentile in milliseconds. Messages: 4 KiB and 100 KiB.
- **Workers:** `workerd` locally through Miniflare, the bundle compiled with
  dart2js (dart2wasm cannot run on Workers from Dart 3.14, see
  `tool/workers/run.mjs`). One operation per request; the median of an empty
  request (4.2 ms) is subtracted. This is wall time on our machine, not CPU
  time measured by Cloudflare.

Reproduce:

```
dart test tool/bench/composite_bench_test.dart -p vm      # node, chrome,
                                                          # -c dart2wasm
cd tool/workers && npm ci && node run.mjs bench 100
```

## Median (p95), ms

| Operation | VM | dart2js Node | dart2js Chrome | wasm Node | wasm Chrome | Workers (dart2js) |
|---|---|---|---|---|---|---|
| **0x0501** key generation | 11.5 (18.2) | 19 (20) | 18.5 (19.4) | 20.5 (21.5) | 20.7 (22.6) | 16.1 (20.9) |
| **0x0501** sign 4 KiB | 29.1 (47.6) | 53 (98) | 49.2 (72.9) | 52.6 (90.6) | 51.5 (80.2) | 44.7 (65.1) |
| **0x0501** verify 4 KiB | 14.8 (18.6) | 34 (35) | 33.4 (34.3) | 29.2 (35.0) | 28.9 (29.7) | 30.2 (33.6) |
| **0x0501** verify 100 KiB | 15.9 (16.3) | 84 (86) | 68.1 (70.0) | 34.5 (35.9) | 34.0 (34.6) | 66.5 (79.5) |
| **0x0502** key generation | 29.2 (34.9) | 70 (75) | 72.6 (76.8) | 52.8 (53.9) | 51.7 (52.6) | 65.4 (69.2) |
| **0x0502** sign 4 KiB | 65.3 (85.8) | 157 (199) | 157 (194) | 119 (168) | 121 (173) | 140 (169) |
| **0x0502** verify 4 KiB | 45.8 (46.8) | 133 (138) | 138 (143) | 89.1 (92.3) | 86.1 (87.7) | 125 (127) |
| **0x0502** verify 100 KiB | 74.0 (75.4) | 149 (155) | 152 (160) | 126 (134) | 121 (123) | 136 (146) |

Signing time varies more than verification: ML-DSA signing repeats until a
candidate passes its bounds (rejection sampling), so p95 is well above the
median by design.

## What it means for Archy

The goal set in the Archy plan was **at most 50 ms per verification** inside
a Worker; the hard limit of the paid Workers plan is 30 s of CPU per request.

- **0x0501, ordinary messages (4 KiB): 30 ms in Workers — within the goal.**
  This is the check every request makes (participants, tills, owners).
- **0x0501 over 100 KiB: 67 ms in Workers — above the goal.** The extra time is
  the SHA-512 pre-hash of the message under dart2js (64-bit arithmetic is
  emulated in JavaScript); under wasm the same check takes 34 ms.
- **0x0502 (registry roots): 125–136 ms in Workers — above the goal**, far
  below the 30 s limit. ML-DSA-87 and Ed448 are simply heavier.
- On the free Workers plan (10 ms CPU) none of the signatures would fit; the
  paid plan is required, as the Archy plan already assumes.

Recommendations (decided in Archy, not here):

1. Verify the registry (0x0502, ~100 KiB) once per registry version and keep
   the result in the isolate or in KV, instead of on every request: then the
   per-request cost is only the 0x0501 check, about 30 ms.
2. Keep payloads that are signed with 0x0501 small (a hash of a large
   document rather than the document), so the dart2js pre-hash stays cheap.
3. When Workers can run dart2wasm again (js-string builtins) or offer ML-DSA
   in WebCrypto without a flag, re-run `node run.mjs bench`: wasm already
   halves the 100 KiB check.
