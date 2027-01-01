# dart2js audit of integer helpers on secret data

dart2js compiles `x >> k`, `x % m` and `x ~/ m` into helpers that branch
on the value of x (doc/CONSTANT_TIME.md, rule 2). In code on secret data
that is a timing leak even though the Dart source has no branch.

    tool/ct_audit/run.sh [path/to/dart]

* `all_tests.dart` imports every test, so dart2js keeps all library code;
  `run.sh` regenerates it on each run.
* `scan_js.py` finds the helper calls (and BigInt uses) in the compiled
  JavaScript and maps them to source lines of lib/src through the source
  map.
* `allowlist.txt` lists every hit with the reason it is safe. The scan
  fails on a hit that is not listed (a new or changed line) and reports
  entries that no longer match.

## AOT: conditional jumps in ML-DSA

    tool/ct_audit/aot_mldsa.sh [dart-sdk-dir]     (x86-64 Linux, gcc, objdump)

Compiles a small ML-DSA program with Dart AOT (gen_kernel + gen_snapshot
to assembly), disassembles it and classifies every conditional jump of
the signing steps on secret data with `aot_jcc.py`: stack and bounds
checks, Smi tag and overflow checks, write barriers and the like are the
runtime's own; `MlDsa._zRow`, `MlDsa._hintRow` and `MlDsa._packZ` may have
nothing else but their loop bound (`--strict`, the script fails
otherwise). The rest of signing is listed for reading. `KEEP=1` keeps the
listing. The class: RUSTSEC-2026-0710 and RUSTSEC-2026-0707, where a
compiler turned constant-time ML-DSA code into branches.

