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
