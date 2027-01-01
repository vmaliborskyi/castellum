#!/bin/bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Vitaliy Maliborskiy
#
# Compiles a small ML-DSA program with Dart AOT, disassembles it and lists
# the conditional jumps of the signing steps on secret data (the class of
# RUSTSEC-2026-0710 and RUSTSEC-2026-0707: a compiler turning constant-time
# code into branches). The per-polynomial steps must pass --strict; the
# rest is a report to read.
# Usage: tool/ct_audit/aot_mldsa.sh [dart-sdk-dir]   (x86-64 Linux, needs gcc, objdump)
set -eu
cd "$(dirname "$0")/../.."
SDK=${1:-$(dirname "$(dirname "$(readlink -f "$(command -v dart)")")")}
B=$SDK/bin
O=$(mktemp -d)
trap 'rm -rf "$O"' EXIT
[ -n "${KEEP:-}" ] && trap - EXIT && echo "listing: $O/m.dis"
cat > tool/ct_audit/_aot_mldsa_main.dart <<'DART'
import 'dart:typed_data';
import 'package:castellum/primitives.dart';
void main(List<String> args) {
  for (final p in [MlDsa.mlDsa44, MlDsa.mlDsa65, MlDsa.mlDsa87]) {
    final seed = Uint8List(32)..[0] = args.length;
    final (pk, sk) = p.keyPairFromSeed(seed);
    final mu = Uint8List(64)..[1] = args.length;
    final sig = p.signMu(sk, mu, Uint8List(32));
    print('${p.name} ${sig.length} ${p.verifyMu(pk, mu, sig)}');
  }
}
DART
"$B/dartaotruntime" "$B/snapshots/gen_kernel_aot.dart.snapshot" \
  --platform "$SDK/lib/_internal/vm_platform_strong.dill" --aot --tfa \
  --packages .dart_tool/package_config.json -o "$O/m.dill" tool/ct_audit/_aot_mldsa_main.dart
rm tool/ct_audit/_aot_mldsa_main.dart
"$B/utils/gen_snapshot" --snapshot-kind=app-aot-assembly --assembly="$O/m.S" "$O/m.dill"
gcc -c "$O/m.S" -o "$O/m.o"
objdump -d --no-show-raw-insn -M intel "$O/m.o" > "$O/m.dis"
echo "Dart: $("$B/dart" --version 2>&1)"
rc=0
for f in MlDsa._zRow MlDsa._hintRow MlDsa._packZ; do
  python3 tool/ct_audit/aot_jcc.py "$O/m.dis" "$f" --strict || rc=1
done
for f in MlDsa._signMu MlDsa._skDecode.polys _pack _unpack _ntt _invNtt; do
  python3 tool/ct_audit/aot_jcc.py "$O/m.dis" "$f" || true
done
[ $rc -eq 0 ] && echo "AOT ML-DSA: OK" || echo "AOT ML-DSA: FAIL"
exit $rc
