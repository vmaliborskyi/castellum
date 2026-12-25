// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Timing check of ctEquals in the style of dudect (Reparaz, Balasch,
/// Verbauwhede, 2017): two classes of inputs are measured in random order
/// and compared with Welch's t-test. Class 0: the second input differs from
/// the first only in the last byte. Class 1: only in the first byte. Both
/// classes return false, so only where the difference sits changes. An
/// early-exit comparison shows a large |t| here; |t| below 4.5 means no difference was
/// detected at this number of measurements (not a proof of constant time).
///
/// Run the same file on every compiler:
///   dart run tool/timing/ct_timing.dart                 (VM, JIT)
///   dart compile exe tool/timing/ct_timing.dart -o t && ./t   (AOT)
///   dart compile js -O2 tool/timing/ct_timing.dart -o ct.js && node ct.js
///   dart compile wasm -O2 tool/timing/ct_timing.dart -o out/ct.wasm &&
///     node tool/timing/run_wasm.mjs out
/// Under dart2js `main` gets no arguments in Node; the sample count then
/// defaults to 20000. tool/timing/run_all.sh runs all four and writes a log.
library;

import 'dart:math';
import 'dart:typed_data';

import 'package:castellum/src/foundation/bytes.dart';

import 'clock_io.dart' if (dart.library.js_interop) 'clock_js.dart';

/// Control: the comparison a compiler might produce from ctEquals if it
/// optimised the loop into an early exit.
bool earlyExit(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

class Stats {
  final List<double> x = [];
  void add(double v) => x.add(v);

  /// Mean and variance after dropping the slowest [crop] share (interrupts,
  /// GC), as dudect does.
  (double, double, int) summary(double crop) {
    final s = List<double>.of(x)..sort();
    final n = (s.length * (1 - crop)).floor();
    var m = 0.0;
    for (var i = 0; i < n; i++) {
      m += s[i];
    }
    m /= n;
    var v = 0.0;
    for (var i = 0; i < n; i++) {
      v += (s[i] - m) * (s[i] - m);
    }
    return (m, v / (n - 1), n);
  }
}

double welch(Stats a, Stats b, double crop) {
  final (ma, va, na) = a.summary(crop);
  final (mb, vb, nb) = b.summary(crop);
  return (ma - mb) / sqrt(va / na + vb / nb);
}

int sink = 0;

void run(
  String name,
  bool Function(List<int>, List<int>) f,
  int len,
  int samples,
  int batch,
  Random rnd,
) {
  final a = Uint8List(len);
  for (var i = 0; i < len; i++) {
    a[i] = rnd.nextInt(256);
  }
  final last = Uint8List.fromList(a)..[len - 1] ^= 0x5a;
  final first = Uint8List.fromList(a)..[0] ^= 0x5a;
  final c0 = Stats(), c1 = Stats();
  // warm-up so that JIT tiers settle before measuring
  for (var i = 0; i < 20000; i++) {
    if (f(a, (i & 1) == 0 ? last : first)) sink++;
  }
  for (var s = 0; s < samples; s++) {
    final cls = rnd.nextInt(2);
    final b = cls == 0 ? last : first;
    final t0 = nowNs();
    for (var k = 0; k < batch; k++) {
      if (f(a, b)) sink++;
    }
    final dt = (nowNs() - t0) / batch;
    (cls == 0 ? c0 : c1).add(dt);
  }
  final (m0, _, _) = c0.summary(0.05);
  final (m1, _, _) = c1.summary(0.05);
  final t = welch(c0, c1, 0.05);
  print(
    '${name.padRight(10)} len=$len samples=$samples batch=$batch  '
    'last-byte-differs=${m0.toStringAsFixed(2)} ns  first-byte-differs=${m1.toStringAsFixed(2)} ns  '
    't=${t.toStringAsFixed(2)}  ${t.abs() < 4.5 ? "no difference detected" : "DIFFERENCE"}',
  );
}

void main(List<String> args) {
  final samples = args.isNotEmpty ? int.parse(args[0]) : 20000;
  final rnd = Random(20261225);
  for (final len in [32, 256]) {
    run('ctEquals', ctEquals, len, samples, 64, rnd);
    run('earlyExit', earlyExit, len, samples, 64, rnd);
  }
  print('sink=$sink');
}
