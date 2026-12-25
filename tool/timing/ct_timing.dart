// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Timing checks of constant-time code in the style of dudect (Reparaz,
/// Balasch, Verbauwhede, 2017): two classes of inputs are measured in random
/// order and compared with Welch's t-test, the slowest 5% of each class
/// dropped. |t| below 4.5 means no difference was detected at this number
/// of measurements; it is evidence, not a proof of constant time. Each check
/// that can have one is paired with a variable-time control that the test
/// must catch.
///
/// Checks (class 0 vs class 1):
/// * ctEquals, 32 and 256 bytes: inputs differ only in the last byte vs only
///   in the first byte (both return false). Control: early-exit comparison.
///   Baseline A/A: the same input in both classes — shows how large |t|
///   gets from the measurement alone (memory layout, JIT, the machine).
/// * AES-128 block encryption (fixed key): fixed all-zero plaintext vs
///   random plaintexts.
/// * P-256 scalar multiplication (publicKey = d·G): fixed d = 1 vs random d.
/// * Modular exponentiation with a secret exponent, 1024-bit modulus (the
///   size of each CRT half of RSA-2048): fixed exponent 1 (padded to the
///   full length) vs random exponents. Control: BigInt.modPow.
///
/// Run the same file on every compiler (tool/timing/run_all.sh does all four):
///   dart run tool/timing/ct_timing.dart [scale]                  (VM, JIT)
///   dart compile exe tool/timing/ct_timing.dart -o t && ./t       (AOT)
///   dart compile js -O2 tool/timing/ct_timing.dart -o ct.js && node ct.js
///   dart compile wasm -O2 tool/timing/ct_timing.dart -o out/ct.wasm &&
///     node tool/timing/run_wasm.mjs out
/// [scale] multiplies the number of measurements (default 1). Under dart2js
/// `main` gets no arguments in Node, so the default is used there.
library;

import 'dart:math';
import 'dart:typed_data';

import 'package:castellum/src/cipher/aes.dart';
import 'package:castellum/src/ec/curve.dart';
import 'package:castellum/src/foundation/bytes.dart';
import 'package:castellum/src/math/ct_mod.dart';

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
final Random rnd = Random(20261225);

Uint8List randomBytes(int n) {
  final b = Uint8List(n);
  for (var i = 0; i < n; i++) {
    b[i] = rnd.nextInt(256);
  }
  return b;
}

String _ns(double v) => v >= 1e6
    ? '${(v / 1e6).toStringAsFixed(3)} ms'
    : v >= 1e3
    ? '${(v / 1e3).toStringAsFixed(2)} µs'
    : '${v.toStringAsFixed(2)} ns';

/// Measures [op] on inputs of class 0 ([fixed]) and class 1 (taken in turn
/// from [random]), in random order, [batch] calls per sample. [prepare]
/// copies the chosen input into the working buffers before the clock starts,
/// so that both classes run on the same memory and only the values differ.
void measure(
  String name,
  void Function(Object input) prepare,
  void Function() op,
  Object fixed,
  List<Object> random,
  int samples,
  int batch, {
  int warmup = 200,
}) {
  final c0 = Stats(), c1 = Stats();
  for (var i = 0; i < warmup; i++) {
    prepare((i & 1) == 0 ? fixed : random[i % random.length]);
    op();
  }
  var r = 0;
  for (var s = 0; s < samples; s++) {
    final cls = rnd.nextInt(2);
    prepare(cls == 0 ? fixed : random[r++ % random.length]);
    final t0 = nowNs();
    for (var k = 0; k < batch; k++) {
      op();
    }
    final dt = (nowNs() - t0) / batch;
    (cls == 0 ? c0 : c1).add(dt);
  }
  final (m0, _, n0) = c0.summary(0.05);
  final (m1, _, n1) = c1.summary(0.05);
  final t = welch(c0, c1, 0.05);
  print(
    '${name.padRight(32)} n=${n0 + n1} batch=$batch  '
    'class0=${_ns(m0)}  class1=${_ns(m1)}  t=${t.toStringAsFixed(2)}  '
    '${t.abs() < 4.5 ? "no difference detected" : "DIFFERENCE"}',
  );
}

void main(List<String> args) {
  final scale = args.isNotEmpty ? double.parse(args[0]) : 1.0;
  int n(int base) => max(100, (base * scale).round());

  // ctEquals: where the first difference sits.
  for (final len in [32, 256]) {
    final a = randomBytes(len);
    final last = Uint8List.fromList(a)..[len - 1] ^= 0x5a;
    final first = Uint8List.fromList(a)..[0] ^= 0x5a;
    final b = Uint8List(len);
    void put(Object x) => b.setAll(0, x as List<int>);
    measure(
      'ctEquals $len B',
      put,
      () => sink += ctEquals(a, b) ? 1 : 0,
      last,
      [first],
      n(100000),
      64,
      warmup: 20000,
    );
    measure(
      'baseline A/A: ctEquals $len B',
      put,
      () => sink += ctEquals(a, b) ? 1 : 0,
      last,
      [Uint8List.fromList(last)],
      n(100000),
      64,
      warmup: 20000,
    );
    measure(
      'control: early exit $len B',
      put,
      () => sink += earlyExit(a, b) ? 1 : 0,
      last,
      [first],
      n(100000),
      64,
      warmup: 20000,
    );
  }

  // AES-128: fixed vs random plaintext under a fixed key.
  final aes = Aes(randomBytes(16));
  final out = Uint8List(16);
  final pt = Uint8List(16);
  measure(
    'AES-128 block',
    (x) => pt.setAll(0, x as List<int>),
    () {
      aes.encryptBlock(pt, 0, out, 0);
      sink += out[0];
    },
    Uint8List(16),
    [for (var i = 0; i < 1024; i++) randomBytes(16)],
    n(20000),
    16,
    warmup: 2000,
  );

  // P-256: d·G for fixed d = 1 vs random d.
  final c = EcCurve.p256;
  final one = Uint8List(32)..[31] = 1;
  final ds = <Object>[];
  while (ds.length < 256) {
    final k = randomBytes(32);
    try {
      c.checkPrivateKey(k);
      ds.add(k);
    } on Object {
      // out of range: draw again
    }
  }
  final d = Uint8List(32);
  measure(
    'P-256 d·G',
    (x) => d.setAll(0, x as List<int>),
    () => sink += c.publicKey(d)[1],
    one,
    ds,
    n(1500),
    1,
    warmup: 50,
  );

  // Secret-exponent modular exponentiation, 1024-bit odd modulus.
  final mBytes = randomBytes(128)
    ..[0] |= 0x80
    ..[127] |= 1;
  final m = BigInt.parse(
    mBytes.map((x) => x.toRadixString(16).padLeft(2, '0')).join(),
    radix: 16,
  );
  final f = CtModField(m);
  final base = f.fromBytesBE(randomBytes(127));
  final r = f.zero();
  final eOne = Uint8List(128)..[127] = 1;
  final es = <Object>[for (var i = 0; i < 64; i++) randomBytes(128)];
  final e = Uint8List(128);
  measure(
    'powSecret 1024-bit',
    (x) => e.setAll(0, x as List<int>),
    () {
      f.powSecret(r, base, e);
      sink += r[0];
    },
    eOne,
    es,
    n(600),
    1,
    warmup: 20,
  );
  final bBase = f.toBigInt(base);
  BigInt big(List<int> b) => BigInt.parse(
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join(),
    radix: 16,
  );
  final bigOne = big(eOne);
  final bigEs = <Object>[for (final x in es) big(x as List<int>)];
  var be = bigOne;
  measure(
    'control: BigInt.modPow 1024-bit',
    (x) => be = x as BigInt,
    () => sink += bBase.modPow(be, m).isOdd ? 1 : 0,
    bigOne,
    bigEs,
    n(600),
    1,
    warmup: 20,
  );
  print('sink=${sink & 1}');
}
