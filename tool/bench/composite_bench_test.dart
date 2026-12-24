// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Timings of Composite ML-DSA (RFC 10073) for Archy: key generation,
/// signing and verification of MLDSA65-Ed25519-SHA512 and
/// MLDSA87-Ed448-SHAKE256, 100 runs each after a warm-up, median and p95 in
/// milliseconds. Not part of the test suite (it lives in tool/); run it on
/// each platform:
///
///     dart test tool/bench/composite_bench_test.dart -p vm
///     dart test tool/bench/composite_bench_test.dart -p node
///     dart test tool/bench/composite_bench_test.dart -p chrome
///     dart test tool/bench/composite_bench_test.dart -p node -c dart2wasm
///     dart test tool/bench/composite_bench_test.dart -p chrome -c dart2wasm
///
/// Each run prints one `BENCH {json}` line. Cloudflare Workers are measured
/// by `node tool/workers/run.mjs bench`.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:castellum/primitives.dart' show CompositeMlDsa;
import 'package:test/test.dart';

const _runs = 100;
const _warmup = 5;

Map<String, num> _measure(void Function() op) {
  for (var i = 0; i < _warmup; i++) {
    op();
  }
  final t = <double>[];
  final sw = Stopwatch();
  for (var i = 0; i < _runs; i++) {
    sw
      ..reset()
      ..start();
    op();
    sw.stop();
    t.add(sw.elapsedMicroseconds / 1000);
  }
  t.sort();
  double at(double q) => t[((t.length - 1) * q).round()];
  return {
    'median': double.parse(at(0.5).toStringAsFixed(2)),
    'p95': double.parse(at(0.95).toStringAsFixed(2)),
  };
}

void main() {
  test('Composite ML-DSA timings', () {
    final m4k = Uint8List(4096)..fillRange(0, 4096, 0x5a);
    final m100k = Uint8List(100 * 1024)..fillRange(0, 100 * 1024, 0xa5);
    final out = <String, Object>{
      'platform': identical(1, 1.0)
          ? 'js'
          : (const bool.fromEnvironment('dart.tool.dart2wasm')
                ? 'wasm'
                : 'native'),
      'runs': _runs,
    };
    for (final (name, alg) in [
      ('MLDSA65-Ed25519 (0x0501)', CompositeMlDsa.mlDsa65Ed25519),
      ('MLDSA87-Ed448 (0x0502)', CompositeMlDsa.mlDsa87Ed448),
    ]) {
      final (pk, sk) = alg.generateKeyPair();
      final s4k = alg.sign(sk, m4k);
      final s100k = alg.sign(sk, m100k);
      expect(alg.verify(pk, m4k, s4k), isTrue);
      expect(alg.verify(pk, m100k, s100k), isTrue);
      out[name] = {
        'keygen': _measure(() => alg.generateKeyPair()),
        'sign 4 KiB': _measure(() => alg.sign(sk, m4k)),
        'verify 4 KiB': _measure(() => alg.verify(pk, m4k, s4k)),
        'verify 100 KiB': _measure(() => alg.verify(pk, m100k, s100k)),
      };
    }
    // ignore: avoid_print
    print('BENCH ${jsonEncode(out)}');
  }, timeout: const Timeout(Duration(minutes: 30)));
}
