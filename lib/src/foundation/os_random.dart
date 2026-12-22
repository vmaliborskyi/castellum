// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Random bytes straight from the platform's cryptographic generator:
/// `Random.secure()` reads the operating system's generator on the VM and
/// `crypto.getRandomValues` in browsers, Node and Cloudflare Workers. There
/// is deliberately no generator of our own on top: it would add state that
/// can be copied or replayed and would protect nothing the platform does
/// not.
///
/// The generator is created on first use, not when the library loads:
/// Cloudflare Workers refuse random numbers outside a request.
library;

import 'dart:math';
import 'dart:typed_data';

/// A source of random bytes. The library uses [OsRandom]; tests and
/// known-answer checks pass their own.
abstract interface class RandomBytes {
  /// [length] random bytes.
  Uint8List nextBytes(int length);
}

/// The platform's cryptographic generator ([osRandomBytes]).
final class OsRandom implements RandomBytes {
  const OsRandom._();

  /// The one instance.
  static const OsRandom instance = OsRandom._();

  @override
  Uint8List nextBytes(int length) => osRandomBytes(length);
}

Random? _random;

/// [length] random bytes.
Uint8List osRandomBytes(int length) {
  if (length < 0) throw ArgumentError.value(length, 'length');
  final r = _random ??= Random.secure();
  final out = Uint8List(length);
  var i = 0;
  while (i < length) {
    // 2^32 is written out: `1 << 32` is 0 under dart2js.
    final w = r.nextInt(0x100000000);
    for (var k = 0; k < 4 && i < length; k++, i++) {
      out[i] = (w >>> (8 * k)) & 0xff;
    }
  }
  return out;
}
