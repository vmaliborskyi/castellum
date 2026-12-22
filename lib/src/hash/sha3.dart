// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// SHA3-256/384/512 and SHAKE128/256 (FIPS 202, section 6), TurboSHAKE128
/// and TurboSHAKE256 (RFC 9861), cSHAKE (NIST SP 800-185, section 3).
library;

import 'dart:typed_data';

import 'hash.dart';
import 'keccak.dart';

/// SHA3-256, SHA3-384, SHA3-512: FIPS 202, 6.1.
final class Sha3 implements Hash {
  @override
  final String name;
  @override
  final int outputLength;

  const Sha3._(this.name, this.outputLength);

  static const sha3_256 = Sha3._('SHA3-256', 32);
  static const sha3_384 = Sha3._('SHA3-384', 48);
  static const sha3_512 = Sha3._('SHA3-512', 64);

  @override
  int get blockLength => 200 - 2 * outputLength;

  @override
  HashSink start() => startWith();

  /// Only for tests that compare the two Keccak implementations.
  HashSink startWith({bool? wide}) =>
      _Sha3Sink(KeccakSponge(blockLength, 0x06, wide: wide), outputLength);
}

final class _Sha3Sink implements HashSink {
  final KeccakSponge _s;
  final int _n;
  bool _closed = false;
  _Sha3Sink(this._s, this._n);

  @override
  void add(List<int> data) {
    if (_closed) throw StateError('hash already closed');
    _s.absorb(data);
  }

  @override
  Uint8List close() {
    if (_closed) throw StateError('hash already closed');
    _closed = true;
    final out = _s.squeeze(_n);
    _s.clear();
    return out;
  }

  @override
  HashSink clone() => _Sha3Sink(_s.copy(), _n);
}

/// SHAKE128, SHAKE256 (FIPS 202, 6.2) and TurboSHAKE128, TurboSHAKE256
/// (RFC 9861: 12 rounds, a domain byte D in 0x01..0x7F, 0x1F by default).
final class Shake implements Xof {
  @override
  final String name;
  @override
  final int rate;
  final int _suffix;
  final int _rounds;

  const Shake._(this.name, this.rate, this._suffix, this._rounds);

  static const shake128 = Shake._('SHAKE128', 168, 0x1f, 24);
  static const shake256 = Shake._('SHAKE256', 136, 0x1f, 24);
  static const turboShake128 = Shake._('TurboSHAKE128', 168, 0x1f, 12);
  static const turboShake256 = Shake._('TurboSHAKE256', 136, 0x1f, 12);

  /// TurboSHAKE with the domain separation byte [d] (RFC 9861, 2.2).
  Shake withDomain(int d) {
    if (_rounds != 12) throw StateError('$name has no domain byte');
    if (d < 1 || d > 0x7f) throw ArgumentError.value(d, 'd', 'not 0x01..0x7F');
    return Shake._(name, rate, d, 12);
  }

  @override
  XofSink start() => startWith();

  /// Only for tests that compare the two Keccak implementations.
  XofSink startWith({bool? wide}) =>
      SpongeXofSink(KeccakSponge(rate, _suffix, rounds: _rounds, wide: wide));
}

/// An [XofSink] over a sponge.
final class SpongeXofSink implements XofSink {
  final KeccakSponge _s;
  SpongeXofSink(this._s);

  @override
  void add(List<int> data) => _s.absorb(data);

  @override
  Uint8List read(int length) => _s.squeeze(length);
}

// NIST SP 800-185, 2.3: integer and string encodings.

/// left_encode(x): the byte length n of x, then x big-endian.
Uint8List leftEncode(int x) {
  final v = _be(x);
  return Uint8List.fromList([v.length, ...v]);
}

/// right_encode(x): x big-endian, then its byte length.
Uint8List rightEncode(int x) {
  final v = _be(x);
  return Uint8List.fromList([...v, v.length]);
}

/// encode_string(S) = left_encode(len(S) in bits) || S.
Uint8List encodeString(List<int> s) =>
    Uint8List.fromList([...leftEncode(8 * s.length), ...s]);

/// bytepad(X, w): left_encode(w) || X, zero-padded to a multiple of w.
Uint8List bytepad(List<int> x, int w) {
  final z = [...leftEncode(w), ...x];
  final n = (z.length + w - 1) ~/ w * w;
  return Uint8List(n)..setAll(0, z);
}

// x big-endian in the fewest bytes, at least one (SP 800-185 allows
// 0 <= x < 2^2040; our lengths are far below 2^53).
List<int> _be(int x) {
  if (x < 0) throw ArgumentError.value(x, 'x');
  final out = <int>[];
  do {
    out.insert(0, x % 256);
    x ~/= 256;
  } while (x > 0);
  return out;
}

/// cSHAKE128 and cSHAKE256 (SP 800-185, 3.3) with function name [n] and
/// customization [s]. With both empty it is SHAKE.
final class CShake implements Xof {
  @override
  final String name;
  @override
  final int rate;
  final Uint8List _prefix;

  CShake._(this.name, this.rate, this._prefix);

  factory CShake(int bits, {List<int> n = const [], List<int> s = const []}) {
    final rate = switch (bits) {
      128 => 168,
      256 => 136,
      _ => throw ArgumentError.value(bits, 'bits', 'not 128 or 256'),
    };
    final prefix = n.isEmpty && s.isEmpty
        ? Uint8List(0)
        : bytepad([...encodeString(n), ...encodeString(s)], rate);
    return CShake._('cSHAKE$bits', rate, prefix);
  }

  @override
  XofSink start() {
    final plain = _prefix.isEmpty;
    final sponge = KeccakSponge(rate, plain ? 0x1f : 0x04);
    if (!plain) sponge.absorb(_prefix);
    return SpongeXofSink(sponge);
  }
}
