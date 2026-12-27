// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// X25519 and X448 (RFC 7748): Diffie-Hellman on Curve25519 and Curve448.
///
/// The Montgomery ladder runs in constant time on the constant-time field
/// of `src/math/ct_mod.dart` (no branch and no memory access depends on
/// the private key) on the VM, under dart2js and under dart2wasm.
///
/// The safe API uses classical key agreement only in hybrid with a
/// post-quantum KEM (X-Wing, HPKE). These classes are the primitives it is
/// built from.
library src.primitives.xdh;

import 'dart:typed_data';

import '../foundation/os_random.dart';
import '../math/ct_mod.dart';

/// X25519 or X448 produced an all-zero shared secret: the peer's public
/// key is of small order (RFC 7748, section 6). Refuse the key.
class XdhException implements Exception {
  final String message;
  XdhException(this.message);
  @override
  String toString() => 'XdhException: $message';
}

class _Ladder {
  final CtModField f;
  final int bytes;
  final int bits;
  late final Int32List a24;
  _Ladder(BigInt p, int a24, this.bytes, this.bits) : f = CtModField(p) {
    this.a24 = f.fromBigInt(BigInt.from(a24));
  }

  Uint8List run(Uint8List k, Uint8List u) {
    final f = this.f;
    final n = f.limbs;
    final x1 = f.fromBytesLE(u);
    var x2 = f.one(), z2 = f.zero(), x3 = Int32List.fromList(x1), z3 = f.one();
    final a = Int32List(n), aa = Int32List(n), b = Int32List(n);
    final bb = Int32List(n), e = Int32List(n), c = Int32List(n);
    final d = Int32List(n), da = Int32List(n), cb = Int32List(n);
    final t1 = Int32List(n), t2 = Int32List(n);
    var swap = 0;
    void cswap(Int32List p, Int32List q, int flag) {
      f.select(t1, q, p, flag);
      f.select(t2, p, q, flag);
      f.copy(p, t1);
      f.copy(q, t2);
    }

    for (var t = bits - 1; t >= 0; t--) {
      final kt = ((k[t >> 3] & 0xff) >> (t & 7)) & 1;
      swap ^= kt;
      cswap(x2, x3, swap);
      cswap(z2, z3, swap);
      swap = kt;
      f.add(a, x2, z2);
      f.sqr(aa, a);
      f.sub(b, x2, z2);
      f.sqr(bb, b);
      f.sub(e, aa, bb);
      f.add(c, x3, z3);
      f.sub(d, x3, z3);
      f.mul(da, d, a);
      f.mul(cb, c, b);
      f.add(t1, da, cb);
      f.sqr(x3, t1);
      f.sub(t1, da, cb);
      f.sqr(t1, t1);
      f.mul(z3, x1, t1);
      f.mul(x2, aa, bb);
      f.mul(t1, a24, e);
      f.add(t1, aa, t1);
      f.mul(z2, e, t1);
    }
    cswap(x2, x3, swap);
    cswap(z2, z3, swap);
    f.inv(z2, z2);
    f.mul(x2, x2, z2);
    final out = f.toBytesLE(x2, bytes);
    for (final v in [x2, z2, x3, z3, a, aa, b, bb, e, c, d, da, cb, t1, t2]) {
      v.fillRange(0, n, 0);
    }
    return out;
  }
}

abstract class _Xdh {
  _Ladder get _ladder;
  int get keyLength;
  Uint8List get _basePoint;
  Uint8List _clamp(Uint8List k);
  Uint8List _decodeU(Uint8List u);

  void _checkLength(Uint8List b, String what) {
    if (b.length != keyLength) {
      throw ArgumentError('$what must be $keyLength bytes');
    }
  }

  /// The raw function X(k, u) of RFC 7748 (clamping and u-decoding
  /// included, no check of the result).
  Uint8List scalarMult(Uint8List k, Uint8List u) {
    _checkLength(k, 'scalar');
    _checkLength(u, 'u-coordinate');
    final kc = _clamp(k);
    final out = _ladder.run(kc, _decodeU(u));
    kc.fillRange(0, kc.length, 0);
    return out;
  }

  /// A new private key: [keyLength] bytes from [random] (default: the
  /// operating system).
  Uint8List generatePrivateKey({RandomBytes? random}) =>
      (random ?? OsRandom.instance).nextBytes(keyLength);

  /// The public key of [privateKey].
  Uint8List publicKey(Uint8List privateKey) =>
      scalarMult(privateKey, _basePoint);

  /// The shared secret of [privateKey] and the peer's [publicKey]. Throws
  /// [XdhException] if it is all zeros (small-order public key), in
  /// constant time.
  Uint8List sharedSecret(Uint8List privateKey, Uint8List publicKey) {
    final s = scalarMult(privateKey, publicKey);
    var acc = 0;
    for (final x in s) {
      acc |= x;
    }
    if (acc == 0) throw XdhException('all-zero shared secret');
    return s;
  }
}

/// X25519 (RFC 7748): 32-byte keys and shared secret.
class X25519 extends _Xdh {
  X25519._();
  static final X25519 instance = X25519._();

  static final _l = _Ladder(
    (BigInt.one << 255) - BigInt.from(19),
    121665,
    32,
    255,
  );

  @override
  _Ladder get _ladder => _l;
  @override
  int get keyLength => 32;
  @override
  final Uint8List _basePoint = Uint8List(32)..[0] = 9;

  @override
  Uint8List _clamp(Uint8List k) {
    final c = Uint8List.fromList(k);
    c[0] &= 248;
    c[31] &= 127;
    c[31] |= 64;
    return c;
  }

  @override
  Uint8List _decodeU(Uint8List u) {
    // The top bit is ignored; values >= p are accepted and reduced.
    final c = Uint8List.fromList(u);
    c[31] &= 127;
    return c;
  }
}

/// X448 (RFC 7748): 56-byte keys and shared secret.
class X448 extends _Xdh {
  X448._();
  static final X448 instance = X448._();

  static final _l = _Ladder(
    (BigInt.one << 448) - (BigInt.one << 224) - BigInt.one,
    39081,
    56,
    448,
  );

  @override
  _Ladder get _ladder => _l;
  @override
  int get keyLength => 56;
  @override
  final Uint8List _basePoint = Uint8List(56)..[0] = 5;

  @override
  Uint8List _clamp(Uint8List k) {
    final c = Uint8List.fromList(k);
    c[0] &= 252;
    c[55] |= 128;
    return c;
  }

  @override
  Uint8List _decodeU(Uint8List u) => Uint8List.fromList(u);
}
