// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Ed25519 (with Ed25519ctx and Ed25519ph) and Ed448 (with Ed448ph),
/// RFC 8032.
///
/// Signing runs in constant time with respect to the private key and the
/// secret nonce: the field and scalar arithmetic are those of
/// `src/math/ct_mod.dart`, the point arithmetic uses the unified
/// (complete) addition law in extended coordinates, and scalar
/// multiplication uses fixed 4-bit windows with a lookup that reads the
/// whole table. Hash outputs are reduced modulo the group order without
/// BigInt.
///
/// Verification is strict: public keys and R must be canonical encodings
/// of curve points, S must be below the group order (no malleability),
/// and the cofactorless equation [S]B = R + [k]A is checked.
///
/// The safe API uses classical signatures only in hybrid with ML-DSA
/// (Composite ML-DSA, RFC 10073).
library src.primitives.eddsa;

import 'dart:convert';
import 'dart:typed_data';

import '../hash/sha3.dart';
import '../hash/sha512.dart';

import '../foundation/os_random.dart';
import '../math/ct_mod.dart';

typedef _Fe = Int32List;

/// Point in extended coordinates (X : Y : Z : T), x = X/Z, y = Y/Z,
/// x·y = T/Z.
class _P {
  final _Fe x, y, z, t;
  _P(this.x, this.y, this.z, this.t);
}

class _Curve {
  final CtModField f; // field modulo p
  final CtModField sf; // scalars modulo L
  final BigInt p;
  final BigInt order;
  final int encodedLength; // 32 or 57
  final bool aIsMinusOne;
  late final _Fe d, d2, sqrtMinusOne, one, zero;
  late final _P base;
  late final List<_Fe> _chunkFactors; // 2^(8·chunk·i) mod L, Montgomery
  final int _chunk; // bytes per chunk when reducing hashes

  _Curve({
    required this.p,
    required this.order,
    required this.encodedLength,
    required this.aIsMinusOne,
    required BigInt dValue,
    required BigInt bx,
    required BigInt by,
    required int chunk,
    required int maxHashBytes,
  }) : f = CtModField(p),
       sf = CtModField(order),
       _chunk = chunk {
    d = f.fromBigInt(dValue % p);
    d2 = f.zero();
    f.add(d2, d, d);
    one = f.one();
    zero = f.zero();
    sqrtMinusOne = f.fromBigInt(
      BigInt.two.modPow((p - BigInt.one) >> 2, p),
    ); // used for p = 5 mod 8
    final x = f.fromBigInt(bx), y = f.fromBigInt(by), tt = f.zero();
    f.mul(tt, x, y);
    base = _P(x, y, f.one(), tt);
    _chunkFactors = [
      for (var i = 0; i * chunk < maxHashBytes; i++)
        sf.fromBigInt(BigInt.two.modPow(BigInt.from(8 * chunk * i), order)),
    ];
  }

  _P identity() => _P(f.zero(), f.one(), f.one(), f.zero());

  _P copyOf(_P a) => _P(
    Int32List.fromList(a.x),
    Int32List.fromList(a.y),
    Int32List.fromList(a.z),
    Int32List.fromList(a.t),
  );

  // Unified addition (Hisil-Wong-Carter-Dawson 2008), complete for these
  // curves (a a square, d a non-square). r may alias a or b.
  void add(_P r, _P a, _P b) {
    final f = this.f;
    final n = f.limbs;
    final aa = Int32List(n), bb = Int32List(n), cc = Int32List(n);
    final dd = Int32List(n), e = Int32List(n), ff = Int32List(n);
    final g = Int32List(n), h = Int32List(n), t1 = Int32List(n);
    f.mul(aa, a.x, b.x);
    f.mul(bb, a.y, b.y);
    f.mul(cc, a.t, b.t);
    f.mul(cc, cc, d);
    f.mul(dd, a.z, b.z);
    f.add(e, a.x, a.y);
    f.add(t1, b.x, b.y);
    f.mul(e, e, t1);
    f.sub(e, e, aa);
    f.sub(e, e, bb);
    f.sub(ff, dd, cc);
    f.add(g, dd, cc);
    if (aIsMinusOne) {
      f.add(h, bb, aa); // H = B - a·A = B + A
    } else {
      f.sub(h, bb, aa); // a = 1
    }
    f.mul(r.x, e, ff);
    f.mul(r.y, g, h);
    f.mul(r.t, e, h);
    f.mul(r.z, ff, g);
  }

  void select(_P r, _P a, _P b, int flag) {
    f.select(r.x, a.x, b.x, flag);
    f.select(r.y, a.y, b.y, flag);
    f.select(r.z, a.z, b.z, flag);
    f.select(r.t, a.t, b.t, flag);
  }

  /// [k]P for a scalar given as little-endian bytes, processed over
  /// [bits] bits (a multiple of 4) whatever its value.
  _P multiply(_P point, Uint8List k, int bits) {
    final table = <_P>[identity(), copyOf(point)];
    for (var i = 2; i < 16; i++) {
      final q = identity();
      add(q, table[i - 1], point);
      table.add(q);
    }
    final acc = identity();
    final pick = identity();
    for (var w = bits ~/ 4 - 1; w >= 0; w--) {
      for (var j = 0; j < 4; j++) {
        add(acc, acc, acc);
      }
      final byte = w ~/ 2 < k.length ? k[w ~/ 2] : 0;
      final digit = (w & 1) == 0 ? byte & 0xf : byte >> 4;
      // Read the whole table.
      for (var i = 0; i < 16; i++) {
        final eq = 1 - (((i ^ digit) + 0xff) >> 8); // 1 iff i == digit
        select(pick, table[i], pick, eq);
      }
      add(acc, acc, pick);
    }
    return acc;
  }

  Uint8List encode(_P a) {
    final zi = f.zero(), x = f.zero(), y = f.zero();
    f.inv(zi, a.z);
    f.mul(x, a.x, zi);
    f.mul(y, a.y, zi);
    final out = Uint8List(encodedLength);
    final yb = f.toBytesLE(y, encodedLength);
    out.setRange(0, encodedLength, yb);
    out[encodedLength - 1] |= f.isOdd(x) << 7;
    return out;
  }

  /// Decodes a point; null if not a canonical encoding of a curve point.
  _P? decode(Uint8List s) {
    if (s.length != encodedLength) return null;
    final sign = s[encodedLength - 1] >> 7;
    final yb = Uint8List.fromList(s)..[encodedLength - 1] &= 0x7f;
    var yv = BigInt.zero;
    for (var i = yb.length - 1; i >= 0; i--) {
      yv = (yv << 8) | BigInt.from(yb[i]);
    }
    if (yv >= p) return null; // also rejects stray bits in Ed448's last byte
    final y = f.fromBigInt(yv);
    final y2 = f.zero(), u = f.zero(), v = f.zero(), x = f.zero();
    f.sqr(y2, y);
    f.sub(u, y2, one);
    f.mul(v, d, y2);
    if (aIsMinusOne) {
      f.add(v, v, one); // v = d·y² + 1
      // x = u·v³·(u·v⁷)^((p-5)/8)
      final v3 = f.zero(), v7 = f.zero(), t = f.zero();
      f.sqr(v3, v);
      f.mul(v3, v3, v);
      f.sqr(v7, v3);
      f.mul(v7, v7, v);
      f.mul(t, u, v7);
      f.pow(t, t, (p - BigInt.from(5)) >> 3);
      f.mul(x, u, v3);
      f.mul(x, x, t);
      final vx2 = f.zero(), negU = f.zero();
      f.sqr(vx2, x);
      f.mul(vx2, vx2, v);
      f.neg(negU, u);
      if (f.equals(vx2, u) == 1) {
        // ok
      } else if (f.equals(vx2, negU) == 1) {
        f.mul(x, x, sqrtMinusOne);
      } else {
        return null;
      }
    } else {
      f.sub(v, v, one); // v = d·y² - 1
      // x = u³·v·(u⁵·v³)^((p-3)/4)
      final u2 = f.zero(), u3 = f.zero(), u5 = f.zero(), v3 = f.zero();
      final t = f.zero();
      f.sqr(u2, u);
      f.mul(u3, u2, u);
      f.mul(u5, u3, u2);
      f.sqr(v3, v);
      f.mul(v3, v3, v);
      f.mul(t, u5, v3);
      f.pow(t, t, (p - BigInt.from(3)) >> 2);
      f.mul(x, u3, v);
      f.mul(x, x, t);
      final vx2 = f.zero();
      f.sqr(vx2, x);
      f.mul(vx2, vx2, v);
      if (f.equals(vx2, u) != 1) return null;
    }
    if (f.isZero(x) == 1 && sign == 1) return null;
    if (f.isOdd(x) != sign) f.neg(x, x);
    final t = f.zero();
    f.mul(t, x, y);
    return _P(x, y, f.one(), t);
  }

  bool equal(_P a, _P b) {
    final l = f.zero(), r = f.zero();
    f.mul(l, a.x, b.z);
    f.mul(r, b.x, a.z);
    if (f.equals(l, r) != 1) return false;
    f.mul(l, a.y, b.z);
    f.mul(r, b.y, a.z);
    return f.equals(l, r) == 1;
  }

  /// Little-endian bytes (any length) modulo L, without BigInt.
  _Fe reduce(Uint8List bytes) {
    final acc = sf.zero();
    final t = sf.zero();
    for (var i = 0; i * _chunk < bytes.length; i++) {
      final end = (i + 1) * _chunk < bytes.length
          ? (i + 1) * _chunk
          : bytes.length;
      final c = sf.fromBytesLE(Uint8List.sublistView(bytes, i * _chunk, end));
      sf.mul(t, c, _chunkFactors[i]);
      sf.add(acc, acc, t);
    }
    return acc;
  }

  Uint8List scalarBytes(_Fe s) => sf.toBytesLE(s, encodedLength);

  /// S < L for a little-endian [s] (public data).
  bool scalarInRange(Uint8List s) {
    var v = BigInt.zero;
    for (var i = s.length - 1; i >= 0; i--) {
      v = (v << 8) | BigInt.from(s[i]);
    }
    return v < order;
  }
}

abstract class _EdDsa {
  _Curve get _c;
  int get _scalarBits;

  /// Length of seeds (private keys) and public keys in bytes.
  int get keyLength => _c.encodedLength;

  /// Length of signatures in bytes.
  int get signatureLength => 2 * _c.encodedLength;

  Uint8List _hash(List<Uint8List> parts);
  Uint8List _clamp(Uint8List h);

  /// A new private key (seed): [keyLength] bytes from [random] (default:
  /// the operating system).
  Uint8List generatePrivateKey({RandomBytes? random}) =>
      (random ?? OsRandom.instance).nextBytes(keyLength);

  (Uint8List s, Uint8List prefix, Uint8List a) _expand(Uint8List seed) {
    if (seed.length != keyLength) {
      throw ArgumentError('private key must be $keyLength bytes');
    }
    final h = _hash([seed]);
    final s = _clamp(Uint8List.sublistView(h, 0, keyLength));
    final prefix = Uint8List.fromList(Uint8List.sublistView(h, keyLength));
    final a = _c.encode(_c.multiply(_c.base, s, _scalarBits));
    h.fillRange(0, h.length, 0);
    return (s, prefix, a);
  }

  /// True if [publicKey] is the canonical encoding of a curve point.
  bool isValidPublicKey(Uint8List publicKey) => _c.decode(publicKey) != null;

  /// The public key of the private key [seed].
  Uint8List publicKey(Uint8List seed) {
    final (s, prefix, a) = _expand(seed);
    s.fillRange(0, s.length, 0);
    prefix.fillRange(0, prefix.length, 0);
    return a;
  }

  Uint8List _sign(Uint8List seed, Uint8List m, Uint8List dom) {
    final (s, prefix, a) = _expand(seed);
    final c = _c;
    final r = c.reduce(_hash([dom, prefix, m]));
    final rBytes = c.scalarBytes(r);
    final rEnc = c.encode(c.multiply(c.base, rBytes, _scalarBits));
    final k = c.reduce(_hash([dom, rEnc, a, m]));
    final sv = c.reduce(s);
    final big = c.sf.zero();
    c.sf.mul(big, k, sv);
    c.sf.add(big, big, r);
    final out = Uint8List(signatureLength)
      ..setRange(0, keyLength, rEnc)
      ..setRange(keyLength, signatureLength, c.scalarBytes(big));
    for (final x in [s, prefix, rBytes]) {
      x.fillRange(0, x.length, 0);
    }
    for (final x in [r, sv, big]) {
      x.fillRange(0, x.length, 0);
    }
    return out;
  }

  bool _verify(
    Uint8List publicKey,
    Uint8List m,
    Uint8List signature,
    Uint8List dom,
  ) {
    final c = _c;
    if (publicKey.length != keyLength || signature.length != signatureLength) {
      return false;
    }
    final aPoint = c.decode(publicKey);
    if (aPoint == null) return false;
    final rEnc = Uint8List.sublistView(signature, 0, keyLength);
    final sEnc = Uint8List.sublistView(signature, keyLength);
    final rPoint = c.decode(rEnc);
    if (rPoint == null || !c.scalarInRange(sEnc)) return false;
    final k = c.scalarBytes(c.reduce(_hash([dom, rEnc, publicKey, m])));
    final sb = c.multiply(c.base, sEnc, _scalarBits);
    final ka = c.multiply(aPoint, k, _scalarBits);
    final rhs = c.identity();
    c.add(rhs, rPoint, ka);
    return c.equal(sb, rhs);
  }
}

/// Ed25519, Ed25519ctx and Ed25519ph (RFC 8032, section 5.1).
class Ed25519 extends _EdDsa {
  Ed25519._();
  static final Ed25519 instance = Ed25519._();

  static final _curve = () {
    final p = (BigInt.one << 255) - BigInt.from(19);
    final d = (-BigInt.from(121665) * BigInt.from(121666).modInverse(p)) % p;
    return _Curve(
      p: p,
      order:
          (BigInt.one << 252) +
          BigInt.parse('27742317777372353535851937790883648493'),
      encodedLength: 32,
      aIsMinusOne: true,
      dValue: d,
      bx: BigInt.parse(
        '15112221349535400772501151409588531511454012693041857206046113283949847762202',
      ),
      by: BigInt.parse(
        '46316835694926478169428394003475163141307993866256225615783033603165251855960',
      ),
      chunk: 32,
      maxHashBytes: 64,
    );
  }();

  @override
  _Curve get _c => _curve;
  @override
  int get _scalarBits => 256;

  @override
  Uint8List _hash(List<Uint8List> parts) {
    final d = Sha512.sha512.start();
    for (final p in parts) {
      d.add(p);
    }
    return d.close();
  }

  @override
  Uint8List _clamp(Uint8List h) {
    final s = Uint8List.fromList(h);
    s[0] &= 248;
    s[31] &= 127;
    s[31] |= 64;
    return s;
  }

  static final _domPrefix = Uint8List.fromList(
    ascii.encode('SigEd25519 no Ed25519 collisions'),
  );

  Uint8List _dom(int phflag, Uint8List? context) {
    final ctx = context ?? Uint8List(0);
    if (ctx.length > 255) throw ArgumentError('context longer than 255 bytes');
    return Uint8List.fromList([..._domPrefix, phflag, ctx.length, ...ctx]);
  }

  Uint8List _prehash(Uint8List message) => _hash([message]);

  /// Ed25519 signature of [message]; with a non-empty [context],
  /// Ed25519ctx.
  Uint8List sign(
    Uint8List privateKey,
    Uint8List message, {
    Uint8List? context,
  }) {
    if (context != null && context.isEmpty) {
      throw ArgumentError('Ed25519ctx requires a non-empty context');
    }
    return _sign(
      privateKey,
      message,
      context == null ? Uint8List(0) : _dom(0, context),
    );
  }

  /// Verifies an Ed25519 (or, with [context], Ed25519ctx) signature.
  bool verify(
    Uint8List publicKey,
    Uint8List message,
    Uint8List signature, {
    Uint8List? context,
  }) {
    if (context != null && context.isEmpty) return false;
    return _verify(
      publicKey,
      message,
      signature,
      context == null ? Uint8List(0) : _dom(0, context),
    );
  }

  /// Ed25519ph: signs SHA-512(message).
  Uint8List signPrehashed(
    Uint8List privateKey,
    Uint8List message, {
    Uint8List? context,
  }) => _sign(privateKey, _prehash(message), _dom(1, context));

  bool verifyPrehashed(
    Uint8List publicKey,
    Uint8List message,
    Uint8List signature, {
    Uint8List? context,
  }) => _verify(publicKey, _prehash(message), signature, _dom(1, context));
}

/// Ed448 and Ed448ph (RFC 8032, section 5.2).
class Ed448 extends _EdDsa {
  Ed448._();
  static final Ed448 instance = Ed448._();

  static final _curve = () {
    final p = (BigInt.one << 448) - (BigInt.one << 224) - BigInt.one;
    return _Curve(
      p: p,
      order:
          (BigInt.one << 446) -
          BigInt.parse(
            '13818066809895115352007386748515426880336692474882178609894547503885',
          ),
      encodedLength: 57,
      aIsMinusOne: false,
      dValue: -BigInt.from(39081),
      bx: BigInt.parse(
        '224580040295924300187604334099896036246789641632564134246125461686950415467406032909029192869357953282578032075146446173674602635247710',
      ),
      by: BigInt.parse(
        '298819210078481492676017930443930673437544040154080242095928241372331506189835876003536878655418784733982303233503462500531545062832660',
      ),
      chunk: 56,
      maxHashBytes: 114,
    );
  }();

  @override
  _Curve get _c => _curve;
  @override
  int get _scalarBits => 456;

  @override
  Uint8List _hash(List<Uint8List> parts) => _shake(parts, 114);

  static Uint8List _shake(List<Uint8List> parts, int length) {
    final d = Shake.shake256.start();
    for (final p in parts) {
      d.add(p);
    }
    return d.read(length);
  }

  @override
  Uint8List _clamp(Uint8List h) {
    final s = Uint8List.fromList(h);
    s[0] &= 252;
    s[55] |= 128;
    s[56] = 0;
    return s;
  }

  static final _domPrefix = Uint8List.fromList(ascii.encode('SigEd448'));

  Uint8List _dom(int phflag, Uint8List? context) {
    final ctx = context ?? Uint8List(0);
    if (ctx.length > 255) throw ArgumentError('context longer than 255 bytes');
    return Uint8List.fromList([..._domPrefix, phflag, ctx.length, ...ctx]);
  }

  Uint8List _prehash(Uint8List message) => _shake([message], 64);

  /// Ed448 signature of [message] with an optional [context] (empty by
  /// default).
  Uint8List sign(
    Uint8List privateKey,
    Uint8List message, {
    Uint8List? context,
  }) => _sign(privateKey, message, _dom(0, context));

  bool verify(
    Uint8List publicKey,
    Uint8List message,
    Uint8List signature, {
    Uint8List? context,
  }) => _verify(publicKey, message, signature, _dom(0, context));

  /// Ed448ph: signs SHAKE256(message, 64).
  Uint8List signPrehashed(
    Uint8List privateKey,
    Uint8List message, {
    Uint8List? context,
  }) => _sign(privateKey, _prehash(message), _dom(1, context));

  bool verifyPrehashed(
    Uint8List publicKey,
    Uint8List message,
    Uint8List signature, {
    Uint8List? context,
  }) => _verify(publicKey, _prehash(message), signature, _dom(1, context));
}
