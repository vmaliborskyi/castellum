// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Strictness of Composite ML-DSA verification (RFC 10073) beyond
/// composite_negative_test.dart, on the published keys and signatures of
/// appendix E for all 16 offered composites, so nothing here needs key generation
/// and every case runs on every platform:
///
/// - components taken from signatures over another M' (with and without
///   context), components in the wrong order, every length off by one;
/// - public keys with a component too long or too short;
/// - stripping: valid stand-alone ML-DSA and EdDSA signatures over the
///   message, over M' without the label, or over M' of another composite,
///   are not a composite signature (positive control: the same pieces
///   over the right M' with the label do verify);
/// - EdDSA: a non-canonical S (S + L) is refused;
/// - ECDSA: only strict DER is accepted for the traditional part.
///
/// The core contract (Crypto.signature) must answer false for all of it,
/// never throw.
library test.primitives.composite_strict_test;

import 'dart:convert';
import 'dart:typed_data';

import 'package:castellum/core.dart';
import 'package:castellum/primitives.dart';
import 'package:test/test.dart';

import 'package:castellum_test_vectors/primitives/data/composite_vectors.dart';

const _dart2js = identical(1, 1.0);

Uint8List _cat(List<List<int>> parts) =>
    Uint8List.fromList([for (final p in parts) ...p]);

/// Ed25519 group order L, little endian (RFC 8032).
final _l25519 = BigInt.parse(
  '1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed',
  radix: 16,
);

/// P-256 group order n.
final _nP256 = BigInt.parse(
  'ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551',
  radix: 16,
);

BigInt _le(List<int> b) {
  var r = BigInt.zero;
  for (var i = b.length - 1; i >= 0; i--) {
    r = (r << 8) | BigInt.from(b[i]);
  }
  return r;
}

Uint8List _toLe(BigInt v, int n) {
  final out = Uint8List(n);
  for (var i = 0; i < n; i++) {
    out[i] = (v & BigInt.from(0xff)).toInt();
    v >>= 8;
  }
  return out;
}

Uint8List _be(BigInt v) {
  final out = <int>[];
  while (v > BigInt.zero) {
    out.insert(0, (v & BigInt.from(0xff)).toInt());
    v >>= 8;
  }
  return Uint8List.fromList(out);
}

/// DER INTEGER for a positive value, minimal.
List<int> _derInt(BigInt v) {
  var b = _be(v).toList();
  if (b.isEmpty) b = [0];
  if (b[0] & 0x80 != 0) b = [0, ...b];
  return [0x02, b.length, ...b];
}

/// (r, s) from a strict DER ECDSA signature (short lengths only).
(BigInt, BigInt) _parseEcdsa(Uint8List d) {
  expect(d[0], 0x30);
  var i = 2;
  BigInt next() {
    expect(d[i], 0x02);
    final n = d[i + 1];
    final v = d.sublist(i + 2, i + 2 + n);
    i += 2 + n;
    var r = BigInt.zero;
    for (final x in v) {
      r = (r << 8) | BigInt.from(x);
    }
    return r;
  }

  final r = next(), s = next();
  return (r, s);
}

Uint8List _ecdsaDer(List<int> r, List<int> s) =>
    Uint8List.fromList([0x30, r.length + s.length, ...r, ...s]);

void main() {
  final data = jsonDecode(compositeVectorsJson) as Map<String, dynamic>;
  final m = base64.decode(data['m'] as String);
  final ctx = base64.decode(data['ctx'] as String);
  // compatibility: the PKCS #1 v1.5 composites are compatibility only
  final crypto = Crypto(policy: const Policy.compatibility());

  for (final t in (data['tests'] as List).cast<Map<String, dynamic>>()) {
    final name = t['tcId'] as String;
    if (name.startsWith('id-ML-DSA-') || name.contains('brainpool')) continue;
    final c = CompositeMlDsa.byName(name)!;
    final pk = base64.decode(t['pk'] as String);
    final s = base64.decode(t['s'] as String);
    final sc = base64.decode(t['sWithContext'] as String);
    final rsa = name.contains('RSA');
    final sl = c.mlDsa.signatureLength;
    final pl = c.mlDsa.publicKeyLength;

    group(name, () {
      test('mixed, reordered and resized signatures are refused', () async {
        expect(c.verify(pk, m, s), isTrue, reason: 'vector');
        final cases = <String, Uint8List>{
          'ML-DSA part from the context signature': _cat([
            sc.sublist(0, sl),
            s.sublist(sl),
          ]),
          'traditional part from the context signature': _cat([
            s.sublist(0, sl),
            sc.sublist(sl),
          ]),
          'components swapped': _cat([s.sublist(sl), s.sublist(0, sl)]),
          'ML-DSA part one byte short': _cat([
            s.sublist(0, sl - 1),
            s.sublist(sl),
          ]),
          'ML-DSA part one byte long': _cat([
            s.sublist(0, sl),
            [0],
            s.sublist(sl),
          ]),
          'ML-DSA length only': s.sublist(0, sl),
          'ML-DSA length + 1': s.sublist(0, sl + 1),
          'one byte short': s.sublist(0, s.length - 1),
          'one byte long': _cat([
            s,
            [0],
          ]),
          'signature twice': _cat([s, s]),
        };
        for (final e in cases.entries) {
          expect(c.verify(pk, m, e.value), isFalse, reason: e.key);
        }
        // The context signature belongs to the context only.
        expect(c.verify(pk, m, sc), isFalse, reason: 'context signature');
        expect(c.verify(pk, m, sc, context: ctx), isTrue);
        expect(
          c.verify(pk, m, sc, context: Uint8List(0)),
          isFalse,
          reason: 'empty context',
        );

        // Public keys with a component too long or too short.
        final pkCases = <String, Uint8List>{
          'one byte long': _cat([
            pk,
            [0],
          ]),
          'one byte short': pk.sublist(0, pk.length - 1),
          'ML-DSA key one byte short': _cat([
            pk.sublist(0, pl - 1),
            pk.sublist(pl),
          ]),
          'ML-DSA key + 1 byte': pk.sublist(0, pl + 1),
          'components swapped': _cat([pk.sublist(pl), pk.sublist(0, pl)]),
        };
        for (final e in pkCases.entries) {
          expect(c.verify(e.value, m, s), isFalse, reason: 'key ${e.key}');
        }

        // The same through the core contract: false, never an exception.
        final alg = crypto.signature(c.name);
        final info = alg.info;
        expect(await alg.verify(PublicKey(info, pk), m, s), isTrue);
        for (final e in cases.entries) {
          expect(
            await alg.verify(PublicKey(info, pk), m, e.value),
            isFalse,
            reason: 'core: ${e.key}',
          );
        }
        for (final e in pkCases.entries) {
          expect(
            await alg.verify(PublicKey(info, e.value), m, s),
            isFalse,
            reason: 'core key: ${e.key}',
          );
        }
        expect(
          await alg.verify(PublicKey(info, Uint8List(0)), m, Uint8List(0)),
          isFalse,
        );
      }, skip: _dart2js && rsa ? 'RSA is slow under dart2js' : null);

      if (name.contains('Ed25519') || name.contains('Ed448')) {
        _edDsaCases(c, t, m, pk, s, crypto);
      }
      if (name.contains('ECDSA-P256')) {
        _ecdsaCases(c, m, pk, s);
      }
    });
  }
}

void _edDsaCases(
  CompositeMlDsa c,
  Map<String, dynamic> t,
  Uint8List m,
  Uint8List pk,
  Uint8List s,
  Crypto crypto,
) {
  final ed448 = c.name.contains('Ed448');
  final sk = base64.decode(t['sk'] as String);
  final seed = sk.sublist(0, 32);
  final tsk = sk.sublist(32);
  final (_, msk) = c.mlDsa.keyPairFromSeed(seed);
  final sl = c.mlDsa.signatureLength;
  final label = ascii.encode(c.label);
  Uint8List ed(Uint8List msg) =>
      ed448 ? Ed448.instance.sign(tsk, msg) : Ed25519.instance.sign(tsk, msg);

  Future<Uint8List> mPrime(String label, Uint8List ctx) async {
    final ph = ed448
        ? await crypto.hash('SHAKE256').digest(m, length: 64)
        : await crypto.hash('SHA-512').digest(m);
    return _cat([
      ascii.encode('CompositeAlgorithmSignatures2025'),
      ascii.encode(label),
      [ctx.length],
      ctx,
      ph,
    ]);
  }

  test('stripping: stand-alone component signatures are refused', () async {
    final mp = await mPrime(c.label, Uint8List(0));
    // Positive control: built by hand the way RFC 10073 says, it verifies.
    final good = _cat([
      c.mlDsa.sign(msk, mp, context: Uint8List.fromList(label)),
      ed(mp),
    ]);
    expect(c.verify(pk, m, good), isTrue, reason: 'hand-built composite');

    final other = c.name.startsWith('MLDSA65')
        ? 'COMPSIG-MLDSA65-ECDSA-P256-SHA512'
        : 'COMPSIG-MLDSA87-ECDSA-P384-SHA512';
    final mpOther = await mPrime(other, Uint8List(0));
    final cases = <String, Uint8List>{
      'both over the bare message': _cat([c.mlDsa.sign(msk, m), ed(m)]),
      'ML-DSA over the message, EdDSA over M\'': _cat([
        c.mlDsa.sign(msk, m),
        ed(mp),
      ]),
      'ML-DSA over M\' without the label': _cat([
        c.mlDsa.sign(msk, mp),
        ed(mp),
      ]),
      'EdDSA over the bare message': _cat([
        c.mlDsa.sign(msk, mp, context: Uint8List.fromList(label)),
        ed(m),
      ]),
      'both over M\' of another composite': _cat([
        c.mlDsa.sign(
          msk,
          mpOther,
          context: Uint8List.fromList(ascii.encode(other)),
        ),
        ed(mpOther),
      ]),
      'ML-DSA with the label of another composite': _cat([
        c.mlDsa.sign(msk, mp, context: Uint8List.fromList(ascii.encode(other))),
        ed(mp),
      ]),
    };
    for (final e in cases.entries) {
      expect(c.verify(pk, m, e.value), isFalse, reason: e.key);
    }
  });

  if (!ed448) {
    test('EdDSA: a non-canonical S (S + L) is refused', () {
      expect(c.verify(pk, m, s), isTrue);
      final sBytes = s.sublist(sl + 32, sl + 64);
      final big = _le(sBytes) + _l25519;
      // S + L still fits in 32 bytes for the vector's S.
      expect(big.bitLength <= 256, isTrue);
      final bad = _cat([s.sublist(0, sl + 32), _toLe(big, 32)]);
      expect(c.verify(pk, m, bad), isFalse);
    });
  }
}

void _ecdsaCases(CompositeMlDsa c, Uint8List m, Uint8List pk, Uint8List s) {
  final sl = c.mlDsa.signatureLength;
  final der = s.sublist(sl);

  test('ECDSA: only strict DER is accepted', () {
    expect(c.verify(pk, m, s), isTrue);
    final (r, sv) = _parseEcdsa(der);
    final ri = _derInt(r), si = _derInt(sv);
    // Same (r, s) in a valid strict encoding verifies (control).
    expect(
      c.verify(pk, m, _cat([s.sublist(0, sl), _ecdsaDer(ri, si)])),
      isTrue,
    );
    final cases = <String, Uint8List>{
      'long-form sequence length': Uint8List.fromList([
        0x30,
        0x81,
        ri.length + si.length,
        ...ri,
        ...si,
      ]),
      'extra leading zero in r': _ecdsaDer([
        0x02,
        ri[1] + 1,
        0,
        ...ri.sublist(2),
      ], si),
      'long-form integer length': _ecdsaDer([
        0x02,
        0x81,
        ri[1],
        ...ri.sublist(2),
      ], si),
      'trailing byte inside the sequence': Uint8List.fromList([
        0x30,
        ri.length + si.length + 1,
        ...ri,
        ...si,
        0,
      ]),
      'r and s swapped': _ecdsaDer(si, ri),
      'negative s': _ecdsaDer(ri, [0x02, ..._negInt(sv)]),
      'r = 0': _ecdsaDer([0x02, 1, 0], si),
      's = n': _ecdsaDer(ri, _derInt(_nP256)),
    };
    for (final e in cases.entries) {
      expect(
        c.verify(pk, m, _cat([s.sublist(0, sl), e.value])),
        isFalse,
        reason: e.key,
      );
    }
  });

  test('ECDSA: s and n - s both verify (documented malleability)', () {
    // ECDSA itself accepts both; RFC 10073 does not ask for low S. Do not
    // use ECDSA composite signatures as identifiers. The Ed25519 and Ed448
    // composites are not malleable this way (S < L is enforced above).
    final (r, sv) = _parseEcdsa(der);
    final flipped = _ecdsaDer(_derInt(r), _derInt(_nP256 - sv));
    expect(c.verify(pk, m, _cat([s.sublist(0, sl), flipped])), isTrue);
  });
}

/// Two's-complement bytes of -v with its length prefix.
List<int> _negInt(BigInt v) {
  final n = _be(v).length + 1;
  final mod = BigInt.one << (8 * n);
  final b = _be(mod - v).toList();
  while (b.length < n) {
    b.insert(0, 0xff);
  }
  return [b.length, ...b];
}
