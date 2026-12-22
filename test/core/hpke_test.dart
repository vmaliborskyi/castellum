// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// HPKE over the core kinds: every RFC 9180 and draft-ietf-hpke-pq vector
/// whose suite the core has (base and PSK modes), as recipient — every
/// encryption in order and every export — and as sender against the
/// Castellum HPKE primitive; then the rules of the contexts.
library test.core.hpke_test;

import 'dart:convert';
import 'dart:typed_data';

import 'package:castellum/core.dart';
import 'package:castellum/primitives.dart' as p;
import 'package:test/test.dart';

import '../primitives/data/hpke_vectors.dart';

import 'package:castellum_test_vectors/wycheproof/src/util.dart';

final _crypto = Crypto(policy: const Policy.compatibility());

const _kems = {
  0x10: 'ECDH-P256',
  0x11: 'ECDH-P384',
  0x12: 'ECDH-P521',
  0x20: 'X25519',
  0x21: 'X448',
  0x40: 'ML-KEM-512',
  0x41: 'ML-KEM-768',
  0x42: 'ML-KEM-1024',
  0x50: 'MLKEM768-P256',
  0x51: 'MLKEM1024-P384',
  0x647a: 'X-Wing',
};
const _kdfs = {1: 'HKDF-SHA-256', 2: 'HKDF-SHA-384', 3: 'HKDF-SHA-512'};
const _aeads = {1: 'AES-128-GCM', 2: 'AES-256-GCM', 3: 'ChaCha20-Poly1305'};

Uint8List? _opt(Map<String, dynamic> v, String k) =>
    v[k] == null ? null : hex(v[k] as String);

Hpke? _suite(Map<String, dynamic> v) {
  final kem = _kems[v['kem_id']];
  final kdf = _kdfs[v['kdf_id']];
  final aeadId = v['aead_id'] as int;
  final aead = aeadId == 0xffff ? null : _aeads[aeadId];
  final mode = v['mode'] as int? ?? 0;
  if (kem == null || kdf == null || (aead == null && aeadId != 0xffff)) {
    return null;
  }
  if (mode > 1) return null;
  return Hpke(
    _crypto,
    kem: Algorithms.byId(kem)!,
    kdf: Algorithms.byId(kdf)!,
    aead: aead == null ? null : Algorithms.byId(aead)!,
  );
}

void main() {
  final all = [
    ...(jsonDecode(rfc9180VectorsJson) as List).cast<Map<String, dynamic>>(),
    ...(jsonDecode(hpkePqVectorsJson) as List).cast<Map<String, dynamic>>(),
  ];
  var used = 0;
  for (final v in all) {
    final h = _suite(v);
    if (h == null) continue;
    used++;
    final name =
        'mode ${v['mode'] ?? 0} ${h.kem.id} ${h.kdf.id} '
        '${h.aead?.id ?? 'export-only'} #$used';
    test(name, () async {
      final psk = _opt(v, 'psk'), pskId = _opt(v, 'psk_id');
      final info = hex(v['info']);
      final skR = PrivateKey(h.kem, hex(v['skRm']));
      final pkR = PublicKey(h.kem, hex(v['pkRm']));
      final r = await h.setupRecipient(
        hex(v['enc']),
        skR,
        info: info,
        psk: psk,
        pskId: pskId,
      );
      if (h.aead != null) {
        for (final e
            in (v['encryptions'] as List).cast<Map<String, dynamic>>()) {
          expect(
            toHex(await r.open(hex(e['ct']), aad: hex(e['aad']))),
            e['pt'],
          );
        }
      }
      for (final x in (v['exports'] as List).cast<Map<String, dynamic>>()) {
        expect(
          toHex(await r.export(hex(x['exporter_context']), x['L'] as int)),
          x['exported_value'],
        );
      }

      // Sender side: the core sends, the Castellum primitive receives.
      if (h.aead != null) {
        final prim = p.HpkeSuite(
          p.HpkeKem.byId(v['kem_id'] as int)!,
          p.HpkeKdf.values.firstWhere((k) => k.id == v['kdf_id']),
          p.HpkeAead.values.firstWhere((a) => a.id == v['aead_id']),
        );
        final (enc, s) = await h.setupSender(
          pkR,
          info: info,
          psk: psk,
          pskId: pskId,
        );
        final lr = prim.setupRecipient(
          enc,
          hex(v['skRm']),
          info: info,
          psk: psk,
          pskId: pskId,
        );
        final first = (v['encryptions'] as List)
            .cast<Map<String, dynamic>>()
            .take(3);
        for (final e in first) {
          final ct = await s.seal(hex(e['pt']), aad: hex(e['aad']));
          expect(toHex(lr.open(ct, aad: hex(e['aad']))), e['pt']);
        }
        // ...and the other way round.
        final (enc2, ls) = prim.setupSender(
          hex(v['pkRm']),
          info: info,
          psk: psk,
          pskId: pskId,
        );
        final r2 = await h.setupRecipient(
          enc2,
          skR,
          info: info,
          psk: psk,
          pskId: pskId,
        );
        final msg = Uint8List.fromList(utf8.encode('Castellum'));
        expect(await r2.open(ls.seal(msg)), msg);
      }
    });
  }

  test('the vectors cover every KEM, KDF and AEAD of the core', () {
    final seen = <String>{};
    for (final v in all) {
      final h = _suite(v);
      if (h == null) continue;
      seen
        ..add(h.kem.id)
        ..add(h.kdf.id)
        ..add(h.aead?.id ?? 'export-only');
    }
    // RFC 9180 has no DHKEM(P-384) vectors; it is checked below against
    // the Castellum primitive.
    expect(
      seen,
      containsAll([
        ..._kems.values.where((k) => k != 'ECDH-P384'),
        ..._kdfs.values,
        ..._aeads.values,
      ]),
    );
    expect(used, greaterThan(60));
  });

  group('every KEM of the core, both ways against the primitive', () {
    for (final MapEntry(key: id, value: name) in _kems.entries) {
      test(name, () async {
        final kem = Algorithms.byId(name)!;
        final h = Hpke(
          _crypto,
          kem: kem,
          kdf: Algorithms.hkdfSha384,
          aead: Algorithms.aes256Gcm,
        );
        final prim = p.HpkeSuite(
          p.HpkeKem.byId(id)!,
          p.HpkeKdf.hkdfSha384,
          p.HpkeAead.aes256Gcm,
        );
        final pair = kem.kind == AlgorithmKind.kem
            ? await _crypto.kem(name).generateKeyPair()
            : await _crypto.keyAgreement(name).generateKeyPair();
        final msg = Uint8List.fromList(utf8.encode('Castellum $name'));
        final info = Uint8List.fromList([9]);
        final (enc, ct) = await h.seal(pair.publicKey, msg, info: info);
        expect(
          prim.setupRecipient(enc, pair.privateKey.bytes, info: info).open(ct),
          msg,
        );
        final (enc2, ls) = prim.setupSender(pair.publicKey.bytes, info: info);
        expect(
          await h.open(pair.privateKey, enc2, ls.seal(msg), info: info),
          msg,
        );
        expect(h.encLength, enc.length);
      });
    }
  });

  group('rules', () {
    final h = Hpke(
      _crypto,
      kem: Algorithms.xWing,
      kdf: Algorithms.hkdfSha256,
      aead: Algorithms.aes256Gcm,
    );

    test('one-shot seal and open; every change is DecryptionFailed', () async {
      final pair = await _crypto.kem('X-Wing').generateKeyPair();
      final msg = Uint8List.fromList(utf8.encode('Castellum HPKE'));
      final info = Uint8List.fromList([1, 2, 3]);
      final aad = Uint8List.fromList([4]);
      final (enc, ct) = await h.seal(pair.publicKey, msg, info: info, aad: aad);
      expect(await h.open(pair.privateKey, enc, ct, info: info, aad: aad), msg);
      for (final (e, c, i, a) in [
        (Uint8List.fromList(enc)..[0] ^= 1, ct, info, aad),
        (enc, Uint8List.fromList(ct)..[0] ^= 1, info, aad),
        (enc, ct, Uint8List(3), aad),
        (enc, ct, info, Uint8List(1)),
        (Uint8List.sublistView(enc, 1), ct, info, aad),
      ]) {
        await expectLater(
          h.open(pair.privateKey, e, c, info: i, aad: a),
          throwsA(isA<DecryptionFailed>()),
        );
      }
    });

    test('messages not awaited one by one still get distinct nonces', () async {
      final pair = await _crypto.kem('X-Wing').generateKeyPair();
      final (enc, s) = await h.setupSender(pair.publicKey);
      final msgs = [
        for (var i = 0; i < 8; i++) Uint8List.fromList([i]),
      ];
      final cts = await Future.wait([for (final m in msgs) s.seal(m)]);
      expect(s.sequenceNumber, 8);
      final r = await h.setupRecipient(enc, pair.privateKey);
      for (var i = 0; i < 8; i++) {
        expect(await r.open(cts[i]), msgs[i]);
      }
      // A message out of order fails and does not advance the sequence.
      final r2 = await h.setupRecipient(enc, pair.privateKey);
      await expectLater(r2.open(cts[1]), throwsA(isA<DecryptionFailed>()));
      expect(r2.sequenceNumber, 0);
      expect(await r2.open(cts[0]), msgs[0]);
    });

    test('PSK mode: both or neither, at least 32 bytes', () async {
      final pair = await _crypto.kem('X-Wing').generateKeyPair();
      final psk = Uint8List(32)..fillRange(0, 32, 7);
      final id = Uint8List.fromList([1]);
      final (enc, ct) = await h.seal(
        pair.publicKey,
        Uint8List(1),
        psk: psk,
        pskId: id,
      );
      expect(
        await h.open(pair.privateKey, enc, ct, psk: psk, pskId: id),
        Uint8List(1),
      );
      await expectLater(
        h.open(pair.privateKey, enc, ct),
        throwsA(isA<DecryptionFailed>()),
      );
      await expectLater(
        h.seal(pair.publicKey, Uint8List(1), psk: psk),
        throwsArgumentError,
      );
      await expectLater(
        h.seal(pair.publicKey, Uint8List(1), psk: Uint8List(16), pskId: id),
        throwsArgumentError,
      );
    });

    test('a destroyed context cannot be used', () async {
      final pair = await _crypto.kem('X-Wing').generateKeyPair();
      final (_, s) = await h.setupSender(pair.publicKey);
      s.destroy();
      await expectLater(s.seal(Uint8List(1)), throwsStateError);
      await expectLater(s.export(Uint8List(0), 32), throwsStateError);
    });

    test('keys of another algorithm are refused', () async {
      final other = await _crypto.kem('ML-KEM-768').generateKeyPair();
      await expectLater(
        h.setupSender(other.publicKey),
        throwsA(isA<KeyInvalid>()),
      );
    });

    test('the policy applies to every part', () {
      final strict = Crypto();
      expect(
        () => Hpke(
          strict,
          kem: Algorithms.x25519,
          kdf: Algorithms.hkdfSha256,
          aead: Algorithms.aes256Gcm,
        ),
        throwsA(isA<PolicyViolation>()),
      );
      expect(
        () => Hpke(
          strict,
          kem: Algorithms.xWing,
          kdf: Algorithms.hkdfSha256,
          aead: Algorithms.aes128Gcm,
        ),
        throwsA(isA<PolicyViolation>()),
      );
      expect(
        () => Hpke(
          strict,
          kem: Algorithms.xWing,
          kdf: Algorithms.sha256,
          aead: Algorithms.aes256Gcm,
        ),
        throwsA(isA<UnsupportedAlgorithm>()),
      );
      Hpke(
        strict,
        kem: Algorithms.xWing,
        kdf: Algorithms.hkdfSha256,
        aead: Algorithms.aes256Gcm,
      );
      expect(
        strict.usage.map((u) => u.algorithm.id),
        containsAll(['X-Wing', 'HKDF-SHA-256', 'AES-256-GCM']),
      );
    });
  });
}
