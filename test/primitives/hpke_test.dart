// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// HPKE: all RFC 9180 vectors (128 suites and modes: key derivation, key
/// schedule, 257 encryptions each, exports), draft-ietf-hpke-pq-05
/// vectors (ML-KEM, hybrid KEMs, SHAKE and TurboSHAKE KDFs), and Wycheproof HPKE for X25519 and ML-KEM (decryption,
/// encapsulation, sequences).
library test.primitives.hpke_test;

import 'dart:convert';
import 'dart:typed_data';

import 'package:castellum/primitives.dart';
import 'package:test/test.dart';

import '../wycheproof/data/hpke_mlkem1024_decrypt_vectors.dart';
import '../wycheproof/data/hpke_mlkem1024_encap_vectors.dart';
import '../wycheproof/data/hpke_mlkem1024_sequence_vectors.dart';
import '../wycheproof/data/hpke_mlkem512_decrypt_vectors.dart';
import '../wycheproof/data/hpke_mlkem512_encap_vectors.dart';
import '../wycheproof/data/hpke_mlkem512_sequence_vectors.dart';
import '../wycheproof/data/hpke_mlkem768_decrypt_vectors.dart';
import '../wycheproof/data/hpke_mlkem768_encap_vectors.dart';
import '../wycheproof/data/hpke_mlkem768_sequence_vectors.dart';
import '../wycheproof/data/hpke_x25519_decrypt_vectors.dart';
import '../wycheproof/data/hpke_x25519_encap_vectors.dart';
import '../wycheproof/data/hpke_x25519_sequence_vectors.dart';

import 'package:castellum_test_vectors/wycheproof/src/util.dart';

import 'data/hpke_vectors.dart';

HpkeKdf? _kdf(int id) {
  for (final k in HpkeKdf.values) {
    if (k.id == id) return k;
  }
  return null;
}

HpkeAead _aead(int id) => HpkeAead.values.firstWhere((a) => a.id == id);

Uint8List? _opt(Map<String, dynamic> v, String k) =>
    v[k] == null ? null : hex(v[k] as String);

void _runVector(Map<String, dynamic> v) {
  final kem = HpkeKem.byId(v['kem_id'] as int)!;
  final suite = HpkeSuite(
    kem,
    _kdf(v['kdf_id'] as int)!,
    _aead(v['aead_id'] as int),
  );
  final mode = v['mode'] as int? ?? 0;
  final (skR, pkR) = kem.deriveKeyPair(hex(v['ikmR']));
  expect(toHex(skR), v['skRm']);
  expect(toHex(pkR), v['pkRm']);
  Uint8List? skS, pkS;
  if (mode == 2 || mode == 3) {
    (skS, pkS) = kem.deriveKeyPair(hex(v['ikmS']));
    expect(toHex(pkS), v['pkSm']);
  }
  final psk = _opt(v, 'psk'), pskId = _opt(v, 'psk_id');
  final info = hex(v['info']);
  final (enc, sender) = suite.setupSender(
    pkR,
    info: info,
    psk: psk,
    pskId: pskId,
    senderPrivateKey: skS,
    ikmE: hex(v['ikmE']),
  );
  expect(toHex(enc), v['enc']);
  final (key, nonce, exp) = suite.keySchedule(
    HpkeMode.values[mode],
    hex(v['shared_secret']),
    info,
    psk: psk,
    pskId: pskId,
  );
  expect(toHex(key), v['key']);
  expect(toHex(nonce), v['base_nonce']);
  expect(toHex(exp), v['exporter_secret']);
  final recipient = suite.setupRecipient(
    enc,
    skR,
    info: info,
    psk: psk,
    pskId: pskId,
    senderPublicKey: pkS,
  );
  for (final e in (v['encryptions'] as List).cast<Map<String, dynamic>>()) {
    final aad = hex(e['aad']);
    expect(toHex(sender.seal(hex(e['pt']), aad: aad)), e['ct']);
    expect(toHex(recipient.open(hex(e['ct']), aad: aad)), e['pt']);
  }
  for (final x in (v['exports'] as List).cast<Map<String, dynamic>>()) {
    final ctx = hex(x['exporter_context']);
    final l = x['L'] as int;
    expect(toHex(sender.export(ctx, l)), x['exported_value']);
    expect(toHex(recipient.export(ctx, l)), x['exported_value']);
  }
}

String _name(Map<String, dynamic> v) =>
    'mode ${v['mode'] ?? 0} kem ${v['kem_id']} kdf ${v['kdf_id']} aead ${v['aead_id']}';

void main() {
  group('RFC 9180', () {
    for (final v in (jsonDecode(
      rfc9180VectorsJson,
    ) as List).cast<Map<String, dynamic>>()) {
      test(_name(v), () => _runVector(v));
    }
  });

  group('draft-ietf-hpke-pq-05', () {
    for (final v in (jsonDecode(
      hpkePqVectorsJson,
    ) as List).cast<Map<String, dynamic>>()) {
      test(_name(v), () => _runVector(v));
    }
  });

  final wy = [
    (
      hpkeX25519DecryptTestJson,
      hpkeX25519EncapTestJson,
      hpkeX25519SequenceTestJson,
    ),
    (
      hpkeMlkem512DecryptTestJson,
      hpkeMlkem512EncapTestJson,
      hpkeMlkem512SequenceTestJson,
    ),
    (
      hpkeMlkem768DecryptTestJson,
      hpkeMlkem768EncapTestJson,
      hpkeMlkem768SequenceTestJson,
    ),
    (
      hpkeMlkem1024DecryptTestJson,
      hpkeMlkem1024EncapTestJson,
      hpkeMlkem1024SequenceTestJson,
    ),
  ];
  HpkeSuite suiteOf(Group g) => HpkeSuite(
    HpkeKem.byId(int.parse('${g['kemId']}'))!,
    _kdf(int.parse('${g['kdfId']}'))!,
    _aead(int.parse('${g['aeadId']}')),
  );
  for (final (decrypt, encap, sequence) in wy) {
    group('Wycheproof', () {
      runFile(decrypt, (g) => '${g['kem']} decrypt', (g, t) {
        final s = suiteOf(g);
        final pt = s.open(
          hex(t['enc']),
          hex(t['skRm']),
          hex(t['ct']),
          info: hex(t['info']),
          aad: hex(t['aad']),
        );
        return toHex(pt) == t['pt'] ? ok : wrong('pt');
      });
      runFile(encap, (g) => '${g['kem']} encap', (g, t) {
        final s = suiteOf(g);
        final (enc, ctx) = s.setupSender(
          hex(t['pkRm']),
          info: hex(t['info']),
          ikmE: hex(t['ikmE']),
        );
        if (toHex(enc) != t['enc']) return wrong('enc');
        final ct = ctx.seal(hex(t['pt']), aad: hex(t['aad']));
        return toHex(ct) == t['ct'] ? ok : wrong('ct');
      });
      runFile(sequence, (g) => '${g['kem']} sequence', (g, t) {
        final s = suiteOf(g);
        final ctx = s.setupRecipient(
          hex(t['enc']),
          hex(t['skRm']),
          info: hex(t['info']),
        );
        for (final d
            in (t['decryptions'] as List).cast<Map<String, dynamic>>()) {
          expect(ctx.sequenceNumber, int.parse('${d['sequenceNumber']}'));
          if (d['result'] == 'invalid') {
            expect(
              () => ctx.open(hex(d['ct']), aad: hex(d['aad'])),
              throwsA(isA<HpkeException>()),
            );
          } else {
            expect(toHex(ctx.open(hex(d['ct']), aad: hex(d['aad']))), d['pt']);
          }
        }
        return ok;
      });
    });
  }

  test('round trip for every KEM with AES-256-GCM; PSK and auth checks', () {
    for (final kem in HpkeKem.values) {
      final s = HpkeSuite(kem, HpkeKdf.hkdfSha256, HpkeAead.aes256Gcm);
      final (sk, pk) = kem.generateKeyPair();
      final m = Uint8List.fromList(utf8.encode('Castellum'));
      final (enc, ct) = s.seal(pk, m, info: Uint8List(1));
      expect(s.open(enc, sk, ct, info: Uint8List(1)), m);
      expect(
        () => s.open(enc, sk, ct, info: Uint8List(2)),
        throwsA(isA<HpkeException>()),
      );
      expect(
        () => s.setupSender(pk, psk: Uint8List(32)),
        throwsA(isA<HpkeException>()),
      );
      if (!kem.supportsAuth) {
        expect(
          () => s.setupSender(pk, senderPrivateKey: sk),
          throwsA(isA<HpkeException>()),
        );
      }
    }
  });
}
