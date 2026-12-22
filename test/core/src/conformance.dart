// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// The conformance suite every provider must pass before it is admitted
/// (doc/DESIGN.md, section 4): published vectors run through the
/// core contracts. Call [conformance] with a [Crypto] whose first provider
/// is the one under test; algorithms the provider does not offer are
/// skipped, never reported as passed.
library test.core.src.conformance;

import 'dart:convert';
import 'dart:typed_data';

import 'package:castellum/core.dart';
import 'package:test/test.dart';

import 'package:castellum/src/keys/key_formats.dart';
import 'package:castellum/src/keys/rsa_keys.dart';
import 'package:castellum/src/rsa/rsa.dart';

import 'package:castellum_test_vectors/wycheproof/data/aes_gcm_siv_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/ecdh_secp256r1_ecpoint_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/ecdh_secp384r1_ecpoint_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/ecdsa_secp256r1_sha256_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/ecdsa_secp384r1_sha384_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_oaep_2048_sha256_mgf1sha256_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_pss_2048_sha256_mgf1_32_vectors.dart';

import '../../wycheproof/data/x25519_vectors.dart';

import 'package:castellum_test_vectors/wycheproof/data/aes_gcm_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/chacha20_poly1305_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/ed25519_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/hkdf_sha256_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/hkdf_sha512_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/hmac_sha256_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/hmac_sha512_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/mldsa_65_verify_vectors.dart';

import '../../wycheproof/data/mldsa_87_verify_vectors.dart';
import '../../wycheproof/data/mlkem_1024_vectors.dart';
import '../../wycheproof/data/mlkem_768_vectors.dart';

import 'package:castellum_test_vectors/wycheproof/data/xchacha20_poly1305_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/src/util.dart'
    show bigHex, bigToBytes, hex, toHex;

typedef _Case = Map<String, dynamic>;

/// Runs the cases of one Wycheproof file; [check] returns null when the
/// result is as expected and a description otherwise.
void _file(
  String label,
  String json,
  bool Function(Map<String, dynamic> g) use,
  Future<String?> Function(Map<String, dynamic> g, _Case t) check, {
  Object? skip,
}) {
  test(label, () async {
    final file = jsonDecode(json) as Map<String, dynamic>;
    final failures = <String>[];
    var n = 0;
    for (final g in (file['testGroups'] as List).cast<Map<String, dynamic>>()) {
      if (!use(g)) continue;
      for (final t in (g['tests'] as List).cast<_Case>()) {
        if (t['result'] == 'acceptable') continue;
        n++;
        String? p;
        try {
          p = await check(g, t);
        } catch (e) {
          p = t['result'] == 'valid' ? 'valid case threw $e' : null;
        }
        if (p != null) failures.add('tcId ${t['tcId']}: $p');
      }
    }
    expect(n, greaterThan(0), reason: 'no cases ran');
    expect(failures, isEmpty, reason: failures.join('\n'));
  }, skip: skip);
}

String? _expect(_Case t, bool accepted, [String? wrongValue]) {
  final valid = t['result'] == 'valid';
  if (valid && !accepted) return 'valid case rejected';
  if (valid && wrongValue != null) return 'wrong value $wrongValue';
  if (!valid && accepted && wrongValue == null) return 'invalid case accepted';
  return null;
}

void conformance(String label, Crypto Function() make) {
  final crypto = make();
  final provider = crypto.providers.first;
  Object? skipUnless(String id) =>
      provider.supports(id) ? null : '${provider.name} does not offer $id';

  group('$label conformance', () {
    void aead(String id, String json, int keyBytes, int nonceBytes) {
      _file(
        '$id (Wycheproof)',
        json,
        (g) =>
            g['keySize'] == keyBytes * 8 &&
            g['ivSize'] == nonceBytes * 8 &&
            g['tagSize'] == 128,
        (g, t) async {
          final a = crypto.aead(id);
          final key = SecretKey(a.info, hex(t['key']));
          final nonce = hex(t['iv']);
          final aad = hex(t['aad']);
          final ct = Uint8List.fromList([...hex(t['ct']), ...hex(t['tag'])]);
          Uint8List? pt;
          try {
            pt = await a.open(key, nonce, ct, aad: aad);
          } on DecryptionFailed {
            pt = null;
          }
          if (pt == null) return _expect(t, false);
          if (toHex(pt) != t['msg']) return _expect(t, true, 'plaintext');
          final again = await a.seal(key, nonce, pt, aad: aad);
          if (toHex(again) != toHex(ct)) return _expect(t, true, 'ciphertext');
          return _expect(t, true);
        },
        skip: skipUnless(id),
      );
    }

    aead('AES-256-GCM-SIV', aesGcmSivTestJson, 32, 12);
    aead('AES-256-GCM', aesGcmTestJson, 32, 12);
    aead('AES-128-GCM', aesGcmTestJson, 16, 12);
    aead('ChaCha20-Poly1305', chacha20Poly1305TestJson, 32, 12);
    aead('XChaCha20-Poly1305', xchacha20Poly1305TestJson, 32, 24);

    void hmac(String id, String json, int tagBits) {
      _file('$id (Wycheproof)', json, (g) => g['tagSize'] == tagBits, (
        g,
        t,
      ) async {
        final m = crypto.mac(id);
        final k = hex(t['key']);
        if (k.length < 16) return null; // below the core's minimum key
        final key = SecretKey(m.info, k);
        final ok = await m.verify(key, hex(t['msg']), hex(t['tag']));
        return _expect(t, ok);
      }, skip: skipUnless(id));
    }

    hmac('HMAC-SHA-256', hmacSha256TestJson, 256);
    hmac('HMAC-SHA-512', hmacSha512TestJson, 512);

    void hkdf(String id, String json) {
      _file('$id (Wycheproof)', json, (g) => true, (g, t) async {
        final k = crypto.kdf(id);
        final out = await k.derive(
          hex(t['ikm']),
          salt: hex(t['salt']),
          info: hex(t['info']),
          length: t['size'],
        );
        return _expect(t, true, toHex(out) == t['okm'] ? null : 'okm');
      }, skip: skipUnless(id));
    }

    hkdf('HKDF-SHA-256', hkdfSha256TestJson);
    hkdf('HKDF-SHA-512', hkdfSha512TestJson);

    void kem(String id, String json) {
      _file('$id (Wycheproof)', json, (g) => g['parameterSet'] == id, (
        g,
        t,
      ) async {
        final k = crypto.kem(id);
        final sk = PrivateKey(k.info, hex(t['seed']));
        final pk = await k.publicKeyOf(sk);
        if (t['ek'] != null && toHex(pk.bytes) != t['ek']) {
          return _expect(t, true, 'ek');
        }
        final secret = await k.decapsulate(sk, hex(t['c']));
        return _expect(t, true, toHex(secret) == t['K'] ? null : 'K');
      }, skip: skipUnless(id));
    }

    kem('ML-KEM-768', mlkem768TestJson);
    kem('ML-KEM-1024', mlkem1024TestJson);

    void verify(
      String id,
      String json,
      String Function(Map<String, dynamic> g) pk,
    ) {
      _file('$id verify (Wycheproof)', json, (g) => true, (g, t) async {
        final s = crypto.signature(id);
        final ok = await s.verify(
          PublicKey(s.info, hex(pk(g))),
          hex(t['msg']),
          hex(t['sig']),
          context: t['ctx'] == null ? null : hex(t['ctx']),
        );
        return _expect(t, ok);
      }, skip: skipUnless(id));
    }

    verify('ML-DSA-65', mldsa65VerifyTestJson, (g) => g['publicKey']);
    verify('ML-DSA-87', mldsa87VerifyTestJson, (g) => g['publicKey']);
    verify('Ed25519', ed25519TestJson, (g) => g['publicKey']['pk']);

    void ecdsa(String id, String json, int n) {
      _file('$id verify (Wycheproof)', json, (g) => true, (g, t) async {
        final s = crypto.signature(id);
        Uint8List raw;
        try {
          raw = ecdsaDerToRaw(hex(t['sig']), n);
        } on Object {
          return _expect(t, false); // not strict DER: rejected
        }
        final ok = await s.verify(
          PublicKey(s.info, hex(g['publicKey']['uncompressed'])),
          hex(t['msg']),
          raw,
        );
        return _expect(t, ok);
      }, skip: skipUnless(id));
    }

    ecdsa('ECDSA-P256-SHA256', ecdsaSecp256r1Sha256TestJson, 32);
    ecdsa('ECDSA-P384-SHA384', ecdsaSecp384r1Sha384TestJson, 48);

    _file('X25519 (Wycheproof)', x25519TestJson, (g) => true, (g, t) async {
      final k = crypto.keyAgreement('X25519');
      try {
        final out = await k.agree(
          PrivateKey(k.info, hex(t['private'])),
          PublicKey(k.info, hex(t['public'])),
        );
        return _expect(t, true, toHex(out) == t['shared'] ? null : 'shared');
      } on KeyInvalid {
        return _expect(t, false);
      }
    }, skip: skipUnless('X25519'));

    void ecdh(String id, String json, int n) {
      _file('$id (Wycheproof, uncompressed points)', json, (g) => true, (
        g,
        t,
      ) async {
        final k = crypto.keyAgreement(id);
        final pub = hex(t['public']);
        if (t['result'] == 'valid' && (pub.isEmpty || pub[0] != 4)) {
          return null; // compressed points: through KeyEncoding
        }
        final d = bigHex(t['private']);
        try {
          final out = await k.agree(
            PrivateKey(k.info, bigToBytes(d, n)),
            PublicKey(k.info, pub),
          );
          return _expect(t, true, toHex(out) == t['shared'] ? null : 'shared');
        } on KeyInvalid {
          return _expect(t, false);
        }
      }, skip: skipUnless(id));
    }

    ecdh('ECDH-P256', ecdhSecp256r1EcpointTestJson, 32);
    ecdh('ECDH-P384', ecdhSecp384r1EcpointTestJson, 48);

    _file(
      'RSA-PSS-SHA256 verify (Wycheproof)',
      rsaPss2048Sha256Mgf132TestJson,
      (g) => g['sLen'] == 32,
      (g, t) async {
        final s = crypto.signature('RSA-PSS-SHA256');
        final ok = await s.verify(
          PublicKey(s.info, hex(g['publicKeyAsn'])),
          hex(t['msg']),
          hex(t['sig']),
        );
        return _expect(t, ok);
      },
      skip: skipUnless('RSA-PSS-SHA256'),
    );

    _file(
      'RSA-OAEP-SHA256 decrypt (Wycheproof)',
      rsaOaep2048Sha256Mgf1sha256TestJson,
      (g) => true,
      (g, t) async {
        final e = crypto.publicKeyEncryption('RSA-OAEP-SHA256');
        final pk8 = KeyFormats.decodePrivateKey(hex(g['privateKeyPkcs8']));
        final sk = PrivateKey(
          e.info,
          rsaPrivateKeyToPkcs1(pk8 as RsaPrivateKey),
        );
        try {
          final m = await e.decrypt(sk, hex(t['ct']), label: hex(t['label']));
          return _expect(t, true, toHex(m) == t['msg'] ? null : 'msg');
        } on DecryptionFailed {
          return _expect(t, false);
        }
      },
      skip: skipUnless('RSA-OAEP-SHA256'),
    );
  });
}
