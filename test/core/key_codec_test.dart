// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// The core key codec (KeyCodec, doc/DESIGN.md 1.1): keys written by
/// pyca/cryptography and OpenSSL and the example keys of RFC 9881 and
/// RFC 9935 are read into core keys and written back byte for byte; keys
/// made by the core survive every format; the policy, the algorithm of the
/// key and every malformed input are checked.
library test.core.key_codec_test;

import 'dart:convert';
import 'dart:typed_data';

import 'package:castellum/core.dart';
import 'package:castellum/src/keys/key_formats.dart' show KeyFormats, Pem;
import 'package:castellum/src/rsa/rsa.dart' show RsaPublicKey;
import 'package:test/test.dart';

import 'package:castellum_test_vectors/key_encoding/data/interop_keys.dart';
import 'package:castellum_test_vectors/key_encoding/data/openssl_okp.dart';
import 'package:castellum_test_vectors/key_encoding/data/pq_rfc_keys.dart';
import 'package:castellum_test_vectors/wycheproof/src/util.dart';

final _compat = Crypto(policy: const Policy.compatibility());
final _strict = Crypto();
final _interop = jsonDecode(interopKeysJson) as Map<String, dynamic>;
List<Map<String, dynamic>> _list(String k) =>
    (_interop[k] as List).cast<Map<String, dynamic>>();

Matcher _throws<T>() => throwsA(isA<T>());

const _coreCurves = {
  'secp256r1': (Algorithms.ecdsaP256Sha256, Algorithms.ecdhP256, 32),
  'secp384r1': (Algorithms.ecdsaP384Sha384, Algorithms.ecdhP384, 48),
  'secp521r1': (Algorithms.ecdsaP521Sha512, Algorithms.ecdhP521, 66),
};

String _pad(String h, int bytes) => h.padLeft(2 * bytes, '0');

void main() {
  final keys = _compat.keys;

  group('RSA keys of pyca/cryptography', () {
    for (final v in _list('rsa')) {
      test(
        '${v['bits']} bits: SPKI, PKCS#1, PKCS#8, PEM byte for byte',
        () async {
          final pub = await keys.decodePublicKey(
            hex(v['spki']),
            algorithm: Algorithms.rsaPssSha256,
          );
          expect(pub.algorithm, Algorithms.rsaPssSha256);
          expect(toHex(pub.bytes), v['pkcs1Public']);
          expect(toHex(await keys.encodePublicKey(pub)), v['spki']);
          expect(
            toHex(await keys.encodePublicKey(pub, format: KeyFormat.pkcs1)),
            v['pkcs1Public'],
          );
          final pub1 = await keys.decodePublicKey(
            hex(v['pkcs1Public']),
            format: KeyFormat.pkcs1,
            algorithm: Algorithms.rsaOaepSha256,
          );
          expect(pub1.bytes, pub.bytes);

          final priv = await keys.decodePrivateKey(
            hex(v['pkcs8']),
            algorithm: Algorithms.rsaOaepSha256,
          );
          expect(priv.algorithm, Algorithms.rsaOaepSha256);
          expect(toHex(priv.bytes), v['pkcs1Private']);
          expect(toHex(await keys.encodePrivateKey(priv)), v['pkcs8']);
          expect(
            toHex(await keys.encodePrivateKey(priv, format: KeyFormat.pkcs1)),
            v['pkcs1Private'],
          );
          final fromPem = await keys.decodePrivateKeyPem(
            v['pem'] as String,
            algorithm: Algorithms.rsaOaepSha256,
          );
          expect(fromPem.bytes, priv.bytes);
          final rsaPem = Pem.encode('RSA PRIVATE KEY', hex(v['pkcs1Private']));
          expect(
            (await keys.decodePrivateKeyPem(
              rsaPem,
              algorithm: Algorithms.rsaOaepSha256,
            )).bytes,
            priv.bytes,
          );
        },
      );
    }

    test('an RSA key needs its algorithm, and only an RSA one', () async {
      final v = _list('rsa').first;
      await expectLater(
        keys.decodePublicKey(hex(v['spki'])),
        _throws<KeyInvalid>(),
      );
      await expectLater(
        keys.decodePrivateKey(hex(v['pkcs8'])),
        _throws<KeyInvalid>(),
      );
      await expectLater(
        keys.decodePublicKey(
          hex(v['spki']),
          algorithm: Algorithms.ecdsaP256Sha256,
        ),
        _throws<KeyInvalid>(),
      );
    });

    test(
      'a key read from a file signs and verifies through the core',
      () async {
        final v = _list('rsa').first;
        final a = Algorithms.rsaPssSha256;
        final priv = await keys.decodePrivateKey(hex(v['pkcs8']), algorithm: a);
        final pub = await keys.decodePublicKey(hex(v['spki']), algorithm: a);
        final s = _compat.signature(a.id);
        final msg = Uint8List.fromList(utf8.encode('Castellum'));
        expect(await s.verify(pub, msg, await s.sign(priv, msg)), isTrue);
      },
    );

    test('RSA keys shorter than 2048 bits are refused', () async {
      final small = KeyFormats.encodePublicKey(
        RsaPublicKey(
          (BigInt.one << 1023) + BigInt.from(0x10001 * 2 + 1),
          BigInt.from(65537),
        ),
      );
      await expectLater(
        keys.decodePublicKey(small, algorithm: Algorithms.rsaPssSha256),
        _throws<KeyInvalid>(),
      );
    });
  });

  group('EC keys of pyca/cryptography', () {
    for (final v in _list('ec')) {
      final curve = v['curve'] as String;
      final core = _coreCurves[curve];
      if (core == null) {
        test('$curve is not in the core', () async {
          await expectLater(
            keys.decodePublicKey(
              hex(v['spki']),
              algorithm: Algorithms.ecdsaP256Sha256,
            ),
            _throws<UnsupportedAlgorithm>(),
          );
          await expectLater(
            keys.decodePrivateKey(hex(v['pkcs8'])),
            _throws<UnsupportedAlgorithm>(),
          );
        });
        continue;
      }
      final (ecdsa, ecdh, len) = core;
      test(
        '$curve: SPKI, PKCS#8, SEC 1 byte for byte, ECDSA and ECDH',
        () async {
          final pub = await keys.decodePublicKey(
            hex(v['spki']),
            algorithm: ecdsa,
          );
          expect(
            toHex(pub.bytes),
            '04${_pad(v['x'] as String, len)}${_pad(v['y'] as String, len)}',
          );
          expect(toHex(await keys.encodePublicKey(pub)), v['spki']);
          final pubDh = await keys.decodePublicKey(
            hex(v['spki']),
            algorithm: ecdh,
          );
          expect(pubDh.algorithm, ecdh);

          final priv = await keys.decodePrivateKey(
            hex(v['pkcs8']),
            algorithm: ecdh,
          );
          expect(toHex(priv.bytes), _pad(v['d'] as String, len));
          expect(toHex(await keys.encodePrivateKey(priv)), v['pkcs8']);
          final sec1 = await keys.decodePrivateKey(
            hex(v['sec1']),
            format: KeyFormat.sec1,
            algorithm: ecdsa,
          );
          expect(sec1.bytes, priv.bytes);
          expect(
            toHex(await keys.encodePrivateKey(sec1, format: KeyFormat.sec1)),
            v['sec1'],
          );
          final pem = Pem.encode('EC PRIVATE KEY', hex(v['sec1'] as String));
          expect(
            (await keys.decodePrivateKeyPem(pem, algorithm: ecdsa)).bytes,
            priv.bytes,
          );
          expect(
            (await _compat.signature(ecdsa.id).publicKeyOf(sec1)).bytes,
            pub.bytes,
          );
        },
      );
      test('$curve: without the algorithm the key is ambiguous', () async {
        await expectLater(
          keys.decodePublicKey(hex(v['spki'])),
          _throws<KeyInvalid>(),
        );
        await expectLater(
          keys.decodePrivateKey(
            hex(v['pkcs8']),
            algorithm: Algorithms.rsaPssSha256,
          ),
          _throws<KeyInvalid>(),
        );
      });
    }
  });

  group('password-protected PKCS#8 of OpenSSL and pyca', () {
    for (final v in _list('encrypted')) {
      test('${v['label']}', () async {
        final isEc = v['curve'] != null;
        final a = isEc ? Algorithms.ecdhP256 : Algorithms.rsaOaepSha256;
        final k = await keys.decodePrivateKey(
          hex(v['der']),
          format: KeyFormat.encryptedPkcs8,
          password: v['password'] as String,
          algorithm: a,
        );
        if (isEc) expect(toHex(k.bytes), _pad(v['d'] as String, 32));
        await expectLater(
          keys.decodePrivateKey(
            hex(v['der']),
            format: KeyFormat.encryptedPkcs8,
            password: 'not the password',
            algorithm: a,
          ),
          _throws<DecryptionFailed>(),
        );
      });
    }

    test('refused under the default policy (PBKDF2 and AES-CBC)', () async {
      final v = _list('encrypted').first;
      await expectLater(
        _strict.keys.decodePrivateKey(
          hex(v['der']),
          format: KeyFormat.encryptedPkcs8,
          password: v['password'] as String,
        ),
        _throws<PolicyViolation>(),
      );
    });
  });

  group('X25519, X448, Ed25519, Ed448 keys of OpenSSL', () {
    final data = (jsonDecode(opensslOkpJson) as List)
        .cast<Map<String, dynamic>>();
    for (final v in data) {
      final id = switch (v['alg'] as String) {
        'ED25519' => 'Ed25519',
        'ED448' => 'Ed448',
        final s => s,
      };
      test(
        '$id: PKCS#8 and SPKI byte for byte, used through the core',
        () async {
          final priv = await keys.decodePrivateKey(hex(v['pkcs8']));
          final pub = await keys.decodePublicKey(hex(v['spki']));
          expect(priv.algorithm.id, id);
          expect(pub.algorithm.id, id);
          expect(toHex(await keys.encodePrivateKey(priv)), v['pkcs8']);
          expect(toHex(await keys.encodePublicKey(pub)), v['spki']);
          if (v.containsKey('sig')) {
            final s = _compat.signature(id);
            expect(await s.publicKeyOf(priv), isA<PublicKey>());
            expect(await s.verify(pub, hex(v['msg']), hex(v['sig'])), isTrue);
          } else {
            final peer = await keys.decodePublicKey(hex(v['peerSpki']));
            expect(
              toHex(await _compat.keyAgreement(id).agree(priv, peer)),
              v['shared'],
            );
          }
          await expectLater(
            keys.decodePublicKey(hex(v['spki']), algorithm: Algorithms.mlDsa65),
            _throws<KeyInvalid>(),
          );
          await expectLater(
            _strict.keys.decodePublicKey(hex(v['spki'])),
            _throws<PolicyViolation>(),
          );
        },
      );
    }
  });

  group('ML-DSA and ML-KEM example keys of RFC 9881 and RFC 9935', () {
    final data = jsonDecode(pqPemJson) as Map<String, dynamic>;
    for (final rfc in ['rfc9881', 'rfc9935']) {
      final d = data[rfc] as Map<String, dynamic>;
      final priv = (d['private'] as List).cast<String>();
      final pub = (d['public'] as List).cast<String>();
      for (var set = 0; set < 3; set++) {
        test('$rfc set ${set + 1}: seed and both forms read, expanded only '
            'refused, written back in the seed form', () async {
          final seedForm = base64.decode(priv[3 * set]);
          final expandedForm = base64.decode(priv[3 * set + 1]);
          final bothForm = base64.decode(priv[3 * set + 2]);
          final p = await keys.decodePublicKey(base64.decode(pub[set]));
          final k = await keys.decodePrivateKey(seedForm);
          final k2 = await keys.decodePrivateKey(bothForm);
          expect(k2.bytes, k.bytes);
          expect(k.algorithm, p.algorithm);
          expect(base64.encode(await keys.encodePrivateKey(k)), priv[3 * set]);
          expect(base64.encode(await keys.encodePrivateKey(k2)), priv[3 * set]);
          expect(base64.encode(await keys.encodePublicKey(p)), pub[set]);
          await expectLater(
            keys.decodePrivateKey(expandedForm),
            _throws<KeyInvalid>(),
          );
          final derived = p.algorithm.kind == AlgorithmKind.kem
              ? await _compat.kem(p.algorithm.id).publicKeyOf(k)
              : await _compat.signature(p.algorithm.id).publicKeyOf(k);
          expect(derived.bytes, p.bytes);
          // Category 1/2 sets are compatibility only.
          final strict = _strict.keys.decodePublicKey(base64.decode(pub[set]));
          if (set == 0) {
            await expectLater(strict, _throws<PolicyViolation>());
          } else {
            expect((await strict).algorithm, p.algorithm);
          }
        });
      }
      test('$rfc inconsistent examples are refused', () async {
        for (final b64 in (d['inconsistent'] as List).cast<String>()) {
          await expectLater(
            keys.decodePrivateKey(base64.decode(b64)),
            _throws<KeyInvalid>(),
          );
        }
      });
    }
  });

  group('keys made by the core, in every format', () {
    final algorithms = [
      for (final a in Algorithms.all)
        if ((a.kind == AlgorithmKind.kem ||
                a.kind == AlgorithmKind.signature ||
                a.kind == AlgorithmKind.keyAgreement) &&
            !a.id.contains('RSA'))
          a,
    ];
    const hybrid = {'X-Wing', 'MLKEM768-P256', 'MLKEM1024-P384'};
    for (final a in algorithms) {
      test(a.id, () async {
        final pair = switch (a.kind) {
          AlgorithmKind.kem => await _compat.kem(a.id).generateKeyPair(),
          AlgorithmKind.signature =>
            await _compat.signature(a.id).generateKeyPair(),
          _ => await _compat.keyAgreement(a.id).generateKeyPair(),
        };
        final raw = await keys.decodePrivateKey(
          await keys.encodePrivateKey(pair.privateKey, format: KeyFormat.raw),
          format: KeyFormat.raw,
          algorithm: a,
        );
        expect(raw.bytes, pair.privateKey.bytes);
        final rawPub = await keys.decodePublicKey(
          await keys.encodePublicKey(pair.publicKey, format: KeyFormat.raw),
          format: KeyFormat.raw,
          algorithm: a,
        );
        expect(rawPub.bytes, pair.publicKey.bytes);
        if (hybrid.contains(a.id)) {
          await expectLater(
            keys.encodePublicKey(pair.publicKey),
            _throws<UnsupportedAlgorithm>(),
          );
          await expectLater(
            keys.encodePrivateKey(pair.privateKey),
            _throws<UnsupportedAlgorithm>(),
          );
          await expectLater(
            keys.decodePublicKey(
              Uint8List(10),
              format: KeyFormat.raw,
              algorithm: a,
            ),
            _throws<KeyInvalid>(),
          );
          return;
        }
        final ec = a.id.startsWith('EC');
        final spki = await keys.encodePublicKey(pair.publicKey);
        final pub = await keys.decodePublicKey(spki, algorithm: ec ? a : null);
        expect(pub.algorithm, a);
        expect(pub.bytes, pair.publicKey.bytes);
        final pkcs8 = await keys.encodePrivateKey(pair.privateKey);
        final priv = await keys.decodePrivateKey(
          pkcs8,
          algorithm: ec ? a : null,
        );
        expect(priv.algorithm, a);
        expect(priv.bytes, pair.privateKey.bytes);

        final pemPub = await keys.encodePublicKeyPem(pair.publicKey);
        expect(pemPub, startsWith('-----BEGIN PUBLIC KEY-----'));
        expect(
          (await keys.decodePublicKeyPem(
            pemPub,
            algorithm: ec ? a : null,
          )).bytes,
          pair.publicKey.bytes,
        );
        final pemPriv = await keys.encodePrivateKeyPem(pair.privateKey);
        expect(
          (await keys.decodePrivateKeyPem(
            pemPriv,
            algorithm: ec ? a : null,
          )).bytes,
          pair.privateKey.bytes,
        );
      });
    }

    test(
      'password-protected PEM: round trip, wrong password, work limit',
      () async {
        final pair = await _compat
            .signature(Algorithms.mlDsa65.id)
            .generateKeyPair();
        final pem = await keys.encodePrivateKeyPem(
          pair.privateKey,
          password: 'пароль',
          iterations: 1000,
        );
        expect(pem, startsWith('-----BEGIN ENCRYPTED PRIVATE KEY-----'));
        final back = await keys.decodePrivateKeyPem(pem, password: 'пароль');
        expect(back.bytes, pair.privateKey.bytes);
        expect(back.algorithm, Algorithms.mlDsa65);
        await expectLater(
          keys.decodePrivateKeyPem(pem, password: 'інший'),
          _throws<DecryptionFailed>(),
        );
        await expectLater(keys.decodePrivateKeyPem(pem), _throws<KeyInvalid>());
        await expectLater(
          keys.decodePrivateKeyPem(
            pem,
            password: 'пароль',
            limits: const PasswordKdfLimits(maxIterations: 999),
          ),
          _throws<KeyInvalid>(),
        );
        await expectLater(
          keys.encodePrivateKey(
            pair.privateKey,
            format: KeyFormat.encryptedPkcs8,
          ),
          throwsArgumentError,
        );
        await expectLater(
          _strict.keys.encodePrivateKeyPem(pair.privateKey, password: 'x'),
          _throws<PolicyViolation>(),
        );
      },
    );
  });

  group('rules', () {
    test('formats are checked against the kind of key', () async {
      final pair = await _compat
          .signature(Algorithms.ed25519.id)
          .generateKeyPair();
      await expectLater(
        keys.encodePublicKey(pair.publicKey, format: KeyFormat.pkcs8),
        throwsArgumentError,
      );
      await expectLater(
        keys.encodePrivateKey(pair.privateKey, format: KeyFormat.spki),
        throwsArgumentError,
      );
      await expectLater(
        keys.encodePrivateKey(pair.privateKey, format: KeyFormat.sec1),
        _throws<KeyInvalid>(),
      );
      await expectLater(
        keys.encodePublicKey(pair.publicKey, format: KeyFormat.pkcs1),
        _throws<KeyInvalid>(),
      );
      await expectLater(
        keys.decodePublicKey(pair.publicKey.bytes, format: KeyFormat.raw),
        throwsArgumentError,
      );
    });

    test('damaged input gives KeyInvalid, never another exception', () async {
      final pair = await _compat
          .signature(Algorithms.mlDsa65.id)
          .generateKeyPair();
      final spki = await keys.encodePublicKey(pair.publicKey);
      final pkcs8 = await keys.encodePrivateKey(pair.privateKey);
      for (final cut in [0, 1, 10, spki.length - 1]) {
        await expectLater(
          keys.decodePublicKey(Uint8List.sublistView(spki, 0, cut)),
          _throws<KeyInvalid>(),
        );
      }
      for (final cut in [0, 5, pkcs8.length - 1]) {
        await expectLater(
          keys.decodePrivateKey(Uint8List.sublistView(pkcs8, 0, cut)),
          _throws<KeyInvalid>(),
        );
      }
      await expectLater(
        keys.decodePublicKey(Uint8List.fromList([...spki, 0])),
        _throws<KeyInvalid>(),
      );
      await expectLater(
        keys.decodePublicKeyPem('no PEM here'),
        _throws<KeyInvalid>(),
      );
      await expectLater(
        keys.decodePrivateKeyPem('no PEM here'),
        _throws<KeyInvalid>(),
      );
    });

    test('raw keys are checked', () async {
      final ecdsa = Algorithms.ecdsaP256Sha256;
      await expectLater(
        keys.decodePrivateKey(
          Uint8List(32)..fillRange(0, 32, 0xff),
          format: KeyFormat.raw,
          algorithm: ecdsa,
        ),
        _throws<KeyInvalid>(),
      );
      await expectLater(
        keys.decodePrivateKey(
          Uint8List(31),
          format: KeyFormat.raw,
          algorithm: ecdsa,
        ),
        _throws<KeyInvalid>(),
      );
      final notOnCurve = Uint8List(65)..[0] = 4;
      notOnCurve[64] = 1;
      await expectLater(
        keys.decodePublicKey(
          notOnCurve,
          format: KeyFormat.raw,
          algorithm: ecdsa,
        ),
        _throws<KeyInvalid>(),
      );
      await expectLater(
        keys.decodePrivateKey(
          Uint8List(31),
          format: KeyFormat.raw,
          algorithm: Algorithms.mlDsa65,
        ),
        _throws<KeyInvalid>(),
      );
      await expectLater(
        keys.decodePublicKey(
          Uint8List(32),
          format: KeyFormat.raw,
          algorithm: Algorithms.mlKem768,
        ),
        _throws<KeyInvalid>(),
      );
    });

    test('a key held by a provider cannot be written out', () async {
      final k = PrivateKey.handle(
        Algorithms.mlDsa65,
        'some-provider',
        Object(),
      );
      await expectLater(keys.encodePrivateKey(k), _throws<KeyInvalid>());
    });

    test('the policy applies to the algorithm of the key', () async {
      final pair = await _compat
          .signature(Algorithms.ed25519.id)
          .generateKeyPair();
      await expectLater(
        _strict.keys.encodePublicKey(pair.publicKey),
        _throws<PolicyViolation>(),
      );
      await expectLater(
        _strict.keys.decodePublicKey(
          await keys.encodePublicKey(pair.publicKey),
        ),
        _throws<PolicyViolation>(),
      );
      final ok = await _strict
          .signature(Algorithms.mlDsa65.id)
          .generateKeyPair();
      final spki = await _strict.keys.encodePublicKey(ok.publicKey);
      expect(
        (await _strict.keys.decodePublicKey(spki)).bytes,
        ok.publicKey.bytes,
      );
    });
  });
}
