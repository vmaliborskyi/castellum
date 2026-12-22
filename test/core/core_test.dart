// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// The core contracts with the Dart provider: published vectors through
/// the contracts, the same results as the primitives they wrap, policy,
/// key checks, one error per failure, and the report.
library test.core.core_test;

import 'dart:convert';
import 'dart:typed_data';

import 'package:castellum/core.dart';
import 'package:castellum/primitives.dart' as p;
import 'package:test/test.dart';

import 'package:castellum_test_vectors/wycheproof/src/util.dart'
    show hex, toHex;

import 'src/conformance.dart';

Uint8List _b(String s) => Uint8List.fromList(utf8.encode(s));

void main() {
  conformance('dart', () => Crypto(policy: const Policy.compatibility()));

  final crypto = Crypto(policy: const Policy.compatibility());

  group('same results as the primitives', () {
    test('AEAD seal equals the primitive, open reverses it', () async {
      final key = Uint8List.fromList(List.generate(32, (i) => i));
      final nonce = Uint8List(12)..[0] = 7;
      final m = _b('Castellum core');
      final a = crypto.aead('AES-256-GCM-SIV');
      final c = await a.seal(SecretKey(a.info, key), nonce, m, aad: _b('x'));
      expect(c, p.AesGcmSiv(key).encrypt(nonce, m, aad: _b('x')));
      expect(await a.open(SecretKey(a.info, key), nonce, c, aad: _b('x')), m);
      final x = crypto.aead('XChaCha20-Poly1305');
      final n24 = Uint8List(24)..[3] = 1;
      expect(
        await x.seal(SecretKey(x.info, key), n24, m),
        p.XChaCha20Poly1305(key).encrypt(n24, m),
      );
    });

    test('hashes: RFC / FIPS examples', () async {
      expect(
        toHex(await crypto.hash('SHA-256').digest(_b('abc'))),
        'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
      );
      expect(
        toHex(await crypto.hash('SHA3-256').digest(_b('abc'))),
        '3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532',
      );
      expect(
        toHex(await crypto.hash('SHAKE128').digest(Uint8List(0), length: 32)),
        '7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26',
      );
      final stream = Stream.fromIterable([_b('a'), _b('b'), _b('c')]);
      expect(
        toHex(await crypto.hash('SHA-256').digestStream(stream)),
        'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
      );
      await expectLater(
        crypto.hash('SHA-256').digest(_b('a'), length: 31),
        throwsA(isA<ArgumentError>()),
      );
    });

    test('HKDF-SHA-256: RFC 5869 test case 1', () async {
      final okm = await crypto
          .kdf('HKDF-SHA-256')
          .derive(
            hex('0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b'),
            salt: hex('000102030405060708090a0b0c'),
            info: hex('f0f1f2f3f4f5f6f7f8f9'),
            length: 42,
          );
      expect(
        toHex(okm),
        '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865',
      );
    });

    test(
      'password KDFs: Argon2id RFC 9106-style, PBKDF2, scrypt RFC 7914',
      () async {
        final scrypt = await crypto
            .passwordKdf('scrypt')
            .derive(
              _b('password'),
              _b('NaCl'),
              const PasswordKdfParameters(
                memoryKiB: 128 * 1024 * 8 ~/ 1024,
                iterations: 10,
                parallelism: 16,
              ),
              length: 64,
            );
        expect(
          toHex(scrypt),
          'fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162'
          '2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640',
        );
        final pbkdf2 = await crypto
            .passwordKdf('PBKDF2-HMAC-SHA-256')
            .derive(
              _b('password'),
              _b('salt'),
              const PasswordKdfParameters(iterations: 1),
              length: 32,
            );
        expect(
          toHex(pbkdf2),
          '120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b',
        );
        final a = await crypto
            .passwordKdf('Argon2id')
            .derive(
              _b('pw'),
              Uint8List(16),
              const PasswordKdfParameters(memoryKiB: 64, iterations: 1),
              length: 32,
            );
        expect(a.length, 32);
        await expectLater(
          crypto
              .passwordKdf('Argon2id')
              .derive(
                _b('pw'),
                Uint8List(16),
                const PasswordKdfParameters(memoryKiB: 1 << 22, iterations: 1),
                length: 32,
              ),
          throwsA(isA<ArgumentError>()),
        );
      },
    );

    test('KEM round trips; decapsulation equals the primitive', () async {
      for (final id in [
        'ML-KEM-768',
        'ML-KEM-1024',
        'X-Wing',
        'MLKEM768-P256',
        'MLKEM1024-P384',
      ]) {
        final k = crypto.kem(id);
        final pair = await k.generateKeyPair();
        final (c, s) = await k.encapsulate(pair.publicKey);
        expect(await k.decapsulate(pair.privateKey, c), s, reason: id);
        expect(
          (await k.publicKeyOf(pair.privateKey)).bytes,
          pair.publicKey.bytes,
        );
        await expectLater(
          k.decapsulate(pair.privateKey, c.sublist(1)),
          throwsA(isA<DecryptionFailed>()),
          reason: id,
        );
      }
    });

    test('signatures: round trip, context, wrong message, Composite', () async {
      for (final id in [
        'ML-DSA-65',
        'ML-DSA-87',
        'Ed25519',
        'Ed448',
        'MLDSA65-Ed25519-SHA512',
      ]) {
        final s = crypto.signature(id);
        final pair = await s.generateKeyPair();
        final m = _b('message');
        final sig = await s.sign(pair.privateKey, m, context: _b('ctx'));
        expect(
          await s.verify(pair.publicKey, m, sig, context: _b('ctx')),
          isTrue,
          reason: id,
        );
        expect(
          await s.verify(pair.publicKey, m, sig),
          isFalse,
          reason: '$id ctx',
        );
        expect(
          await s.verify(
            pair.publicKey,
            _b('massage'),
            sig,
            context: _b('ctx'),
          ),
          isFalse,
        );
        expect(
          (await s.publicKeyOf(pair.privateKey)).bytes,
          pair.publicKey.bytes,
        );
      }
    });

    test(
      'MAC: HMAC RFC 4231 case 2 needs a 16-byte key; KMAC round trip',
      () async {
        final m = crypto.mac('KMAC256');
        final key = await m.newKey();
        final tag = await m.compute(key, _b('data'), customization: _b('c'));
        expect(
          await m.verify(key, _b('data'), tag, customization: _b('c')),
          isTrue,
        );
        expect(await m.verify(key, _b('data'), tag), isFalse);
        await expectLater(
          crypto
              .mac('HMAC-SHA-256')
              .compute(SecretKey(Algorithms.hmacSha256, _b('Jefe')), _b('x')),
          throwsA(isA<KeyInvalid>()),
        );
      },
    );
  });

  group('classical algorithms for compatibility', () {
    test('ECDSA, RSA-PSS round trips; DER conversion', () async {
      for (final id in [
        'ECDSA-P256-SHA256',
        'ECDSA-P384-SHA384',
        'ECDSA-P521-SHA512',
        'RSA-PSS-SHA256',
      ]) {
        final s = crypto.signature(id);
        final pair = await s.generateKeyPair();
        final sig = await s.sign(pair.privateKey, _b('m'));
        expect(
          await s.verify(pair.publicKey, _b('m'), sig),
          isTrue,
          reason: id,
        );
        expect(
          await s.verify(pair.publicKey, _b('n'), sig),
          isFalse,
          reason: id,
        );
        expect(
          (await s.publicKeyOf(pair.privateKey)).bytes,
          pair.publicKey.bytes,
        );
        if (id.startsWith('ECDSA')) {
          final n = sig.length ~/ 2;
          expect(ecdsaDerToRaw(ecdsaRawToDer(sig), n), sig);
        }
      }
    }, timeout: const Timeout(Duration(minutes: 10)));

    test('key agreement both ways; RSA-OAEP round trip with label', () async {
      for (final id in [
        'X25519',
        'X448',
        'ECDH-P256',
        'ECDH-P384',
        'ECDH-P521',
      ]) {
        final k = crypto.keyAgreement(id);
        final a = await k.generateKeyPair(), b = await k.generateKeyPair();
        expect(
          await k.agree(a.privateKey, b.publicKey),
          await k.agree(b.privateKey, a.publicKey),
          reason: id,
        );
      }
      final e = crypto.publicKeyEncryption('RSA-OAEP-SHA256');
      final pair = await e.generateKeyPair();
      final c = await e.encrypt(pair.publicKey, _b('key'), label: _b('L'));
      expect(await e.decrypt(pair.privateKey, c, label: _b('L')), _b('key'));
      await expectLater(
        e.decrypt(pair.privateKey, c),
        throwsA(isA<DecryptionFailed>()),
      );
    }, timeout: const Timeout(Duration(minutes: 10)));

    test('classical alone needs compatibility', () {
      final c = Crypto();
      for (final id in ['ECDSA-P256-SHA256', 'RSA-PSS-SHA256']) {
        expect(() => c.signature(id), throwsA(isA<PolicyViolation>()));
      }
      expect(() => c.keyAgreement('X25519'), throwsA(isA<PolicyViolation>()));
      expect(
        () => c.publicKeyEncryption('RSA-OAEP-SHA256'),
        throwsA(isA<PolicyViolation>()),
      );
    });
  });

  group('rules of the contracts', () {
    test('one error for every bad ciphertext', () async {
      final a = crypto.aead('ChaCha20-Poly1305');
      final key = await a.newKey();
      final n = Uint8List(12);
      final c = await a.seal(key, n, _b('hello'));
      for (final bad in [
        c.sublist(0, 3),
        Uint8List.fromList(c)..[0] ^= 1,
        Uint8List.fromList(c)..[c.length - 1] ^= 1,
        Uint8List(0),
      ]) {
        await expectLater(
          a.open(key, n, bad),
          throwsA(isA<DecryptionFailed>()),
        );
      }
    });

    test('a key of one algorithm cannot be used with another', () async {
      final gcm = crypto.aead('AES-256-GCM');
      final siv = crypto.aead('AES-256-GCM-SIV');
      final key = await gcm.newKey();
      await expectLater(
        siv.seal(key, Uint8List(12), _b('x')),
        throwsA(isA<KeyInvalid>()),
      );
      final k = crypto.kem('ML-KEM-768');
      final pair = await crypto.kem('ML-KEM-1024').generateKeyPair();
      await expectLater(
        k.encapsulate(pair.publicKey),
        throwsA(isA<KeyInvalid>()),
      );
    });

    test('wrong nonce length and short keys are refused before work', () async {
      final a = crypto.aead('AES-256-GCM-SIV');
      await expectLater(
        a.seal(await a.newKey(), Uint8List(11), _b('x')),
        throwsA(isA<ArgumentError>()),
      );
      await expectLater(
        a.seal(SecretKey(a.info, Uint8List(16)), Uint8List(12), _b('x')),
        throwsA(isA<KeyInvalid>()),
      );
    });

    test('destroyed keys cannot be used', () async {
      final a = crypto.aead('AES-256-GCM-SIV');
      final key = await a.newKey()
        ..destroy();
      await expectLater(
        a.seal(key, Uint8List(12), _b('x')),
        throwsA(isA<KeyInvalid>()),
      );
    });
  });

  group('policy', () {
    test('default policy: recommended only; classical alone is refused', () {
      final c = Crypto();
      expect(() => c.signature('Ed25519'), throwsA(isA<PolicyViolation>()));
      expect(() => c.aead('AES-128-GCM'), throwsA(isA<PolicyViolation>()));
      expect(() => c.kem('ML-KEM-512'), throwsA(isA<PolicyViolation>()));
      expect(
        c.signature('MLDSA65-Ed25519-SHA512').info.quantum,
        QuantumSafety.hybrid,
      );
      expect(c.kem('X-Wing').info.id, 'X-Wing');
    });

    test('denied algorithms, minimum category, providers', () {
      final c = Crypto(
        policy: const Policy(denied: {'AES-256-GCM'}, minimumCategory: 3),
      );
      expect(() => c.aead('AES-256-GCM'), throwsA(isA<PolicyViolation>()));
      expect(() => c.signature('ML-DSA-44'), throwsA(isA<PolicyViolation>()));
      expect(c.signature('ML-DSA-65').info.category, 3);
      final none = Crypto(policy: const Policy(providers: {'webcrypto'}));
      expect(
        () => none.aead('AES-256-GCM-SIV'),
        throwsA(isA<UnsupportedAlgorithm>()),
      );
    });

    test('unknown names and wrong kinds', () {
      expect(
        () => crypto.aead('AES-512-XYZ'),
        throwsA(isA<UnsupportedAlgorithm>()),
      );
      expect(
        () => crypto.aead('SHA-256'),
        throwsA(isA<UnsupportedAlgorithm>()),
      );
    });

    test('available() lists only what the policy allows', () {
      final ids = Crypto().available(AlgorithmKind.signature).map((a) => a.id);
      expect(ids, contains('ML-DSA-65'));
      expect(ids, isNot(contains('Ed25519')));
      // 16 composites, of which the 3 PKCS #1 v1.5 ones are compatibility only
      expect(ids.where((i) => i.startsWith('MLDSA')).length, 13);
    });
  });

  group('provider choice and report', () {
    test(
      'a preferred provider is used; the Dart provider fills the rest',
      () async {
        final fake = _FakeProvider();
        final c = Crypto(
          providers: [fake],
          policy: const Policy.compatibility(),
        );
        expect(c.providers.map((p) => p.name), ['fake', 'dart']);
        final h = c.hash('SHA-256');
        expect(await h.digest(_b('abc')), Uint8List(32)..[0] = 0xfa);
        await c.hash('SHA-512').digest(_b('abc'));
        final used = {for (final u in c.usage) u.algorithm.id: u.provider};
        expect(used, {'SHA-256': 'fake', 'SHA-512': 'dart'});
      },
    );

    test('CycloneDX report of what was used', () async {
      final c = Crypto();
      await c.aead('AES-256-GCM-SIV').newKey();
      await c.signature('ML-DSA-65').generateKeyPair();
      final r = c.report(timestamp: DateTime.utc(2026, 12, 21));
      expect(r['bomFormat'], 'CycloneDX');
      expect(r['specVersion'], '1.6');
      final comps = (r['components'] as List).cast<Map<String, Object?>>();
      expect(comps.map((x) => x['name']), ['AES-256-GCM-SIV', 'ML-DSA-65']);
      final props =
          (comps[1]['cryptoProperties'] as Map)['algorithmProperties'] as Map;
      expect(props['primitive'], 'signature');
      expect(props['nistQuantumSecurityLevel'], 3);
      expect(jsonEncode(r), contains('"oid":"2.16.840.1.101.3.4.3.18"'));
    });
  });
}

/// A provider that offers only SHA-256 and gives a fixed answer, to check
/// that the switch prefers it.
final class _FakeProvider implements CryptoProvider {
  @override
  String get name => 'fake';
  @override
  String get version => '0';
  @override
  bool supports(String id) => id == 'SHA-256';
  @override
  CryptoAlgorithm? create(String id) => id == 'SHA-256' ? _FakeHash() : null;
}

final class _FakeHash implements HashAlgorithm {
  @override
  AlgorithmInfo get info => Algorithms.sha256;
  @override
  int get outputLength => 32;
  @override
  bool get extendableOutput => false;
  @override
  Future<Uint8List> digest(Uint8List data, {int? length}) async =>
      Uint8List(32)..[0] = 0xfa;
  @override
  Future<Uint8List> digestStream(Stream<List<int>> data, {int? length}) async =>
      Uint8List(32)..[0] = 0xfa;
}
