// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// safe.dart on the core: the recipes take their algorithms from a
/// [Crypto], so a provider put in front is used, the policy applies, and
/// the report lists what the recipes used. (That stored data stays
/// readable is checked by format_vectors_test.dart.)
library test.safe.safe_core_test;

import 'dart:convert';
import 'dart:typed_data';

import 'package:castellum/core.dart'
    show
        AeadAlgorithm,
        AlgorithmInfo,
        Crypto,
        CryptoAlgorithm,
        CryptoProvider,
        DartProvider,
        KemAlgorithm,
        KeyPair,
        Policy,
        PrivateKey,
        PublicKey,
        RandomAlgorithm,
        SecretKey;
import 'package:castellum/safe.dart';
import 'package:test/test.dart';

import 'package:castellum_test_vectors/wycheproof/src/util.dart';

import 'data/format_vectors.dart';

final _msg = Uint8List.fromList(utf8.encode('Castellum on the core'));

/// Puts the Dart AES-256-GCM-SIV in front under another name and counts
/// its calls, as a native or browser provider would stand in front.
final class _CountingProvider implements CryptoProvider {
  int calls = 0;
  @override
  String get name => 'counting';
  @override
  String get version => '1';
  @override
  bool supports(String id) => id == 'AES-256-GCM-SIV';
  @override
  CryptoAlgorithm? create(String id) => supports(id)
      ? _CountingAead(this, DartProvider.instance.create(id) as AeadAlgorithm)
      : null;
}

final class _CountingAead implements AeadAlgorithm {
  final _CountingProvider p;
  final AeadAlgorithm a;
  _CountingAead(this.p, this.a);
  @override
  AlgorithmInfo get info => a.info;
  @override
  int get keyLength => a.keyLength;
  @override
  int get nonceLength => a.nonceLength;
  @override
  int get tagLength => a.tagLength;
  @override
  Future<SecretKey> newKey() => a.newKey();
  @override
  Future<Uint8List> seal(
    SecretKey key,
    Uint8List nonce,
    Uint8List plaintext, {
    Uint8List? aad,
  }) {
    p.calls++;
    return a.seal(key, nonce, plaintext, aad: aad);
  }

  @override
  Future<Uint8List> open(
    SecretKey key,
    Uint8List nonce,
    Uint8List ciphertext, {
    Uint8List? aad,
  }) {
    p.calls++;
    return a.open(key, nonce, ciphertext, aad: aad);
  }
}

/// Stands in front for the random generator and X-Wing, and counts.
final class _KeyMaker implements CryptoProvider {
  int random = 0, kem = 0;
  @override
  String get name => 'keymaker';
  @override
  String get version => '1';
  @override
  bool supports(String id) => id == 'OS' || id == 'X-Wing';
  @override
  CryptoAlgorithm? create(String id) => switch (id) {
    'OS' => _Random(
      this,
      DartProvider.instance.create('OS') as RandomAlgorithm,
    ),
    'X-Wing' => _Kem(
      this,
      DartProvider.instance.create('X-Wing') as KemAlgorithm,
    ),
    _ => null,
  };
}

final class _Random implements RandomAlgorithm {
  final _KeyMaker p;
  final RandomAlgorithm r;
  _Random(this.p, this.r);
  @override
  AlgorithmInfo get info => r.info;
  @override
  Future<Uint8List> bytes(int length) {
    p.random++;
    return r.bytes(length);
  }
}

final class _Kem implements KemAlgorithm {
  final _KeyMaker p;
  final KemAlgorithm k;
  _Kem(this.p, this.k);
  @override
  AlgorithmInfo get info => k.info;
  @override
  int get publicKeyLength => k.publicKeyLength;
  @override
  int get ciphertextLength => k.ciphertextLength;
  @override
  int get sharedSecretLength => k.sharedSecretLength;
  @override
  Future<KeyPair> generateKeyPair() {
    p.kem++;
    return k.generateKeyPair();
  }

  @override
  Future<PublicKey> publicKeyOf(PrivateKey privateKey) =>
      k.publicKeyOf(privateKey);
  @override
  Future<(Uint8List, Uint8List)> encapsulate(PublicKey publicKey) =>
      k.encapsulate(publicKey);
  @override
  Future<Uint8List> decapsulate(PrivateKey privateKey, Uint8List ciphertext) =>
      k.decapsulate(privateKey, ciphertext);
}

Map<String, dynamic> _vector(String template) =>
    (jsonDecode(safeFormatVectorsJson) as List)
        .cast<Map<String, dynamic>>()
        .firstWhere((v) => v['template'] == template);

void main() {
  test('the report lists what every recipe used', () async {
    final c = Crypto();
    final a = await KeySetManager.generate(Templates.aead);
    final box = await (await a.aead(crypto: c)).encrypt(_msg);
    expect(await (await a.aead(crypto: c)).decrypt(box), _msg);

    final h = await KeySetManager.generate(Templates.hybrid);
    final ct = await (await h.hybridEncrypt(crypto: c)).encrypt(_msg);
    expect(await (await h.hybridDecrypt(crypto: c)).decrypt(ct), _msg);

    final s = await KeySetManager.generate(Templates.signature);
    final sig = await (await s.signer(crypto: c)).sign(_msg);
    await (await s.verifier(crypto: c)).verify(sig, _msg);

    final m = await KeySetManager.generate(Templates.mac);
    final tag = await (await m.mac(crypto: c)).computeMac(_msg);
    await (await m.mac(crypto: c)).verifyMac(tag, _msg);

    final stored = await a.encryptWithPassword(
      'пароль',
      memoryKiB: 64,
      iterations: 1,
      crypto: c,
    );
    expect(
      (await KeySet.decryptWithPassword(
        stored,
        'пароль',
        crypto: c,
      )).insecureCleartext(),
      a.insecureCleartext(),
    );

    final ids = c.usage.map((u) => u.algorithm.id).toSet();
    expect(
      ids,
      containsAll([
        'AES-256-GCM-SIV',
        'HKDF-SHA-512',
        'X-Wing',
        'HKDF-SHA-256',
        'AES-256-GCM',
        'HMAC-SHA-512',
        'Argon2id',
      ]),
    );
    // The composite of the signature template.
    expect(ids, contains(signatureAlgorithmOf(Templates.signature).id));
    final report = c.report();
    expect((report['components'] as List).length, ids.length);
  });

  test('a provider put in front is used, with the same results', () async {
    final counting = _CountingProvider();
    final c = Crypto(providers: [counting]);
    final v = _vector('AES256_GCM_SIV');
    final ks = KeySet.fromInsecureCleartext(hex(v['keySet']));
    expect(
      await (await ks.aead(crypto: c)).decrypt(
        hex(v['ciphertext']),
        associatedData: hex(v['associatedData']),
      ),
      hex(v['message']),
    );
    expect(counting.calls, 1);
    final box = await (await ks.aead(crypto: c)).encrypt(_msg);
    expect(await (await ks.aead()).decrypt(box), _msg);
    expect(counting.calls, 2);
    expect(
      c.usage.firstWhere((u) => u.algorithm.id == 'AES-256-GCM-SIV').provider,
      'counting',
    );

    final d = _vector('AES256_GCM_SIV_DETERMINISTIC');
    final dks = KeySet.fromInsecureCleartext(hex(d['keySet']));
    expect(
      await (await dks.deterministicAead(crypto: c)).encryptDeterministically(
        hex(d['message']),
        associatedData: hex(d['associatedData']),
      ),
      hex(d['ciphertext']),
    );
    expect(counting.calls, 3);
  });

  test('the policy applies to the recipes, also to reading old data', () async {
    final c = Crypto(policy: const Policy(denied: {'AES-256-GCM-SIV'}));
    final v = _vector('AES256_GCM_SIV');
    final ks = KeySet.fromInsecureCleartext(hex(v['keySet']));
    final aead = await ks.aead(crypto: c);
    await expectLater(aead.encrypt(_msg), throwsA(isA<PolicyViolation>()));
    await expectLater(
      aead.decrypt(
        hex(v['ciphertext']),
        associatedData: hex(v['associatedData']),
      ),
      throwsA(isA<PolicyViolation>()),
    );
    // Other templates of the same kind still work under that policy.
    final x = KeySet.fromInsecureCleartext(
      hex(_vector('XCHACHA20_POLY1305')['keySet']),
    );
    final box = await (await x.aead(crypto: c)).encrypt(_msg);
    expect(await (await x.aead(crypto: c)).decrypt(box), _msg);

    final strict = Crypto(policy: const Policy(minimumCategory: 5));
    final h = KeySet.fromInsecureCleartext(
      hex(_vector('HPKE_XWING_HKDF_SHA256_AES256GCM')['keySet']),
    );
    await expectLater(
      (await h.hybridEncrypt(crypto: strict)).encrypt(_msg),
      throwsA(isA<PolicyViolation>()),
    );
  });

  test(
    'every stored vector reads the same through a compatibility policy',
    () async {
      final c = Crypto(policy: const Policy.compatibility());
      for (final v in (jsonDecode(
        safeFormatVectorsJson,
      ) as List).cast<Map<String, dynamic>>()) {
        if (v['template'] != 'AES256_GCM' && v['template'] != 'KMAC256') {
          continue;
        }
        final ks = KeySet.fromInsecureCleartext(hex(v['keySet']));
        if (ks.kind == KeyKind.aead) {
          expect(
            await (await ks.aead(crypto: c)).decrypt(
              hex(v['ciphertext']),
              associatedData: hex(v['associatedData']),
            ),
            hex(v['message']),
          );
        } else {
          await (await ks.mac(crypto: c))
              .verifyMac(hex(v['mac']), hex(v['message']));
        }
      }
    },
  );

  test(
    'new keys come from the providers too (generate, add, rotate)',
    () async {
      final maker = _KeyMaker();
      final c = Crypto(providers: [maker]);
      final a = await KeySetManager.generate(Templates.aead, crypto: c);
      // A key ID (4 bytes) and the key (32 bytes).
      expect(maker.random, 2);
      final rotated = await KeySetManager(a, crypto: c).rotate();
      expect(maker.random, 4);
      expect(rotated.keys.length, 2);
      expect(rotated.primaryId, isNot(a.primaryId));
      final h = await KeySetManager.generate(Templates.hybrid, crypto: c);
      expect(maker.kem, 1);
      final ct = await (await h.hybridEncrypt(crypto: c)).encrypt(_msg);
      expect(await (await h.hybridDecrypt()).decrypt(ct), _msg);
      expect(
        c.usage.firstWhere((u) => u.algorithm.id == 'X-Wing').provider,
        'keymaker',
      );
    },
  );
}
