// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// The safe API: every recipe with every template, tampering, rotation,
/// key set protection, public key sets, streaming edge cases, errors.
library test.safe.safe_test;

import 'dart:convert';
import 'dart:typed_data';

import 'package:castellum/primitives.dart' as p;
import 'package:castellum/safe.dart';
import 'package:test/test.dart';

/// A stand-in for a platform key store: AES-GCM-SIV with a fixed key.
class _TestStore implements KeyStore {
  @override
  final String name;
  _TestStore([this.name = 'test:store']);
  final _key = Uint8List(32)..[0] = 7;
  @override
  Future<Uint8List> wrap(Uint8List data, Uint8List aad) async =>
      p.AesGcmSiv(_key).encrypt(Uint8List(12), data, aad: aad);
  @override
  Future<Uint8List> unwrap(Uint8List w, Uint8List aad) async =>
      p.AesGcmSiv(_key).decrypt(Uint8List(12), w, aad: aad);
}

Uint8List hexBytes(String s) => Uint8List.fromList([
  for (var i = 0; i < s.length; i += 2)
    int.parse(s.substring(i, i + 2), radix: 16),
]);

Uint8List _b(String s) => Uint8List.fromList(utf8.encode(s));

Future<void> _expectFails(Future<Object?> f) =>
    expectLater(f, throwsA(isA<DecryptionFailed>()));

void main() {
  group('Aead', () {
    for (final t in [
      Template.aes256GcmSiv,
      Template.aes256Gcm,
      Template.xChaCha20Poly1305,
    ]) {
      test(t.templateName, () async {
        final ks = await KeySetManager.generate(t);
        final a = await ks.aead();
        final m = _b('Castellum — фортеця');
        final c = await a.encrypt(m, associatedData: _b('user 1'));
        expect(await a.decrypt(c, associatedData: _b('user 1')), m);
        expect(await a.encrypt(m), isNot(await a.encrypt(m)));
        await _expectFails(a.decrypt(c, associatedData: _b('user 2')));
        await _expectFails(a.decrypt(c));
        for (final i in [0, 1, 5, 40, 70, c.length - 1]) {
          await _expectFails(
            a.decrypt(
              Uint8List.fromList(c)..[i] ^= 1,
              associatedData: _b('user 1'),
            ),
          );
        }
        await _expectFails(a.decrypt(c.sublist(0, 20)));
        // Another key set cannot decrypt (key commitment, key ID).
        final other = await (await KeySetManager.generate(t)).aead();
        await _expectFails(other.decrypt(c, associatedData: _b('user 1')));
      });
    }

    test(
      'rotation: old data stays readable; disabled keys cannot decrypt',
      () async {
        final ks1 = await KeySetManager.generate(Templates.aead);
        final c1 = await (await ks1.aead()).encrypt(_b('old'));
        final ks2 = await KeySetManager(ks1).rotate(Template.aes256Gcm);
        expect(ks2.primaryId, isNot(ks1.primaryId));
        final a2 = await ks2.aead();
        expect(await a2.decrypt(c1), _b('old'));
        final c2 = await a2.encrypt(_b('new'));
        await _expectFails((await ks1.aead()).decrypt(c2));
        final ks3 = KeySetManager(ks2).disable(ks1.primaryId);
        await _expectFails((await ks3.aead()).decrypt(c1));
        final ks4 = KeySetManager(ks3).enable(ks1.primaryId);
        expect(await (await ks4.aead()).decrypt(c1), _b('old'));
        final ks5 = KeySetManager(ks4).destroy(ks1.primaryId);
        await _expectFails((await ks5.aead()).decrypt(c1));
        expect(
          () => KeySetManager(ks5).enable(ks1.primaryId),
          throwsA(isA<KeySetInvalid>()),
        );
        expect(
          () => KeySetManager(ks5).disable(ks5.primaryId),
          throwsA(isA<KeySetInvalid>()),
        );
      },
    );
  });

  test('DeterministicAead', () async {
    final d = await (await KeySetManager.generate(Templates.deterministicAead))
        .deterministicAead();
    final c1 = await d.encryptDeterministically(
      _b('x'),
      associatedData: _b('a'),
    );
    expect(
      await d.encryptDeterministically(_b('x'), associatedData: _b('a')),
      c1,
    );
    expect(
      await d.encryptDeterministically(_b('y'), associatedData: _b('a')),
      isNot(c1),
    );
    expect(
      await d.decryptDeterministically(c1, associatedData: _b('a')),
      _b('x'),
    );
    await _expectFails(d.decryptDeterministically(c1, associatedData: _b('b')));
  });

  group('StreamingAead', () {
    test('default 1 MiB segments, 2.5 MiB file in 64 KiB chunks', () async {
      final s = await (await KeySetManager.generate(Templates.streamingAead))
          .streamingAead();
      final m = Uint8List(5 << 19);
      for (var i = 0; i < m.length; i++) {
        m[i] = (i * 31 + (i >> 9)) & 0xff;
      }
      Stream<List<int>> chunks(Uint8List d) async* {
        for (var i = 0; i < d.length; i += 65536) {
          yield Uint8List.sublistView(
            d,
            i,
            i + 65536 > d.length ? d.length : i + 65536,
          );
        }
      }

      final ct = Uint8List.fromList([
        for (final c in await s.encrypt(chunks(m)).toList()) ...c,
      ]);
      // 70-byte header + three segments, 16-byte tag each.
      expect(ct.length, m.length + 70 + 3 * 16);
      expect([for (final c in await s.decrypt(chunks(ct)).toList()) ...c], m);
    }, timeout: const Timeout(Duration(minutes: 5)));
    for (final t in [
      Template.aes256GcmHkdf1Mb,
      Template.xChaCha20Poly1305Hkdf1Mb,
    ]) {
      test('${t.templateName}: lengths around segment boundaries', () async {
        final s = await (await KeySetManager.generate(t))
            .streamingAead(segmentSize: 64);
        for (final len in [0, 1, 47, 48, 49, 96, 97, 300]) {
          final m = Uint8List.fromList(List.generate(len, (i) => i));
          for (final chunk in [1, 7, 64, 1000]) {
            Stream<List<int>> chunks(Uint8List d) async* {
              for (var i = 0; i < d.length; i += chunk) {
                yield d.sublist(i, i + chunk > d.length ? d.length : i + chunk);
              }
            }

            final ct = Uint8List.fromList([
              for (final c
                  in await s
                      .encrypt(chunks(m), associatedData: _b('file'))
                      .toList())
                ...c,
            ]);
            final pt = [
              for (final c
                  in await s
                      .decrypt(chunks(ct), associatedData: _b('file'))
                      .toList())
                ...c,
            ];
            expect(pt, m, reason: 'len $len chunk $chunk');
          }
        }
      });
      test(
        '${t.templateName}: truncation, reordering, appending, AAD',
        () async {
          final s = await (await KeySetManager.generate(t))
              .streamingAead(segmentSize: 64);
          final m = Uint8List.fromList(List.generate(200, (i) => i));
          final ct = Uint8List.fromList([
            for (final c in await s.encrypt(Stream.value(m)).toList()) ...c,
          ]);
          Future<List<int>> dec(Uint8List c, [String? aad]) async => [
            for (final x
                in await s
                    .decrypt(
                      Stream.value(c),
                      associatedData: aad == null ? null : _b(aad),
                    )
                    .toList())
              ...x,
          ];
          expect(await dec(ct), m);
          const h = 70;
          await _expectFails(dec(ct.sublist(0, h + 64))); // last segment cut
          await _expectFails(dec(ct.sublist(0, ct.length - 1)));
          await _expectFails(dec(Uint8List.fromList([...ct, 0])));
          final swapped = Uint8List.fromList([
            ...ct.sublist(0, h),
            ...ct.sublist(h + 64, h + 128),
            ...ct.sublist(h, h + 64),
            ...ct.sublist(h + 128),
          ]);
          await _expectFails(dec(swapped));
          await _expectFails(dec(ct, 'other'));
          await _expectFails(dec(Uint8List(10)));
        },
      );
    }
  });

  group('Hybrid', () {
    for (final t in [
      Template.hpkeXWingAes256Gcm,
      Template.hpkeMlKem1024P384Aes256Gcm,
    ]) {
      test(t.templateName, () async {
        final priv = await KeySetManager.generate(t);
        final pubBytes = priv.publicKeySet().exportPublic();
        final pub = KeySet.importPublic(pubBytes);
        final enc = await pub.hybridEncrypt();
        final c = await enc.encrypt(_b('to Віталій'), contextInfo: _b('app'));
        final dec = await priv.hybridDecrypt();
        expect(await dec.decrypt(c, contextInfo: _b('app')), _b('to Віталій'));
        await _expectFails(dec.decrypt(c, contextInfo: _b('other')));
        await _expectFails(
          dec.decrypt(Uint8List.fromList(c)..[c.length - 1] ^= 1),
        );
        expect(
          () => (pub.hybridDecrypt()).then((d) => d.decrypt(c)),
          throwsA(isA<StateError>()),
        );
      });
    }
  });

  group('Signature', () {
    for (final t in [
      Template.mlDsa65Ed25519,
      Template.mlDsa87Ed448,
      Template.mlDsa87P384,
    ]) {
      test(t.templateName, () async {
        final priv = await KeySetManager.generate(t);
        final pub = KeySet.importPublic(priv.publicKeySet().exportPublic());
        final s = await (await priv.signer()).sign(_b('document'));
        final v = await pub.verifier();
        await v.verify(s, _b('document'));
        await expectLater(
          v.verify(s, _b('Document')),
          throwsA(isA<SignatureInvalid>()),
        );
        await expectLater(
          v.verify(Uint8List.fromList(s)..[10] ^= 1, _b('document')),
          throwsA(isA<SignatureInvalid>()),
        );
      });
    }
  });

  group('Mac', () {
    for (final t in [Template.hmacSha512256, Template.kmac256]) {
      test(t.templateName, () async {
        final m = await (await KeySetManager.generate(t)).mac();
        final tag = await m.computeMac(_b('data'));
        expect(tag.length, 37);
        await m.verifyMac(tag, _b('data'));
        await expectLater(
          m.verifyMac(tag, _b('Data')),
          throwsA(isA<MacInvalid>()),
        );
        await expectLater(
          m.verifyMac(tag.sublist(1), _b('data')),
          throwsA(isA<MacInvalid>()),
        );
      });
    }
  });

  group('key set protection', () {
    test('password (small Argon2 parameters for the test)', () async {
      final ks = await KeySetManager.generate(Templates.aead);
      final stored = await ks.encryptWithPassword(
        'correct horse',
        memoryKiB: 1024,
        iterations: 1,
      );
      final back = await KeySet.decryptWithPassword(stored, 'correct horse');
      final c = await (await ks.aead()).encrypt(_b('x'));
      expect(await (await back.aead()).decrypt(c), _b('x'));
      await expectLater(
        KeySet.decryptWithPassword(stored, 'wrong'),
        throwsA(isA<DecryptionFailed>()),
      );
      await expectLater(
        KeySet.decryptWithPassword(stored, 'correct horse', maxMemoryKiB: 512),
        throwsA(isA<KeySetInvalid>()),
      );
      await expectLater(
        KeySet.decryptWithPassword(Uint8List(10), 'x'),
        throwsA(isA<KeySetInvalid>()),
      );
    });
    test('wrapped with another key set', () async {
      final kek = await (await KeySetManager.generate(Templates.aead)).aead();
      final ks = await KeySetManager.generate(Templates.mac);
      final w = await ks.encryptWithKeySet(
        (p, aad) => kek.encrypt(p, associatedData: aad),
      );
      final back = await KeySet.decryptWithKeySet(
        w,
        (c, aad) => kek.decrypt(c, associatedData: aad),
      );
      expect(back.primaryId, ks.primaryId);
    });
    test('wrapped by a key store', () async {
      final store = _TestStore();
      final ks = await KeySetManager.generate(Templates.aead);
      final w = await ks.encryptWithKeyStore(store);
      expect(
        (await KeySet.decryptWithKeyStore(w, store)).primaryId,
        ks.primaryId,
      );
      await expectLater(
        KeySet.decryptWithKeyStore(w, _TestStore('other')),
        throwsA(isA<KeySetInvalid>()),
      );
      await expectLater(
        KeySet.decryptWithKeyStore(
          Uint8List.fromList(w)..[w.length - 1] ^= 1,
          store,
        ),
        throwsA(isA<DecryptionFailed>()),
      );
    });
    test('cleartext only on request; public sets carry no secrets', () async {
      final ks = await KeySetManager.generate(Templates.signature);
      expect(() => ks.exportPublic(), throwsStateError);
      final clear = ks.insecureCleartext();
      expect(KeySet.fromInsecureCleartext(clear).primaryId, ks.primaryId);
      final pub = ks.publicKeySet();
      expect(pub.isPublic, isTrue);
      expect(pub.keys.single.material, isEmpty);
      expect(() => KeySet.importPublic(clear), throwsA(isA<KeySetInvalid>()));
    });
    test('kinds cannot be mixed', () async {
      final ks = await KeySetManager.generate(Templates.aead);
      await expectLater(
        KeySetManager(ks).add(Templates.mac),
        throwsA(isA<KeySetInvalid>()),
      );
      expect(() => ks.mac(), throwsArgumentError);
    });
  });

  test('Kdf, PasswordHasher, SecureRandomBytes', () async {
    final k1 = await Kdf.derive(Uint8List(32), length: 64, info: _b('a'));
    expect(k1.length, 64);
    expect(
      await Kdf.derive(Uint8List(32), length: 64, info: _b('b')),
      isNot(k1),
    );
    const ph = PasswordHasher(PasswordHashing.argon2idOwaspMin);
    final h = await ph.hash('пароль');
    expect(h, startsWith(r'$argon2id$v=19$m=19456,t=2,p=1$'));
    expect(await ph.verify('пароль', h), isTrue);
    expect(await ph.verify('парол', h), isFalse);
    expect(
      () => ph.verify('x', h.replaceFirst('m=19456', 'm=99999999')),
      throwsFormatException,
    );
    expect(SecureRandomBytes.next(16), isNot(SecureRandomBytes.next(16)));
  });
}
