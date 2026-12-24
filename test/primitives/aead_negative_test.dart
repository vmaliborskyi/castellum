// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Negative tests for every AEAD, at the primitives level and through
/// safe.dart: a forged or damaged message must never decrypt.
///
/// The cases follow classes of bugs found in other libraries in 2026
/// (OpenSSL, wolfSSL, Bouncy Castle): a one-shot call that skipped the tag
/// check for an empty ciphertext, inputs shorter than the tag, a nonce of
/// the wrong length that was silently cut or padded, and associated data
/// that did not take part in the tag.
library;

import 'dart:typed_data';

import 'package:castellum/primitives.dart'
    show AesGcm, AesGcmSiv, XChaCha20Poly1305;
import 'package:castellum/safe.dart';
import 'package:castellum/src/cipher/aead.dart'
    show AuthenticationFailed, chacha20Poly1305Open, chacha20Poly1305Seal;
import 'package:test/test.dart';

typedef _Seal = Uint8List Function(Uint8List nonce, Uint8List m, Uint8List ad);

class _Case {
  final String name;
  final int nonceLength;

  /// Nonce lengths that must be rejected with an [ArgumentError].
  final List<int> badNonceLengths;
  final _Seal Function(Uint8List key) seal;
  final _Seal Function(Uint8List key) open;
  final int keyLength;
  const _Case(
    this.name,
    this.keyLength,
    this.nonceLength,
    this.badNonceLengths,
    this.seal,
    this.open,
  );
}

Uint8List _bytes(int n, [int seed = 1]) =>
    Uint8List.fromList([for (var i = 0; i < n; i++) (i * 31 + seed) & 0xff]);

Uint8List _flip(Uint8List b, int bit) =>
    Uint8List.fromList(b)..[bit >> 3] ^= 1 << (bit & 7);

final _cases = <_Case>[
  for (final k in [16, 32])
    _Case(
      'AES-${k * 8}-GCM',
      k,
      12,
      [0],
      (key) =>
          (n, m, ad) => AesGcm(key).encrypt(n, m, aad: ad),
      (key) =>
          (n, c, ad) => AesGcm(key).decrypt(n, c, aad: ad),
    ),
  for (final k in [16, 32])
    _Case(
      'AES-${k * 8}-GCM-SIV',
      k,
      12,
      [0, 8, 11, 13, 16],
      (key) =>
          (n, m, ad) => AesGcmSiv(key).encrypt(n, m, aad: ad),
      (key) =>
          (n, c, ad) => AesGcmSiv(key).decrypt(n, c, aad: ad),
    ),
  _Case(
    'ChaCha20-Poly1305',
    32,
    12,
    [0, 8, 11, 13, 24],
    (key) =>
        (n, m, ad) => chacha20Poly1305Seal(key, n, m, aad: ad),
    (key) =>
        (n, c, ad) => chacha20Poly1305Open(key, n, c, aad: ad),
  ),
  _Case(
    'XChaCha20-Poly1305',
    32,
    24,
    [0, 12, 23, 25],
    (key) =>
        (n, m, ad) => XChaCha20Poly1305(key).encrypt(n, m, aad: ad),
    (key) =>
        (n, c, ad) => XChaCha20Poly1305(key).decrypt(n, c, aad: ad),
  ),
];

final _fails = throwsA(isA<AuthenticationFailed>());

void main() {
  for (final t in _cases) {
    group(t.name, () {
      final key = _bytes(t.keyLength, 7);
      final nonce = _bytes(t.nonceLength, 3);
      final ad = _bytes(13, 5);
      final seal = t.seal(key);
      final open = t.open(key);

      test('empty plaintext: only the tag, and it is checked', () {
        final c = seal(nonce, Uint8List(0), ad);
        expect(c.length, 16);
        expect(open(nonce, c, ad), isEmpty);
        for (var bit = 0; bit < 128; bit++) {
          expect(() => open(nonce, _flip(c, bit), ad), _fails, reason: '$bit');
        }
        expect(() => open(nonce, Uint8List(16), ad), _fails);
        expect(() => open(nonce, c, Uint8List(0)), _fails);
        expect(() => open(nonce, c, Uint8List(1)), _fails);
      });

      test('inputs shorter than the tag', () {
        for (var n = 0; n < 16; n++) {
          expect(() => open(nonce, _bytes(n), ad), _fails, reason: '$n');
        }
      });

      test('any damaged bit, truncation or extension fails', () {
        final m = _bytes(33, 9);
        final c = seal(nonce, m, ad);
        expect(open(nonce, c, ad), m);
        for (var bit = 0; bit < c.length * 8; bit++) {
          expect(() => open(nonce, _flip(c, bit), ad), _fails, reason: '$bit');
        }
        expect(() => open(nonce, c.sublist(0, c.length - 1), ad), _fails);
        expect(() => open(nonce, Uint8List.fromList([...c, 0]), ad), _fails);
        expect(() => open(nonce, c.sublist(1), ad), _fails);
      });

      test('associated data takes part in the tag', () {
        final m = _bytes(20, 4);
        final c = seal(nonce, m, ad);
        expect(() => open(nonce, c, Uint8List(0)), _fails);
        expect(() => open(nonce, c, ad.sublist(0, ad.length - 1)), _fails);
        expect(() => open(nonce, c, Uint8List.fromList([...ad, 0])), _fails);
        for (var bit = 0; bit < ad.length * 8; bit++) {
          expect(() => open(nonce, c, _flip(ad, bit)), _fails, reason: '$bit');
        }
        final c0 = seal(nonce, m, Uint8List(0));
        expect(() => open(nonce, c0, Uint8List(1)), _fails);
        expect(open(nonce, c0, Uint8List(0)), m);
      });

      test('another nonce or key does not open the message', () {
        final c = seal(nonce, _bytes(24), ad);
        for (final bit in [0, 7, t.nonceLength * 8 - 1]) {
          expect(() => open(_flip(nonce, bit), c, ad), _fails);
        }
        final other = t.open(_flip(key, 0));
        expect(() => other(nonce, c, ad), _fails);
      });

      test('a nonce of the wrong length is rejected, not cut or padded', () {
        final c = seal(nonce, _bytes(24), ad);
        for (final n in t.badNonceLengths) {
          expect(
            () => seal(_bytes(n), _bytes(24), ad),
            throwsArgumentError,
            reason: 'seal $n',
          );
          expect(
            () => open(_bytes(n), c, ad),
            throwsArgumentError,
            reason: 'open $n',
          );
        }
      });
    });
  }

  group('safe.dart', () {
    Future<void> fails(Future<Object?> f) =>
        expectLater(f, throwsA(isA<DecryptionFailed>()));

    for (final t in [
      Template.aes256GcmSiv,
      Template.aes256Gcm,
      Template.xChaCha20Poly1305,
    ]) {
      test(
        'Aead ${t.templateName}: empty plaintext, every byte checked',
        () async {
          final a = await (await KeySetManager.generate(t)).aead();
          final ad = _bytes(5);
          final c = await a.encrypt(Uint8List(0), associatedData: ad);
          expect(await a.decrypt(c, associatedData: ad), isEmpty);
          for (var i = 0; i < c.length; i++) {
            await fails(
              a.decrypt(Uint8List.fromList(c)..[i] ^= 0x80, associatedData: ad),
            );
          }
          for (var n = 0; n < c.length; n++) {
            await fails(a.decrypt(c.sublist(0, n), associatedData: ad));
          }
          await fails(a.decrypt(c));
        },
      );
    }

    test(
      'DeterministicAead: every byte checked, other key set fails',
      () async {
        final ks = await KeySetManager.generate(Templates.deterministicAead);
        final d = await ks.deterministicAead();
        final ad = _bytes(5);
        for (final m in [Uint8List(0), _bytes(17)]) {
          final c = await d.encryptDeterministically(m, associatedData: ad);
          expect(await d.decryptDeterministically(c, associatedData: ad), m);
          for (var i = 0; i < c.length; i++) {
            await fails(
              d.decryptDeterministically(
                Uint8List.fromList(c)..[i] ^= 1,
                associatedData: ad,
              ),
            );
          }
          await fails(
            d.decryptDeterministically(
              c.sublist(0, c.length - 1),
              associatedData: ad,
            ),
          );
          await fails(d.decryptDeterministically(c));
        }
        final other = await (await KeySetManager.generate(
          Templates.deterministicAead,
        )).deterministicAead();
        final c = await d.encryptDeterministically(
          _bytes(3),
          associatedData: ad,
        );
        await fails(other.decryptDeterministically(c, associatedData: ad));
      },
    );
  });
}
