// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Associated data must take part in the tag whole, whatever its length and
/// however it is put together, in every AEAD and recipe.
///
/// The class: OpenSSL CVE-2026-107495 (2026.12.29), where AES-CCM
/// authenticated only the last part of associated data given in several
/// calls. Castellum has no CCM and takes associated data in one piece, but
/// the recipes of safe.dart join their own header with the caller's data,
/// GHASH, POLYVAL and Poly1305 pad it to 16-byte blocks, and streaming AEAD
/// binds it through the key derivation. Here: lengths around every block
/// boundary up to more than 64 KiB, a change in the first, a middle and the
/// last byte, data moved between the caller's parts, and the stream segment
/// index limit (a longer stream would repeat a nonce).
library;

import 'dart:typed_data';

import 'package:castellum/primitives.dart'
    show AesGcm, AesGcmSiv, XChaCha20Poly1305;
import 'package:castellum/safe.dart';
import 'package:castellum/src/cipher/aead.dart'
    show AuthenticationFailed, chacha20Poly1305Open, chacha20Poly1305Seal;
import 'package:castellum/src/safe/recipes.dart' show streamingAeadForTest;
import 'package:test/test.dart';

typedef _Fn = Uint8List Function(Uint8List nonce, Uint8List m, Uint8List ad);

Uint8List _bytes(int n, [int seed = 1]) => Uint8List.fromList([
  for (var i = 0; i < n; i++) (i * 131 + seed * 7 + (i >> 8)) & 0xff,
]);

const _lengths = [
  0, 1, 2, 7, 8, 12, 13, 15, 16, 17, 31, 32, 33, 47, 48, 49, 63, 64, 65, //
  127, 128, 129, 255, 256, 257, 1000, 4095, 4096, 4097, 65279, 65280,
  65535, 65536, 65537, 100003,
];

/// Positions to change: the first, a middle and the last byte, and the
/// bytes on each side of every 16-byte block boundary near the end.
List<int> _positions(int n) => {
  0,
  n ~/ 2,
  n - 1,
  for (var b = (n - 1) ~/ 16 * 16; b >= 16 && b > n - 64; b -= 16) ...[
    b - 1,
    b,
  ],
}.where((i) => i >= 0 && i < n).toList();

final _fails = throwsA(
  anyOf(isA<AuthenticationFailed>(), isA<ArgumentError>(), isA<StateError>()),
);

void main() {
  final cases =
      <(String, int, _Fn Function(Uint8List), _Fn Function(Uint8List))>[
        for (final k in [16, 32]) ...[
          (
            'AES-${k * 8}-GCM',
            12,
            (key) =>
                (n, m, ad) => AesGcm(key).encrypt(n, m, aad: ad),
            (key) =>
                (n, c, ad) => AesGcm(key).decrypt(n, c, aad: ad),
          ),
          (
            'AES-${k * 8}-GCM-SIV',
            12,
            (key) =>
                (n, m, ad) => AesGcmSiv(key).encrypt(n, m, aad: ad),
            (key) =>
                (n, c, ad) => AesGcmSiv(key).decrypt(n, c, aad: ad),
          ),
        ],
        (
          'ChaCha20-Poly1305',
          12,
          (key) =>
              (n, m, ad) => chacha20Poly1305Seal(key, n, m, aad: ad),
          (key) =>
              (n, c, ad) => chacha20Poly1305Open(key, n, c, aad: ad),
        ),
        (
          'XChaCha20-Poly1305',
          24,
          (key) =>
              (n, m, ad) => XChaCha20Poly1305(key).encrypt(n, m, aad: ad),
          (key) =>
              (n, c, ad) => XChaCha20Poly1305(key).decrypt(n, c, aad: ad),
        ),
      ];

  for (final (name, nonceLength, sealOf, openOf) in cases) {
    final keyLength = name.startsWith('AES-128') ? 16 : 32;
    group(name, () {
      final key = _bytes(keyLength, 3);
      final seal = sealOf(key), open = openOf(key);
      final nonce = _bytes(nonceLength, 9);
      for (final m in [Uint8List(0), _bytes(37, 4)]) {
        test('associated data of every length, any byte, '
            'message ${m.length} B', () {
          for (final n in _lengths) {
            final ad = _bytes(n, n);
            final c = seal(nonce, m, ad);
            expect(open(nonce, c, ad), m, reason: 'length $n');
            for (final i in _positions(n)) {
              final bad = Uint8List.fromList(ad)..[i] ^= 0x01;
              expect(() => open(nonce, c, bad), _fails, reason: '$n at $i');
            }
            if (n > 0) {
              expect(
                () => open(nonce, c, Uint8List.sublistView(ad, 0, n - 1)),
                _fails,
                reason: '$n cut',
              );
            }
            expect(
              () => open(nonce, c, Uint8List.fromList([...ad, 0])),
              _fails,
              reason: '$n extended',
            );
          }
        });
      }
      test('the tag covers the data, not only its last block', () {
        // Two AADs that agree on the last 16 bytes (and on the length)
        // must give different tags.
        for (final n in [17, 32, 33, 100, 4097]) {
          final a = _bytes(n, 1);
          final b = Uint8List.fromList(a)..[0] ^= 0xff;
          expect(
            seal(nonce, Uint8List(0), a),
            isNot(seal(nonce, Uint8List(0), b)),
          );
        }
      });
      test('zero padding is not data: AAD and message are not confused', () {
        // GHASH, POLYVAL and Poly1305 pad AAD to a block; the lengths block
        // keeps "ad || 0x00" from matching "ad".
        final m = _bytes(16, 2);
        for (final n in [1, 15, 16, 17]) {
          final ad = _bytes(n, 6);
          final c = seal(nonce, m, ad);
          expect(
            () => open(
              nonce,
              c,
              Uint8List.fromList([...ad, ...Uint8List(16 - n % 16)]),
            ),
            _fails,
            reason: '$n',
          );
        }
      });
    });
  }

  group('safe.dart recipes (header || associated data)', () {
    Future<void> fails(Future<Object?> f) =>
        expectLater(f, throwsA(isA<DecryptionFailed>()));

    for (final t in [
      Template.aes256GcmSiv,
      Template.aes256Gcm,
      Template.xChaCha20Poly1305,
    ]) {
      test('Aead ${t.templateName}: every length, any byte', () async {
        final a = await (await KeySetManager.generate(t)).aead();
        final m = _bytes(21, 5);
        for (final n in _lengths) {
          final ad = _bytes(n, n + 1);
          final c = await a.encrypt(m, associatedData: ad);
          expect(await a.decrypt(c, associatedData: ad), m, reason: '$n');
          for (final i in _positions(n)) {
            await fails(
              a.decrypt(c, associatedData: Uint8List.fromList(ad)..[i] ^= 1),
            );
          }
          // No associated data is not the same as empty-with-header: an
          // omitted argument must fail unless the data really was empty.
          if (n > 0) await fails(a.decrypt(c));
        }
      });
    }

    test('DeterministicAead: every length, any byte', () async {
      final d = await (await KeySetManager.generate(
        Templates.deterministicAead,
      )).deterministicAead();
      final m = _bytes(19, 8);
      for (final n in _lengths) {
        final ad = _bytes(n, n + 2);
        final c = await d.encryptDeterministically(m, associatedData: ad);
        expect(await d.decryptDeterministically(c, associatedData: ad), m);
        for (final i in _positions(n)) {
          await fails(
            d.decryptDeterministically(
              c,
              associatedData: Uint8List.fromList(ad)..[i] ^= 1,
            ),
          );
        }
      }
    });

    for (final t in [
      Template.aes256GcmHkdf1Mb,
      Template.xChaCha20Poly1305Hkdf1Mb,
    ]) {
      test('StreamingAead ${t.templateName}: every length, any byte, '
          'ciphertext in 1-byte and uneven chunks', () async {
        final s = await (await KeySetManager.generate(t))
            .streamingAead(segmentSize: 64);
        final m = _bytes(150, 3);
        Stream<List<int>> chunks(Uint8List d, int size) async* {
          for (var i = 0; i < d.length; i += size) {
            yield Uint8List.sublistView(
              d,
              i,
              i + size > d.length ? d.length : i + size,
            );
          }
        }

        Future<Uint8List> dec(Uint8List c, Uint8List? ad, int size) async =>
            Uint8List.fromList([
              for (final x
                  in await s
                      .decrypt(chunks(c, size), associatedData: ad)
                      .toList())
                ...x,
            ]);
        for (final n in [0, 1, 15, 16, 17, 64, 65, 1000, 65537]) {
          final ad = _bytes(n, 7);
          final c = Uint8List.fromList([
            for (final x
                in await s.encrypt(chunks(m, 13), associatedData: ad).toList())
              ...x,
          ]);
          for (final size in [1, 7, 64, 100000]) {
            expect(await dec(c, ad, size), m, reason: '$n/$size');
          }
          for (final i in _positions(n)) {
            await fails(dec(c, Uint8List.fromList(ad)..[i] ^= 1, 7));
          }
        }
      });
    }

    test('StreamingAead: the segment index never wraps', () async {
      final ks = await KeySetManager.generate(Templates.streamingAead);
      // Limit lowered from 2^32 - 1 to 3: indices 0, 1, 2 for full segments
      // and 3 for the last one.
      final s = streamingAeadForTest(ks, 64, 3);
      const pt = 48; // plaintext per 64-byte segment
      Future<Uint8List> enc(int n) async => Uint8List.fromList([
        for (final x in await s.encrypt(Stream.value(_bytes(n))).toList()) ...x,
      ]);
      Future<List<int>> dec(Uint8List c) async => [
        for (final x in await s.decrypt(Stream.value(c)).toList()) ...x,
      ];
      // Three full segments and a last one (index 3): allowed.
      final ok = await enc(3 * pt + 1);
      expect(await dec(ok), _bytes(3 * pt + 1));
      final full = await enc(4 * pt); // the last segment at index 3, full
      expect(await dec(full), _bytes(4 * pt));
      // A fourth full segment would need index 4: refused.
      await expectLater(enc(4 * pt + 1), throwsA(isA<StateError>()));
      // A stream that claims more segments than the limit: rejected.
      final big = streamingAeadForTest(ks, 64, 10);
      final c = Uint8List.fromList([
        for (final x
            in await big.encrypt(Stream.value(_bytes(6 * pt))).toList())
          ...x,
      ]);
      expect(
        await big.decrypt(Stream.value(c)).expand((x) => x).toList(),
        _bytes(6 * pt),
      );
      await expectLater(dec(c), throwsA(isA<DecryptionFailed>()));
    });
  });
}
