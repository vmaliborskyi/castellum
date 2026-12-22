// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// NIST CAVP vectors (test/cavp/README.md): SHA-1 and SHA-2 (short, long
/// and Monte Carlo messages), SHA-3 (the same), SHAKE128/256 (short, long
/// and variable-length output), the AES known-answer tests (ECB GFSbox,
/// KeySbox, VarKey, VarTxt for 128, 192 and 256-bit keys, both ways) and
/// AES-GCM with 128-bit tags (encryption with 8, 96 and 1024-bit IVs, and
/// decryption including forged inputs, which must fail as
/// AuthenticationFailed).
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:castellum/src/cipher/aead.dart' show AuthenticationFailed;
import 'package:castellum/src/cipher/aes.dart';
import 'package:castellum/src/hash/hash.dart';
import 'package:castellum/src/hash/sha1.dart';
import 'package:castellum/src/hash/sha256.dart';
import 'package:castellum/src/hash/sha3.dart';
import 'package:castellum/src/hash/sha512.dart';
import 'package:castellum/src/primitives/aes_gcm.dart';
import 'package:test/test.dart';

import 'data/aes_kat.dart';
import 'data/gcm.dart';
import 'data/sha.dart';
import 'data/sha3.dart';
import 'data/shake.dart';

Uint8List _h(String s) => Uint8List.fromList([
  for (var i = 0; i + 1 < s.length; i += 2)
    int.parse(s.substring(i, i + 2), radix: 16),
]);

String _x(List<int> b) =>
    b.map((v) => v.toRadixString(16).padLeft(2, '0')).join();

List<Map<String, dynamic>> _sections(String json) =>
    (jsonDecode(json) as List).cast<Map<String, dynamic>>();

List<Map<String, dynamic>> _cases(Map<String, dynamic> s) =>
    (s['cases'] as List).cast<Map<String, dynamic>>();

/// The message of a byte-oriented case: Len bits (0 means empty, though
/// the file writes Msg = 00).
Uint8List _msg(Map<String, dynamic> c) =>
    int.parse(c['Len'] as String) == 0 ? Uint8List(0) : _h(c['Msg'] as String);

Hash _sha(String file) =>
    switch (file.replaceAll(RegExp(r'(ShortMsg|LongMsg|Monte)\.rsp$'), '')) {
      'SHA1' => Sha1.sha1,
      'SHA224' => Sha256.sha224,
      'SHA256' => Sha256.sha256,
      'SHA384' => Sha512.sha384,
      'SHA512' => Sha512.sha512,
      'SHA3_256' => Sha3.sha3_256,
      'SHA3_384' => Sha3.sha3_384,
      'SHA3_512' => Sha3.sha3_512,
      final f => throw ArgumentError(f),
    };

void main() {
  group('SHA-1, SHA-2 (CAVP shabytetestvectors)', () {
    for (final s in _sections(cavpShaJson)) {
      final file = s['file'] as String;
      final h = _sha(file);
      test(file, () {
        final cases = _cases(s);
        if (file.endsWith('Monte.rsp')) {
          // SHAVS 6.4: MD0 = MD1 = MD2 = seed; MDi = SHA(MDi-3 || MDi-2 ||
          // MDi-1) for i = 3 .. 1002; the checkpoint is MD1002.
          var seed = _h(cases.first['Seed'] as String);
          final checks = cases.skip(1).toList();
          expect(checks, hasLength(100));
          for (final c in checks) {
            var a = seed, b = seed, m = seed;
            for (var i = 3; i < 1003; i++) {
              final next = h.digest([...a, ...b, ...m]);
              a = b;
              b = m;
              m = next;
            }
            seed = m;
            expect(_x(m), c['MD'], reason: 'COUNT ${c['COUNT']}');
          }
          return;
        }
        for (final c in cases) {
          expect(_x(h.digest(_msg(c))), c['MD'], reason: 'Len ${c['Len']}');
        }
      });
    }
  });

  group('SHA-3 (CAVP sha-3bytetestvectors)', () {
    for (final s in _sections(cavpSha3Json)) {
      final file = s['file'] as String;
      final h = _sha(file);
      test(file, () {
        final cases = _cases(s);
        if (file.endsWith('Monte.rsp')) {
          // SHA3VS 6.2.3: MD0 = seed; MDi = SHA3(MDi-1), 1000 times per
          // checkpoint, the last one seeding the next.
          var md = _h(cases.first['Seed'] as String);
          final checks = cases.skip(1).toList();
          expect(checks, hasLength(100));
          for (final c in checks) {
            for (var i = 0; i < 1000; i++) {
              md = h.digest(md);
            }
            expect(_x(md), c['MD'], reason: 'COUNT ${c['COUNT']}');
          }
          return;
        }
        for (final c in cases) {
          expect(_x(h.digest(_msg(c))), c['MD'], reason: 'Len ${c['Len']}');
        }
      });
    }
  });

  group('SHAKE (CAVP shakebytetestvectors)', () {
    for (final s in _sections(cavpShakeJson)) {
      final file = s['file'] as String;
      final xof = file.startsWith('SHAKE128') ? Shake.shake128 : Shake.shake256;
      test(file, () {
        final params = (s['params'] as Map).cast<String, String>();
        for (final c in _cases(s)) {
          final bits = int.parse(
            (c['Outputlen'] ?? params['Outputlen']) as String,
          );
          final msg = c.containsKey('Len') ? _msg(c) : _h(c['Msg'] as String);
          expect(
            _x(xof.digest(msg, bits ~/ 8)),
            c['Output'],
            reason: 'Len ${c['Len']}, Outputlen $bits',
          );
        }
      });
    }
  });

  group('AES known-answer tests (CAVP KAT_AES, ECB)', () {
    for (final s in _sections(cavpAesKatJson)) {
      final file = s['file'] as String;
      final encrypt = (s['params'] as Map).containsKey('ENCRYPT');
      test('$file ${encrypt ? 'encrypt' : 'decrypt'}', () {
        for (final c in _cases(s)) {
          final aes = Aes(_h(c['KEY'] as String));
          final input = _h(
            (encrypt ? c['PLAINTEXT'] : c['CIPHERTEXT']) as String,
          );
          final out = Uint8List(16);
          if (encrypt) {
            aes.encryptBlock(input, 0, out, 0);
          } else {
            aes.decryptBlock(input, 0, out, 0);
          }
          expect(
            _x(out),
            encrypt ? c['CIPHERTEXT'] : c['PLAINTEXT'],
            reason: 'COUNT ${c['COUNT']}',
          );
        }
      });
    }
  });

  group('AES-GCM (CAVP gcmtestvectors, 128-bit tags)', () {
    final sections = _sections(cavpGcmJson);
    for (final file in {for (final s in sections) s['file'] as String}) {
      test(file, () {
        var forged = 0, n = 0;
        for (final s in sections.where((s) => s['file'] == file)) {
          for (final c in _cases(s)) {
            n++;
            final gcm = AesGcm(_h(c['Key'] as String));
            final iv = _h(c['IV'] as String);
            final aad = _h(c['AAD'] as String);
            final ct = _h(c['CT'] as String), tag = _h(c['Tag'] as String);
            final sealed = Uint8List.fromList([...ct, ...tag]);
            if (file.contains('Encrypt')) {
              final pt = _h(c['PT'] as String);
              expect(_x(gcm.encrypt(iv, pt, aad: aad)), _x(sealed));
              expect(_x(gcm.decrypt(iv, sealed, aad: aad)), _x(pt));
            } else if (c.containsKey('FAIL')) {
              forged++;
              expect(
                () => gcm.decrypt(iv, sealed, aad: aad),
                throwsA(isA<AuthenticationFailed>()),
              );
            } else {
              expect(_x(gcm.decrypt(iv, sealed, aad: aad)), c['PT']);
            }
          }
        }
        expect(n, 1125);
        if (file.contains('Decrypt')) expect(forged, greaterThan(0));
      });
    }
  });
}
