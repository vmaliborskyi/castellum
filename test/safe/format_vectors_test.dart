// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Data stored with the safe API on 2026.12.21 stays readable: every
/// template's ciphertext, signature or MAC from test/safe/data, a
/// password-protected key set, and a password hash made by argon2-cffi.
library test.safe.format_vectors_test;

import 'dart:convert';
import 'dart:typed_data';

import 'package:castellum/safe.dart';
import 'package:test/test.dart';

import 'package:castellum_test_vectors/wycheproof/src/util.dart';

import 'data/format_vectors.dart';

void main() {
  for (final v in (jsonDecode(
    safeFormatVectorsJson,
  ) as List).cast<Map<String, dynamic>>()) {
    final name = v['template'] as String;
    test(name, () async {
      final ks = KeySet.fromInsecureCleartext(hex(v['keySet']));
      if (v.containsKey('encryptedKeySet')) {
        final back = await KeySet.decryptWithPassword(
          hex(v['encryptedKeySet']),
          v['password'] as String,
        );
        expect(back.insecureCleartext(), ks.insecureCleartext());
        return;
      }
      final m = hex(v['message']);
      final ad = hex(v['associatedData']);
      switch (ks.kind) {
        case KeyKind.aead:
          expect(
            await (await ks.aead()).decrypt(
              hex(v['ciphertext']),
              associatedData: ad,
            ),
            m,
          );
        case KeyKind.deterministicAead:
          final d = await ks.deterministicAead();
          expect(
            await d.encryptDeterministically(m, associatedData: ad),
            hex(v['ciphertext']),
          );
          expect(
            await d.decryptDeterministically(
              hex(v['ciphertext']),
              associatedData: ad,
            ),
            m,
          );
        case KeyKind.streamingAead:
          final s = await ks.streamingAead();
          expect([
            for (final c
                in await s
                    .decrypt(
                      Stream.value(hex(v['ciphertext'])),
                      associatedData: ad,
                    )
                    .toList())
              ...c,
          ], m);
        case KeyKind.hybrid:
          expect(
            await (await ks.hybridDecrypt()).decrypt(
              hex(v['ciphertext']),
              contextInfo: ad,
            ),
            m,
          );
          expect(
            KeySet.importPublic(hex(v['publicKeySet'])).primaryId,
            ks.primaryId,
          );
        case KeyKind.signature:
          final pub = KeySet.importPublic(hex(v['publicKeySet']));
          await (await pub.verifier()).verify(hex(v['signature']), m);
        case KeyKind.mac:
          await (await ks.mac()).verifyMac(hex(v['mac']), m);
      }
    });
  }

  test('password hash made by argon2-cffi 25.1.0', () async {
    const h =
        r'$argon2id$v=19$m=19456,t=2,p=1$I2xRDv9+1WN8rqBIp1v6OA$'
        r'+BHVFzpmJOdpY4D8haoenK4bPujtX8TNQtqc85xSj2U';
    expect(await const PasswordHasher().verify('інший пароль', h), isTrue);
    expect(await const PasswordHasher().verify('інший пароль!', h), isFalse);
  });

  test('a ciphertext is bound to its version byte', () async {
    final v =
        (jsonDecode(safeFormatVectorsJson) as List).first
            as Map<String, dynamic>;
    final ks = KeySet.fromInsecureCleartext(hex(v['keySet']));
    final c = Uint8List.fromList(hex(v['ciphertext']))..[0] = 2;
    await expectLater(
      (await ks.aead()).decrypt(c),
      throwsA(isA<DecryptionFailed>()),
    );
  });
}
