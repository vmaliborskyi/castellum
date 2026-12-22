// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

// Generates the stored-format test vectors of the safe API
// (test/safe/data/format_vectors.dart): for every template a key set in
// cleartext and data made with it. The tests check that this data stays
// readable forever (formats never change meaning).
//
// Usage: dart run tool/safe_format_vectors.dart > /tmp/v.json

import 'dart:convert';
import 'dart:typed_data';

import 'package:castellum/safe.dart';

String _h(List<int> b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

Future<void> main() async {
  final out = <Map<String, Object>>[];
  final m = Uint8List.fromList(utf8.encode('Castellum format vector'));
  final ad = Uint8List.fromList(utf8.encode('associated data'));
  for (final t in Template.values) {
    final ks = await KeySetManager.generate(t);
    final e = <String, Object>{
      'template': t.templateName,
      'keySet': _h(ks.insecureCleartext()),
      'message': _h(m),
      'associatedData': _h(ad),
    };
    switch (t.kind) {
      case KeyKind.aead:
        e['ciphertext'] = _h(
          await (await ks.aead()).encrypt(m, associatedData: ad),
        );
      case KeyKind.deterministicAead:
        e['ciphertext'] = _h(
          await (await ks.deterministicAead()).encryptDeterministically(
            m,
            associatedData: ad,
          ),
        );
      case KeyKind.streamingAead:
        final s = await ks.streamingAead(segmentSize: 64);
        final big = Uint8List.fromList(List.generate(150, (i) => i));
        e['message'] = _h(big);
        e['ciphertext'] = _h([
          for (final c
              in await s
                  .encrypt(Stream.value(big), associatedData: ad)
                  .toList())
            ...c,
        ]);
      case KeyKind.hybrid:
        e['ciphertext'] = _h(
          await (await ks.hybridEncrypt()).encrypt(m, contextInfo: ad),
        );
        e['publicKeySet'] = _h(ks.publicKeySet().exportPublic());
      case KeyKind.signature:
        e['signature'] = _h(await (await ks.signer()).sign(m));
        e['publicKeySet'] = _h(ks.publicKeySet().exportPublic());
      case KeyKind.mac:
        e['mac'] = _h(await (await ks.mac()).computeMac(m));
    }
    out.add(e);
  }
  final pw = await KeySetManager.generate(Templates.aead);
  out.add({
    'template': 'password-protected key set (m=1024 KiB, t=1)',
    'password': 'пароль Castellum',
    'encryptedKeySet': _h(
      await pw.encryptWithPassword(
        'пароль Castellum',
        memoryKiB: 1024,
        iterations: 1,
      ),
    ),
    'keySet': _h(pw.insecureCleartext()),
  });
  print(const JsonEncoder.withIndent(' ').convert(out));
}
