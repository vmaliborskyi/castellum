// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

// Imports NIST CAVP response files for SHA-1/SHA-2 (shabytetestvectors),
// SHA-3 (sha-3bytetestvectors), SHAKE (shakebytetestvectors), the AES
// known-answer tests (KAT_AES, ECB) and AES-GCM (gcmtestvectors, 128-bit
// tags) into test/cavp/data/ as Dart sources holding JSON, so that the same
// vectors run on the VM, in browsers and in Node. NIST test vectors are
// works of the US Government and not subject to copyright in the United
// States. The archives and their SHA-256 are listed in test/cavp/README.md.
//
// Usage: dart run tool/cavp_import.dart <directory with the unzipped archives>
//
// JSON shape per file: a list of sections {"file": name, "params": {...},
// "cases": [{...}, ...]}. A bracketed line without "=" ([ENCRYPT]) is a
// parameter with an empty value; a bare word line (FAIL) is a field with an
// empty value.

import 'dart:convert';
import 'dart:io';

/// (output, identifier, files, keep a section)
final _sets =
    <(String, String, List<String>, bool Function(Map<String, String>))>[
      (
        'sha',
        'cavpShaJson',
        [
          for (final h in ['SHA1', 'SHA224', 'SHA256', 'SHA384', 'SHA512'])
            for (final k in ['ShortMsg', 'LongMsg', 'Monte'])
              'shabytetestvectors/shabytetestvectors/$h$k.rsp',
        ],
        (_) => true,
      ),
      (
        'sha3',
        'cavpSha3Json',
        [
          for (final h in ['SHA3_256', 'SHA3_384', 'SHA3_512'])
            for (final k in ['ShortMsg', 'LongMsg', 'Monte'])
              'sha-3bytetestvectors/$h$k.rsp',
        ],
        (_) => true,
      ),
      (
        'shake',
        'cavpShakeJson',
        [
          for (final h in ['SHAKE128', 'SHAKE256'])
            for (final k in ['ShortMsg', 'LongMsg', 'VariableOut'])
              'shakebytetestvectors/$h$k.rsp',
        ],
        (_) => true,
      ),
      (
        'aes_kat',
        'cavpAesKatJson',
        [
          for (final t in ['GFSbox', 'KeySbox', 'VarKey', 'VarTxt'])
            for (final n in ['128', '192', '256']) 'KAT_AES/ECB$t$n.rsp',
        ],
        (_) => true,
      ),
      (
        'gcm',
        'cavpGcmJson',
        [
          for (final d in ['EncryptExtIV', 'Decrypt'])
            for (final n in ['128', '192', '256']) 'gcmtestvectors/gcm$d$n.rsp',
        ],
        (p) => p['Taglen'] == '128',
      ),
    ];

void main(List<String> args) {
  if (args.length != 1) {
    stderr.writeln('usage: dart run tool/cavp_import.dart <dir>');
    exit(64);
  }
  Directory('test/cavp/data').createSync(recursive: true);
  for (final (out, ident, files, keep) in _sets) {
    final sections = <Map<String, Object>>[];
    var cases = 0;
    for (final name in files) {
      var params = <String, String>{};
      List<Map<String, String>>? list;
      Map<String, String>? current;
      var lastWasCase = true;
      final text = latin1.decode(File('${args[0]}/$name').readAsBytesSync());
      void close() {
        current = null;
      }

      for (var line in const LineSplitter().convert(text)) {
        line = line.trim();
        if (line.startsWith('#')) continue;
        if (line.isEmpty) {
          close();
          continue;
        }
        if (line.startsWith('[') && line.endsWith(']')) {
          if (lastWasCase) {
            params = {};
            list = [];
            sections.add({
              'file': name.split('/').last,
              'params': params,
              'cases': list,
            });
            lastWasCase = false;
          }
          final inner = line.substring(1, line.length - 1);
          final eq = inner.indexOf('=');
          if (eq < 0) {
            params[inner.trim()] = '';
          } else {
            params[inner.substring(0, eq).trim()] = inner
                .substring(eq + 1)
                .trim();
          }
          close();
          continue;
        }
        final eq = line.indexOf('=');
        final key = eq < 0 ? line : line.substring(0, eq).trim();
        final value = eq < 0 ? '' : line.substring(eq + 1).trim();
        if (current == null) {
          if (list == null) {
            // fields before any section (the Seed of a Monte file)
            list = [];
            sections.add({
              'file': name.split('/').last,
              'params': params,
              'cases': list,
            });
          }
          final c = <String, String>{};
          current = c;
          list.add(c);
          lastWasCase = true;
        }
        current![key] = value;
      }
    }
    // drop sections not kept, and empty ones
    final kept = [
      for (final s in sections)
        if ((s['cases'] as List).isNotEmpty &&
            keep((s['params'] as Map).cast<String, String>()))
          s,
    ];
    for (final s in kept) {
      cases += (s['cases'] as List).length;
    }
    final file = File('test/cavp/data/$out.dart');
    file.writeAsStringSync(
      '// SPDX-License-Identifier: MIT\n'
      '// Copyright (c) 2026 Vitaliy Maliborskiy\n'
      '// GENERATED by tool/cavp_import.dart from NIST CAVP '
      '(test/cavp/README.md). Do not edit.\n'
      'library;\n\n'
      "const $ident = r'''\n${jsonEncode(kept)}\n''';\n",
    );
    stdout.writeln('$out: ${kept.length} sections, $cases cases');
  }
}
