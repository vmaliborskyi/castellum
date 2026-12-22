// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Shared helpers for the Wycheproof tests.
library test.wycheproof.src.util;

import 'dart:convert';
import 'dart:typed_data';

import 'package:test/test.dart';

Uint8List hex(String s) {
  final out = Uint8List(s.length ~/ 2);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(s.substring(2 * i, 2 * i + 2), radix: 16);
  }
  return out;
}

String toHex(List<int> b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

BigInt bigHex(String s) => s.isEmpty ? BigInt.zero : BigInt.parse(s, radix: 16);

Uint8List bigToBytes(BigInt v, int length) {
  final out = Uint8List(length);
  var x = v;
  for (var i = length - 1; i >= 0; i--) {
    out[i] = (x & BigInt.from(0xff)).toInt();
    x = x >> 8;
  }
  return out;
}

typedef Case = Map<String, dynamic>;
typedef Group = Map<String, dynamic>;

/// What one case gave: null if it matched the expectation, otherwise a
/// description of the mismatch. `rejected` tells whether the implementation
/// refused the input (threw or returned "not valid").
typedef Outcome = ({bool rejected, String? error, String? wrongValue});

/// Runs every group of a Wycheproof file as one test.
///
/// - valid: the case must not be rejected and must give the right value;
/// - invalid: the case must be rejected;
/// - acceptable: not checked.
///
/// [broken] lists known broken groups (predicate -> reason): there valid
/// cases may fail, but an invalid case must still be rejected, and the test
/// fails once the group passes.
void runFile(
  String json,
  String Function(Group g) groupName,
  Outcome Function(Group g, Case t) run, {
  Map<bool Function(Group g), String> broken = const {},
}) {
  final file = jsonDecode(json) as Map<String, dynamic>;
  for (final g in (file['testGroups'] as List).cast<Group>()) {
    final tests = (g['tests'] as List).cast<Case>();
    String? brokenReason;
    for (final e in broken.entries) {
      if (e.key(g)) brokenReason = e.value;
    }
    test('${file['algorithm']} ${groupName(g)} (${tests.length} cases)', () {
      final failures = <String>[];
      final accepted = <String>[];
      for (final t in tests) {
        final result = t['result'] as String;
        if (result == 'acceptable') continue;
        Outcome o;
        try {
          o = run(g, t);
        } catch (e) {
          o = (rejected: true, error: '$e', wrongValue: null);
        }
        String? problem;
        if (result == 'valid') {
          if (o.rejected) {
            problem = 'valid case rejected: ${o.error}';
          } else if (o.wrongValue != null) {
            problem = 'wrong value: ${o.wrongValue}';
          }
        } else if (!o.rejected) {
          problem = 'invalid case accepted';
        }
        if (problem != null) {
          final line =
              'tcId ${t['tcId']} (${t['comment']}; ${t['flags']}): $problem';
          failures.add(line);
          if (result == 'invalid') accepted.add(line);
        }
      }
      if (brokenReason != null) {
        expect(
          accepted,
          isEmpty,
          reason:
              'known broken group, but invalid cases were accepted:\n'
              '${accepted.join('\n')}',
        );
        expect(
          failures,
          isNotEmpty,
          reason:
              'group listed as broken ($brokenReason) now passes: '
              'remove the entry',
        );
        print(
          'known broken: ${file['algorithm']} ${groupName(g)} — '
          '${failures.length} valid cases fail: $brokenReason',
        );
        return;
      }
      expect(failures, isEmpty, reason: failures.join('\n'));
    });
  }
}

const Outcome ok = (rejected: false, error: null, wrongValue: null);
Outcome rejected(String why) => (rejected: true, error: why, wrongValue: null);
Outcome wrong(String what) => (rejected: false, error: null, wrongValue: what);
