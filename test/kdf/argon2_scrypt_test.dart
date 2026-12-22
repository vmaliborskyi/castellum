// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Argon2id (RFC 9106) and scrypt (RFC 7914), our implementations: the RFC
/// vectors (both Argon2 and BLAKE2b implementations on the VM), BLAKE2b
/// (RFC 7693 appendix A) and refused parameters.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:castellum/src/foundation/platform.dart';
import 'package:castellum/src/kdf/argon2.dart';
import 'package:castellum/src/kdf/blake2b.dart';
import 'package:castellum/src/kdf/scrypt.dart';
import 'package:test/test.dart';

String _x(List<int> b) =>
    b.map((v) => v.toRadixString(16).padLeft(2, '0')).join();

void main() {
  final impls = wideInt ? [true, false] : [false];

  test('BLAKE2b: RFC 7693 appendix A, both implementations', () {
    const want =
        'ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1'
        '7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923';
    expect(_x(blake2b(64, [ascii.encode('abc')])), want);
    expect(_x(blake2b(64, [ascii.encode('a'), ascii.encode('bc')])), want);
    for (final w in impls) {
      expect(_x(blake2bWith(64, ascii.encode('abc'), wide: w)), want);
    }
  });

  test('Argon2id: RFC 9106, 5.3', () {
    for (final w in impls) {
      final out = argon2idWith(
        Uint8List(32)..fillRange(0, 32, 1),
        Uint8List(16)..fillRange(0, 16, 2),
        memoryKiB: 32,
        iterations: 3,
        parallelism: 4,
        length: 32,
        secret: Uint8List(8)..fillRange(0, 8, 3),
        associatedData: Uint8List(12)..fillRange(0, 12, 4),
        wide: w,
      );
      expect(
        _x(out),
        '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659',
      );
    }
  });

  test('Argon2id refuses parameters outside RFC 9106', () {
    Object call(int m, int t, int p, int len, int saltLen) =>
        () => argon2id(
          [],
          Uint8List(saltLen),
          memoryKiB: m,
          iterations: t,
          parallelism: p,
          length: len,
        );
    expect(call(8, 1, 1, 4, 8), returnsNormally);
    for (final bad in [
      call(7, 1, 1, 32, 16),
      call(15, 1, 2, 32, 16),
      call(64, 0, 1, 32, 16),
      call(64, 1, 0, 32, 16),
      call(64, 1, 1, 3, 16),
      call(64, 1, 1, 32, 7),
    ]) {
      expect(bad, throwsArgumentError);
    }
  });

  test('scrypt: RFC 7914, 12', () {
    expect(
      _x(scrypt([], [], n: 16, r: 1, p: 1, length: 64)),
      '77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442'
      'fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906',
    );
    expect(
      _x(
        scrypt(
          ascii.encode('password'),
          ascii.encode('NaCl'),
          n: 1024,
          r: 8,
          p: 16,
          length: 64,
        ),
      ),
      'fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162'
      '2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640',
    );
    expect(
      _x(
        scrypt(
          ascii.encode('pleaseletmein'),
          ascii.encode('SodiumChloride'),
          n: 16384,
          r: 8,
          p: 1,
          length: 64,
        ),
      ),
      '7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2'
      'd5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887',
    );
  }, timeout: const Timeout.factor(4));
}
