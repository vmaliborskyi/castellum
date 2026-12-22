// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Known-answer tests of lib/src/hash: the examples of FIPS 180-4 (NIST
/// "Examples with intermediate values"), FIPS 202 and the empty-message
/// values, including the million-'a' messages. On the VM both the 64-bit
/// and the 32-bit pair implementations of SHA-512 and Keccak are checked.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:castellum/src/hash/hash.dart';
import 'package:castellum/src/hash/sha256.dart';
import 'package:castellum/src/hash/sha3.dart';
import 'package:castellum/src/hash/sha512.dart';
import 'package:test/test.dart';

const _dart2js = identical(1, 1.0);

String _hex(List<int> b) =>
    b.map((v) => v.toRadixString(16).padLeft(2, '0')).join();

Uint8List _a(String s) => Uint8List.fromList(ascii.encode(s));

final _abc = _a('abc');
final _m448 = _a('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq');
final _m896 = _a(
  'abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno'
  'ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu',
);
final _million = Uint8List(1000000)..fillRange(0, 1000000, 0x61);

String _feed(HashSink s, List<int> m) {
  // In uneven pieces, so that buffering across blocks is exercised.
  var i = 0, step = 1;
  while (i < m.length) {
    final n = (m.length - i < step) ? m.length - i : step;
    s.add(m.sublist(i, i + n));
    i += n;
    step = step * 3 % 211 + 1;
  }
  return _hex(s.close());
}

void main() {
  final cases = <(String, Hash, List<int>, String)>[
    (
      'SHA-256 ""',
      Sha256.sha256,
      [],
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    ),
    (
      'SHA-256 abc',
      Sha256.sha256,
      _abc,
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    ),
    (
      'SHA-256 448',
      Sha256.sha256,
      _m448,
      '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1',
    ),
    (
      'SHA-256 million',
      Sha256.sha256,
      _million,
      'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0',
    ),
    (
      'SHA-224 abc',
      Sha256.sha224,
      _abc,
      '23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7',
    ),
    (
      'SHA-512 ""',
      Sha512.sha512,
      [],
      'cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e',
    ),
    (
      'SHA-512 abc',
      Sha512.sha512,
      _abc,
      'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
    ),
    (
      'SHA-512 896',
      Sha512.sha512,
      _m896,
      '8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909',
    ),
    (
      'SHA-512 million',
      Sha512.sha512,
      _million,
      'e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b',
    ),
    (
      'SHA-384 ""',
      Sha512.sha384,
      [],
      '38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b',
    ),
    (
      'SHA-384 abc',
      Sha512.sha384,
      _abc,
      'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7',
    ),
    (
      'SHA3-256 ""',
      Sha3.sha3_256,
      [],
      'a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a',
    ),
    (
      'SHA3-256 abc',
      Sha3.sha3_256,
      _abc,
      '3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532',
    ),
    (
      'SHA3-384 abc',
      Sha3.sha3_384,
      _abc,
      'ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25',
    ),
    (
      'SHA3-512 abc',
      Sha3.sha3_512,
      _abc,
      'b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0',
    ),
  ];
  for (final (name, h, m, want) in cases) {
    test(name, () {
      expect(_hex(h.digest(m)), want);
      expect(_feed(h.start(), m), want);
      if (!_dart2js && m.length < 2000) {
        if (h is Sha512) {
          expect(_feed(h.startWith(wide: false), m), want, reason: 'pairs');
          expect(_feed(h.startWith(wide: true), m), want, reason: 'wide');
        }
        if (h is Sha3) {
          expect(_feed(h.startWith(wide: false), m), want, reason: 'pairs');
          expect(_feed(h.startWith(wide: true), m), want, reason: 'wide');
        }
      }
    });
  }

  test('SHAKE128, SHAKE256 of the empty message', () {
    expect(
      _hex(Shake.shake128.digest([], 32)),
      '7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26',
    );
    expect(
      _hex(Shake.shake256.digest([], 64)),
      '46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f'
      'd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be',
    );
  });

  test('XOF output read in pieces equals one read', () {
    for (final x in [Shake.shake128, Shake.shake256, Shake.turboShake128]) {
      final one = x.digest(_abc, 1000);
      final s = x.start()..add(_abc);
      final parts = <int>[];
      for (final n in [1, 0, 7, 168, 136, 300, 388]) {
        parts.addAll(s.read(n));
      }
      expect(parts, one, reason: x.name);
    }
  });

  test('clone continues independently', () {
    for (final h in <Hash>[Sha256.sha256, Sha512.sha512, Sha3.sha3_256]) {
      final s = h.start()..add(_m448);
      final c = s.clone();
      s.add(_abc);
      c.add(_abc);
      expect(_hex(c.close()), _hex(s.close()));
      expect(() => s.add([1]), throwsStateError);
    }
  });

  test('TurboSHAKE domain byte', () {
    expect(() => Shake.turboShake128.withDomain(0), throwsArgumentError);
    expect(() => Shake.turboShake128.withDomain(0x80), throwsArgumentError);
    expect(() => Shake.shake128.withDomain(1), throwsStateError);
    expect(
      _hex(Shake.turboShake128.withDomain(0x1f).digest(_abc, 32)),
      _hex(Shake.turboShake128.digest(_abc, 32)),
    );
    expect(
      _hex(Shake.turboShake128.withDomain(0x06).digest(_abc, 32)),
      isNot(_hex(Shake.turboShake128.digest(_abc, 32))),
    );
  });
}
