// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// X25519 and X448: RFC 7748 vectors (single calls, 1 and 1,000
/// iterations, Diffie-Hellman) and Wycheproof (1,028 cases), plus checks
/// that the work does not depend on the private key.
library test.primitives.xdh_test;

import 'dart:typed_data';

import 'package:castellum/primitives.dart';
import 'package:castellum/src/math/ct_mod.dart';
import 'package:test/test.dart';

import '../wycheproof/data/x25519_vectors.dart';
import '../wycheproof/data/x448_vectors.dart';

import 'package:castellum_test_vectors/wycheproof/src/util.dart';

const _dart2js = identical(1, 1.0);

void main() {
  group('RFC 7748 section 5.2', () {
    test('X25519', () {
      final x = X25519.instance;
      expect(
        toHex(
          x.scalarMult(
            hex(
              'a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4',
            ),
            hex(
              'e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c',
            ),
          ),
        ),
        'c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552',
      );
      expect(
        toHex(
          x.scalarMult(
            hex(
              '4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d',
            ),
            hex(
              'e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493',
            ),
          ),
        ),
        '95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957',
      );
    });
    test('X448', () {
      final x = X448.instance;
      expect(
        toHex(
          x.scalarMult(
            hex(
              '3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3',
            ),
            hex(
              '06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086',
            ),
          ),
        ),
        'ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239fe14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f',
      );
      expect(
        toHex(
          x.scalarMult(
            hex(
              '203d494428b8399352665ddca42f9de8fef600908e0d461cb021f8c538345dd77c3e4806e25f46d3315c44e0a5b4371282dd2c8d5be3095f',
            ),
            hex(
              '0fbcc2f993cd56d3305b0b7d9e55d4c1a8fb5dbb52f8e9a1e9b6201b165d015894e56c4d3570bee52fe205e28a78b91cdfbde71ce8d157db',
            ),
          ),
        ),
        '884a02576239ff7a2f2f63b2db6a9ff37047ac13568e1e30fe63c4a7ad1b3ee3a5700df34321d62077e63633c575c1c954514e99da7c179d',
      );
    });
  });

  group('RFC 7748 iterations', () {
    String iterate(dynamic x, int bytes, int base, int n) {
      var k = Uint8List(bytes)..[0] = base;
      var u = Uint8List.fromList(k);
      for (var i = 0; i < n; i++) {
        final r = x.scalarMult(k, u) as Uint8List;
        u = k;
        k = r;
      }
      return toHex(k);
    }

    test('X25519 1 and 1,000', () {
      expect(
        iterate(X25519.instance, 32, 9, 1),
        '422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079',
      );
      expect(
        iterate(X25519.instance, 32, 9, 1000),
        '684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51',
      );
    }, skip: _dart2js ? 'slow under dart2js; 1 iteration runs below' : null);
    test('X448 1 and 1,000', () {
      expect(
        iterate(X448.instance, 56, 5, 1),
        '3f482c8a9f19b01e6c46ee9711d9dc14fd4bf67af30765c2ae2b846a4d23a8cd0db897086239492caf350b51f833868b9bc2b3bca9cf4113',
      );
      expect(
        iterate(X448.instance, 56, 5, 1000),
        'aa3b4749d55b9daf1e5b00288826c467274ce3ebbdd5c17b975e09d4af6c67cf10d087202db88286e2b79fceea3ec353ef54faa26e219f38',
      );
    }, skip: _dart2js ? 'slow under dart2js' : null);
    test('X25519 1 iteration (all platforms)', () {
      expect(
        iterate(X25519.instance, 32, 9, 1),
        '422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079',
      );
    });
  });

  group('RFC 7748 Diffie-Hellman', () {
    test('X25519', () {
      final x = X25519.instance;
      final a = hex(
        '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a',
      );
      final b = hex(
        '5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb',
      );
      expect(
        toHex(x.publicKey(a)),
        '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a',
      );
      expect(
        toHex(x.publicKey(b)),
        'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f',
      );
      expect(
        toHex(x.sharedSecret(a, x.publicKey(b))),
        '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742',
      );
      expect(
        toHex(x.sharedSecret(b, x.publicKey(a))),
        '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742',
      );
    });
    test('X448', () {
      final x = X448.instance;
      final a = hex(
        '9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b',
      );
      final b = hex(
        '1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d',
      );
      expect(
        toHex(x.publicKey(a)),
        '9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0',
      );
      expect(
        toHex(x.publicKey(b)),
        '3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b43027d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609',
      );
      expect(
        toHex(x.sharedSecret(a, x.publicKey(b))),
        '07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282bb60c0b56fd2464c335543936521c24403085d59a449a5037514a879d',
      );
    });
  });

  test('small-order public key is refused; wrong lengths', () {
    final x = X25519.instance;
    final k = x.generatePrivateKey();
    expect(
      () => x.sharedSecret(k, Uint8List(32)),
      throwsA(isA<XdhException>()),
    );
    expect(() => x.publicKey(Uint8List(31)), throwsArgumentError);
    expect(() => X448.instance.publicKey(Uint8List(57)), throwsArgumentError);
  });

  test('the sequence of field operations does not depend on the key', () {
    final counts = <int>{};
    for (final k in [
      Uint8List(32),
      Uint8List(32)..fillRange(0, 32, 0xff),
      X25519.instance.generatePrivateKey(),
    ]) {
      CtModField.debugOperationCount = 0;
      X25519.instance.publicKey(k);
      counts.add(CtModField.debugOperationCount);
    }
    expect(counts, hasLength(1));
  });

  for (final (name, json, x) in [
    ('X25519', x25519TestJson, X25519.instance as dynamic),
    ('X448', x448TestJson, X448.instance as dynamic),
  ]) {
    group('Wycheproof $name', () {
      runFile(json, (g) => '${g['curve']}', (g, t) {
        final s =
            x.sharedSecret(hex(t['private']), hex(t['public'])) as Uint8List;
        return toHex(s) == t['shared'] ? ok : wrong('shared ${toHex(s)}');
      });
    }, skip: _dart2js && name == 'X448' ? 'slow under dart2js' : null);
  }
}
