// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// The Dart provider: Castellum's own implementations behind the core
/// contracts. Always present and always last in the provider list, so
/// every algorithm of the catalogue is available on every platform (VM,
/// dart2js, dart2wasm). Results are exactly those of the primitives it
/// wraps.
library src.core.dart_provider;

import 'dart:async';
import 'dart:typed_data';

import '../cipher/aead.dart';
import '../foundation/bytes.dart';
import '../foundation/os_random.dart';
import '../hash/hash.dart';
import '../hash/kdf.dart';
import '../hash/mac.dart';
import '../hash/sha256.dart';
import '../hash/sha3.dart';
import '../hash/sha512.dart';
import '../kdf/argon2.dart';
import '../kdf/scrypt.dart';
import '../primitives/aes_gcm.dart';
import '../primitives/aes_gcm_siv.dart';
import '../primitives/composite_ml_dsa.dart';
import '../primitives/eddsa.dart';
import '../primitives/kem.dart';
import '../primitives/ml_dsa.dart';
import '../primitives/xchacha20_poly1305.dart';

import 'algorithm.dart';
import 'catalog.dart';
import 'contracts.dart';
import 'dart_provider_classic.dart';
import 'keys.dart';
import 'provider.dart';

const _rnd = OsRandom.instance;

final class DartProvider implements CryptoProvider {
  DartProvider._();
  static final DartProvider instance = DartProvider._();

  @override
  String get name => 'dart';

  @override
  String get version => '4.0.1-dev.0';

  static final Map<String, CryptoAlgorithm Function()> _factories = {
    'AES-256-GCM-SIV': () => _Aead(
      Algorithms.aes256GcmSiv,
      32,
      12,
      (k, n, p, a) => AesGcmSiv(k).encrypt(n, p, aad: a),
      (k, n, c, a) => AesGcmSiv(k).decrypt(n, c, aad: a),
    ),
    'AES-256-GCM': () => _Aead(
      Algorithms.aes256Gcm,
      32,
      12,
      (k, n, p, a) => AesGcm(k).encrypt(n, p, aad: a),
      (k, n, c, a) => AesGcm(k).decrypt(n, c, aad: a),
    ),
    'AES-128-GCM': () => _Aead(
      Algorithms.aes128Gcm,
      16,
      12,
      (k, n, p, a) => AesGcm(k).encrypt(n, p, aad: a),
      (k, n, c, a) => AesGcm(k).decrypt(n, c, aad: a),
    ),
    'ChaCha20-Poly1305': () => _Aead(
      Algorithms.chacha20Poly1305,
      32,
      12,
      (k, n, p, a) => chacha20Poly1305Seal(k, n, p, aad: a ?? const []),
      (k, n, c, a) => chacha20Poly1305Open(k, n, c, aad: a ?? const []),
    ),
    'XChaCha20-Poly1305': () => _Aead(
      Algorithms.xchacha20Poly1305,
      32,
      24,
      (k, n, p, a) => XChaCha20Poly1305(k).encrypt(n, p, aad: a),
      (k, n, c, a) => XChaCha20Poly1305(k).decrypt(n, c, aad: a),
    ),
    'ML-KEM-512': () => _Kem(Algorithms.mlKem512, Kem.mlKem512),
    'ML-KEM-768': () => _Kem(Algorithms.mlKem768, Kem.mlKem768),
    'ML-KEM-1024': () => _Kem(Algorithms.mlKem1024, Kem.mlKem1024),
    'X-Wing': () => _Kem(Algorithms.xWing, Kem.xWing),
    'MLKEM768-P256': () => _Kem(Algorithms.mlkem768P256, Kem.mlKem768P256),
    'MLKEM1024-P384': () => _Kem(Algorithms.mlkem1024P384, Kem.mlKem1024P384),
    'ML-DSA-44': () => _MlDsa(Algorithms.mlDsa44, MlDsa.mlDsa44),
    'ML-DSA-65': () => _MlDsa(Algorithms.mlDsa65, MlDsa.mlDsa65),
    'ML-DSA-87': () => _MlDsa(Algorithms.mlDsa87, MlDsa.mlDsa87),
    'Ed25519': () => _EdDsa(
      Algorithms.ed25519,
      32,
      Ed25519.instance.sign,
      Ed25519.instance.verify,
      Ed25519.instance.publicKey,
    ),
    'Ed448': () => _EdDsa(
      Algorithms.ed448,
      57,
      Ed448.instance.sign,
      Ed448.instance.verify,
      Ed448.instance.publicKey,
    ),
    for (final c in CompositeMlDsa.values)
      c.name: () => _Composite(Algorithms.byId(c.name)!, c),
    'SHA-256': () => _Hash.fixed(Algorithms.sha256, Sha256.sha256),
    'SHA-384': () => _Hash.fixed(Algorithms.sha384, Sha512.sha384),
    'SHA-512': () => _Hash.fixed(Algorithms.sha512, Sha512.sha512),
    'SHA3-256': () => _Hash.fixed(Algorithms.sha3256, Sha3.sha3_256),
    'SHA3-384': () => _Hash.fixed(Algorithms.sha3384, Sha3.sha3_384),
    'SHA3-512': () => _Hash.fixed(Algorithms.sha3512, Sha3.sha3_512),
    'SHAKE128': () => _Hash.xof(Algorithms.shake128, 32, Shake.shake128),
    'SHAKE256': () => _Hash.xof(Algorithms.shake256, 64, Shake.shake256),
    'TurboSHAKE128': () =>
        _Hash.xof(Algorithms.turboshake128, 32, Shake.turboShake128),
    'TurboSHAKE256': () =>
        _Hash.xof(Algorithms.turboshake256, 64, Shake.turboShake256),
    'HMAC-SHA-256': () => _Hmac(Algorithms.hmacSha256, Sha256.sha256),
    'HMAC-SHA-384': () => _Hmac(Algorithms.hmacSha384, Sha512.sha384),
    'HMAC-SHA-512': () => _Hmac(Algorithms.hmacSha512, Sha512.sha512),
    'KMAC128': () => _Kmac(Algorithms.kmac128, 128, 32),
    'KMAC256': () => _Kmac(Algorithms.kmac256, 256, 64),
    'HKDF-SHA-256': () => _Hkdf(Algorithms.hkdfSha256, Sha256.sha256),
    'HKDF-SHA-384': () => _Hkdf(Algorithms.hkdfSha384, Sha512.sha384),
    'HKDF-SHA-512': () => _Hkdf(Algorithms.hkdfSha512, Sha512.sha512),
    'Argon2id': () => _Argon2id(),
    'scrypt': () => _Scrypt(),
    'PBKDF2-HMAC-SHA-256': () => _Pbkdf2(),
    'OS': () => _OsRandom(),
    ...classicFactories,
  };

  @override
  bool supports(String algorithmId) => _factories.containsKey(algorithmId);

  @override
  CryptoAlgorithm? create(String algorithmId) =>
      _factories[algorithmId]?.call();
}

typedef _AeadOp = Uint8List Function(
  Uint8List key,
  Uint8List nonce,
  Uint8List data,
  Uint8List? aad,
);

final class _Aead implements AeadAlgorithm {
  @override
  final AlgorithmInfo info;
  @override
  final int keyLength, nonceLength;
  final _AeadOp _seal, _open;
  _Aead(this.info, this.keyLength, this.nonceLength, this._seal, this._open);

  @override
  int get tagLength => 16;

  @override
  Future<SecretKey> newKey() async =>
      SecretKey(info, _rnd.nextBytes(keyLength));

  @override
  Future<Uint8List> seal(
    SecretKey key,
    Uint8List nonce,
    Uint8List plaintext, {
    Uint8List? aad,
  }) async => _seal(key.bytes, nonce, plaintext, aad);

  @override
  Future<Uint8List> open(
    SecretKey key,
    Uint8List nonce,
    Uint8List ciphertext, {
    Uint8List? aad,
  }) async => _open(key.bytes, nonce, ciphertext, aad);
}

final class _Kem implements KemAlgorithm {
  @override
  final AlgorithmInfo info;
  final Kem _k;
  _Kem(this.info, this._k);

  @override
  int get publicKeyLength => _k.encapsulationKeyLength;
  @override
  int get ciphertextLength => _k.ciphertextLength;
  @override
  int get sharedSecretLength => _k.sharedSecretLength;

  @override
  Future<KeyPair> generateKeyPair() async {
    final sk = _k.generatePrivateKey(random: _rnd);
    return KeyPair(PublicKey(info, _k.publicKey(sk)), PrivateKey(info, sk));
  }

  @override
  Future<PublicKey> publicKeyOf(PrivateKey privateKey) async =>
      PublicKey(info, _k.publicKey(privateKey.bytes));

  @override
  Future<(Uint8List, Uint8List)> encapsulate(PublicKey publicKey) async =>
      _k.encapsulate(publicKey.bytes, random: _rnd);

  @override
  Future<Uint8List> decapsulate(
    PrivateKey privateKey,
    Uint8List ciphertext,
  ) async => _k.decapsulate(privateKey.bytes, ciphertext);
}

final class _MlDsa implements SignatureAlgorithm {
  @override
  final AlgorithmInfo info;
  final MlDsa _d;
  _MlDsa(this.info, this._d);

  @override
  Future<KeyPair> generateKeyPair() async {
    final seed = _rnd.nextBytes(32);
    final (pk, sk) = _d.keyPairFromSeed(seed);
    sk.fillRange(0, sk.length, 0);
    return KeyPair(PublicKey(info, pk), PrivateKey(info, seed));
  }

  @override
  Future<PublicKey> publicKeyOf(PrivateKey privateKey) async =>
      PublicKey(info, _d.keyPairFromSeed(privateKey.bytes).$1);

  @override
  Future<Uint8List> sign(
    PrivateKey privateKey,
    Uint8List message, {
    Uint8List? context,
  }) async {
    final (_, sk) = _d.keyPairFromSeed(privateKey.bytes);
    try {
      return _d.sign(sk, message, context: context, random: _rnd);
    } finally {
      sk.fillRange(0, sk.length, 0);
    }
  }

  @override
  Future<bool> verify(
    PublicKey publicKey,
    Uint8List message,
    Uint8List signature, {
    Uint8List? context,
  }) async => _d.verify(publicKey.bytes, message, signature, context: context);
}

final class _EdDsa implements SignatureAlgorithm {
  @override
  final AlgorithmInfo info;
  final int _seedLength;
  final Uint8List Function(Uint8List, Uint8List, {Uint8List? context}) _sign;
  final bool Function(Uint8List, Uint8List, Uint8List, {Uint8List? context})
  _verify;
  final Uint8List Function(Uint8List) _pub;
  _EdDsa(this.info, this._seedLength, this._sign, this._verify, this._pub);

  @override
  Future<KeyPair> generateKeyPair() async {
    final seed = _rnd.nextBytes(_seedLength);
    return KeyPair(PublicKey(info, _pub(seed)), PrivateKey(info, seed));
  }

  @override
  Future<PublicKey> publicKeyOf(PrivateKey privateKey) async =>
      PublicKey(info, _pub(privateKey.bytes));

  @override
  Future<Uint8List> sign(
    PrivateKey privateKey,
    Uint8List message, {
    Uint8List? context,
  }) async => _sign(
    privateKey.bytes,
    message,
    context: context == null || context.isEmpty ? null : context,
  );

  @override
  Future<bool> verify(
    PublicKey publicKey,
    Uint8List message,
    Uint8List signature, {
    Uint8List? context,
  }) async => _verify(
    publicKey.bytes,
    message,
    signature,
    context: context == null || context.isEmpty ? null : context,
  );
}

final class _Composite implements SignatureAlgorithm {
  @override
  final AlgorithmInfo info;
  final CompositeMlDsa _c;
  _Composite(this.info, this._c);

  @override
  Future<KeyPair> generateKeyPair() async {
    final (pk, sk) = _c.generateKeyPair(random: _rnd);
    return KeyPair(PublicKey(info, pk), PrivateKey(info, sk));
  }

  @override
  Future<PublicKey> publicKeyOf(PrivateKey privateKey) async =>
      PublicKey(info, _c.publicKey(privateKey.bytes));

  @override
  Future<Uint8List> sign(
    PrivateKey privateKey,
    Uint8List message, {
    Uint8List? context,
  }) async =>
      _c.sign(privateKey.bytes, message, context: context, random: _rnd);

  @override
  Future<bool> verify(
    PublicKey publicKey,
    Uint8List message,
    Uint8List signature, {
    Uint8List? context,
  }) async => _c.verify(publicKey.bytes, message, signature, context: context);
}

final class _Hash implements HashAlgorithm {
  @override
  final AlgorithmInfo info;
  @override
  final int outputLength;
  @override
  final bool extendableOutput;
  final Hash? _h;
  final Xof? _x;

  _Hash.fixed(this.info, Hash h)
    : _h = h,
      _x = null,
      outputLength = h.outputLength,
      extendableOutput = false;
  _Hash.xof(this.info, this.outputLength, Xof x)
    : _h = null,
      _x = x,
      extendableOutput = true;

  int _length(int? length) {
    final n = length ?? outputLength;
    if (!extendableOutput && n != outputLength) {
      throw ArgumentError.value(length, 'length', 'fixed for $info');
    }
    if (n < 1) throw ArgumentError.value(length, 'length');
    return n;
  }

  @override
  Future<Uint8List> digest(Uint8List data, {int? length}) async {
    final n = _length(length);
    return _h != null ? _h.digest(data) : _x!.digest(data, n);
  }

  @override
  Future<Uint8List> digestStream(Stream<List<int>> data, {int? length}) async {
    final n = _length(length);
    if (_h != null) {
      final s = _h.start();
      await for (final chunk in data) {
        s.add(chunk);
      }
      return s.close();
    }
    final s = _x!.start();
    await for (final chunk in data) {
      s.add(chunk);
    }
    return s.read(n);
  }
}

final class _Hmac implements MacAlgorithm {
  @override
  final AlgorithmInfo info;
  final Hash _hash;
  _Hmac(this.info, this._hash);

  @override
  int get tagLength => _hash.outputLength;

  @override
  int get keyLength => tagLength;

  @override
  Future<SecretKey> newKey() async =>
      SecretKey(info, _rnd.nextBytes(keyLength));

  @override
  Future<Uint8List> compute(
    SecretKey key,
    Uint8List data, {
    Uint8List? customization,
    int? length,
  }) async {
    final full = Hmac(_hash, key.bytes).mac(data);
    return length == null || length == full.length
        ? full
        : full.sublist(0, length);
  }

  @override
  Future<bool> verify(
    SecretKey key,
    Uint8List data,
    Uint8List tag, {
    Uint8List? customization,
    int? length,
  }) async => ctEquals(await compute(key, data, length: length), tag);
}

final class _Kmac implements MacAlgorithm {
  @override
  final AlgorithmInfo info;
  final int _bits;
  @override
  final int tagLength;
  _Kmac(this.info, this._bits, this.tagLength);

  @override
  int get keyLength => _bits ~/ 4;

  @override
  Future<SecretKey> newKey() async =>
      SecretKey(info, _rnd.nextBytes(keyLength));

  @override
  Future<Uint8List> compute(
    SecretKey key,
    Uint8List data, {
    Uint8List? customization,
    int? length,
  }) async => kmac(
    _bits,
    key.bytes,
    data,
    length: length ?? tagLength,
    customization: customization ?? const [],
  );

  @override
  Future<bool> verify(
    SecretKey key,
    Uint8List data,
    Uint8List tag, {
    Uint8List? customization,
    int? length,
  }) async => ctEquals(
    await compute(key, data, customization: customization, length: length),
    tag,
  );
}

final class _Hkdf implements HkdfAlgorithm {
  @override
  final AlgorithmInfo info;
  final Hash _hash;
  _Hkdf(this.info, this._hash);

  @override
  int get hashLength => _hash.outputLength;

  void _check(int length) {
    if (length < 1 || length > 255 * hashLength) {
      throw ArgumentError.value(length, 'length');
    }
  }

  @override
  Future<Uint8List> extract(Uint8List salt, Uint8List keyMaterial) async =>
      hkdfExtract(_hash, salt, keyMaterial);

  @override
  Future<Uint8List> expand(Uint8List prk, Uint8List info, int length) async {
    _check(length);
    return hkdfExpand(_hash, prk, info, length);
  }

  @override
  Future<Uint8List> derive(
    Uint8List keyMaterial, {
    Uint8List? salt,
    Uint8List? info,
    required int length,
  }) async {
    _check(length);
    return hkdf(
      _hash,
      keyMaterial,
      salt: salt ?? const [],
      info: info ?? const [],
      length: length,
    );
  }
}

void _limit(PasswordKdfParameters p, PasswordKdfLimits l) {
  if (p.memoryKiB > l.maxMemoryKiB ||
      p.iterations > l.maxIterations ||
      p.parallelism > l.maxParallelism ||
      p.iterations < 1 ||
      p.parallelism < 1) {
    throw ArgumentError('password KDF parameters outside the limits');
  }
}

final class _Argon2id implements PasswordKdfAlgorithm {
  @override
  AlgorithmInfo get info => Algorithms.argon2id;

  @override
  Future<Uint8List> derive(
    Uint8List password,
    Uint8List salt,
    PasswordKdfParameters parameters, {
    required int length,
    PasswordKdfLimits limits = const PasswordKdfLimits(),
  }) async {
    _limit(parameters, limits);
    return argon2id(
      password,
      salt,
      memoryKiB: parameters.memoryKiB,
      iterations: parameters.iterations,
      parallelism: parameters.parallelism,
      length: length,
    );
  }
}

final class _Scrypt implements PasswordKdfAlgorithm {
  @override
  AlgorithmInfo get info => Algorithms.scrypt;

  /// iterations = log2 N; memoryKiB = 128 · N · r / 1024 (so r follows).
  @override
  Future<Uint8List> derive(
    Uint8List password,
    Uint8List salt,
    PasswordKdfParameters parameters, {
    required int length,
    PasswordKdfLimits limits = const PasswordKdfLimits(),
  }) async {
    _limit(parameters, limits);
    final logN = parameters.iterations;
    if (logN < 1 || logN > 24) {
      throw ArgumentError('scrypt log2 N out of range');
    }
    final n = 1 << logN;
    final r = (parameters.memoryKiB * 1024) ~/ (128 * n);
    if (r < 1) throw ArgumentError('scrypt memory too small for N');
    return scrypt(
      password,
      salt,
      n: n,
      r: r,
      p: parameters.parallelism,
      length: length,
    );
  }
}

final class _Pbkdf2 implements PasswordKdfAlgorithm {
  @override
  AlgorithmInfo get info => Algorithms.pbkdf2HmacSha256;

  @override
  Future<Uint8List> derive(
    Uint8List password,
    Uint8List salt,
    PasswordKdfParameters parameters, {
    required int length,
    PasswordKdfLimits limits = const PasswordKdfLimits(),
  }) async {
    _limit(parameters, limits);
    return pbkdf2(Sha256.sha256, password, salt, parameters.iterations, length);
  }
}

final class _OsRandom implements RandomAlgorithm {
  @override
  AlgorithmInfo get info => Algorithms.osRandom;

  @override
  Future<Uint8List> bytes(int length) async => _rnd.nextBytes(length);
}
