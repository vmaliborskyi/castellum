// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Every operation reports errors through its Future, never by throwing
/// before it returns.
///
/// The switch: chooses a provider for every algorithm, applies the policy,
/// checks inputs for every provider, and records what is used
/// (doc/DESIGN.md, sections 2.2–2.4).
library src.core.crypto;

import 'dart:typed_data';

import '../safe/errors.dart';

import 'algorithm.dart';
import 'catalog.dart';
import 'contracts.dart';
import 'dart_provider.dart';
import 'key_codec.dart';
import 'keys.dart';
import 'policy.dart';
import 'provider.dart';

/// One algorithm the application used, and who did it.
final class UsageRecord {
  final AlgorithmInfo algorithm;
  final String provider;
  final String providerVersion;
  UsageRecord(this.algorithm, this.provider, this.providerVersion);
}

final class Crypto {
  final List<CryptoProvider> providers;
  final Policy policy;
  final Map<String, CryptoAlgorithm> _chosen = {};
  final Map<String, UsageRecord> _usage = {};

  /// [providers] in order of preference; the Dart provider is always added
  /// last, so every algorithm is available everywhere.
  Crypto({
    List<CryptoProvider> providers = const [],
    this.policy = const Policy(),
  }) : providers = List.unmodifiable([
         ...providers.where((p) => p is! DartProvider),
         DartProvider.instance,
       ]);

  /// The default instance: Dart provider, default policy.
  static final Crypto standard = Crypto();

  /// Algorithms of [kind] that some allowed provider offers and the policy
  /// allows.
  List<AlgorithmInfo> available(AlgorithmKind kind) => [
    for (final a in Algorithms.all)
      if (a.kind == kind && _allowed(a) && _provider(a.id) != null) a,
  ];

  bool _allowed(AlgorithmInfo a) {
    try {
      policy.check(a);
      return true;
    } on PolicyViolation {
      return false;
    }
  }

  CryptoProvider? _provider(String id) {
    for (final p in providers) {
      if (policy.allowsProvider(p.name) && p.supports(id)) return p;
    }
    return null;
  }

  T _get<T extends CryptoAlgorithm>(String id, AlgorithmKind kind) {
    final info = Algorithms.byId(id);
    if (info == null) throw UnsupportedAlgorithm('unknown algorithm $id');
    if (info.kind != kind) {
      throw UnsupportedAlgorithm(
        '$id is a ${info.kind.name}, not a ${kind.name}',
      );
    }
    policy.check(info);
    final cached = _chosen[id];
    if (cached != null) return cached as T;
    final p = _provider(id);
    if (p == null) throw UnsupportedAlgorithm('no allowed provider offers $id');
    final impl = p.create(id);
    if (impl is! T || impl.info.id != id) {
      throw UnsupportedAlgorithm('provider ${p.name} gave no $id');
    }
    final checked = _wrap(impl) as T;
    _chosen[id] = checked;
    _usage[id] = UsageRecord(info, p.name, p.version);
    return checked;
  }

  CryptoAlgorithm _wrap(CryptoAlgorithm a) => switch (a) {
    AeadAlgorithm x => _CheckedAead(x),
    KemAlgorithm x => _CheckedKem(x),
    SignatureAlgorithm x => _CheckedSignature(x),
    MacAlgorithm x => _CheckedMac(x),
    KeyAgreementAlgorithm x => _CheckedAgreement(x),
    PublicKeyEncryptionAlgorithm x => _CheckedPke(x),
    _ => a,
  };

  AeadAlgorithm aead(String id) => _get(id, AlgorithmKind.aead);
  KemAlgorithm kem(String id) => _get(id, AlgorithmKind.kem);
  SignatureAlgorithm signature(String id) => _get(id, AlgorithmKind.signature);
  HashAlgorithm hash(String id) => _get(id, AlgorithmKind.hash);
  MacAlgorithm mac(String id) => _get(id, AlgorithmKind.mac);
  KdfAlgorithm kdf(String id) => _get(id, AlgorithmKind.kdf);

  /// A KDF whose extract and expand stages can be used apart (HKDF).
  HkdfAlgorithm hkdf(String id) {
    final k = kdf(id);
    if (k is! HkdfAlgorithm) {
      throw UnsupportedAlgorithm('$id has no separate extract and expand');
    }
    return k;
  }

  PasswordKdfAlgorithm passwordKdf(String id) =>
      _get(id, AlgorithmKind.passwordKdf);
  RandomAlgorithm random([String id = 'OS']) => _get(id, AlgorithmKind.random);
  KeyAgreementAlgorithm keyAgreement(String id) =>
      _get(id, AlgorithmKind.keyAgreement);
  PublicKeyEncryptionAlgorithm publicKeyEncryption(String id) =>
      _get(id, AlgorithmKind.publicKeyEncryption);

  /// Key formats (SPKI, PKCS#8, encrypted PKCS#8, SEC 1, PKCS#1, PEM,
  /// raw) for the keys of the core, under this policy.
  KeyCodec get keys => _keys ??= DartKeyCodec(policy);
  KeyCodec? _keys;

  /// What has been used so far.
  List<UsageRecord> get usage => List.unmodifiable(_usage.values);

  /// A CycloneDX 1.6 cryptographic bill of materials of what has been used
  /// (doc/DESIGN.md, 2.4), as a JSON-ready map.
  Map<String, Object?> report({DateTime? timestamp}) => {
    'bomFormat': 'CycloneDX',
    'specVersion': '1.6',
    'version': 1,
    'metadata': {
      'timestamp': (timestamp ?? DateTime.now().toUtc()).toIso8601String(),
      'component': {
        'type': 'library',
        'name': 'castellum',
        'version': DartProvider.instance.version,
      },
    },
    'components': [
      for (final u in _usage.values)
        {
          'type': 'cryptographic-asset',
          'bom-ref': 'crypto/algorithm/${u.algorithm.id}',
          'name': u.algorithm.id,
          'cryptoProperties': {
            'assetType': 'algorithm',
            'algorithmProperties': {
              'primitive': u.algorithm.cbomPrimitive,
              'executionEnvironment': 'software-plain-ram',
              'implementationPlatform': 'generic',
              'certificationLevel': ['none'],
              if (u.algorithm.category != 0)
                'nistQuantumSecurityLevel':
                    u.algorithm.quantum == QuantumSafety.none
                    ? 0
                    : u.algorithm.category,
            },
            if (u.algorithm.oid != null) 'oid': u.algorithm.oid,
          },
          'properties': [
            {'name': 'castellum:provider', 'value': u.provider},
            {'name': 'castellum:providerVersion', 'value': u.providerVersion},
            {'name': 'castellum:status', 'value': u.algorithm.status.name},
            {'name': 'castellum:quantum', 'value': u.algorithm.quantum.name},
            {
              'name': 'castellum:standards',
              'value': u.algorithm.standards.join('; '),
            },
          ],
        },
    ],
  };
}

final class _CheckedAead implements AeadAlgorithm {
  final AeadAlgorithm _a;
  _CheckedAead(this._a);
  @override
  AlgorithmInfo get info => _a.info;
  @override
  int get keyLength => _a.keyLength;
  @override
  int get nonceLength => _a.nonceLength;
  @override
  int get tagLength => _a.tagLength;
  @override
  Future<SecretKey> newKey() => _a.newKey();

  void _check(SecretKey key, Uint8List nonce) {
    key.checkFor(info);
    if (key.extractable && key.bytes.length != keyLength) {
      throw KeyInvalid('$info key must be $keyLength bytes');
    }
    if (nonce.length != nonceLength) {
      throw ArgumentError.value(
        nonce.length,
        'nonce',
        '$info needs $nonceLength bytes',
      );
    }
  }

  @override
  Future<Uint8List> seal(
    SecretKey key,
    Uint8List nonce,
    Uint8List plaintext, {
    Uint8List? aad,
  }) async {
    _check(key, nonce);
    return _a.seal(key, nonce, plaintext, aad: aad);
  }

  @override
  Future<Uint8List> open(
    SecretKey key,
    Uint8List nonce,
    Uint8List ciphertext, {
    Uint8List? aad,
  }) async {
    _check(key, nonce);
    if (ciphertext.length < tagLength) throw const DecryptionFailed();
    try {
      return await _a.open(key, nonce, ciphertext, aad: aad);
    } on Object {
      throw const DecryptionFailed();
    }
  }
}

final class _CheckedKem implements KemAlgorithm {
  final KemAlgorithm _k;
  _CheckedKem(this._k);
  @override
  AlgorithmInfo get info => _k.info;
  @override
  int get publicKeyLength => _k.publicKeyLength;
  @override
  int get ciphertextLength => _k.ciphertextLength;
  @override
  int get sharedSecretLength => _k.sharedSecretLength;
  @override
  Future<KeyPair> generateKeyPair() => _k.generateKeyPair();

  @override
  Future<PublicKey> publicKeyOf(PrivateKey privateKey) async {
    privateKey.checkFor(info);
    try {
      return await _k.publicKeyOf(privateKey);
    } on CastellumException {
      rethrow;
    } on Object {
      throw KeyInvalid('invalid $info private key');
    }
  }

  @override
  Future<(Uint8List, Uint8List)> encapsulate(PublicKey publicKey) async {
    publicKey.checkFor(info);
    if (publicKey.extractable && publicKey.bytes.length != publicKeyLength) {
      throw KeyInvalid('$info public key must be $publicKeyLength bytes');
    }
    try {
      return await _k.encapsulate(publicKey);
    } on CastellumException {
      rethrow;
    } on Object {
      throw KeyInvalid('invalid $info public key');
    }
  }

  @override
  Future<Uint8List> decapsulate(
    PrivateKey privateKey,
    Uint8List ciphertext,
  ) async {
    privateKey.checkFor(info);
    if (ciphertext.length != ciphertextLength) throw const DecryptionFailed();
    try {
      return await _k.decapsulate(privateKey, ciphertext);
    } on CastellumException {
      rethrow;
    } on Object {
      throw const DecryptionFailed();
    }
  }
}

final class _CheckedSignature implements SignatureAlgorithm {
  final SignatureAlgorithm _s;
  _CheckedSignature(this._s);
  @override
  AlgorithmInfo get info => _s.info;
  @override
  Future<KeyPair> generateKeyPair() => _s.generateKeyPair();

  void _ctx(Uint8List? context) {
    if ((context?.length ?? 0) > 255) {
      throw ArgumentError('context longer than 255 bytes');
    }
  }

  @override
  Future<PublicKey> publicKeyOf(PrivateKey privateKey) async {
    privateKey.checkFor(info);
    try {
      return await _s.publicKeyOf(privateKey);
    } on CastellumException {
      rethrow;
    } on Object {
      throw KeyInvalid('invalid $info private key');
    }
  }

  @override
  Future<Uint8List> sign(
    PrivateKey privateKey,
    Uint8List message, {
    Uint8List? context,
  }) async {
    privateKey.checkFor(info);
    _ctx(context);
    try {
      return await _s.sign(privateKey, message, context: context);
    } on CastellumException {
      rethrow;
    } on ArgumentError {
      rethrow;
    } on Object {
      throw KeyInvalid('invalid $info private key');
    }
  }

  @override
  Future<bool> verify(
    PublicKey publicKey,
    Uint8List message,
    Uint8List signature, {
    Uint8List? context,
  }) async {
    publicKey.checkFor(info);
    if ((context?.length ?? 0) > 255) return false;
    try {
      return await _s.verify(publicKey, message, signature, context: context);
    } on Object {
      return false;
    }
  }
}

final class _CheckedMac implements MacAlgorithm {
  final MacAlgorithm _m;
  _CheckedMac(this._m);
  @override
  AlgorithmInfo get info => _m.info;
  @override
  int get keyLength => _m.keyLength;
  @override
  int get tagLength => _m.tagLength;
  @override
  Future<SecretKey> newKey() => _m.newKey();

  void _check(SecretKey key) {
    key.checkFor(info);
    if (key.extractable && key.bytes.length < 16) {
      throw KeyInvalid('$info key shorter than 16 bytes');
    }
  }

  void _length(int? length) {
    if (length == null) return;
    final isKmac = info.id.startsWith('KMAC');
    if (length < 16 || (!isKmac && length > tagLength) || length > 1 << 16) {
      throw ArgumentError.value(
        length,
        'length',
        '$info tags are 16..${isKmac ? 65536 : tagLength} bytes',
      );
    }
  }

  @override
  Future<Uint8List> compute(
    SecretKey key,
    Uint8List data, {
    Uint8List? customization,
    int? length,
  }) async {
    _check(key);
    _length(length);
    return _m.compute(key, data, customization: customization, length: length);
  }

  @override
  Future<bool> verify(
    SecretKey key,
    Uint8List data,
    Uint8List tag, {
    Uint8List? customization,
    int? length,
  }) async {
    _check(key);
    _length(length);
    if (tag.length != (length ?? tagLength)) return false;
    try {
      return await _m.verify(
        key,
        data,
        tag,
        customization: customization,
        length: length,
      );
    } on Object {
      return false;
    }
  }
}

final class _CheckedAgreement implements KeyAgreementAlgorithm {
  final KeyAgreementAlgorithm _k;
  _CheckedAgreement(this._k);
  @override
  AlgorithmInfo get info => _k.info;
  @override
  int get publicKeyLength => _k.publicKeyLength;
  @override
  int get sharedSecretLength => _k.sharedSecretLength;
  @override
  Future<KeyPair> generateKeyPair() => _k.generateKeyPair();

  @override
  Future<PublicKey> publicKeyOf(PrivateKey privateKey) async {
    privateKey.checkFor(info);
    try {
      return await _k.publicKeyOf(privateKey);
    } on CastellumException {
      rethrow;
    } on Object {
      throw KeyInvalid('invalid $info private key');
    }
  }

  @override
  Future<Uint8List> agree(PrivateKey privateKey, PublicKey peer) async {
    privateKey.checkFor(info);
    peer.checkFor(info);
    if (peer.extractable && peer.bytes.length != publicKeyLength) {
      throw KeyInvalid('$info public key must be $publicKeyLength bytes');
    }
    try {
      return await _k.agree(privateKey, peer);
    } on CastellumException {
      rethrow;
    } on Object {
      throw KeyInvalid('invalid $info key');
    }
  }
}

final class _CheckedPke implements PublicKeyEncryptionAlgorithm {
  final PublicKeyEncryptionAlgorithm _e;
  _CheckedPke(this._e);
  @override
  AlgorithmInfo get info => _e.info;
  @override
  Future<KeyPair> generateKeyPair() => _e.generateKeyPair();

  @override
  Future<PublicKey> publicKeyOf(PrivateKey privateKey) async {
    privateKey.checkFor(info);
    return _e.publicKeyOf(privateKey);
  }

  @override
  Future<Uint8List> encrypt(
    PublicKey publicKey,
    Uint8List plaintext, {
    Uint8List? label,
  }) async {
    publicKey.checkFor(info);
    return _e.encrypt(publicKey, plaintext, label: label);
  }

  @override
  Future<Uint8List> decrypt(
    PrivateKey privateKey,
    Uint8List ciphertext, {
    Uint8List? label,
  }) async {
    privateKey.checkFor(info);
    try {
      return await _e.decrypt(privateKey, ciphertext, label: label);
    } on KeyInvalid {
      rethrow;
    } on Object {
      throw const DecryptionFailed();
    }
  }
}
