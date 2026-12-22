// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Key sets of the safe API (doc/SAFE_API.md, sections 3 and 7.2;
/// byte formats in doc/SAFE_FORMAT.md).
library src.safe.keyset;

import 'dart:convert';
import 'dart:typed_data';

import '../core/algorithm.dart';
import '../core/catalog.dart';
import '../core/contracts.dart';
import '../core/crypto.dart';
import '../core/keys.dart';
import '../primitives/composite_ml_dsa.dart';
import 'errors.dart';
import 'templates.dart';

enum KeyStatus {
  enabled(1),
  disabled(2),
  destroyed(3);

  const KeyStatus(this.code);
  final int code;
}

/// One key of a key set. [material] is the secret key, or for hybrid and
/// signature keys the private key; [publicMaterial] is the public key of
/// those (empty otherwise). A destroyed key has no material.
class SafeKey {
  final int id;
  final Template template;
  final KeyStatus status;
  final Uint8List material;
  final Uint8List publicMaterial;

  SafeKey._(
    this.id,
    this.template,
    this.status,
    this.material,
    this.publicMaterial,
  );

  SafeKey _withStatus(KeyStatus s) => SafeKey._(
    id,
    template,
    s,
    s == KeyStatus.destroyed ? Uint8List(0) : material,
    s == KeyStatus.destroyed ? Uint8List(0) : publicMaterial,
  );

  bool get isPublicOnly => material.isEmpty && publicMaterial.isNotEmpty;
}

CompositeMlDsa compositeFor(Template t) => switch (t) {
  Template.mlDsa65Ed25519 => CompositeMlDsa.mlDsa65Ed25519,
  Template.mlDsa87Ed448 => CompositeMlDsa.mlDsa87Ed448,
  Template.mlDsa87P384 => CompositeMlDsa.mlDsa87P384,
  _ => throw UnsupportedTemplate('${t.templateName} is not a signature'),
};

/// New key material for [t], made by the providers of [c]: a 32-byte
/// secret from its random generator, or a key pair from its KEM or
/// signature algorithm (the formats are those of the core contracts).
Future<(Uint8List, Uint8List)> _newMaterial(Template t, Crypto c) async {
  switch (t.kind) {
    case KeyKind.hybrid:
      final pair = await c.kem(_hybridKem(t).id).generateKeyPair();
      return (pair.privateKey.bytes, pair.publicKey.bytes);
    case KeyKind.signature:
      final pair = await c
          .signature(Algorithms.byId(compositeFor(t).name)!.id)
          .generateKeyPair();
      return (pair.privateKey.bytes, pair.publicKey.bytes);
    default:
      return (await c.random().bytes(32), Uint8List(0));
  }
}

AlgorithmInfo _hybridKem(Template t) => switch (t) {
  Template.hpkeXWingAes256Gcm => Algorithms.xWing,
  Template.hpkeMlKem1024P384Aes256Gcm => Algorithms.mlkem1024P384,
  _ => throw UnsupportedTemplate('${t.templateName} is not hybrid'),
};

/// An immutable set of keys of one kind with one primary key. New data is
/// produced with the primary key; data is read with the key named by the
/// key ID it carries.
class KeySet {
  final KeyKind kind;
  final int primaryId;
  final List<SafeKey> keys;

  KeySet._(this.kind, this.primaryId, List<SafeKey> keys)
    : keys = List.unmodifiable(keys) {
    final primary = keys.where((k) => k.id == primaryId).toList();
    if (primary.length != 1 || primary.first.status != KeyStatus.enabled) {
      throw const KeySetInvalid('the primary key must exist and be enabled');
    }
    if (keys.map((k) => k.id).toSet().length != keys.length) {
      throw const KeySetInvalid('duplicate key IDs');
    }
    if (keys.any((k) => k.template.kind != kind)) {
      throw const KeySetInvalid('keys of different kinds');
    }
  }

  SafeKey get primary => keys.firstWhere((k) => k.id == primaryId);

  /// The enabled key with [id].
  SafeKey keyFor(int id) {
    for (final k in keys) {
      if (k.id == id && k.status == KeyStatus.enabled) return k;
    }
    throw KeyNotFound('no enabled key 0x${id.toRadixString(16)}');
  }

  /// True if the set holds only public keys.
  bool get isPublic =>
      keys.every((k) => k.isPublicOnly || k.status == KeyStatus.destroyed);

  /// The public keys of a hybrid or signature key set.
  KeySet publicKeySet() {
    if (kind != KeyKind.hybrid && kind != KeyKind.signature) {
      throw StateError('only hybrid and signature key sets have public keys');
    }
    return KeySet._(kind, primaryId, [
      for (final k in keys)
        SafeKey._(k.id, k.template, k.status, Uint8List(0), k.publicMaterial),
    ]);
  }

  // ---------------------------------------------------------- serializing

  Uint8List _body() {
    final b = BytesBuilder()
      ..addByte(1)
      ..addByte(kind.index)
      ..add(_u32(primaryId))
      ..add(_u16(keys.length));
    for (final k in keys) {
      b
        ..add(_u32(k.id))
        ..addByte(k.status.code)
        ..add(_u16(k.template.id))
        ..add(_u32(k.material.length))
        ..add(k.material)
        ..add(_u32(k.publicMaterial.length))
        ..add(k.publicMaterial);
    }
    return b.toBytes();
  }

  static KeySet _parse(Uint8List b) {
    try {
      final r = _Reader(b);
      if (r.byte() != 1) throw const KeySetInvalid('unknown key set version');
      final kindIndex = r.byte();
      if (kindIndex >= KeyKind.values.length) {
        throw const KeySetInvalid('unknown key kind');
      }
      final primary = r.u32();
      final n = r.u16();
      final keys = <SafeKey>[];
      for (var i = 0; i < n; i++) {
        final id = r.u32();
        final status = KeyStatus.values.firstWhere(
          (s) => s.code == r.byte(),
          orElse: () {
            throw const KeySetInvalid('unknown key status');
          },
        );
        final t = Template.byId(r.u16());
        final m = r.bytes(r.u32());
        final p = r.bytes(r.u32());
        keys.add(SafeKey._(id, t, status, m, p));
      }
      r.end();
      return KeySet._(KeyKind.values[kindIndex], primary, keys);
    } on CastellumException {
      rethrow;
    } on Object {
      throw const KeySetInvalid('malformed key set');
    }
  }

  static const _magicEncrypted = 'CSKS';
  static const _magicPublic = 'CSPK';
  static const _magicClear = 'CSKC';

  /// The key set encrypted with [password]: Argon2id (256 MiB, t = 4 by
  /// default; the parameters are stored) and AES-256-GCM-SIV, both from
  /// [crypto] (default [Crypto.standard]).
  Future<Uint8List> encryptWithPassword(
    String password, {
    int memoryKiB = 262144,
    int iterations = 4,
    int parallelism = 1,
    Crypto? crypto,
  }) async {
    if (isPublic) return exportPublic();
    if (memoryKiB < 8 * parallelism ||
        iterations < 1 ||
        parallelism < 1 ||
        parallelism > 255 ||
        memoryKiB > 0xffffffff ||
        iterations > 0xffffffff) {
      throw ArgumentError('Argon2id parameters out of range');
    }
    final c = crypto ?? Crypto.standard;
    final salt = await c.random().bytes(16);
    final kek = await _argon2(
      c,
      password,
      salt,
      memoryKiB,
      iterations,
      parallelism,
      const PasswordKdfLimits(
        maxMemoryKiB: 0xffffffff,
        maxIterations: 0xffffffff,
        maxParallelism: 255,
      ),
    );
    final header = BytesBuilder()
      ..add(ascii.encode(_magicEncrypted))
      ..addByte(1)
      ..addByte(1) // KEK: password
      ..add(_u32(memoryKiB))
      ..add(_u32(iterations))
      ..addByte(parallelism)
      ..add(salt);
    final h = header.toBytes();
    final nonce = await c.random().bytes(12);
    final body = _body();
    try {
      final ct = await c
          .aead(Algorithms.aes256GcmSiv.id)
          .seal(kek, nonce, body, aad: h);
      return Uint8List.fromList([...h, ...nonce, ...ct]);
    } finally {
      kek.destroy();
      body.fillRange(0, body.length, 0);
    }
  }

  /// Reads a key set written by [encryptWithPassword]. Work factors above
  /// [maxMemoryKiB] or [maxIterations] are refused (a hostile file must
  /// not make the caller compute for hours).
  static Future<KeySet> decryptWithPassword(
    Uint8List data,
    String password, {
    int maxMemoryKiB = 1048576,
    int maxIterations = 16,
    Crypto? crypto,
  }) async {
    final c = crypto ?? Crypto.standard;
    try {
      final r = _Reader(data);
      if (ascii.decode(r.bytes(4)) != _magicEncrypted) {
        throw const KeySetInvalid('not an encrypted key set');
      }
      if (r.byte() != 1) throw const KeySetInvalid('unknown version');
      if (r.byte() != 1) throw const KeySetInvalid('not password-protected');
      final m = r.u32(), t = r.u32(), p = r.byte();
      if (m < 8 * p ||
          m > maxMemoryKiB ||
          t < 1 ||
          t > maxIterations ||
          p < 1) {
        throw const KeySetInvalid('password hashing parameters out of range');
      }
      final salt = r.bytes(16);
      final header = Uint8List.sublistView(data, 0, r.pos);
      final nonce = r.bytes(12);
      final ct = r.rest();
      final kek = await _argon2(
        c,
        password,
        salt,
        m,
        t,
        p,
        PasswordKdfLimits(
          maxMemoryKiB: maxMemoryKiB,
          maxIterations: maxIterations,
          maxParallelism: 255,
        ),
      );
      final Uint8List body;
      try {
        body = await c
            .aead(Algorithms.aes256GcmSiv.id)
            .open(kek, nonce, ct, aad: header);
      } on PolicyViolation {
        rethrow;
      } on Object {
        throw const DecryptionFailed();
      } finally {
        kek.destroy();
      }
      return _parse(body);
    } on CastellumException {
      rethrow;
    } on Object {
      throw const KeySetInvalid('malformed encrypted key set');
    }
  }

  /// The key set encrypted with an AEAD key set ("key encryption key").
  Future<Uint8List> encryptWithKeySet(
    Future<Uint8List> Function(Uint8List plaintext, Uint8List aad) encrypt,
  ) async {
    final h = Uint8List.fromList([...ascii.encode(_magicEncrypted), 1, 2]);
    return Uint8List.fromList([...h, ...await encrypt(_body(), h)]);
  }

  static Future<KeySet> decryptWithKeySet(
    Uint8List data,
    Future<Uint8List> Function(Uint8List ciphertext, Uint8List aad) decrypt,
  ) async {
    if (data.length < 6 ||
        ascii.decode(data.sublist(0, 4), allowInvalid: true) !=
            _magicEncrypted ||
        data[4] != 1 ||
        data[5] != 2) {
      throw const KeySetInvalid('not a key set encrypted with a key set');
    }
    final h = Uint8List.sublistView(data, 0, 6);
    return _parse(await decrypt(Uint8List.sublistView(data, 6), h));
  }

  /// The key set wrapped by a platform key store (Android Keystore, iOS
  /// Keychain, WebCrypto non-extractable key, HSM...).
  Future<Uint8List> encryptWithKeyStore(KeyStore store) async {
    final name = utf8.encode(store.name);
    if (name.isEmpty || name.length > 255) {
      throw ArgumentError('key store name must be 1..255 bytes');
    }
    final h = Uint8List.fromList([
      ...ascii.encode(_magicEncrypted),
      1,
      3,
      name.length,
      ...name,
    ]);
    return Uint8List.fromList([...h, ...await store.wrap(_body(), h)]);
  }

  static Future<KeySet> decryptWithKeyStore(
    Uint8List data,
    KeyStore store,
  ) async {
    if (data.length < 7 ||
        ascii.decode(data.sublist(0, 4), allowInvalid: true) !=
            _magicEncrypted ||
        data[4] != 1 ||
        data[5] != 3 ||
        data.length < 7 + data[6]) {
      throw const KeySetInvalid('not a key set wrapped by a key store');
    }
    final name = utf8.decode(
      data.sublist(7, 7 + data[6]),
      allowMalformed: true,
    );
    if (name != store.name) {
      throw KeySetInvalid('wrapped by key store "$name"');
    }
    final h = Uint8List.sublistView(data, 0, 7 + data[6]);
    final Uint8List body;
    try {
      body = await store.unwrap(Uint8List.sublistView(data, h.length), h);
    } on CastellumException {
      rethrow;
    } on Object {
      throw const DecryptionFailed();
    }
    return _parse(body);
  }

  /// Public key sets may be stored and sent in clear.
  Uint8List exportPublic() {
    if (!isPublic) throw StateError('call publicKeySet() first');
    return Uint8List.fromList([...ascii.encode(_magicPublic), ..._body()]);
  }

  static KeySet importPublic(Uint8List data) {
    if (data.length < 4 ||
        ascii.decode(data.sublist(0, 4), allowInvalid: true) != _magicPublic) {
      throw const KeySetInvalid('not a public key set');
    }
    final ks = _parse(Uint8List.sublistView(data, 4));
    if (!ks.isPublic) throw const KeySetInvalid('public key set with secrets');
    return ks;
  }

  /// Secret keys in clear, for tests and migrations only.
  Uint8List insecureCleartext() =>
      Uint8List.fromList([...ascii.encode(_magicClear), ..._body()]);

  static KeySet fromInsecureCleartext(Uint8List data) {
    if (data.length < 4 ||
        ascii.decode(data.sublist(0, 4), allowInvalid: true) != _magicClear) {
      throw const KeySetInvalid('not a cleartext key set');
    }
    return _parse(Uint8List.sublistView(data, 4));
  }
}

/// A platform key store that wraps (encrypts) key sets with a key that
/// never leaves it. Implementations live in platform packages; [name]
/// identifies the store and key (for example "android:castellum-main").
abstract interface class KeyStore {
  String get name;

  /// Encrypts [data] authenticating [aad].
  Future<Uint8List> wrap(Uint8List data, Uint8List aad);

  /// Decrypts; throws if authentication fails.
  Future<Uint8List> unwrap(Uint8List wrapped, Uint8List aad);
}

/// The key-encryption key of a password-protected key set: Argon2id from
/// [c], as an AES-256-GCM-SIV key.
Future<SecretKey> _argon2(
  Crypto c,
  String password,
  Uint8List salt,
  int m,
  int t,
  int p,
  PasswordKdfLimits limits,
) async {
  final pw = Uint8List.fromList(utf8.encode(password));
  try {
    final k = await c
        .passwordKdf(Algorithms.argon2id.id)
        .derive(
          pw,
          salt,
          PasswordKdfParameters(memoryKiB: m, iterations: t, parallelism: p),
          length: 32,
          limits: limits,
        );
    try {
      return SecretKey(Algorithms.aes256GcmSiv, k);
    } finally {
      k.fillRange(0, k.length, 0);
    }
  } finally {
    pw.fillRange(0, pw.length, 0);
  }
}

/// Creates key sets and makes new ones from them (rotation): add a key,
/// make it primary, disable, destroy. New keys come from the providers of
/// [crypto] (default [Crypto.standard]), so a native or hardware provider
/// put in front also makes the keys.
class KeySetManager {
  final KeySet keySet;
  final Crypto? crypto;
  KeySetManager(this.keySet, {this.crypto});

  static Future<int> _newId(Crypto c, Iterable<int> used) async {
    final r = c.random();
    while (true) {
      final b = await r.bytes(4);
      final id = b[0] * 0x1000000 + (b[1] << 16) + (b[2] << 8) + b[3];
      if (id != 0 && !used.contains(id)) return id;
    }
  }

  /// A new key set with one fresh key of [template].
  static Future<KeySet> generate(Template template, {Crypto? crypto}) async {
    final c = crypto ?? Crypto.standard;
    final id = await _newId(c, const []);
    final (m, p) = await _newMaterial(template, c);
    return KeySet._(template.kind, id, [
      SafeKey._(id, template, KeyStatus.enabled, m, p),
    ]);
  }

  /// Adds a fresh key (not primary); returns the new set and the key ID.
  Future<(KeySet, int)> add(Template template) async {
    if (template.kind != keySet.kind) {
      throw const KeySetInvalid('template of another kind');
    }
    final c = crypto ?? Crypto.standard;
    final id = await _newId(c, keySet.keys.map((k) => k.id));
    final (m, p) = await _newMaterial(template, c);
    return (
      KeySet._(keySet.kind, keySet.primaryId, [
        ...keySet.keys,
        SafeKey._(id, template, KeyStatus.enabled, m, p),
      ]),
      id,
    );
  }

  KeySet setPrimary(int id) {
    keySet.keyFor(id);
    return KeySet._(keySet.kind, id, keySet.keys);
  }

  /// Adds a key of [template] and makes it primary. Old data stays
  /// readable with the old keys.
  Future<KeySet> rotate([Template? template]) async {
    final (ks, id) = await add(template ?? keySet.primary.template);
    return KeySetManager(ks, crypto: crypto).setPrimary(id);
  }

  KeySet _status(int id, KeyStatus s) {
    if (id == keySet.primaryId) {
      throw const KeySetInvalid('the primary key cannot be disabled');
    }
    if (!keySet.keys.any((k) => k.id == id)) throw KeyNotFound('no key $id');
    return KeySet._(keySet.kind, keySet.primaryId, [
      for (final k in keySet.keys) k.id == id ? k._withStatus(s) : k,
    ]);
  }

  KeySet disable(int id) => _status(id, KeyStatus.disabled);
  KeySet enable(int id) {
    final k = keySet.keys.firstWhere(
      (k) => k.id == id,
      orElse: () => throw KeyNotFound('no key $id'),
    );
    if (k.status == KeyStatus.destroyed) {
      throw const KeySetInvalid('a destroyed key cannot be enabled');
    }
    return KeySet._(keySet.kind, keySet.primaryId, [
      for (final x in keySet.keys)
        x.id == id ? x._withStatus(KeyStatus.enabled) : x,
    ]);
  }

  /// Destroys the key material (data made with it can no longer be read).
  KeySet destroy(int id) => _status(id, KeyStatus.destroyed);
}

Uint8List _u16(int v) => Uint8List.fromList([(v >> 8) & 0xff, v & 0xff]);
Uint8List _u32(int v) => Uint8List.fromList([
  (v ~/ 0x1000000) & 0xff,
  (v >> 16) & 0xff,
  (v >> 8) & 0xff,
  v & 0xff,
]);

class _Reader {
  final Uint8List b;
  int pos = 0;
  _Reader(this.b);
  int byte() {
    if (pos >= b.length) throw const KeySetInvalid('truncated');
    return b[pos++];
  }

  int u16() => (byte() << 8) | byte();
  int u32() => byte() * 0x1000000 + (byte() << 16) + (byte() << 8) + byte();
  Uint8List bytes(int n) {
    if (n < 0 || pos + n > b.length) throw const KeySetInvalid('truncated');
    final r = Uint8List.fromList(Uint8List.sublistView(b, pos, pos + n));
    pos += n;
    return r;
  }

  Uint8List rest() => bytes(b.length - pos);
  void end() {
    if (pos != b.length) throw const KeySetInvalid('trailing data');
  }
}
