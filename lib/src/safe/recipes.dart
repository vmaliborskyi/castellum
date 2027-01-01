// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// The recipes of the safe API (doc/SAFE_API.md, section 5; byte formats
/// in doc/SAFE_FORMAT.md), built on the core (doc/DESIGN.md): every
/// algorithm comes from a [Crypto], so its policy, its providers and its
/// report apply to the recipes. The stored formats are unchanged.
library src.safe.recipes;

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import '../core/algorithm.dart';
import '../core/catalog.dart';
import '../core/contracts.dart';
import '../core/crypto.dart';
import '../core/hpke.dart';
import '../core/keys.dart';
import 'errors.dart';
import 'keyset.dart';
import 'templates.dart';

const int _version = 1;

Uint8List _u32(int v) => Uint8List.fromList([
  (v ~/ 0x1000000) & 0xff,
  (v >> 16) & 0xff,
  (v >> 8) & 0xff,
  v & 0xff,
]);

int _readU32(Uint8List b, int off) =>
    b[off] * 0x1000000 + (b[off + 1] << 16) + (b[off + 2] << 8) + b[off + 3];

Uint8List _cat(List<List<int>> parts) =>
    Uint8List.fromList([for (final p in parts) ...p]);

bool _ctEquals(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  var d = 0;
  for (var i = 0; i < a.length; i++) {
    d |= a[i] ^ b[i];
  }
  return d == 0;
}

Uint8List _info(String label, Template t) => _cat([
  ascii.encode(label),
  [t.id >> 8, t.id & 0xff],
]);

// ------------------------------------------------- templates → algorithms

/// The AEAD of a symmetric template.
AlgorithmInfo aeadAlgorithmOf(Template t) => switch (t) {
  Template.aes256GcmSiv ||
  Template.aes256GcmSivDeterministic => Algorithms.aes256GcmSiv,
  Template.xChaCha20Poly1305 ||
  Template.xChaCha20Poly1305Hkdf1Mb => Algorithms.xchacha20Poly1305,
  Template.aes256Gcm || Template.aes256GcmHkdf1Mb => Algorithms.aes256Gcm,
  _ => throw UnsupportedTemplate('${t.templateName} has no AEAD'),
};

/// The HPKE suite of a hybrid template: KEM, KDF, AEAD.
(AlgorithmInfo, AlgorithmInfo, AlgorithmInfo) hpkeAlgorithmsOf(Template t) =>
    switch (t) {
      Template.hpkeXWingAes256Gcm => (
        Algorithms.xWing,
        Algorithms.hkdfSha256,
        Algorithms.aes256Gcm,
      ),
      Template.hpkeMlKem1024P384Aes256Gcm => (
        Algorithms.mlkem1024P384,
        Algorithms.hkdfSha384,
        Algorithms.aes256Gcm,
      ),
      _ => throw UnsupportedTemplate('${t.templateName} is not hybrid'),
    };

/// The Composite ML-DSA algorithm of a signature template.
AlgorithmInfo signatureAlgorithmOf(Template t) =>
    Algorithms.byId(compositeFor(t).name)!;

/// The MAC of a MAC template.
AlgorithmInfo macAlgorithmOf(Template t) => switch (t) {
  Template.hmacSha512256 => Algorithms.hmacSha512,
  Template.kmac256 => Algorithms.kmac256,
  _ => throw UnsupportedTemplate('${t.templateName} is not a MAC'),
};

/// The KDF of every recipe.
const AlgorithmInfo _hkdf = Algorithms.hkdfSha512;

// --------------------------------------------------------------- AEAD core

int _nonceLength(Template t) => switch (t) {
  Template.xChaCha20Poly1305 || Template.xChaCha20Poly1305Hkdf1Mb => 24,
  _ => 12,
};

Future<Uint8List> _hkdfSha512(
  Crypto c,
  Uint8List ikm,
  Uint8List? salt,
  Uint8List info,
  int length,
) => c.kdf(_hkdf.id).derive(ikm, salt: salt, info: info, length: length);

Future<Uint8List> _seal(
  Crypto c,
  Template t,
  Uint8List key,
  Uint8List nonce,
  Uint8List pt,
  Uint8List aad,
) {
  final a = aeadAlgorithmOf(t);
  final k = SecretKey(a, key);
  return c.aead(a.id).seal(k, nonce, pt, aad: aad).whenComplete(k.destroy);
}

Future<Uint8List> _open(
  Crypto c,
  Template t,
  Uint8List key,
  Uint8List nonce,
  Uint8List ct,
  Uint8List aad,
) async {
  final a = aeadAlgorithmOf(t);
  final k = SecretKey(a, key);
  try {
    return await c.aead(a.id).open(k, nonce, ct, aad: aad);
  } on PolicyViolation {
    rethrow;
  } on UnsupportedAlgorithm {
    rethrow;
  } on Object {
    throw const DecryptionFailed();
  } finally {
    k.destroy();
  }
}

void _checkKind(KeySet ks, KeyKind kind) {
  if (ks.kind != kind) {
    throw ArgumentError(
      'this key set is for ${ks.kind.name}, not ${kind.name}',
    );
  }
}

// --------------------------------------------------------------------- AEAD

/// Authenticated encryption for data in memory. Every ciphertext carries
/// the key ID, a random 32-byte salt from which the message key and nonce
/// are derived (so nonces never repeat in practice and need no counting),
/// and a commitment to the key.
abstract interface class Aead {
  Future<Uint8List> encrypt(Uint8List plaintext, {Uint8List? associatedData});
  Future<Uint8List> decrypt(Uint8List ciphertext, {Uint8List? associatedData});
}

class _Aead implements Aead {
  final KeySet ks;
  final Crypto c;
  _Aead(this.ks, this.c) {
    _checkKind(ks, KeyKind.aead);
  }

  static const _headerLength = 1 + 4 + 32 + 32;

  Future<(Uint8List, Uint8List, Uint8List)> _derive(
    SafeKey k,
    Uint8List salt,
  ) async {
    final n = _nonceLength(k.template);
    final d = await _hkdfSha512(
      c,
      k.material,
      salt,
      _info('castellum aead v1', k.template),
      32 + n + 32,
    );
    return (
      Uint8List.sublistView(d, 0, 32),
      Uint8List.sublistView(d, 32, 32 + n),
      Uint8List.sublistView(d, 32 + n),
    );
  }

  @override
  Future<Uint8List> encrypt(
    Uint8List plaintext, {
    Uint8List? associatedData,
  }) async {
    final k = ks.primary;
    final salt = await c.random().bytes(32);
    final (key, nonce, commitment) = await _derive(k, salt);
    final header = _cat([
      [_version],
      _u32(k.id),
      salt,
      commitment,
    ]);
    try {
      final ct = await _seal(
        c,
        k.template,
        key,
        nonce,
        plaintext,
        _cat([header, associatedData ?? const []]),
      );
      return _cat([header, ct]);
    } finally {
      key.fillRange(0, key.length, 0);
    }
  }

  @override
  Future<Uint8List> decrypt(
    Uint8List ciphertext, {
    Uint8List? associatedData,
  }) async {
    if (ciphertext.length < _headerLength + 16 || ciphertext[0] != _version) {
      throw const DecryptionFailed();
    }
    final SafeKey k;
    try {
      k = ks.keyFor(_readU32(ciphertext, 1));
    } on KeyNotFound {
      throw const DecryptionFailed();
    }
    final salt = Uint8List.sublistView(ciphertext, 5, 37);
    final (key, nonce, commitment) = await _derive(k, salt);
    try {
      if (!_ctEquals(commitment, Uint8List.sublistView(ciphertext, 37, 69))) {
        throw const DecryptionFailed();
      }
      final header = Uint8List.sublistView(ciphertext, 0, _headerLength);
      return await _open(
        c,
        k.template,
        key,
        nonce,
        Uint8List.sublistView(ciphertext, _headerLength),
        _cat([header, associatedData ?? const []]),
      );
    } finally {
      key.fillRange(0, key.length, 0);
    }
  }
}

// ------------------------------------------------------- deterministic AEAD

/// Deterministic authenticated encryption: the same plaintext and
/// associated data give the same ciphertext (for lookup keys and
/// deduplication). Reveals equality of messages, nothing else.
abstract interface class DeterministicAead {
  Future<Uint8List> encryptDeterministically(
    Uint8List plaintext, {
    Uint8List? associatedData,
  });
  Future<Uint8List> decryptDeterministically(
    Uint8List ciphertext, {
    Uint8List? associatedData,
  });
}

class _DeterministicAead implements DeterministicAead {
  final KeySet ks;
  final Crypto c;
  _DeterministicAead(this.ks, this.c) {
    _checkKind(ks, KeyKind.deterministicAead);
  }

  static const _headerLength = 1 + 4 + 32;

  Future<(Uint8List, Uint8List)> _derive(SafeKey k) async {
    final d = await _hkdfSha512(
      c,
      k.material,
      null,
      _info('castellum daead v1', k.template),
      64,
    );
    return (Uint8List.sublistView(d, 0, 32), Uint8List.sublistView(d, 32));
  }

  @override
  Future<Uint8List> encryptDeterministically(
    Uint8List plaintext, {
    Uint8List? associatedData,
  }) async {
    final k = ks.primary;
    final (key, commitment) = await _derive(k);
    final header = _cat([
      [_version],
      _u32(k.id),
      commitment,
    ]);
    try {
      final ct = await _seal(
        c,
        k.template,
        key,
        Uint8List(12),
        plaintext,
        _cat([header, associatedData ?? const []]),
      );
      return _cat([header, ct]);
    } finally {
      key.fillRange(0, key.length, 0);
    }
  }

  @override
  Future<Uint8List> decryptDeterministically(
    Uint8List ciphertext, {
    Uint8List? associatedData,
  }) async {
    if (ciphertext.length < _headerLength + 16 || ciphertext[0] != _version) {
      throw const DecryptionFailed();
    }
    final SafeKey k;
    try {
      k = ks.keyFor(_readU32(ciphertext, 1));
    } on KeyNotFound {
      throw const DecryptionFailed();
    }
    final (key, commitment) = await _derive(k);
    try {
      if (!_ctEquals(commitment, Uint8List.sublistView(ciphertext, 5, 37))) {
        throw const DecryptionFailed();
      }
      return await _open(
        c,
        k.template,
        key,
        Uint8List(12),
        Uint8List.sublistView(ciphertext, _headerLength),
        _cat([
          Uint8List.sublistView(ciphertext, 0, _headerLength),
          associatedData ?? const [],
        ]),
      );
    } finally {
      key.fillRange(0, key.length, 0);
    }
  }
}

// ---------------------------------------------------------- streaming AEAD

/// Authenticated encryption of streams (files, backups) in constant
/// memory: 1 MiB segments, each authenticated with its index and a final
/// flag, so truncation, reordering and appending are detected. Plaintext
/// is released only segment by segment after authentication.
abstract interface class StreamingAead {
  Stream<List<int>> encrypt(
    Stream<List<int>> plaintext, {
    Uint8List? associatedData,
  });
  Stream<List<int>> decrypt(
    Stream<List<int>> ciphertext, {
    Uint8List? associatedData,
  });
}

class _StreamingAead implements StreamingAead {
  final KeySet ks;
  final Crypto c;
  final int segmentSize;

  /// Segment indices are 4 bytes of the nonce: 0 .. 2^32 - 1. A longer
  /// stream would repeat a nonce under the same key, so it is refused
  /// (lowered only by tests).
  final int maxIndex;
  _StreamingAead(
    this.ks,
    this.c, {
    this.segmentSize = 1 << 20,
    this.maxIndex = 0xffffffff,
  }) {
    _checkKind(ks, KeyKind.streamingAead);
  }

  static const _headerLength = 1 + 4 + 1 + 32 + 32;

  Future<(Uint8List key, Uint8List prefix, Uint8List commitment)> _derive(
    SafeKey k,
    Uint8List salt,
    Uint8List aad,
  ) async {
    final np = _nonceLength(k.template) - 5;
    final info = _cat([
      _info('castellum stream v1', k.template),
      _u32(aad.length),
      aad,
    ]);
    final d = await _hkdfSha512(c, k.material, salt, info, 32 + np + 32);
    return (
      Uint8List.sublistView(d, 0, 32),
      Uint8List.sublistView(d, 32, 32 + np),
      Uint8List.sublistView(d, 32 + np),
    );
  }

  static Uint8List _nonce(Uint8List prefix, int index, bool last) => _cat([
    prefix,
    _u32(index),
    [last ? 1 : 0],
  ]);

  @override
  Stream<List<int>> encrypt(
    Stream<List<int>> plaintext, {
    Uint8List? associatedData,
  }) async* {
    final k = ks.primary;
    final salt = await c.random().bytes(32);
    final (key, prefix, commitment) = await _derive(
      k,
      salt,
      associatedData ?? Uint8List(0),
    );
    try {
      final header = _cat([
        [_version],
        _u32(k.id),
        [segmentSize.bitLength - 1],
        salt,
        commitment,
      ]);
      yield header;
      final ptSegment = segmentSize - 16;
      final buf = BytesBuilder(copy: false);
      var index = 0;
      await for (final chunk in plaintext) {
        buf.add(chunk);
        // Keep at least one full segment back: only then is it known that
        // the segment is not the last one.
        while (buf.length > ptSegment) {
          if (index >= maxIndex) {
            throw StateError(
              'stream too long: more than 2^32 segments of $segmentSize '
              'bytes would repeat a nonce; use a larger segment size',
            );
          }
          final all = buf.takeBytes();
          yield await _seal(
            c,
            k.template,
            key,
            _nonce(prefix, index++, false),
            Uint8List.sublistView(all, 0, ptSegment),
            header,
          );
          buf.add(Uint8List.sublistView(all, ptSegment));
        }
      }
      yield await _seal(
        c,
        k.template,
        key,
        _nonce(prefix, index, true),
        buf.takeBytes(),
        header,
      );
    } finally {
      key.fillRange(0, key.length, 0);
    }
  }

  @override
  Stream<List<int>> decrypt(
    Stream<List<int>> ciphertext, {
    Uint8List? associatedData,
  }) async* {
    final buf = BytesBuilder(copy: false);
    Uint8List? header, key, prefix;
    Template? template;
    var segment = 0;
    var index = 0;
    try {
      await for (final chunk in ciphertext) {
        buf.add(chunk);
        if (header == null) {
          if (buf.length < _headerLength) continue;
          final all = buf.takeBytes();
          header = Uint8List.fromList(
            Uint8List.sublistView(all, 0, _headerLength),
          );
          buf.add(Uint8List.sublistView(all, _headerLength));
          if (header[0] != _version) throw const DecryptionFailed();
          final SafeKey k;
          try {
            k = ks.keyFor(_readU32(header, 1));
          } on KeyNotFound {
            throw const DecryptionFailed();
          }
          template = k.template;
          final log2 = header[5];
          if (log2 < 6 || log2 > 24) throw const DecryptionFailed();
          segment = 1 << log2;
          final (kk, pp, cc) = await _derive(
            k,
            Uint8List.sublistView(header, 6, 38),
            associatedData ?? Uint8List(0),
          );
          key = kk;
          prefix = pp;
          if (!_ctEquals(cc, Uint8List.sublistView(header, 38, 70))) {
            throw const DecryptionFailed();
          }
        }
        while (buf.length > segment) {
          if (index >= maxIndex) throw const DecryptionFailed();
          final all = buf.takeBytes();
          yield await _open(
            c,
            template!,
            key!,
            _nonce(prefix!, index++, false),
            Uint8List.sublistView(all, 0, segment),
            header,
          );
          buf.add(Uint8List.sublistView(all, segment));
        }
      }
      if (header == null) throw const DecryptionFailed();
      yield await _open(
        c,
        template!,
        key!,
        _nonce(prefix!, index, true),
        buf.takeBytes(),
        header,
      );
    } finally {
      key?.fillRange(0, key.length, 0);
    }
  }
}

// ------------------------------------------------------------------ hybrid

/// Encryption to the holder of a private key set (HPKE with a hybrid
/// post-quantum KEM).
abstract interface class HybridEncrypt {
  Future<Uint8List> encrypt(Uint8List plaintext, {Uint8List? contextInfo});
}

abstract interface class HybridDecrypt {
  Future<Uint8List> decrypt(Uint8List ciphertext, {Uint8List? contextInfo});
}

class _Hybrid implements HybridEncrypt, HybridDecrypt {
  final KeySet ks;
  final Crypto c;
  _Hybrid(this.ks, this.c) {
    _checkKind(ks, KeyKind.hybrid);
  }

  Hpke _hpke(Template t) {
    final (kem, kdf, aead) = hpkeAlgorithmsOf(t);
    return Hpke(c, kem: kem, kdf: kdf, aead: aead);
  }

  Uint8List _hpkeInfo(Template t, Uint8List? contextInfo) =>
      _cat([_info('castellum hybrid v1', t), contextInfo ?? const []]);

  @override
  Future<Uint8List> encrypt(
    Uint8List plaintext, {
    Uint8List? contextInfo,
  }) async {
    final k = ks.primary;
    final h = _hpke(k.template);
    final header = _cat([
      [_version],
      _u32(k.id),
    ]);
    final (enc, ct) = await h.seal(
      PublicKey(h.kem, k.publicMaterial),
      plaintext,
      info: _hpkeInfo(k.template, contextInfo),
      aad: header,
    );
    return _cat([header, enc, ct]);
  }

  @override
  Future<Uint8List> decrypt(
    Uint8List ciphertext, {
    Uint8List? contextInfo,
  }) async {
    if (ciphertext.length < 5 || ciphertext[0] != _version) {
      throw const DecryptionFailed();
    }
    final SafeKey k;
    try {
      k = ks.keyFor(_readU32(ciphertext, 1));
    } on KeyNotFound {
      throw const DecryptionFailed();
    }
    if (k.material.isEmpty) throw StateError('public key set cannot decrypt');
    final h = _hpke(k.template);
    final n = h.encLength;
    if (ciphertext.length < 5 + n + 16) throw const DecryptionFailed();
    final key = PrivateKey(h.kem, k.material);
    try {
      return await h.open(
        key,
        Uint8List.sublistView(ciphertext, 5, 5 + n),
        Uint8List.sublistView(ciphertext, 5 + n),
        info: _hpkeInfo(k.template, contextInfo),
        aad: Uint8List.sublistView(ciphertext, 0, 5),
      );
    } on PolicyViolation {
      rethrow;
    } on Object {
      throw const DecryptionFailed();
    } finally {
      key.destroy();
    }
  }
}

// --------------------------------------------------------------- signature

abstract interface class Signer {
  Future<Uint8List> sign(Uint8List message);
}

abstract interface class Verifier {
  /// Throws [SignatureInvalid] unless [signature] is valid for [message].
  Future<void> verify(Uint8List signature, Uint8List message);
}

final _sigContext = Uint8List.fromList(ascii.encode('castellum signature v1'));

class _Signature implements Signer, Verifier {
  final KeySet ks;
  final Crypto c;
  _Signature(this.ks, this.c) {
    _checkKind(ks, KeyKind.signature);
  }

  @override
  Future<Uint8List> sign(Uint8List message) async {
    final k = ks.primary;
    if (k.material.isEmpty) throw StateError('public key set cannot sign');
    final a = signatureAlgorithmOf(k.template);
    final header = _cat([
      [_version],
      _u32(k.id),
    ]);
    final key = PrivateKey(a, k.material);
    try {
      final s = await c
          .signature(a.id)
          .sign(key, _cat([header, message]), context: _sigContext);
      return _cat([header, s]);
    } finally {
      key.destroy();
    }
  }

  @override
  Future<void> verify(Uint8List signature, Uint8List message) async {
    if (signature.length < 5 || signature[0] != _version) {
      throw const SignatureInvalid();
    }
    final SafeKey k;
    try {
      k = ks.keyFor(_readU32(signature, 1));
    } on KeyNotFound {
      throw const SignatureInvalid();
    }
    final a = signatureAlgorithmOf(k.template);
    final header = Uint8List.sublistView(signature, 0, 5);
    final ok = await c
        .signature(a.id)
        .verify(
          PublicKey(a, k.publicMaterial),
          _cat([header, message]),
          Uint8List.sublistView(signature, 5),
          context: _sigContext,
        );
    if (!ok) throw const SignatureInvalid();
  }
}

// --------------------------------------------------------------------- MAC

abstract interface class Mac {
  Future<Uint8List> computeMac(Uint8List data);

  /// Throws [MacInvalid] unless [mac] is valid for [data]; constant time.
  Future<void> verifyMac(Uint8List mac, Uint8List data);
}

final _macCustomization = Uint8List.fromList(ascii.encode('castellum mac v1'));

class _Mac implements Mac {
  final KeySet ks;
  final Crypto c;
  _Mac(this.ks, this.c) {
    _checkKind(ks, KeyKind.mac);
  }

  (MacAlgorithm, SecretKey, Uint8List?) _for(SafeKey k) {
    final a = macAlgorithmOf(k.template);
    return (
      c.mac(a.id),
      SecretKey(a, k.material),
      k.template == Template.kmac256 ? _macCustomization : null,
    );
  }

  @override
  Future<Uint8List> computeMac(Uint8List data) async {
    final k = ks.primary;
    final header = _cat([
      [_version],
      _u32(k.id),
    ]);
    final (m, key, custom) = _for(k);
    try {
      final tag = await m.compute(
        key,
        _cat([header, data]),
        customization: custom,
        length: 32,
      );
      return _cat([header, tag]);
    } finally {
      key.destroy();
    }
  }

  @override
  Future<void> verifyMac(Uint8List mac, Uint8List data) async {
    if (mac.length != 37 || mac[0] != _version) throw const MacInvalid();
    final SafeKey k;
    try {
      k = ks.keyFor(_readU32(mac, 1));
    } on KeyNotFound {
      throw const MacInvalid();
    }
    final (m, key, custom) = _for(k);
    final header = Uint8List.sublistView(mac, 0, 5);
    final bool ok;
    try {
      ok = await m.verify(
        key,
        _cat([header, data]),
        Uint8List.sublistView(mac, 5),
        customization: custom,
        length: 32,
      );
    } finally {
      key.destroy();
    }
    if (!ok) throw const MacInvalid();
  }
}

/// For tests only: a streaming AEAD whose segment index stops at
/// [maxIndex] instead of 2^32 - 1, so that the limit can be reached with a
/// small stream. Not exported by the library.
StreamingAead streamingAeadForTest(
  KeySet ks,
  int segmentSize,
  int maxIndex, {
  Crypto? crypto,
}) => _StreamingAead(
  ks,
  crypto ?? Crypto.standard,
  segmentSize: segmentSize,
  maxIndex: maxIndex,
);

/// Obtaining recipes from a key set. [crypto] chooses the providers and
/// the policy (default: [Crypto.standard], the Dart provider and the
/// default policy, which allows every template).
extension KeySetRecipes on KeySet {
  Future<Aead> aead({Crypto? crypto}) async =>
      _Aead(this, crypto ?? Crypto.standard);
  Future<DeterministicAead> deterministicAead({Crypto? crypto}) async =>
      _DeterministicAead(this, crypto ?? Crypto.standard);

  /// [segmentSize] (a power of two, 64 bytes to 16 MiB; default 1 MiB)
  /// is stored in each stream; decryption reads it from there.
  Future<StreamingAead> streamingAead({
    int segmentSize = 1 << 20,
    Crypto? crypto,
  }) async {
    if (segmentSize < 64 ||
        segmentSize > (1 << 24) ||
        segmentSize & (segmentSize - 1) != 0) {
      throw ArgumentError('segment size must be a power of two, 64..2^24');
    }
    return _StreamingAead(
      this,
      crypto ?? Crypto.standard,
      segmentSize: segmentSize,
    );
  }

  Future<HybridEncrypt> hybridEncrypt({Crypto? crypto}) async =>
      _Hybrid(isPublic ? this : publicKeySet(), crypto ?? Crypto.standard);
  Future<HybridDecrypt> hybridDecrypt({Crypto? crypto}) async =>
      _Hybrid(this, crypto ?? Crypto.standard);
  Future<Signer> signer({Crypto? crypto}) async =>
      _Signature(this, crypto ?? Crypto.standard);
  Future<Verifier> verifier({Crypto? crypto}) async =>
      _Signature(isPublic ? this : publicKeySet(), crypto ?? Crypto.standard);
  Future<Mac> mac({Crypto? crypto}) async =>
      _Mac(this, crypto ?? Crypto.standard);
}
