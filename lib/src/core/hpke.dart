// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// HPKE (RFC 9180, base and PSK modes) as a composition of the core kinds
/// (doc/DESIGN.md, 1.1): a KEM, a two-stage KDF and an AEAD, each
/// taken from [Crypto], so the policy, the provider choice and the report
/// apply to every part and a better KEM or AEAD from any provider improves
/// HPKE without changing it.
///
/// KEMs: ML-KEM-512/768/1024, MLKEM768-P256, MLKEM1024-P384 and X-Wing
/// (draft-ietf-hpke-pq), and DHKEM over the key agreements X25519, X448
/// and ECDH P-256/384/521 (RFC 9180). KDFs: HKDF-SHA-256/384/512. AEADs:
/// AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305, or none (export only).
/// The authenticated modes are not in the core (HPKE-bis drops them).
library src.core.hpke;

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import '../safe/errors.dart';

import 'algorithm.dart';
import 'contracts.dart';
import 'crypto.dart';
import 'keys.dart';

Uint8List _cat(List<List<int>> parts) =>
    Uint8List.fromList([for (final p in parts) ...p]);

Uint8List _i2osp(int v, int n) {
  final out = Uint8List(n);
  var x = v;
  for (var i = n - 1; i >= 0 && x > 0; i--) {
    out[i] = x & 0xff;
    x = x ~/ 256;
  }
  return out;
}

final _v1 = ascii.encode('HPKE-v1');

/// HPKE identifiers of the core algorithms.
const Map<String, int> _pqKemIds = {
  'ML-KEM-512': 0x40,
  'ML-KEM-768': 0x41,
  'ML-KEM-1024': 0x42,
  'MLKEM768-P256': 0x50,
  'MLKEM1024-P384': 0x51,
  'X-Wing': 0x647a,
};

/// DHKEM: the key agreement, its KEM id and the KDF of RFC 9180, 7.1.
const Map<String, (int, String)> _dhKems = {
  'ECDH-P256': (0x10, 'HKDF-SHA-256'),
  'ECDH-P384': (0x11, 'HKDF-SHA-384'),
  'ECDH-P521': (0x12, 'HKDF-SHA-512'),
  'X25519': (0x20, 'HKDF-SHA-256'),
  'X448': (0x21, 'HKDF-SHA-512'),
};

const Map<String, int> _kdfIds = {
  'HKDF-SHA-256': 1,
  'HKDF-SHA-384': 2,
  'HKDF-SHA-512': 3,
};

const Map<String, int> _kdfHashLength = {
  'HKDF-SHA-256': 32,
  'HKDF-SHA-384': 48,
  'HKDF-SHA-512': 64,
};

const Map<String, int> _aeadIds = {
  'AES-128-GCM': 1,
  'AES-256-GCM': 2,
  'ChaCha20-Poly1305': 3,
};

final class _Labeled {
  final HkdfAlgorithm kdf;
  final Uint8List suiteId;
  _Labeled(this.kdf, this.suiteId);

  Future<Uint8List> extract(List<int> salt, String label, List<int> ikm) =>
      kdf.extract(
        Uint8List.fromList(salt),
        _cat([_v1, suiteId, ascii.encode(label), ikm]),
      );

  Future<Uint8List> expand(
    Uint8List prk,
    String label,
    List<int> info,
    int length,
  ) => kdf.expand(
    prk,
    _cat([_i2osp(length, 2), _v1, suiteId, ascii.encode(label), info]),
    length,
  );
}

/// A ciphersuite of HPKE over the core.
final class Hpke {
  final Crypto crypto;
  final AlgorithmInfo kem;
  final AlgorithmInfo kdf;

  /// null for an export-only suite.
  final AlgorithmInfo? aead;

  /// The HPKE identifier of [kem].
  final int kemId;
  final HkdfAlgorithm _kdf;
  final AeadAlgorithm? _aead;
  final KemAlgorithm? _pq;
  final KeyAgreementAlgorithm? _dh;
  final _Labeled? _dhKdf;
  final Uint8List suiteId;

  Hpke._(
    this.crypto,
    this.kem,
    this.kdf,
    this.aead,
    this.kemId,
    this._kdf,
    this._aead,
    this._pq,
    this._dh,
    this._dhKdf,
    this.suiteId,
  );

  /// Throws [UnsupportedAlgorithm] for an algorithm HPKE has no identifier
  /// for, and [PolicyViolation] for one the policy of [crypto] refuses.
  factory Hpke(
    Crypto crypto, {
    required AlgorithmInfo kem,
    required AlgorithmInfo kdf,
    AlgorithmInfo? aead,
  }) {
    final kdfId = _kdfIds[kdf.id];
    if (kdfId == null) throw UnsupportedAlgorithm('$kdf is not an HPKE KDF');
    final aeadId = aead == null ? 0xffff : _aeadIds[aead.id];
    if (aeadId == null) throw UnsupportedAlgorithm('$aead is not an HPKE AEAD');
    final int kemId;
    KemAlgorithm? pq;
    KeyAgreementAlgorithm? dh;
    _Labeled? dhKdf;
    if (_pqKemIds[kem.id] case final id?) {
      kemId = id;
      pq = crypto.kem(kem.id);
    } else if (_dhKems[kem.id] case (final id, final kdfName)) {
      kemId = id;
      dh = crypto.keyAgreement(kem.id);
      dhKdf = _Labeled(
        crypto.hkdf(kdfName),
        _cat([ascii.encode('KEM'), _i2osp(id, 2)]),
      );
    } else {
      throw UnsupportedAlgorithm('$kem is not an HPKE KEM');
    }
    return Hpke._(
      crypto,
      kem,
      kdf,
      aead,
      kemId,
      crypto.hkdf(kdf.id),
      aead == null ? null : crypto.aead(aead.id),
      pq,
      dh,
      dhKdf,
      _cat([
        ascii.encode('HPKE'),
        _i2osp(kemId, 2),
        _i2osp(kdfId, 2),
        _i2osp(aeadId, 2),
      ]),
    );
  }

  /// Length of the encapsulated key.
  int get encLength => _pq?.ciphertextLength ?? _dh!.publicKeyLength;

  // ----------------------------------------------------------------- KEM

  Future<(Uint8List, Uint8List)> _encap(PublicKey pkR) async {
    final pq = _pq;
    if (pq != null) return pq.encapsulate(pkR);
    final dh = _dh!;
    final eph = await dh.generateKeyPair();
    try {
      final shared = await dh.agree(eph.privateKey, pkR);
      final enc = eph.publicKey.bytes;
      return (enc, await _extractAndExpand(shared, _cat([enc, pkR.bytes])));
    } finally {
      eph.privateKey.destroy();
    }
  }

  Future<Uint8List> _decap(Uint8List enc, PrivateKey skR) async {
    final pq = _pq;
    if (pq != null) return pq.decapsulate(skR, enc);
    final dh = _dh!;
    // A bad private key is the caller's error (KeyInvalid); a bad
    // ephemeral public key is a bad ciphertext (DecryptionFailed).
    final pkR = await dh.publicKeyOf(skR);
    final Uint8List shared;
    try {
      shared = await dh.agree(skR, PublicKey(kem, enc));
    } on KeyInvalid {
      throw const DecryptionFailed();
    }
    return _extractAndExpand(shared, _cat([enc, pkR.bytes]));
  }

  Future<Uint8List> _extractAndExpand(
    Uint8List dh,
    Uint8List kemContext,
  ) async {
    final l = _dhKdf!;
    final prk = await l.extract(const [], 'eae_prk', dh);
    return l.expand(
      prk,
      'shared_secret',
      kemContext,
      _kdfHashLength[l.kdf.info.id]!,
    );
  }

  // -------------------------------------------------------- key schedule

  Future<_Secrets> _schedule(
    Uint8List sharedSecret,
    Uint8List? info,
    Uint8List? psk,
    Uint8List? pskId,
  ) async {
    final hasPsk = psk != null && psk.isNotEmpty;
    final hasId = pskId != null && pskId.isNotEmpty;
    if (hasPsk != hasId) {
      throw ArgumentError('psk and pskId must be given together');
    }
    if (hasPsk && psk.length < 32) {
      throw ArgumentError('psk must be at least 32 bytes');
    }
    final l = _Labeled(_kdf, suiteId);
    final mode = hasPsk ? 1 : 0;
    final pskIdHash = await l.extract(
      const [],
      'psk_id_hash',
      pskId ?? const [],
    );
    final infoHash = await l.extract(const [], 'info_hash', info ?? const []);
    final context = _cat([
      [mode],
      pskIdHash,
      infoHash,
    ]);
    final secret = await l.extract(sharedSecret, 'secret', psk ?? const []);
    final nh = _kdfHashLength[kdf.id]!;
    final a = _aead;
    final key = a == null
        ? Uint8List(0)
        : await l.expand(secret, 'key', context, a.keyLength);
    final nonce = a == null
        ? Uint8List(0)
        : await l.expand(secret, 'base_nonce', context, a.nonceLength);
    final exporter = await l.expand(secret, 'exp', context, nh);
    secret.fillRange(0, secret.length, 0);
    return _Secrets(key, nonce, exporter);
  }

  // -------------------------------------------------------------- setup

  /// A sender context and the encapsulated key to send with the data.
  Future<(Uint8List enc, HpkeSenderContext context)> setupSender(
    PublicKey recipient, {
    Uint8List? info,
    Uint8List? psk,
    Uint8List? pskId,
  }) async {
    recipient.checkFor(kem);
    final (enc, shared) = await _encap(recipient);
    try {
      final s = await _schedule(shared, info, psk, pskId);
      return (enc, HpkeSenderContext._(this, s));
    } finally {
      shared.fillRange(0, shared.length, 0);
    }
  }

  /// A recipient context. A bad [enc] gives [DecryptionFailed].
  Future<HpkeRecipientContext> setupRecipient(
    Uint8List enc,
    PrivateKey recipient, {
    Uint8List? info,
    Uint8List? psk,
    Uint8List? pskId,
  }) async {
    recipient.checkFor(kem);
    if (enc.length != encLength) throw const DecryptionFailed();
    final shared = await _decap(enc, recipient);
    try {
      final s = await _schedule(shared, info, psk, pskId);
      return HpkeRecipientContext._(this, s);
    } finally {
      shared.fillRange(0, shared.length, 0);
    }
  }

  // ---------------------------------------------------------- one shot

  /// Encrypts one message: the encapsulated key and the ciphertext.
  Future<(Uint8List enc, Uint8List ciphertext)> seal(
    PublicKey recipient,
    Uint8List plaintext, {
    Uint8List? info,
    Uint8List? aad,
    Uint8List? psk,
    Uint8List? pskId,
  }) async {
    final (enc, ctx) = await setupSender(
      recipient,
      info: info,
      psk: psk,
      pskId: pskId,
    );
    try {
      return (enc, await ctx.seal(plaintext, aad: aad));
    } finally {
      ctx.destroy();
    }
  }

  /// Decrypts one message; [DecryptionFailed] for every kind of bad input.
  Future<Uint8List> open(
    PrivateKey recipient,
    Uint8List enc,
    Uint8List ciphertext, {
    Uint8List? info,
    Uint8List? aad,
    Uint8List? psk,
    Uint8List? pskId,
  }) async {
    final ctx = await setupRecipient(
      enc,
      recipient,
      info: info,
      psk: psk,
      pskId: pskId,
    );
    try {
      return await ctx.open(ciphertext, aad: aad);
    } finally {
      ctx.destroy();
    }
  }
}

final class _Secrets {
  final Uint8List key, baseNonce, exporterSecret;
  _Secrets(this.key, this.baseNonce, this.exporterSecret);
}

/// The part common to both contexts: the sequence number and the exporter.
/// Operations on one context run one after another, in call order, so the
/// sequence number (and so the nonce) is never used twice even when calls
/// are not awaited one by one.
abstract base class _Context {
  final Hpke _h;
  final _Secrets _s;
  int _seq = 0;
  Future<void> _last = Future.value();
  bool _destroyed = false;
  _Context(this._h, this._s);

  int get sequenceNumber => _seq;

  Future<T> _serial<T>(Future<T> Function() f) {
    final c = Completer<T>();
    _last = _last.then((_) async {
      try {
        c.complete(await f());
      } on Object catch (e, st) {
        c.completeError(e, st);
      }
    });
    return c.future;
  }

  void _live() {
    if (_destroyed) throw StateError('HPKE context destroyed');
  }

  SecretKey _key() => SecretKey(_h.aead!, _s.key);

  Uint8List _nonce() {
    final n = Uint8List.fromList(_s.baseNonce);
    final s = _i2osp(_seq, n.length);
    for (var i = 0; i < n.length; i++) {
      n[i] ^= s[i];
    }
    return n;
  }

  void _increment() {
    // 2^53 - 1 is far below 2^(8·Nn) - 1 and the largest integer every
    // platform holds exactly; refuse beyond it.
    if (_seq >= 9007199254740991) throw StateError('HPKE sequence overflow');
    _seq++;
  }

  /// Secret export (RFC 9180, 5.3).
  Future<Uint8List> export(Uint8List exporterContext, int length) async {
    _live();
    if (length < 1 || length > 255 * _kdfHashLength[_h.kdf.id]!) {
      throw ArgumentError.value(length, 'length');
    }
    return _Labeled(
      _h._kdf,
      _h.suiteId,
    ).expand(_s.exporterSecret, 'sec', exporterContext, length);
  }

  /// Overwrites the secrets; the context cannot be used after.
  void destroy() {
    _destroyed = true;
    _s.key.fillRange(0, _s.key.length, 0);
    _s.exporterSecret.fillRange(0, _s.exporterSecret.length, 0);
  }
}

final class HpkeSenderContext extends _Context {
  HpkeSenderContext._(super.h, super.s);

  /// Encrypts the next message.
  Future<Uint8List> seal(Uint8List plaintext, {Uint8List? aad}) async {
    _live();
    final a = _h._aead;
    if (a == null) throw StateError('export-only HPKE suite');
    return _serial(() async {
      final ct = await a.seal(_key(), _nonce(), plaintext, aad: aad);
      _increment();
      return ct;
    });
  }
}

final class HpkeRecipientContext extends _Context {
  HpkeRecipientContext._(super.h, super.s);

  /// Decrypts the next message, in the order they were sealed.
  Future<Uint8List> open(Uint8List ciphertext, {Uint8List? aad}) async {
    _live();
    final a = _h._aead;
    if (a == null) throw StateError('export-only HPKE suite');
    return _serial(() async {
      final pt = await a.open(_key(), _nonce(), ciphertext, aad: aad);
      _increment();
      return pt;
    });
  }
}
