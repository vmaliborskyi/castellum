// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// HPKE, hybrid public key encryption (RFC 9180), with the post-quantum
/// KEMs of draft-ietf-hpke-pq-05 and the one-stage SHAKE KDFs of
/// draft-ietf-hpke-hpke-06.
///
/// KEMs: DHKEM(P-256, P-384, P-521, X25519, X448), ML-KEM-512/768/1024,
/// MLKEM768-P256, MLKEM768-X25519 (X-Wing), MLKEM1024-P384. KDFs:
/// HKDF-SHA256/384/512, SHAKE128, SHAKE256. AEADs: AES-128-GCM,
/// AES-256-GCM, ChaCha20-Poly1305, export only. Modes: base and psk for
/// every KEM, auth and auth_psk for DHKEM (RFC 9180; HPKE-bis drops them).
///
/// The safe API uses HPKE with X-Wing for "encrypt to a public key".
library src.primitives.hpke;

import 'dart:convert';
import 'dart:typed_data';

import '../cipher/aead.dart';
import '../hash/hash.dart';
import '../hash/kdf.dart';
import '../hash/sha256.dart';
import '../hash/sha3.dart';
import '../hash/sha512.dart';

import '../ec/curve.dart';

import '../foundation/bytes.dart';
import '../foundation/os_random.dart';
import 'aes_gcm.dart';
import 'kem.dart';
import 'xdh.dart';

/// An HPKE operation failed: invalid key, failed decapsulation or
/// decryption, wrong mode or PSK inputs, sequence number overflow.
class HpkeException implements Exception {
  final String message;
  HpkeException(this.message);
  @override
  String toString() => 'HpkeException: $message';
}

final _v1 = ascii.encode('HPKE-v1');

Uint8List _i2osp(int v, int n) {
  final out = Uint8List(n);
  var x = v;
  for (var i = n - 1; i >= 0; i--) {
    out[i] = x & 0xff;
    x >>= 8;
  }
  return out;
}

Uint8List _cat(List<List<int>> parts) =>
    Uint8List.fromList([for (final p in parts) ...p]);

Uint8List _lp(List<int> x) => _cat([_i2osp(x.length, 2), x]);

// ------------------------------------------------------------------ KDFs

/// An HPKE KDF: two-stage (HKDF) or one-stage (SHAKE).
class HpkeKdf {
  final int id;
  final String name;

  /// Nh
  final int hashLength;
  final bool oneStage;
  final Hash? _hash;
  final int _shakeBits;
  final bool _turbo;

  const HpkeKdf._(this.id, this.name, this.hashLength, this._hash)
    : oneStage = false,
      _shakeBits = 0,
      _turbo = false;
  const HpkeKdf._shake(
    this.id,
    this.name,
    this.hashLength,
    this._shakeBits, [
    this._turbo = false,
  ]) : oneStage = true,
       _hash = null;

  static const hkdfSha256 = HpkeKdf._(1, 'HKDF-SHA256', 32, Sha256.sha256);
  static const hkdfSha384 = HpkeKdf._(2, 'HKDF-SHA384', 48, Sha512.sha384);
  static const hkdfSha512 = HpkeKdf._(3, 'HKDF-SHA512', 64, Sha512.sha512);
  static const shake128 = HpkeKdf._shake(0x10, 'SHAKE128', 32, 128);
  static const shake256 = HpkeKdf._shake(0x11, 'SHAKE256', 64, 256);
  static const turboShake128 = HpkeKdf._shake(
    0x12,
    'TurboSHAKE128',
    32,
    128,
    true,
  );
  static const turboShake256 = HpkeKdf._shake(
    0x13,
    'TurboSHAKE256',
    64,
    256,
    true,
  );

  static List<HpkeKdf> get values => [
    hkdfSha256,
    hkdfSha384,
    hkdfSha512,
    shake128,
    shake256,
    turboShake128,
    turboShake256,
  ];

  Uint8List extract(List<int> salt, List<int> ikm) =>
      hkdfExtract(_hash!, salt, ikm);

  Uint8List expand(List<int> prk, List<int> info, int length) {
    if (length > 255 * hashLength) throw HpkeException('expand too long');
    return hkdfExpand(_hash!, prk, info, length);
  }

  Uint8List derive(List<int> ikm, int length) {
    final x = _turbo
        ? (_shakeBits == 128 ? Shake.turboShake128 : Shake.turboShake256)
        : (_shakeBits == 128 ? Shake.shake128 : Shake.shake256);
    return x.digest(ikm, length);
  }

  Uint8List labeledExtract(
    List<int> suiteId,
    List<int> salt,
    String label,
    List<int> ikm,
  ) => extract(salt, [..._v1, ...suiteId, ...ascii.encode(label), ...ikm]);

  Uint8List labeledExpand(
    List<int> suiteId,
    List<int> prk,
    String label,
    List<int> info,
    int length,
  ) => expand(prk, [
    ..._i2osp(length, 2),
    ..._v1,
    ...suiteId,
    ...ascii.encode(label),
    ...info,
  ], length);

  Uint8List labeledDerive(
    List<int> suiteId,
    List<int> ikm,
    String label,
    List<int> context,
    int length,
  ) => derive([
    ...ikm,
    ..._v1,
    ...suiteId,
    ..._lp(ascii.encode(label)),
    ..._i2osp(length, 2),
    ...context,
  ], length);
}

// ------------------------------------------------------------------ AEADs

class HpkeAead {
  final int id;
  final String name;
  final int keyLength, nonceLength, tagLength;
  const HpkeAead._(
    this.id,
    this.name,
    this.keyLength,
    this.nonceLength,
    this.tagLength,
  );

  static const aes128Gcm = HpkeAead._(1, 'AES-128-GCM', 16, 12, 16);
  static const aes256Gcm = HpkeAead._(2, 'AES-256-GCM', 32, 12, 16);
  static const chaCha20Poly1305 = HpkeAead._(3, 'ChaCha20Poly1305', 32, 12, 16);
  static const exportOnly = HpkeAead._(0xffff, 'Export-only', 0, 0, 0);

  static const values = [aes128Gcm, aes256Gcm, chaCha20Poly1305, exportOnly];

  Uint8List _seal(Uint8List key, Uint8List nonce, Uint8List aad, Uint8List pt) {
    if (id == 3) return chacha20Poly1305Seal(key, nonce, pt, aad: aad);
    return AesGcm(key).encrypt(nonce, pt, aad: aad);
  }

  Uint8List _open(Uint8List key, Uint8List nonce, Uint8List aad, Uint8List ct) {
    try {
      if (id == 3) return chacha20Poly1305Open(key, nonce, ct, aad: aad);
      return AesGcm(key).decrypt(nonce, ct, aad: aad);
    } on Object {
      throw HpkeException('decryption failed');
    }
  }
}

// ------------------------------------------------------------------- KEMs

/// An HPKE KEM.
abstract class HpkeKem {
  int get id;
  String get name;
  int get sharedSecretLength;
  int get encLength;
  int get publicKeyLength;
  int get privateKeyLength;
  bool get supportsAuth => false;

  /// Length of the ikmE input of [encapDeterministic].
  int get encapRandomnessLength;

  Uint8List get suiteId => _cat([ascii.encode('KEM'), _i2osp(id, 2)]);

  (Uint8List privateKey, Uint8List publicKey) deriveKeyPair(Uint8List ikm);

  (Uint8List privateKey, Uint8List publicKey) generateKeyPair({
    RandomBytes? random,
  }) => deriveKeyPair(
    (random ?? OsRandom.instance).nextBytes(
      privateKeyLength < 32 ? 32 : privateKeyLength,
    ),
  );

  Uint8List publicKeyOf(Uint8List privateKey);

  /// (shared_secret, enc) with randomness [ikmE].
  (Uint8List, Uint8List) encapDeterministic(
    Uint8List pkR,
    Uint8List ikmE, {
    Uint8List? skS,
  });

  Uint8List decap(Uint8List enc, Uint8List skR, {Uint8List? pkS});

  static final dhkemP256 = _DhKem(
    0x10,
    'DHKEM(P-256, HKDF-SHA256)',
    'secp256r1',
    32,
    HpkeKdf.hkdfSha256,
    0xff,
  );
  static final dhkemP384 = _DhKem(
    0x11,
    'DHKEM(P-384, HKDF-SHA384)',
    'secp384r1',
    48,
    HpkeKdf.hkdfSha384,
    0xff,
  );
  static final dhkemP521 = _DhKem(
    0x12,
    'DHKEM(P-521, HKDF-SHA512)',
    'secp521r1',
    66,
    HpkeKdf.hkdfSha512,
    0x01,
  );
  static final dhkemX25519 = _DhKem.x(
    0x20,
    'DHKEM(X25519, HKDF-SHA256)',
    X25519.instance,
    HpkeKdf.hkdfSha256,
  );
  static final dhkemX448 = _DhKem.x(
    0x21,
    'DHKEM(X448, HKDF-SHA512)',
    X448.instance,
    HpkeKdf.hkdfSha512,
  );
  static final mlKem512 = _PqKem(0x40, Kem.mlKem512);
  static final mlKem768 = _PqKem(0x41, Kem.mlKem768);
  static final mlKem1024 = _PqKem(0x42, Kem.mlKem1024);
  static final mlKem768P256 = _PqKem(0x50, Kem.mlKem768P256);
  static final mlKem1024P384 = _PqKem(0x51, Kem.mlKem1024P384);
  static final xWing = _PqKem(0x647a, Kem.xWing);

  static List<HpkeKem> get values => [
    dhkemP256,
    dhkemP384,
    dhkemP521,
    dhkemX25519,
    dhkemX448,
    mlKem512,
    mlKem768,
    mlKem1024,
    mlKem768P256,
    mlKem1024P384,
    xWing,
  ];

  static HpkeKem? byId(int id) {
    for (final k in values) {
      if (k.id == id) return k;
    }
    return null;
  }
}

class _DhKem extends HpkeKem {
  @override
  final int id;
  @override
  final String name;
  final HpkeKdf _kdf;
  final EcCurve? _params;
  final dynamic _x; // X25519 or X448
  final int _nsk;
  final int _bitmask;

  _DhKem(this.id, this.name, String curve, this._nsk, this._kdf, this._bitmask)
    : _params = EcCurve.byName(curve)!,
      _x = null;
  _DhKem.x(this.id, this.name, this._x, this._kdf)
    : _params = null,
      _nsk = (_x as dynamic).keyLength as int,
      _bitmask = 0;

  @override
  bool get supportsAuth => true;
  @override
  int get sharedSecretLength => _kdf.hashLength;
  @override
  int get publicKeyLength => _params == null ? _nsk : 1 + 2 * _nsk;
  @override
  int get encLength => publicKeyLength;
  @override
  int get privateKeyLength => _nsk;
  @override
  int get encapRandomnessLength => _nsk;

  @override
  (Uint8List, Uint8List) deriveKeyPair(Uint8List ikm) {
    final prk = _kdf.labeledExtract(suiteId, const [], 'dkp_prk', ikm);
    if (_params == null) {
      final sk = _kdf.labeledExpand(suiteId, prk, 'sk', const [], _nsk);
      return (sk, publicKeyOf(sk));
    }
    for (var counter = 0; counter < 256; counter++) {
      final b = _kdf.labeledExpand(suiteId, prk, 'candidate', [counter], _nsk);
      b[0] &= _bitmask;
      // 1 <= sk < n, checked in constant time without BigInt (a rejected
      // candidate is discarded: only the number of tries can be seen, as
      // with any rejection sampling).
      try {
        zeroize(_params.checkPrivateKey(b));
      } on EcException {
        zeroize(b);
        continue;
      }
      return (b, publicKeyOf(b));
    }
    throw HpkeException('DeriveKeyPair failed');
  }

  @override
  Uint8List publicKeyOf(Uint8List privateKey) {
    if (privateKey.length != _nsk) throw HpkeException('private key length');
    if (_params == null) return (_x.publicKey(privateKey)) as Uint8List;
    try {
      return _params.publicKey(privateKey);
    } on EcException {
      throw HpkeException('private key out of range');
    }
  }

  Uint8List _dh(Uint8List sk, Uint8List pk) {
    if (pk.length != publicKeyLength) throw HpkeException('public key length');
    if (_params == null) {
      try {
        return (_x.sharedSecret(sk, pk)) as Uint8List;
      } on XdhException {
        throw HpkeException('DH result is zero');
      }
    }
    if (pk[0] != 4) throw HpkeException('public key must be uncompressed');
    try {
      _params.validatePoint(pk);
    } on EcException {
      throw HpkeException('invalid public key');
    }
    try {
      return _params.ecdh(sk, pk);
    } on EcException {
      throw HpkeException('DH result is the identity');
    }
  }

  Uint8List _extractAndExpand(Uint8List dh, Uint8List kemContext) {
    final prk = _kdf.labeledExtract(suiteId, const [], 'eae_prk', dh);
    return _kdf.labeledExpand(
      suiteId,
      prk,
      'shared_secret',
      kemContext,
      sharedSecretLength,
    );
  }

  @override
  (Uint8List, Uint8List) encapDeterministic(
    Uint8List pkR,
    Uint8List ikmE, {
    Uint8List? skS,
  }) {
    final (skE, pkE) = deriveKeyPair(ikmE);
    var dh = _dh(skE, pkR);
    var context = _cat([pkE, pkR]);
    if (skS != null) {
      dh = _cat([dh, _dh(skS, pkR)]);
      context = _cat([context, publicKeyOf(skS)]);
    }
    final ss = _extractAndExpand(dh, context);
    skE.fillRange(0, skE.length, 0);
    dh.fillRange(0, dh.length, 0);
    return (ss, pkE);
  }

  @override
  Uint8List decap(Uint8List enc, Uint8List skR, {Uint8List? pkS}) {
    var dh = _dh(skR, enc);
    var context = _cat([enc, publicKeyOf(skR)]);
    if (pkS != null) {
      dh = _cat([dh, _dh(skR, pkS)]);
      context = _cat([context, pkS]);
    }
    final ss = _extractAndExpand(dh, context);
    dh.fillRange(0, dh.length, 0);
    return ss;
  }
}

class _PqKem extends HpkeKem {
  @override
  final int id;
  final Kem kem;
  _PqKem(this.id, this.kem);

  @override
  String get name => kem.name;
  @override
  int get sharedSecretLength => 32;
  @override
  int get encLength => kem.ciphertextLength;
  @override
  int get publicKeyLength => kem.encapsulationKeyLength;
  @override
  int get privateKeyLength => kem.seedLength;
  @override
  int get encapRandomnessLength => kem.randomnessLength;

  @override
  (Uint8List, Uint8List) deriveKeyPair(Uint8List ikm) {
    final sk = HpkeKdf.shake256.labeledDerive(
      suiteId,
      ikm,
      'DeriveKeyPair',
      const [],
      kem.seedLength,
    );
    return (sk, kem.publicKey(sk));
  }

  @override
  Uint8List publicKeyOf(Uint8List privateKey) => kem.publicKey(privateKey);

  @override
  (Uint8List, Uint8List) encapDeterministic(
    Uint8List pkR,
    Uint8List ikmE, {
    Uint8List? skS,
  }) {
    if (skS != null) throw HpkeException('$name has no authenticated mode');
    try {
      final (ct, ss) = kem.encapsulateDeterministic(pkR, ikmE);
      return (ss, ct);
    } on KemException catch (e) {
      throw HpkeException(e.message);
    }
  }

  @override
  Uint8List decap(Uint8List enc, Uint8List skR, {Uint8List? pkS}) {
    if (pkS != null) throw HpkeException('$name has no authenticated mode');
    try {
      return kem.decapsulate(skR, enc);
    } on KemException catch (e) {
      throw HpkeException(e.message);
    }
  }
}

// ----------------------------------------------------------------- suite

enum HpkeMode {
  base(0),
  psk(1),
  auth(2),
  authPsk(3);

  const HpkeMode(this.value);
  final int value;
}

/// An HPKE encryption context (RFC 9180, 5.2).
class HpkeContext {
  final HpkeSuite suite;
  final Uint8List _key;
  final Uint8List _baseNonce;
  final Uint8List _exporterSecret;
  final bool _sender;
  int _seq = 0;

  HpkeContext._(
    this.suite,
    this._key,
    this._baseNonce,
    this._exporterSecret,
    this._sender,
  );

  int get sequenceNumber => _seq;

  Uint8List _nonce() {
    final n = Uint8List.fromList(_baseNonce);
    final s = _i2osp(_seq, n.length);
    for (var i = 0; i < n.length; i++) {
      n[i] ^= s[i];
    }
    return n;
  }

  void _increment() {
    // 2^53 - 1 is far below 2^(8·Nn) - 1; refuse beyond it.
    if (_seq >= 9007199254740991) throw HpkeException('sequence overflow');
    _seq++;
  }

  Uint8List seal(Uint8List plaintext, {Uint8List? aad}) {
    if (!_sender) throw HpkeException('recipient context cannot seal');
    if (suite.aead == HpkeAead.exportOnly) {
      throw HpkeException('export-only suite');
    }
    final ct = suite.aead._seal(_key, _nonce(), aad ?? Uint8List(0), plaintext);
    _increment();
    return ct;
  }

  Uint8List open(Uint8List ciphertext, {Uint8List? aad}) {
    if (_sender) throw HpkeException('sender context cannot open');
    if (suite.aead == HpkeAead.exportOnly) {
      throw HpkeException('export-only suite');
    }
    final pt = suite.aead._open(
      _key,
      _nonce(),
      aad ?? Uint8List(0),
      ciphertext,
    );
    _increment();
    return pt;
  }

  /// Secret export (RFC 9180, 5.3).
  Uint8List export(Uint8List exporterContext, int length) {
    final kdf = suite.kdf;
    if (kdf.oneStage) {
      return kdf.labeledDerive(
        suite.suiteId,
        _exporterSecret,
        'sec',
        exporterContext,
        length,
      );
    }
    return kdf.labeledExpand(
      suite.suiteId,
      _exporterSecret,
      'sec',
      exporterContext,
      length,
    );
  }

  void destroy() {
    _key.fillRange(0, _key.length, 0);
    _exporterSecret.fillRange(0, _exporterSecret.length, 0);
  }
}

/// A ciphersuite: KEM, KDF and AEAD.
class HpkeSuite {
  final HpkeKem kem;
  final HpkeKdf kdf;
  final HpkeAead aead;
  HpkeSuite(this.kem, this.kdf, this.aead);

  Uint8List get suiteId => _cat([
    ascii.encode('HPKE'),
    _i2osp(kem.id, 2),
    _i2osp(kdf.id, 2),
    _i2osp(aead.id, 2),
  ]);

  /// The values the key schedule produced: key, base nonce, exporter
  /// secret (for test vectors).
  (Uint8List, Uint8List, Uint8List) keySchedule(
    HpkeMode mode,
    Uint8List sharedSecret,
    Uint8List info, {
    Uint8List? psk,
    Uint8List? pskId,
  }) {
    final p = psk ?? Uint8List(0);
    final pid = pskId ?? Uint8List(0);
    final gotPsk = p.isNotEmpty, gotId = pid.isNotEmpty;
    if (gotPsk != gotId) throw HpkeException('inconsistent PSK inputs');
    final needsPsk = mode == HpkeMode.psk || mode == HpkeMode.authPsk;
    if (gotPsk != needsPsk) {
      throw HpkeException('PSK input does not match mode');
    }
    if ((mode == HpkeMode.auth || mode == HpkeMode.authPsk) &&
        !kem.supportsAuth) {
      throw HpkeException('${kem.name} has no authenticated mode');
    }
    final nk = aead.keyLength, nn = aead.nonceLength, nh = kdf.hashLength;
    final sid = suiteId;
    if (kdf.oneStage) {
      final secrets = _cat([_lp(p), _lp(sharedSecret)]);
      final context = _cat([
        [mode.value],
        _lp(pid),
        _lp(info),
      ]);
      final s = kdf.labeledDerive(
        sid,
        secrets,
        'secret',
        context,
        nk + nn + nh,
      );
      return (
        Uint8List.fromList(s.sublist(0, nk)),
        Uint8List.fromList(s.sublist(nk, nk + nn)),
        Uint8List.fromList(s.sublist(nk + nn)),
      );
    }
    final pskIdHash = kdf.labeledExtract(sid, const [], 'psk_id_hash', pid);
    final infoHash = kdf.labeledExtract(sid, const [], 'info_hash', info);
    final ctx = _cat([
      [mode.value],
      pskIdHash,
      infoHash,
    ]);
    final secret = kdf.labeledExtract(sid, sharedSecret, 'secret', p);
    final key = nk == 0
        ? Uint8List(0)
        : kdf.labeledExpand(sid, secret, 'key', ctx, nk);
    final baseNonce = nn == 0
        ? Uint8List(0)
        : kdf.labeledExpand(sid, secret, 'base_nonce', ctx, nn);
    final exp = kdf.labeledExpand(sid, secret, 'exp', ctx, nh);
    return (key, baseNonce, exp);
  }

  HpkeMode _mode(Uint8List? psk, bool auth) => psk == null
      ? (auth ? HpkeMode.auth : HpkeMode.base)
      : (auth ? HpkeMode.authPsk : HpkeMode.psk);

  /// Sender setup: (enc, context). [senderPrivateKey] selects the auth
  /// modes (DHKEM only), [psk] with [pskId] the PSK modes.
  (Uint8List enc, HpkeContext context) setupSender(
    Uint8List recipientPublicKey, {
    Uint8List? info,
    Uint8List? psk,
    Uint8List? pskId,
    Uint8List? senderPrivateKey,
    RandomBytes? random,
    Uint8List? ikmE,
  }) {
    final mode = _mode(psk, senderPrivateKey != null);
    final ikm =
        ikmE ??
        (random ?? OsRandom.instance).nextBytes(kem.encapRandomnessLength);
    final (ss, enc) = kem.encapDeterministic(
      recipientPublicKey,
      ikm,
      skS: senderPrivateKey,
    );
    final (k, n, e) = keySchedule(
      mode,
      ss,
      info ?? Uint8List(0),
      psk: psk,
      pskId: pskId,
    );
    ss.fillRange(0, ss.length, 0);
    return (enc, HpkeContext._(this, k, n, e, true));
  }

  HpkeContext setupRecipient(
    Uint8List enc,
    Uint8List recipientPrivateKey, {
    Uint8List? info,
    Uint8List? psk,
    Uint8List? pskId,
    Uint8List? senderPublicKey,
  }) {
    final mode = _mode(psk, senderPublicKey != null);
    final ss = kem.decap(enc, recipientPrivateKey, pkS: senderPublicKey);
    final (k, n, e) = keySchedule(
      mode,
      ss,
      info ?? Uint8List(0),
      psk: psk,
      pskId: pskId,
    );
    ss.fillRange(0, ss.length, 0);
    return HpkeContext._(this, k, n, e, false);
  }

  /// Single-shot encryption: enc || ciphertext is what the recipient needs.
  (Uint8List enc, Uint8List ciphertext) seal(
    Uint8List recipientPublicKey,
    Uint8List plaintext, {
    Uint8List? info,
    Uint8List? aad,
    RandomBytes? random,
  }) {
    final (enc, ctx) = setupSender(
      recipientPublicKey,
      info: info,
      random: random,
    );
    final ct = ctx.seal(plaintext, aad: aad);
    ctx.destroy();
    return (enc, ct);
  }

  Uint8List open(
    Uint8List enc,
    Uint8List recipientPrivateKey,
    Uint8List ciphertext, {
    Uint8List? info,
    Uint8List? aad,
  }) {
    final ctx = setupRecipient(enc, recipientPrivateKey, info: info);
    final pt = ctx.open(ciphertext, aad: aad);
    ctx.destroy();
    return pt;
  }
}
