// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// RSA schemes of RFC 8017, written by us: RSASSA-PSS (8.1, EMSA-PSS 9.1),
/// RSAES-OAEP (7.1) and RSASSA-PKCS1-v1_5 verification (8.2.2, EMSA-PKCS1-
/// v1_5 9.2), with MGF1 (B.2.1). PKCS #1 v1.5 signing and encryption are
/// not offered: verification remains for existing signatures.
library;

import 'dart:typed_data';

import '../foundation/bytes.dart';
import '../foundation/os_random.dart';
import '../hash/hash.dart';
import 'rsa.dart';

/// MGF1 (RFC 8017, B.2.1).
Uint8List mgf1(Hash hash, List<int> seed, int length) {
  final out = Uint8List(length);
  final c = Uint8List(4);
  var off = 0;
  for (var counter = 0; off < length; counter++) {
    store32BE(c, 0, counter);
    final t =
        (hash.start()
              ..add(seed)
              ..add(c))
            .close();
    final n = length - off < t.length ? length - off : t.length;
    out.setRange(off, off + n, t);
    zeroize(t);
    off += n;
  }
  return out;
}

/// RSASSA-PSS with [hash] for the message, MGF1 with [mgfHash] (default
/// the same) and a salt of [saltLength] bytes (default the hash length).
final class RsaPss {
  final Hash hash, mgfHash;
  final int saltLength;

  RsaPss(this.hash, {Hash? mgfHash, int? saltLength})
    : mgfHash = mgfHash ?? hash,
      saltLength = saltLength ?? hash.outputLength;

  /// RSASSA-PSS-SIGN (8.1.1).
  Uint8List sign(RsaPrivateKey key, List<int> message, {RandomBytes? random}) {
    final modBits = key.bits;
    final em = _encode(
      hash.digest(message),
      modBits - 1,
      (random ?? OsRandom.instance).nextBytes(saltLength),
    );
    final padded = Uint8List(key.length)
      ..setRange(key.length - em.length, key.length, em);
    final s = key.privateOp(padded);
    zeroize(em);
    return s;
  }

  /// RSASSA-PSS-VERIFY (8.1.2): [signature] must be exactly k bytes.
  bool verify(RsaPublicKey key, List<int> message, List<int> signature) {
    final m = key.publicOp(signature);
    if (m == null) return false;
    final emBits = key.bits - 1;
    final emLen = (emBits + 7) >> 3;
    // m < 2^emBits must hold; with emLen < k the first byte must be zero.
    for (var i = 0; i < m.length - emLen; i++) {
      if (m[i] != 0) return false;
    }
    return _verify(
      hash.digest(message),
      Uint8List.sublistView(m, m.length - emLen),
      emBits,
    );
  }

  // EMSA-PSS-ENCODE (9.1.1).
  Uint8List _encode(Uint8List mHash, int emBits, Uint8List salt) {
    final hLen = hash.outputLength, sLen = salt.length;
    final emLen = (emBits + 7) >> 3;
    if (emLen < hLen + sLen + 2) throw const RsaException('key too short');
    final h =
        (hash.start()
              ..add(Uint8List(8))
              ..add(mHash)
              ..add(salt))
            .close();
    final db = Uint8List(emLen - hLen - 1)
      ..[emLen - sLen - hLen - 2] = 1
      ..setRange(emLen - sLen - hLen - 1, emLen - hLen - 1, salt);
    final mask = mgf1(mgfHash, h, emLen - hLen - 1);
    for (var i = 0; i < db.length; i++) {
      db[i] ^= mask[i];
    }
    db[0] &= 0xff >> (8 * emLen - emBits);
    final em = Uint8List(emLen)
      ..setRange(0, db.length, db)
      ..setRange(db.length, emLen - 1, h)
      ..[emLen - 1] = 0xbc;
    zeroize(salt);
    return em;
  }

  // EMSA-PSS-VERIFY (9.1.2). Everything here is public.
  bool _verify(Uint8List mHash, Uint8List em, int emBits) {
    final hLen = hash.outputLength, sLen = saltLength;
    final emLen = em.length;
    if (emLen < hLen + sLen + 2) return false;
    if (em[emLen - 1] != 0xbc) return false;
    final masked = Uint8List.sublistView(em, 0, emLen - hLen - 1);
    final h = Uint8List.sublistView(em, emLen - hLen - 1, emLen - 1);
    final topBits = 8 * emLen - emBits;
    if (masked[0] & (0xff << (8 - topBits)) & 0xff != 0) return false;
    final mask = mgf1(mgfHash, h, emLen - hLen - 1);
    final db = Uint8List(masked.length);
    for (var i = 0; i < db.length; i++) {
      db[i] = masked[i] ^ mask[i];
    }
    db[0] &= 0xff >> topBits;
    final ps = emLen - hLen - sLen - 2;
    for (var i = 0; i < ps; i++) {
      if (db[i] != 0) return false;
    }
    if (db[ps] != 1) return false;
    final salt = Uint8List.sublistView(db, db.length - sLen);
    final h2 =
        (hash.start()
              ..add(Uint8List(8))
              ..add(mHash)
              ..add(salt))
            .close();
    return ctEquals(h, h2);
  }
}

/// RSAES-OAEP with [hash] for the label, MGF1 with [mgfHash] (default the
/// same).
final class RsaOaep {
  final Hash hash, mgfHash;
  RsaOaep(this.hash, {Hash? mgfHash}) : mgfHash = mgfHash ?? hash;

  /// RSAES-OAEP-ENCRYPT (7.1.1).
  Uint8List encrypt(
    RsaPublicKey key,
    List<int> message, {
    List<int> label = const [],
    RandomBytes? random,
  }) {
    final k = key.length, hLen = hash.outputLength;
    if (message.length > k - 2 * hLen - 2) {
      throw const RsaException('message too long for RSA-OAEP');
    }
    final lHash = hash.digest(label);
    final db = Uint8List(k - hLen - 1)
      ..setRange(0, hLen, lHash)
      ..[k - hLen - 2 - message.length] = 1
      ..setRange(k - hLen - 1 - message.length, k - hLen - 1, message);
    final seed = (random ?? OsRandom.instance).nextBytes(hLen);
    final dbMask = mgf1(mgfHash, seed, k - hLen - 1);
    for (var i = 0; i < db.length; i++) {
      db[i] ^= dbMask[i];
    }
    final seedMask = mgf1(mgfHash, db, hLen);
    for (var i = 0; i < hLen; i++) {
      seed[i] ^= seedMask[i];
    }
    final em = Uint8List(k)
      ..setRange(1, 1 + hLen, seed)
      ..setRange(1 + hLen, k, db);
    zeroize(db);
    zeroize(seed);
    return key.publicOp(em)!;
  }

  /// RSAES-OAEP-DECRYPT (7.1.2). Every failure, wherever it is found, is
  /// the same [RsaException], and the checks of step 3 run in full without
  /// branching on their results.
  Uint8List decrypt(
    RsaPrivateKey key,
    List<int> ciphertext, {
    List<int> label = const [],
  }) {
    final k = key.length, hLen = hash.outputLength;
    const fail = RsaException('decryption error');
    if (ciphertext.length != k || k < 2 * hLen + 2) throw fail;
    final Uint8List em;
    try {
      em = key.privateOp(ciphertext);
    } on RsaException {
      throw fail;
    }
    final lHash = hash.digest(label);
    final maskedSeed = Uint8List.sublistView(em, 1, 1 + hLen);
    final maskedDb = Uint8List.sublistView(em, 1 + hLen);
    final seedMask = mgf1(mgfHash, maskedDb, hLen);
    final seed = Uint8List(hLen);
    for (var i = 0; i < hLen; i++) {
      seed[i] = maskedSeed[i] ^ seedMask[i];
    }
    final dbMask = mgf1(mgfHash, seed, k - hLen - 1);
    final db = Uint8List(k - hLen - 1);
    for (var i = 0; i < db.length; i++) {
      db[i] = maskedDb[i] ^ dbMask[i];
    }
    // bad = Y != 0 | lHash' != lHash | no 0x01 after the zeros
    var bad = 1 - ctEqualInt(em[0], 0);
    bad |= 1 - (ctEquals(Uint8List.sublistView(db, 0, hLen), lHash) ? 1 : 0);
    var found = 0, index = 0;
    for (var i = hLen; i < db.length; i++) {
      final isOne = ctEqualInt(db[i], 1);
      final isZero = ctEqualInt(db[i], 0);
      final first = isOne & (1 - found);
      index ^= (index ^ i) & -first;
      // before the separator only zeros are allowed
      bad |= (1 - found) & (1 - isZero) & (1 - isOne);
      found |= isOne;
    }
    bad |= 1 - found;
    zeroize(seed);
    zeroize(em);
    if (bad != 0) {
      zeroize(db);
      throw fail;
    }
    final out = db.sublist(index + 1);
    zeroize(db);
    return out;
  }
}

/// RSASSA-PKCS1-v1_5 verification only (8.2.2), with the DigestInfo of
/// SHA-256, SHA-384 or SHA-512 (with the NULL parameters, as RFC 8017 9.2
/// requires).
final class RsaPkcs1v15Verifier {
  final Hash hash;
  final Uint8List _prefix;

  RsaPkcs1v15Verifier(this.hash) : _prefix = _digestInfoPrefix(hash);

  static Uint8List _digestInfoPrefix(Hash h) {
    // RFC 8017, 9.2, note 1. Chosen by the hash itself, not its length:
    // SHA3-256 also gives 32 bytes but has another DigestInfo.
    final suffix = switch (h.name) {
      'SHA-256' => [
        0x30,
        0x31,
        0x30,
        0x0d,
        0x06,
        0x09,
        0x60,
        0x86,
        0x48,
        0x01,
        0x65,
        0x03,
        0x04,
        0x02,
        0x01,
        0x05,
        0x00,
        0x04,
        0x20,
      ],
      'SHA-384' => [
        0x30,
        0x41,
        0x30,
        0x0d,
        0x06,
        0x09,
        0x60,
        0x86,
        0x48,
        0x01,
        0x65,
        0x03,
        0x04,
        0x02,
        0x02,
        0x05,
        0x00,
        0x04,
        0x30,
      ],
      'SHA-512' => [
        0x30,
        0x51,
        0x30,
        0x0d,
        0x06,
        0x09,
        0x60,
        0x86,
        0x48,
        0x01,
        0x65,
        0x03,
        0x04,
        0x02,
        0x03,
        0x05,
        0x00,
        0x04,
        0x40,
      ],
      _ => throw ArgumentError('PKCS #1 v1.5: SHA-256, SHA-384 or SHA-512'),
    };
    return Uint8List.fromList(suffix);
  }

  /// True if [signature] (exactly k bytes) is the signature of [message].
  bool verify(RsaPublicKey key, List<int> message, List<int> signature) {
    final em = key.publicOp(signature);
    if (em == null) return false;
    final t = [..._prefix, ...hash.digest(message)];
    final k = key.length;
    if (k < t.length + 11) return false;
    final expected = Uint8List(k)
      ..[1] = 1
      ..fillRange(2, k - t.length - 1, 0xff)
      ..setRange(k - t.length, k, t);
    return ctEquals(em, expected);
  }
}
