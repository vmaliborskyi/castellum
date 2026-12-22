// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// HKDF (RFC 5869) and PBKDF2 (RFC 8018, 5.2), both over HMAC.
library;

import 'dart:typed_data';

import '../foundation/bytes.dart';
import 'hash.dart';
import 'mac.dart';

/// HKDF-Extract (RFC 5869, 2.2): an empty salt means HashLen zero bytes.
Uint8List hkdfExtract(Hash hash, List<int> salt, List<int> ikm) =>
    Hmac(hash, salt.isEmpty ? Uint8List(hash.outputLength) : salt).mac(ikm);

/// HKDF-Expand (RFC 5869, 2.3): at most 255 · HashLen bytes.
Uint8List hkdfExpand(Hash hash, List<int> prk, List<int> info, int length) {
  final hl = hash.outputLength;
  if (length < 0 || length > 255 * hl) {
    throw ArgumentError.value(length, 'length', 'not 0..${255 * hl}');
  }
  final h = Hmac(hash, prk);
  final out = Uint8List(length);
  var t = Uint8List(0);
  for (var i = 1, pos = 0; pos < length; i++) {
    t =
        (h.start()
              ..add(t)
              ..add(info)
              ..add([i]))
            .close();
    final n = length - pos < hl ? length - pos : hl;
    out.setRange(pos, pos + n, t);
    pos += n;
  }
  zeroize(t);
  return out;
}

/// HKDF: Extract then Expand.
Uint8List hkdf(
  Hash hash,
  List<int> ikm, {
  List<int> salt = const [],
  List<int> info = const [],
  required int length,
}) {
  final prk = hkdfExtract(hash, salt, ikm);
  final out = hkdfExpand(hash, prk, info, length);
  zeroize(prk);
  return out;
}

/// PBKDF2 with HMAC over [hash] (RFC 8018, 5.2).
Uint8List pbkdf2(
  Hash hash,
  List<int> password,
  List<int> salt,
  int iterations,
  int length,
) {
  if (iterations < 1) throw ArgumentError.value(iterations, 'iterations');
  final hl = hash.outputLength;
  if (length < 1 || length > 0xffffffff * hl) {
    throw ArgumentError.value(length, 'length');
  }
  final prf = Hmac(hash, password);
  final out = Uint8List(length);
  final index = Uint8List(4);
  for (var i = 1, pos = 0; pos < length; i++) {
    store32BE(index, 0, i);
    var u =
        (prf.start()
              ..add(salt)
              ..add(index))
            .close();
    final t = Uint8List.fromList(u);
    for (var c = 1; c < iterations; c++) {
      u = prf.mac(u);
      for (var k = 0; k < hl; k++) {
        t[k] ^= u[k];
      }
    }
    final n = length - pos < hl ? length - pos : hl;
    out.setRange(pos, pos + n, t);
    pos += n;
    zeroize(t);
    zeroize(u);
  }
  return out;
}
