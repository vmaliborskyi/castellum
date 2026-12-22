// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// ChaCha20-Poly1305 (RFC 8439, section 2.8) and XChaCha20-Poly1305
/// (draft-irtf-cfrg-xchacha-03), one-shot: the tag is appended to the
/// ciphertext, and opening checks the whole tag in constant time before
/// any plaintext is produced.
library;

import 'dart:typed_data';

import '../foundation/bytes.dart';
import 'chacha20.dart';
import 'poly1305.dart';

/// The ciphertext or its associated data was not produced with this key
/// and nonce. Deliberately one exception for every kind of failure.
final class AuthenticationFailed implements Exception {
  const AuthenticationFailed();
  @override
  String toString() => 'AuthenticationFailed';
}

Uint8List _tag(Uint8List otk, List<int> aad, List<int> ct) {
  final p = Poly1305(otk);
  final pad = Uint8List(16);
  p.add(aad);
  p.add(Uint8List.sublistView(pad, 0, (16 - aad.length % 16) % 16));
  p.add(ct);
  p.add(Uint8List.sublistView(pad, 0, (16 - ct.length % 16) % 16));
  final lens = Uint8List(16);
  // len(aad) and len(ct) as 64-bit little-endian (below 2^53 here).
  store32LE(lens, 0, aad.length % 0x100000000);
  store32LE(lens, 4, aad.length ~/ 0x100000000);
  store32LE(lens, 8, ct.length % 0x100000000);
  store32LE(lens, 12, ct.length ~/ 0x100000000);
  p.add(lens);
  return p.close();
}

/// AEAD_CHACHA20_POLY1305: ciphertext || 16-byte tag.
Uint8List chacha20Poly1305Seal(
  List<int> key,
  List<int> nonce,
  List<int> plaintext, {
  List<int> aad = const [],
}) {
  final otk = Uint8List.sublistView(chacha20Block(key, 0, nonce), 0, 32);
  final ct = chacha20Xor(key, nonce, plaintext, counter: 1);
  final tag = _tag(otk, aad, ct);
  zeroize(otk);
  return concatBytes([ct, tag]);
}

/// The plaintext, or [AuthenticationFailed].
Uint8List chacha20Poly1305Open(
  List<int> key,
  List<int> nonce,
  List<int> sealed, {
  List<int> aad = const [],
}) {
  if (sealed.length < 16) throw const AuthenticationFailed();
  final n = sealed.length - 16;
  final ct = Uint8List.fromList(sealed.sublist(0, n));
  final otk = Uint8List.sublistView(chacha20Block(key, 0, nonce), 0, 32);
  final ok = ctEquals(_tag(otk, aad, ct), sealed.sublist(n));
  zeroize(otk);
  if (!ok) throw const AuthenticationFailed();
  return chacha20Xor(key, nonce, ct, counter: 1);
}

(Uint8List, Uint8List) _xkey(List<int> key, List<int> nonce) {
  if (nonce.length != 24) {
    throw ArgumentError('XChaCha20 nonce must be 24 bytes');
  }
  final sub = hChaCha20(key, nonce.sublist(0, 16));
  final n12 = Uint8List(12)..setRange(4, 12, nonce, 16);
  return (sub, n12);
}

/// AEAD_XCHACHA20_POLY1305: ciphertext || 16-byte tag.
Uint8List xchacha20Poly1305Seal(
  List<int> key,
  List<int> nonce,
  List<int> plaintext, {
  List<int> aad = const [],
}) {
  final (sub, n12) = _xkey(key, nonce);
  final out = chacha20Poly1305Seal(sub, n12, plaintext, aad: aad);
  zeroize(sub);
  return out;
}

/// The plaintext, or [AuthenticationFailed].
Uint8List xchacha20Poly1305Open(
  List<int> key,
  List<int> nonce,
  List<int> sealed, {
  List<int> aad = const [],
}) {
  final (sub, n12) = _xkey(key, nonce);
  try {
    return chacha20Poly1305Open(sub, n12, sealed, aad: aad);
  } finally {
    zeroize(sub);
  }
}
