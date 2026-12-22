// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// AEAD_XCHACHA20_POLY1305 (draft-irtf-cfrg-xchacha-03): ChaCha20-Poly1305
/// with 192-bit nonces, which can be chosen at random without a practical
/// risk of repetition. Built on lib/src/cipher.
library src.primitives.xchacha20_poly1305;

import 'dart:typed_data';

import '../cipher/aead.dart';
import '../cipher/chacha20.dart' as c;
import '../foundation/bytes.dart';

export '../cipher/aead.dart' show AuthenticationFailed;

/// HChaCha20(key, 16-byte nonce): a 32-byte subkey.
Uint8List hChaCha20(Uint8List key, Uint8List nonce16) =>
    c.hChaCha20(key, nonce16);

/// AEAD_XCHACHA20_POLY1305: 32-byte key, 24-byte nonce, 16-byte tag
/// appended to the ciphertext.
class XChaCha20Poly1305 {
  static const nonceLength = 24;
  static const tagLength = 16;
  final Uint8List _key;

  XChaCha20Poly1305(Uint8List key) : _key = Uint8List.fromList(key) {
    if (key.length != 32) throw ArgumentError('XChaCha20 key must be 32 bytes');
  }

  void _checkNonce(Uint8List nonce) {
    if (nonce.length != nonceLength) {
      throw ArgumentError('XChaCha20 nonce must be 24 bytes');
    }
  }

  Uint8List encrypt(Uint8List nonce, Uint8List plaintext, {Uint8List? aad}) {
    _checkNonce(nonce);
    return xchacha20Poly1305Seal(_key, nonce, plaintext, aad: aad ?? const []);
  }

  /// Throws [AuthenticationFailed] if authentication fails.
  Uint8List decrypt(Uint8List nonce, Uint8List ciphertext, {Uint8List? aad}) {
    _checkNonce(nonce);
    return xchacha20Poly1305Open(_key, nonce, ciphertext, aad: aad ?? const []);
  }

  void destroy() => zeroize(_key);
}
