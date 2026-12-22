// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// AES-CBC with PKCS #7 padding (NIST SP 800-38A, 6.2; RFC 5652, 6.3),
/// only for the PBES2 encryption of PKCS #8 private keys (RFC 8018), which
/// OpenSSL, Java and .NET read. CBC is not authenticated: everything else
/// uses an AEAD.
library;

import 'dart:typed_data';

import '../foundation/bytes.dart';
import 'aead.dart' show AuthenticationFailed;
import 'aes.dart';

/// AES-CBC encryption of [plaintext] padded with PKCS #7.
Uint8List aesCbcEncrypt(List<int> key, List<int> iv, List<int> plaintext) {
  if (iv.length != 16) throw ArgumentError('CBC IV must be 16 bytes');
  final aes = Aes(key);
  final pad = 16 - plaintext.length % 16;
  final data = Uint8List(plaintext.length + pad)
    ..setAll(0, plaintext)
    ..fillRange(plaintext.length, plaintext.length + pad, pad);
  final out = Uint8List(data.length);
  final x = Uint8List.fromList(iv);
  for (var off = 0; off < data.length; off += 16) {
    for (var i = 0; i < 16; i++) {
      x[i] ^= data[off + i];
    }
    aes.encryptBlock(x, 0, out, off);
    x.setRange(0, 16, out, off);
  }
  aes.destroy();
  zeroize(data);
  return out;
}

/// AES-CBC decryption; the padding is checked without branching on its
/// content, and every failure is the same [AuthenticationFailed].
Uint8List aesCbcDecrypt(List<int> key, List<int> iv, List<int> ciphertext) {
  if (iv.length != 16) throw ArgumentError('CBC IV must be 16 bytes');
  if (ciphertext.isEmpty || ciphertext.length % 16 != 0) {
    throw const AuthenticationFailed();
  }
  final aes = Aes(key);
  // Every block is decrypted independently (two at a time), then XORed with
  // the ciphertext block before it.
  final out = Uint8List(ciphertext.length);
  aes.decryptBlocks(ciphertext, 0, out, 0, ciphertext.length >> 4);
  aes.destroy();
  for (var i = 0; i < 16; i++) {
    out[i] ^= iv[i];
  }
  for (var i = 16; i < out.length; i++) {
    out[i] ^= ciphertext[i - 16];
  }
  // pad in 1..16 and the last pad bytes all equal to pad, computed with
  // arithmetic only (pad is 0..255; `>> 8` of a negative difference is
  // -1, of a non-negative one below 256 is 0).
  final n = out.length, pad = out[n - 1];
  var bad = ctEqualInt(pad, 0) | (((16 - pad) >> 8) & 1);
  for (var i = 1; i <= 16; i++) {
    final inPad = 1 - (((pad - i) >> 8) & 1); // 1 when i <= pad
    bad |= inPad & (1 - ctEqualInt(out[n - i], pad));
  }
  if (bad != 0) {
    zeroize(out);
    throw const AuthenticationFailed();
  }
  return out.sublist(0, n - pad);
}
