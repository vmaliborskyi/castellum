// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// The boundary between bytes and BigInt.
///
/// BigInt is not constant time, so secret values are kept as fixed-length
/// limbs (math/ct_mod.dart) and converted here only where a public API
/// takes or returns a BigInt, or for public values.
library;

import 'dart:typed_data';

/// The unsigned big-endian value of [bytes] (empty means zero).
BigInt bigIntFromBytes(List<int> bytes) {
  if (bytes.isEmpty) return BigInt.zero;
  final hex = StringBuffer();
  for (final b in bytes) {
    hex.write((b & 0xff).toRadixString(16).padLeft(2, '0'));
  }
  return BigInt.parse(hex.toString(), radix: 16);
}

/// [x] as unsigned big-endian bytes: the shortest form (zero is one zero
/// byte), or exactly [length] bytes, left-padded with zeros. Throws
/// [ArgumentError] for a negative [x] or one that does not fit.
Uint8List bigIntToBytes(BigInt x, [int? length]) {
  if (x.isNegative) throw ArgumentError('negative value');
  final n = x == BigInt.zero ? 1 : (x.bitLength + 7) >> 3;
  final len = length ?? n;
  if (n > len && x != BigInt.zero) {
    throw ArgumentError('value needs $n bytes, more than $len');
  }
  final out = Uint8List(len);
  var hex = x.toRadixString(16);
  if (hex.length.isOdd) hex = '0$hex';
  final m = hex.length >> 1;
  for (var i = 0; i < m; i++) {
    out[len - m + i] = int.parse(hex.substring(2 * i, 2 * i + 2), radix: 16);
  }
  return out;
}
