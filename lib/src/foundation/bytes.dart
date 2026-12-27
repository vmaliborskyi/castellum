// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Byte-level helpers shared by every algorithm: word loads and stores in
/// both byte orders, concatenation, XOR, and the constant-time comparison
/// and selection used on secret data.
///
/// The word functions keep values in 0 .. 2^32 - 1 on every platform. Under
/// dart2js the bitwise operators already work on 32 bits; on the VM and in
/// dart2wasm the final `& 0xffffffff` removes everything above bit 31.
library;

import 'dart:typed_data';

/// The 32-bit word stored big-endian at [offset].
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
int load32BE(List<int> b, int offset) =>
    ((b[offset] << 24) |
        (b[offset + 1] << 16) |
        (b[offset + 2] << 8) |
        b[offset + 3]) &
    0xffffffff;

/// The 32-bit word stored little-endian at [offset].
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
int load32LE(List<int> b, int offset) =>
    (b[offset] |
        (b[offset + 1] << 8) |
        (b[offset + 2] << 16) |
        (b[offset + 3] << 24)) &
    0xffffffff;

/// Stores the low 32 bits of [v] big-endian at [offset].
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
void store32BE(Uint8List b, int offset, int v) {
  b[offset] = (v >>> 24) & 0xff;
  b[offset + 1] = (v >>> 16) & 0xff;
  b[offset + 2] = (v >>> 8) & 0xff;
  b[offset + 3] = v & 0xff;
}

/// Stores the low 32 bits of [v] little-endian at [offset].
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
void store32LE(Uint8List b, int offset, int v) {
  b[offset] = v & 0xff;
  b[offset + 1] = (v >>> 8) & 0xff;
  b[offset + 2] = (v >>> 16) & 0xff;
  b[offset + 3] = (v >>> 24) & 0xff;
}

/// The parts one after another, as a new list.
Uint8List concatBytes(List<List<int>> parts) {
  var n = 0;
  for (final p in parts) {
    n += p.length;
  }
  final out = Uint8List(n);
  var i = 0;
  for (final p in parts) {
    out.setRange(i, i + p.length, p);
    i += p.length;
  }
  return out;
}

/// a XOR b, as a new list; the lengths must be equal.
Uint8List xorBytes(List<int> a, List<int> b) {
  if (a.length != b.length) {
    throw ArgumentError('lengths differ: ${a.length} and ${b.length}');
  }
  final out = Uint8List(a.length);
  for (var i = 0; i < a.length; i++) {
    out[i] = (a[i] ^ b[i]) & 0xff;
  }
  return out;
}

/// Whether [a] and [b] hold the same bytes. The time depends on the length
/// (which is public) but not on where or whether the contents differ.
bool ctEquals(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return (diff & 0xff) == 0;
}

/// [a] if [flag] is 1, [b] if it is 0, as a new list, without branching on
/// [flag]; the lengths must be equal.
Uint8List ctSelect(int flag, List<int> a, List<int> b) {
  if (a.length != b.length) {
    throw ArgumentError('lengths differ: ${a.length} and ${b.length}');
  }
  final mask = (-flag) & 0xff;
  final out = Uint8List(a.length);
  for (var i = 0; i < a.length; i++) {
    out[i] = b[i] ^ ((a[i] ^ b[i]) & mask);
  }
  return out;
}

/// 1 if [a] == [b], else 0, for a and b in 0 .. 65535, without branching.
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
int ctEqualInt(int a, int b) => 1 - (((a ^ b) + 0xffff) >> 16);

/// 1 if [x] < 0, else 0, for -2^31 <= x < 2^31, without branching in any
/// compiler.
///
/// The usual idiom `(x >> 31) & 1` is branch-free on the VM and in wasm,
/// but dart2js compiles `x >> k` into a helper that first tests `x > 0`, so
/// on the web its time would depend on the sign of x. With the sign bit
/// taken by `&` first, dart2js knows the value is non-negative and emits a
/// plain JavaScript `>>>`.
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
int ctIsNegative(int x) => (x & 0x80000000) >> 31;

/// x >> k for 0 <= x < 2^31, without branching in any compiler (see
/// [ctIsNegative]: under dart2js a plain `x >> k` tests `x > 0` first).
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
int ctShr(int x, int k) => (x & 0x7fffffff) >> k;

/// Overwrites [b] with zeros (for secrets that are no longer needed).
void zeroize(List<int> b) => b.fillRange(0, b.length, 0);
