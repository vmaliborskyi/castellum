// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// 32-bit word arithmetic that gives the same result on the VM, dart2wasm
/// and dart2js. Inputs and outputs are in 0 .. 2^32 - 1.
library;

/// (a + b) mod 2^32. The sum is below 2^33, exact everywhere.
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
int add32(int a, int b) => (a + b) & 0xffffffff;

/// [x] rotated left by [n] bits, 0 < n < 32.
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
int rotl32(int x, int n) => ((x << n) | (x >>> (32 - n))) & 0xffffffff;

/// [x] rotated right by [n] bits, 0 < n < 32.
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
int rotr32(int x, int n) => ((x >>> n) | (x << (32 - n))) & 0xffffffff;
