// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Facts about the platform that are compile-time constants, so that each
/// compiler keeps only the code written for it.
library;

/// True where `int` is a 64-bit two's-complement integer (the Dart VM and
/// dart2wasm); false under dart2js, where `int` is a JavaScript number,
/// exact only below 2^53, and the bitwise operators work on 32 bits.
const bool wideInt = 9007199254740992 + 1 != 9007199254740992;

// Splitting numbers into high and low parts on secret data.
//
// dart2js compiles `x ~/ m` into a helper that branches on whether x fits
// in 32 bits, and `x % m` into one that branches on the result being 0 or
// positive. On secret values that is data-dependent timing. These helpers
// give the same results with plain arithmetic: on the VM and in wasm a
// shift, under dart2js a floating-point division by a power of two, which
// is exact below 2^53 (Math.floor of a quotient below 2^31 takes the same
// path for every value). `x & mask` is exact on every platform for
// 0 <= x < 2^53, because JavaScript's ToInt32 takes the value modulo 2^32.

/// x mod 2^32, for 0 <= x < 2^53.
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
int lo32(int x) => x & 0xffffffff;

/// floor(x / 2^32), for 0 <= x < 2^53.
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
int hi32(int x) => wideInt ? x >> 32 : (x / 4294967296).floor();

/// floor(x / base) where base == 2^bits, for 0 <= x < 2^53 and
/// bits <= 31.
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
int shrExact(int x, int bits, int base) =>
    wideInt ? x >> bits : (x / base).floor();
