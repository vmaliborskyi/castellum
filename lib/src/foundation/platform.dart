// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Facts about the platform that are compile-time constants, so that each
/// compiler keeps only the code written for it.
library;

/// True where `int` is a 64-bit two's-complement integer (the Dart VM and
/// dart2wasm); false under dart2js, where `int` is a JavaScript number,
/// exact only below 2^53, and the bitwise operators work on 32 bits.
const bool wideInt = 9007199254740992 + 1 != 9007199254740992;
