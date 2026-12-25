// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Nanoseconds from performance.now() (dart2js and dart2wasm): in Node it
/// has sub-microsecond resolution, unlike Stopwatch under dart2js.
library;

import 'dart:js_interop';

@JS('performance.now')
external double _now();

double nowNs() => _now() * 1e6;
