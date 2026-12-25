// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Nanoseconds from a monotonic clock (VM and AOT): Stopwatch ticks.
library;

final Stopwatch _sw = Stopwatch()..start();
final double _ns = 1e9 / _sw.frequency;

double nowNs() => _sw.elapsedTicks * _ns;
