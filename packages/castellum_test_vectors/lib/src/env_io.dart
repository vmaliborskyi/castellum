// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

import 'dart:io';

/// True if the environment variable [name] is 'true' or '1'.
bool environmentFlag(String name) {
  final v = Platform.environment[name];
  return v == 'true' || v == '1';
}
