// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Whether the long variants of the tests run: the environment variable
/// CASTELLUM_LONG=true on the VM (`dart test` has no -D option, so
/// `bool.fromEnvironment` cannot be set for it), or the compile-time
/// define for compilers that take one. Always false on the web otherwise.
library;

import 'src/env_stub.dart' if (dart.library.io) 'src/env_io.dart';

const bool _defined = bool.fromEnvironment('CASTELLUM_LONG');

/// True when the long variants of the tests should run.
final bool longTests = _defined || environmentFlag('CASTELLUM_LONG');
