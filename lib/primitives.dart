// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Castellum's cryptographic primitives ("hazmat" layer, see
/// doc/SAFE_API.md): exact implementations of standard algorithms, with
/// their test vectors, for protocols and interoperability. Nonces, keys and
/// parameters are the caller's responsibility here; applications should use
/// `package:castellum/safe.dart`.
library primitives;

export 'src/primitives/xdh.dart';
export 'src/primitives/eddsa.dart';
export 'src/primitives/okp_keys.dart';
export 'src/primitives/aes_gcm_siv.dart';
export 'src/primitives/ml_kem.dart';
export 'src/primitives/ml_dsa.dart'
    hide
        mlDsaSignAttemptForTest,
        mlDsaZRowForTest,
        mlDsaHintRowForTest,
        mlDsaPackZForTest,
        mlDsaSkDecodeForTest;
export 'src/primitives/aes_gcm.dart';
export 'src/primitives/kem.dart';
export 'src/primitives/hpke.dart';
export 'src/primitives/composite_ml_dsa.dart';
export 'src/primitives/pq_keys.dart';
export 'src/primitives/xchacha20_poly1305.dart';
export 'src/foundation/os_random.dart' show RandomBytes, OsRandom;
