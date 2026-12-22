// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Named, versioned algorithm choices of the safe API (doc/SAFE_API.md,
/// section 6). The two-byte id is part of the stored formats and never
/// changes meaning.
library src.safe.templates;

import 'errors.dart';

/// What a key set is for.
enum KeyKind { aead, streamingAead, deterministicAead, hybrid, signature, mac }

enum Template {
  aes256GcmSiv(0x0101, 'AES256_GCM_SIV', KeyKind.aead),
  xChaCha20Poly1305(0x0102, 'XCHACHA20_POLY1305', KeyKind.aead),
  aes256Gcm(0x0103, 'AES256_GCM', KeyKind.aead),
  aes256GcmHkdf1Mb(0x0201, 'AES256_GCM_HKDF_1MB', KeyKind.streamingAead),
  xChaCha20Poly1305Hkdf1Mb(
    0x0202,
    'XCHACHA20_POLY1305_HKDF_1MB',
    KeyKind.streamingAead,
  ),
  aes256GcmSivDeterministic(
    0x0301,
    'AES256_GCM_SIV_DETERMINISTIC',
    KeyKind.deterministicAead,
  ),
  hpkeXWingAes256Gcm(
    0x0401,
    'HPKE_XWING_HKDF_SHA256_AES256GCM',
    KeyKind.hybrid,
  ),
  hpkeMlKem1024P384Aes256Gcm(
    0x0402,
    'HPKE_MLKEM1024_P384_HKDF_SHA384_AES256GCM',
    KeyKind.hybrid,
  ),
  mlDsa65Ed25519(0x0501, 'MLDSA65_ED25519', KeyKind.signature),
  mlDsa87Ed448(0x0502, 'MLDSA87_ED448', KeyKind.signature),
  mlDsa87P384(0x0503, 'MLDSA87_P384', KeyKind.signature),
  hmacSha512256(0x0601, 'HMAC_SHA512_256', KeyKind.mac),
  kmac256(0x0602, 'KMAC256', KeyKind.mac);

  const Template(this.id, this.templateName, this.kind);

  /// Stored identifier.
  final int id;

  /// Name used in documentation and diagnostics.
  final String templateName;
  final KeyKind kind;

  static Template byId(int id) {
    for (final t in values) {
      if (t.id == id) return t;
    }
    throw UnsupportedTemplate('unknown template 0x${id.toRadixString(16)}');
  }
}

/// The recommended templates.
abstract final class Templates {
  static const aead = Template.aes256GcmSiv;
  static const streamingAead = Template.aes256GcmHkdf1Mb;
  static const deterministicAead = Template.aes256GcmSivDeterministic;
  static const hybrid = Template.hpkeXWingAes256Gcm;
  static const signature = Template.mlDsa65Ed25519;
  static const mac = Template.hmacSha512256;
}
