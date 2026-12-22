// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Keyless recipes of the safe API: key derivation, password hashing and
/// random bytes (doc/SAFE_API.md, sections 5 and 11).
library src.safe.kdf;

import 'dart:convert';
import 'dart:typed_data';

import '../foundation/os_random.dart';
import '../core/catalog.dart';
import '../core/contracts.dart';
import '../core/crypto.dart';

/// HKDF-SHA-512 (RFC 5869): keys from a high-entropy secret (not from a
/// password; use [PasswordHasher] for passwords).
abstract final class Kdf {
  static Future<Uint8List> derive(
    Uint8List secret, {
    required int length,
    Uint8List? salt,
    Uint8List? info,
    Crypto? crypto,
  }) async {
    if (length < 1 || length > 255 * 64) {
      throw ArgumentError.value(length, 'length');
    }
    return (crypto ?? Crypto.standard)
        .kdf(Algorithms.hkdfSha512.id)
        .derive(secret, salt: salt, info: info, length: length);
  }
}

/// Argon2id parameter sets (RFC 9106; memory in KiB).
enum PasswordHashing {
  /// 64 MiB, t = 3, p = 1: the default.
  argon2idModerate(65536, 3, 1),

  /// 19 MiB, t = 2, p = 1: the OWASP minimum, for weak devices.
  argon2idOwaspMin(19456, 2, 1),

  /// 256 MiB, t = 4, p = 1: for keys protecting stored data.
  argon2idStrong(262144, 4, 1);

  const PasswordHashing(this.memoryKiB, this.iterations, this.parallelism);
  final int memoryKiB, iterations, parallelism;
}

/// Password hashing for storing and verifying passwords, and keys from
/// passwords (Argon2id).
///
/// Argon2id comes from [crypto] (default [Crypto.standard]).
class PasswordHasher {
  final PasswordHashing parameters;
  final Crypto? crypto;
  const PasswordHasher([
    this.parameters = PasswordHashing.argon2idModerate,
    this.crypto,
  ]);

  Future<Uint8List> _argon2(
    String password,
    Uint8List salt,
    int m,
    int t,
    int p,
    int length,
  ) async {
    final pw = Uint8List.fromList(utf8.encode(password));
    try {
      return await (crypto ?? Crypto.standard)
          .passwordKdf(Algorithms.argon2id.id)
          .derive(
            pw,
            salt,
            PasswordKdfParameters(memoryKiB: m, iterations: t, parallelism: p),
            length: length,
            limits: PasswordKdfLimits(
              maxMemoryKiB: m,
              maxIterations: t,
              maxParallelism: p,
            ),
          );
    } finally {
      pw.fillRange(0, pw.length, 0);
    }
  }

  static String _b64(Uint8List b) => base64.encode(b).replaceAll('=', '');
  static Uint8List _unb64(String s) =>
      base64.decode(s.padRight((s.length + 3) ~/ 4 * 4, '='));

  /// A PHC string: `$argon2id$v=19$m=…,t=…,p=…$salt$hash` (32-byte hash,
  /// 16-byte random salt), readable by other Argon2 libraries.
  Future<String> hash(String password) async {
    final p = parameters;
    final salt = osRandomBytes(16);
    final h = await _argon2(
      password,
      salt,
      p.memoryKiB,
      p.iterations,
      p.parallelism,
      32,
    );
    return '\$argon2id\$v=19\$m=${p.memoryKiB},t=${p.iterations},'
        'p=${p.parallelism}\$${_b64(salt)}\$${_b64(h)}';
  }

  /// True if [password] matches [encoded]; constant-time comparison.
  /// Parameters above [maxMemoryKiB] / [maxIterations] are refused.
  Future<bool> verify(
    String password,
    String encoded, {
    int maxMemoryKiB = 1048576,
    int maxIterations = 16,
  }) async {
    final m = RegExp(
      r'^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)$',
    ).firstMatch(encoded);
    if (m == null) throw const FormatException('not an Argon2id PHC string');
    final mem = int.parse(m[1]!), t = int.parse(m[2]!), p = int.parse(m[3]!);
    if (mem < 8 ||
        mem > maxMemoryKiB ||
        t < 1 ||
        t > maxIterations ||
        p < 1 ||
        p > 255) {
      throw const FormatException('Argon2id parameters out of range');
    }
    final salt = _unb64(m[4]!), expected = _unb64(m[5]!);
    if (salt.length < 8 || expected.length < 16 || expected.length > 64) {
      throw const FormatException('Argon2id salt or hash length out of range');
    }
    if (mem < 8 * p) {
      throw const FormatException('Argon2id parameters out of range');
    }
    final h = await _argon2(password, salt, mem, t, p, expected.length);
    var d = 0;
    for (var i = 0; i < h.length; i++) {
      d |= h[i] ^ expected[i];
    }
    return d == 0;
  }

  /// A key of [length] bytes from [password] and [salt] (at least 16
  /// bytes; store it with the data).
  Future<Uint8List> deriveKey(
    String password,
    Uint8List salt, {
    required int length,
  }) async {
    if (salt.length < 16) throw ArgumentError('salt must be at least 16 bytes');
    final p = parameters;
    return _argon2(
      password,
      salt,
      p.memoryKiB,
      p.iterations,
      p.parallelism,
      length,
    );
  }
}

/// Random bytes from the operating system on every platform.
abstract final class SecureRandomBytes {
  static Uint8List next(int length) => osRandomBytes(length);
}
