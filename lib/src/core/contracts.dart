// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// The contracts of the kinds of blocks (doc/DESIGN.md, 1.1–1.2).
/// Every provider implements these; applications use them through
/// [Crypto], which checks policy and inputs and records what is used.
library src.core.contracts;

import 'dart:typed_data';

import 'algorithm.dart';
import 'keys.dart';

/// Every block describes its algorithm.
abstract interface class CryptoAlgorithm {
  AlgorithmInfo get info;
}

/// Authenticated encryption with associated data.
abstract interface class AeadAlgorithm implements CryptoAlgorithm {
  int get keyLength;
  int get nonceLength;
  int get tagLength;

  /// A new random key.
  Future<SecretKey> newKey();

  /// Ciphertext followed by the tag. The nonce must never repeat under one
  /// key except for AES-GCM-SIV, where repeating it reveals only whether
  /// two messages are equal.
  Future<Uint8List> seal(
    SecretKey key,
    Uint8List nonce,
    Uint8List plaintext, {
    Uint8List? aad,
  });

  /// The plaintext, or [DecryptionFailed] for every kind of bad input.
  Future<Uint8List> open(
    SecretKey key,
    Uint8List nonce,
    Uint8List ciphertext, {
    Uint8List? aad,
  });
}

/// Key encapsulation: the sender gets a shared secret and a ciphertext;
/// the holder of the private key gets the same secret from the ciphertext.
abstract interface class KemAlgorithm implements CryptoAlgorithm {
  int get publicKeyLength;
  int get ciphertextLength;
  int get sharedSecretLength;

  Future<KeyPair> generateKeyPair();

  /// The public key of [privateKey].
  Future<PublicKey> publicKeyOf(PrivateKey privateKey);

  Future<(Uint8List ciphertext, Uint8List sharedSecret)> encapsulate(
    PublicKey publicKey,
  );

  /// Never fails for a ciphertext of the right length (implicit
  /// rejection); a wrong length gives [DecryptionFailed].
  Future<Uint8List> decapsulate(PrivateKey privateKey, Uint8List ciphertext);
}

/// Digital signatures.
abstract interface class SignatureAlgorithm implements CryptoAlgorithm {
  Future<KeyPair> generateKeyPair();
  Future<PublicKey> publicKeyOf(PrivateKey privateKey);

  /// [context] is the application context of FIPS 204, RFC 8032 and
  /// RFC 10073 (at most 255 bytes); null means none.
  Future<Uint8List> sign(
    PrivateKey privateKey,
    Uint8List message, {
    Uint8List? context,
  });

  /// false for every kind of bad signature, key or message.
  Future<bool> verify(
    PublicKey publicKey,
    Uint8List message,
    Uint8List signature, {
    Uint8List? context,
  });
}

/// Hash functions and extendable-output functions.
abstract interface class HashAlgorithm implements CryptoAlgorithm {
  /// Default output length in bytes.
  int get outputLength;

  /// Whether [length] may differ from [outputLength] (SHAKE, TurboSHAKE).
  bool get extendableOutput;

  Future<Uint8List> digest(Uint8List data, {int? length});

  /// The digest of data that does not fit in memory.
  Future<Uint8List> digestStream(Stream<List<int>> data, {int? length});
}

/// Message authentication codes.
abstract interface class MacAlgorithm implements CryptoAlgorithm {
  int get keyLength;
  int get tagLength;
  Future<SecretKey> newKey();

  /// [customization] is the KMAC customization string (ignored by HMAC).
  /// [length] is the tag length in bytes, at least 16: HMAC truncates its
  /// output (RFC 2104, 5; at most [tagLength]); KMAC produces that length
  /// (the length is part of its input, so a 32-byte KMAC tag is not the
  /// start of a 64-byte one). Null means [tagLength].
  Future<Uint8List> compute(
    SecretKey key,
    Uint8List data, {
    Uint8List? customization,
    int? length,
  });

  /// Constant-time comparison; false for every bad tag.
  Future<bool> verify(
    SecretKey key,
    Uint8List data,
    Uint8List tag, {
    Uint8List? customization,
    int? length,
  });
}

/// Key derivation from key material (not from passwords).
abstract interface class KdfAlgorithm implements CryptoAlgorithm {
  Future<Uint8List> derive(
    Uint8List keyMaterial, {
    Uint8List? salt,
    Uint8List? info,
    required int length,
  });
}

/// A two-stage KDF (HKDF, RFC 5869) whose stages can be used apart, as
/// HPKE and other protocols need.
abstract interface class HkdfAlgorithm implements KdfAlgorithm {
  /// Length of the pseudorandom key (the hash length).
  int get hashLength;

  /// HKDF-Extract; an empty [salt] means a salt of zeros.
  Future<Uint8List> extract(Uint8List salt, Uint8List keyMaterial);

  /// HKDF-Expand; [length] at most 255 · [hashLength].
  Future<Uint8List> expand(Uint8List prk, Uint8List info, int length);
}

/// Cost parameters of a password-based key derivation. The meaning of
/// [memoryKiB] and [parallelism] depends on the algorithm: Argon2 uses
/// all three; scrypt uses memory = 128 · N · r and parallelism = p, with
/// [iterations] = log2 N; PBKDF2 uses only [iterations].
final class PasswordKdfParameters {
  final int memoryKiB;
  final int iterations;
  final int parallelism;
  const PasswordKdfParameters({
    this.memoryKiB = 0,
    required this.iterations,
    this.parallelism = 1,
  });
}

/// Work limits checked before any work (rule 8), so that parameters read
/// from a file cannot make the caller compute for hours.
final class PasswordKdfLimits {
  final int maxMemoryKiB;
  final int maxIterations;
  final int maxParallelism;
  const PasswordKdfLimits({
    this.maxMemoryKiB = 1 << 20,
    this.maxIterations = 10000000,
    this.maxParallelism = 16,
  });
}

abstract interface class PasswordKdfAlgorithm implements CryptoAlgorithm {
  Future<Uint8List> derive(
    Uint8List password,
    Uint8List salt,
    PasswordKdfParameters parameters, {
    required int length,
    PasswordKdfLimits limits,
  });
}

/// Random bytes for keys and nonces.
abstract interface class RandomAlgorithm implements CryptoAlgorithm {
  Future<Uint8List> bytes(int length);
}

/// Classical Diffie–Hellman key agreement. The result is the raw shared
/// secret; derive keys from it with a KDF. Compatibility only: in new
/// designs use a KEM (X-Wing, ML-KEM).
abstract interface class KeyAgreementAlgorithm implements CryptoAlgorithm {
  int get publicKeyLength;
  int get sharedSecretLength;
  Future<KeyPair> generateKeyPair();
  Future<PublicKey> publicKeyOf(PrivateKey privateKey);

  /// [KeyInvalid] for a peer key that is not on the curve, of small
  /// order, or gives an all-zero secret.
  Future<Uint8List> agree(PrivateKey privateKey, PublicKey peer);
}

/// Public-key encryption of short messages (keys). Compatibility only.
abstract interface class PublicKeyEncryptionAlgorithm
    implements CryptoAlgorithm {
  Future<KeyPair> generateKeyPair();
  Future<PublicKey> publicKeyOf(PrivateKey privateKey);
  Future<Uint8List> encrypt(
    PublicKey publicKey,
    Uint8List plaintext, {
    Uint8List? label,
  });

  /// The plaintext, or [DecryptionFailed] for every kind of bad input.
  Future<Uint8List> decrypt(
    PrivateKey privateKey,
    Uint8List ciphertext, {
    Uint8List? label,
  });
}

/// The formats of [KeyCodec].
enum KeyFormat {
  /// SubjectPublicKeyInfo (RFC 5280): Java `X509EncodedKeySpec`, OpenSSL
  /// `-pubout`, WebCrypto `spki`.
  spki,

  /// PKCS#8 PrivateKeyInfo (RFC 5208, RFC 5958): Java
  /// `PKCS8EncodedKeySpec`, WebCrypto `pkcs8`. ML-KEM and ML-DSA keys are
  /// written in the seed form.
  pkcs8,

  /// PKCS#8 EncryptedPrivateKeyInfo with a password (PBES2, RFC 8018).
  /// A format for exchange with other software, allowed only when the
  /// policy allows compatibility algorithms.
  encryptedPkcs8,

  /// SEC 1 ECPrivateKey (RFC 5915; OpenSSL "EC PRIVATE KEY").
  sec1,

  /// PKCS#1 RSAPublicKey / RSAPrivateKey (RFC 8017).
  pkcs1,

  /// The bytes the contracts use (doc/DESIGN.md, 1.1); the only
  /// format of the hybrid KEMs until they have a standard one.
  raw,
}

/// Reads and writes keys in standard formats. A key read from a file knows
/// its algorithm; where the file does not say it (RSA keys can be for
/// RSA-PSS or RSA-OAEP, EC keys for ECDSA or ECDH), [algorithm] says it.
abstract interface class KeyCodec {
  Future<Uint8List> encodePublicKey(
    PublicKey key, {
    KeyFormat format = KeyFormat.spki,
  });
  Future<PublicKey> decodePublicKey(
    Uint8List data, {
    KeyFormat format = KeyFormat.spki,
    AlgorithmInfo? algorithm,
  });
  Future<Uint8List> encodePrivateKey(
    PrivateKey key, {
    KeyFormat format = KeyFormat.pkcs8,
    String? password,
    int iterations = 600000,
  });
  Future<PrivateKey> decodePrivateKey(
    Uint8List data, {
    KeyFormat format = KeyFormat.pkcs8,
    AlgorithmInfo? algorithm,
    String? password,
    PasswordKdfLimits limits = const PasswordKdfLimits(),
  });

  /// PEM "PUBLIC KEY".
  Future<String> encodePublicKeyPem(PublicKey key);

  /// Reads the first "PUBLIC KEY" or "RSA PUBLIC KEY" block.
  Future<PublicKey> decodePublicKeyPem(String pem, {AlgorithmInfo? algorithm});

  /// PEM "PRIVATE KEY", or "ENCRYPTED PRIVATE KEY" with a [password].
  Future<String> encodePrivateKeyPem(
    PrivateKey key, {
    String? password,
    int iterations = 600000,
  });

  /// Reads the first "ENCRYPTED PRIVATE KEY", "PRIVATE KEY",
  /// "EC PRIVATE KEY" or "RSA PRIVATE KEY" block.
  Future<PrivateKey> decodePrivateKeyPem(
    String pem, {
    AlgorithmInfo? algorithm,
    String? password,
    PasswordKdfLimits limits = const PasswordKdfLimits(),
  });
}
