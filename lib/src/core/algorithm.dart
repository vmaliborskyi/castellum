// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// What every algorithm says about itself (doc/DESIGN.md, 1.2 rule 6).
library src.core.algorithm;

/// The kinds of blocks (doc/DESIGN.md, 1.1).
enum AlgorithmKind {
  aead,
  kem,
  signature,
  hash,
  mac,
  kdf,
  passwordKdf,
  random,

  /// Classical key agreement (X25519, X448, ECDH); compatibility only.
  keyAgreement,

  /// Public-key encryption (RSA-OAEP); compatibility only.
  publicKeyEncryption,
}

/// How an algorithm stands against a quantum computer.
enum QuantumSafety {
  /// Public-key algorithm a quantum computer would break (RSA, ECC).
  none,

  /// Symmetric or hash-based with a large enough key or output: Grover's
  /// algorithm only halves the security level.
  symmetric,

  /// A classical and a post-quantum algorithm together.
  hybrid,

  /// Post-quantum (FIPS 203, 204, 205).
  postQuantum,
}

/// Whether the core recommends an algorithm.
enum AlgorithmStatus {
  /// For new designs.
  recommended,

  /// Kept for working with existing systems (certificates, tokens, old
  /// data); only when the policy enables compatibility.
  compatibility,
}

/// The description of one algorithm.
final class AlgorithmInfo {
  /// Stable name, as in the standards where there is one
  /// (for example `AES-256-GCM-SIV`, `ML-KEM-768`, `MLDSA65-Ed25519-SHA512`).
  final String id;
  final AlgorithmKind kind;

  /// NIST security category 1–5 (0 when not defined).
  final int category;
  final QuantumSafety quantum;
  final AlgorithmStatus status;

  /// Standards that define it.
  final List<String> standards;

  /// Object identifier, where one is assigned.
  final String? oid;

  /// CycloneDX 1.6 `primitive` value (for the report).
  final String cbomPrimitive;

  const AlgorithmInfo(
    this.id,
    this.kind, {
    required this.category,
    required this.quantum,
    required this.status,
    required this.standards,
    required this.cbomPrimitive,
    this.oid,
  });

  @override
  String toString() => id;
}
