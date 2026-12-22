// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// The interfaces of our hash functions and extendable-output functions.
///
/// They are deliberately small: a function gives a sink, the sink takes
/// bytes and gives the result. A sink can be cloned, so that HMAC and
/// PBKDF2 compute the keyed inner and outer states once.
library;

import 'dart:typed_data';

/// An incremental hash computation.
abstract interface class HashSink {
  /// Adds [data] (bytes 0..255).
  void add(List<int> data);

  /// The digest. The sink cannot be used afterwards.
  Uint8List close();

  /// An independent copy of the current state.
  HashSink clone();
}

/// A hash function with a fixed output length.
abstract interface class Hash {
  String get name;

  /// Output length in bytes.
  int get outputLength;

  /// Input block length in bytes (for HMAC).
  int get blockLength;

  HashSink start();
}

extension HashDigest on Hash {
  /// The digest of [data].
  Uint8List digest(List<int> data) => (start()..add(data)).close();
}

/// An incremental extendable-output computation.
abstract interface class XofSink {
  /// Adds [data]; not allowed after the first [read].
  void add(List<int> data);

  /// The next [length] bytes of output.
  Uint8List read(int length);
}

/// An extendable-output function (SHAKE, cSHAKE, TurboSHAKE).
abstract interface class Xof {
  String get name;

  /// Rate in bytes (block size of the sponge).
  int get rate;

  XofSink start();
}

extension XofDigest on Xof {
  /// The first [length] bytes of output for [data].
  Uint8List digest(List<int> data, int length) =>
      (start()..add(data)).read(length);
}
