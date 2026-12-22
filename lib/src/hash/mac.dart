// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// HMAC (FIPS 198-1, RFC 2104) and KMAC (NIST SP 800-185, section 4).
library;

import 'dart:convert';
import 'dart:typed_data';

import '../foundation/bytes.dart';
import 'hash.dart';
import 'sha3.dart';

/// HMAC over [hash] with a fixed key. The keyed inner and outer states are
/// computed once and cloned for every message.
final class Hmac {
  final Hash hash;
  final HashSink _inner, _outer;

  Hmac._(this.hash, this._inner, this._outer);

  /// FIPS 198-1, 4: a key longer than the block is hashed first; the key is
  /// then padded with zeros to the block length.
  factory Hmac(Hash hash, List<int> key) {
    final b = hash.blockLength;
    final k0 = Uint8List(b);
    k0.setAll(0, key.length > b ? hash.digest(key) : key);
    final ipad = Uint8List(b), opad = Uint8List(b);
    for (var i = 0; i < b; i++) {
      ipad[i] = k0[i] ^ 0x36;
      opad[i] = k0[i] ^ 0x5c;
    }
    final inner = hash.start()..add(ipad);
    final outer = hash.start()..add(opad);
    zeroize(k0);
    zeroize(ipad);
    zeroize(opad);
    return Hmac._(hash, inner, outer);
  }

  int get tagLength => hash.outputLength;

  /// An incremental computation; [HmacSink.close] gives the tag.
  HmacSink start() => HmacSink._(_inner.clone(), _outer);

  /// The tag of [data].
  Uint8List mac(List<int> data) => (start()..add(data)).close();
}

final class HmacSink {
  final HashSink _inner;
  final HashSink _outer;
  HmacSink._(this._inner, this._outer);

  void add(List<int> data) => _inner.add(data);

  Uint8List close() => (_outer.clone()..add(_inner.close())).close();
}

/// KMAC128 and KMAC256 (SP 800-185, 4.3): cSHAKE with the name "KMAC",
/// the key bytepadded in front and the output length in bits behind.
Uint8List kmac(
  int bits,
  List<int> key,
  List<int> data, {
  required int length,
  List<int> customization = const [],
}) {
  if (length < 0) throw ArgumentError.value(length, 'length');
  final x = CShake(bits, n: ascii.encode('KMAC'), s: customization).start();
  final rate = bits == 128 ? 168 : 136;
  x.add(bytepad(encodeString(key), rate));
  x.add(data);
  x.add(rightEncode(8 * length));
  return x.read(length);
}
