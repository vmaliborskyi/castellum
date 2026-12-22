// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// A small strict DER reader and writer for key encodings.
///
/// Strict means: definite lengths in the shortest form, minimal INTEGER
/// and OBJECT IDENTIFIER encodings, BIT STRINGs of whole bytes, and no
/// data left over. Key formats are attacker-controlled input; a lenient
/// parser lets several byte strings stand for one key (or a key with
/// garbage appended), which breaks signatures over keys, key IDs and
/// pinning.
library src.keys.der;

import 'dart:typed_data';

/// The input is not a valid encoding of a key of a supported kind.
class KeyEncodingException implements Exception {
  final String message;
  KeyEncodingException(this.message);
  @override
  String toString() => 'KeyEncodingException: $message';
}

/// A password-protected key could not be decrypted: a wrong password or
/// damaged data (they cannot be told apart).
/// A well-formed key on a curve this library does not have (the core
/// keeps P-256, P-384 and P-521).
class KeyCurveUnsupportedException extends KeyEncodingException {
  KeyCurveUnsupportedException(super.message);
  @override
  String toString() => 'KeyCurveUnsupportedException: $message';
}

class KeyDecryptionException extends KeyEncodingException {
  KeyDecryptionException(super.message);
  @override
  String toString() => 'KeyDecryptionException: $message';
}

Never _bad(String m) => throw KeyEncodingException(m);

const tagInteger = 0x02;
const tagBitString = 0x03;
const tagOctetString = 0x04;
const tagNull = 0x05;
const tagOid = 0x06;
const tagSequence = 0x30;

class DerReader {
  final Uint8List _b;
  int _pos;
  final int _end;

  DerReader(Uint8List bytes) : _b = bytes, _pos = 0, _end = bytes.length;

  DerReader._(this._b, this._pos, this._end);

  bool get isEmpty => _pos == _end;

  /// Tag of the next element, or -1 at the end.
  int get nextTag => isEmpty ? -1 : _b[_pos];

  void expectEnd() {
    if (!isEmpty) _bad('unexpected data after the end');
  }

  /// Reads one element with [tag]; returns the bounds of its contents.
  (int, int) _element(int tag) {
    if (_pos + 2 > _end) _bad('truncated');
    if (_b[_pos] != tag) {
      _bad(
        'expected tag 0x${tag.toRadixString(16)}, '
        'found 0x${_b[_pos].toRadixString(16)}',
      );
    }
    var p = _pos + 1;
    var len = _b[p++];
    if (len & 0x80 != 0) {
      final n = len & 0x7f;
      if (n == 0) _bad('indefinite length');
      if (n > 4) _bad('length too long');
      if (p + n > _end) _bad('truncated');
      if (_b[p] == 0) _bad('non-minimal length');
      len = 0;
      for (var i = 0; i < n; i++) {
        len = len * 256 + _b[p++];
      }
      if (len < 0x80) _bad('non-minimal length');
    }
    if (len > _end - p) _bad('truncated');
    _pos = p + len;
    return (p, p + len);
  }

  Uint8List _contents(int tag) {
    final (s, e) = _element(tag);
    return Uint8List.sublistView(_b, s, e);
  }

  DerReader sequence() {
    final (s, e) = _element(tagSequence);
    return DerReader._(_b, s, e);
  }

  /// Reads a context-specific constructed element [n] ([0], [1], ...).
  DerReader explicit(int n) {
    final (s, e) = _element(0xa0 | n);
    return DerReader._(_b, s, e);
  }

  /// Reads a context-specific primitive element [n] (IMPLICIT tagging).
  Uint8List implicitPrimitive(int n) => _contents(0x80 | n);

  BigInt integer() {
    final c = _contents(tagInteger);
    if (c.isEmpty) _bad('empty INTEGER');
    if (c.length > 1 &&
        ((c[0] == 0 && c[1] & 0x80 == 0) ||
            (c[0] == 0xff && c[1] & 0x80 != 0))) {
      _bad('non-minimal INTEGER');
    }
    var v = BigInt.zero;
    for (final x in c) {
      v = (v << 8) | BigInt.from(x);
    }
    if (c[0] & 0x80 != 0) v -= BigInt.one << (8 * c.length);
    return v;
  }

  /// A non-negative INTEGER that fits a Dart int on every platform.
  int smallInteger({int max = 0x7fffffff}) {
    final v = integer();
    if (v.isNegative || v > BigInt.from(max)) _bad('INTEGER out of range');
    return v.toInt();
  }

  String oid() {
    final c = _contents(tagOid);
    if (c.isEmpty) _bad('empty OBJECT IDENTIFIER');
    final parts = <int>[];
    var v = 0;
    var start = true;
    for (var i = 0; i < c.length; i++) {
      if (start && c[i] == 0x80) _bad('non-minimal OBJECT IDENTIFIER');
      if (v > 0x3fffffff) _bad('OBJECT IDENTIFIER arc too large');
      v = v * 128 + (c[i] & 0x7f);
      start = c[i] & 0x80 == 0;
      if (start) {
        parts.add(v);
        v = 0;
      }
    }
    if (!start) _bad('truncated OBJECT IDENTIFIER');
    final first = parts[0];
    final head = first < 40
        ? [0, first]
        : first < 80
        ? [1, first - 40]
        : [2, first - 80];
    return [...head, ...parts.skip(1)].join('.');
  }

  void nullValue() {
    if (_contents(tagNull).isNotEmpty) _bad('NULL with contents');
  }

  Uint8List octetString() => _contents(tagOctetString);

  /// A BIT STRING of whole bytes (no unused bits).
  Uint8List bitString() {
    final c = _contents(tagBitString);
    if (c.isEmpty) _bad('empty BIT STRING');
    if (c[0] != 0) _bad('BIT STRING with unused bits');
    return Uint8List.sublistView(c, 1);
  }

  /// The raw bytes of the next element (tag, length, contents).
  Uint8List rawElement(int tag) {
    final start = _pos;
    _element(tag);
    return Uint8List.sublistView(_b, start, _pos);
  }
}

class Der {
  static Uint8List _tlv(int tag, List<int> contents) {
    final n = contents.length;
    final b = BytesBuilder(copy: false)..addByte(tag);
    if (n < 0x80) {
      b.addByte(n);
    } else {
      final len = <int>[];
      var v = n;
      while (v > 0) {
        len.insert(0, v & 0xff);
        v >>= 8;
      }
      b.addByte(0x80 | len.length);
      b.add(len);
    }
    b.add(contents);
    return b.toBytes();
  }

  static Uint8List sequence(List<Uint8List> items) =>
      _tlv(tagSequence, [for (final i in items) ...i]);

  static Uint8List explicit(int n, Uint8List inner) => _tlv(0xa0 | n, inner);

  static Uint8List integer(BigInt v) {
    if (v.isNegative) throw ArgumentError('negative INTEGER not supported');
    final bytes = <int>[];
    var x = v;
    do {
      bytes.insert(0, (x & BigInt.from(0xff)).toInt());
      x >>= 8;
    } while (x > BigInt.zero);
    if (bytes[0] & 0x80 != 0) bytes.insert(0, 0);
    return _tlv(tagInteger, bytes);
  }

  static Uint8List smallInteger(int v) => integer(BigInt.from(v));

  static Uint8List oid(String dotted) {
    final arcs = dotted.split('.').map(int.parse).toList();
    final values = [arcs[0] * 40 + arcs[1], ...arcs.skip(2)];
    final out = <int>[];
    for (final v in values) {
      final groups = <int>[v & 0x7f];
      var x = v >> 7;
      while (x > 0) {
        groups.insert(0, 0x80 | (x & 0x7f));
        x >>= 7;
      }
      out.addAll(groups);
    }
    return _tlv(tagOid, out);
  }

  static Uint8List nullValue() => Uint8List.fromList([tagNull, 0]);

  static Uint8List octetString(List<int> b) => _tlv(tagOctetString, b);

  static Uint8List bitString(List<int> b) => _tlv(tagBitString, [0, ...b]);
}
