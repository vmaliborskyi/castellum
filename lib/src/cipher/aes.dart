// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// AES-128, AES-192, AES-256 (FIPS 197) in constant time, bit-sliced.
///
/// Several blocks are processed at once: the state is held as eight
/// planes, plane b has bit b of every byte, the byte of row r and column c
/// of block k at bit 16k + 4r + c. Planes are 64-bit ints on the VM and
/// dart2wasm (four 16-bit lanes, four blocks) and 32-bit words under
/// dart2js (two lanes), chosen at compile time ([wideInt]); unused lanes
/// of a partial group are ignored. In this form:
/// - SubBytes is the Boyar–Peralta circuit (aes_sbox.g.dart), applied to
///   all 16 bytes at once with AND and XOR only;
/// - ShiftRows rotates the 4-bit row of each plane;
/// - MixColumns combines a plane with the plane's rows moved up by one,
///   two and three (FIPS 197, 5.1.3) and multiplies by x per plane;
/// - InvMixColumns is MixColumns after a(x) ^= 4·(a_r ^ a_{r+2}) per
///   column (the factorisation of the inverse matrix).
/// No table is indexed and no branch depends on the key or the data.
library;

import 'dart:typed_data';

import '../foundation/bytes.dart';
import '../foundation/platform.dart';
import 'aes_sbox.g.dart';

/// Blocks per pass.
const int _lanes = wideInt ? 4 : 2;

// A 16-bit pattern repeated in every lane.
const int _rep = wideInt ? 0x0001000100010001 : 0x00010001;

// Per lane: the bits that stay in the lane after a shift right by 4n
// (_lo[n]) or left by 16 - 4n (_hi[n]).
const List<int> _lo = [
  0xffff * _rep,
  0x0fff * _rep,
  0x00ff * _rep,
  0x000f * _rep,
];
const List<int> _hi = [0, 0xf000 * _rep, 0xff00 * _rep, 0xfff0 * _rep];
const int _nib = 0x000f * _rep;

// Planes as typed lists of one concrete type per platform, so that the
// compiler reads them directly: a read through an interface of unknown
// type returns a boxed integer on the VM, and a 64-bit plane that does not
// fit a small integer would cost an allocation that depends on the key.
List<int> _planes([int n = 8]) => wideInt ? Int64List(n) : Uint32List(n);

@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
void _sub(List<int> p) =>
    wideInt ? sbox64(p as Int64List) : sbox(p as Uint32List);

void _invSub(List<int> p) =>
    wideInt ? invSbox64(p as Int64List) : invSbox(p as Uint32List);

/// One AES key, ready to encrypt and decrypt single blocks.
final class Aes {
  /// 10, 12 or 14.
  final int rounds;
  final List<int> _rk; // round keys as planes, in every lane: 8 per round
  final List<int> _p = _planes();

  Aes._(this.rounds, this._rk);

  /// [key] of 16, 24 or 32 bytes.
  factory Aes(List<int> key) {
    final nk = key.length ~/ 4;
    if (key.length != 16 && key.length != 24 && key.length != 32) {
      throw ArgumentError('AES key must be 16, 24 or 32 bytes');
    }
    final nr = nk + 6;
    // FIPS 197, 5.2: KeyExpansion, words as 4 bytes.
    final w = Uint8List(16 * (nr + 1));
    w.setRange(0, key.length, key);
    final temp = Uint8List(4);
    var rcon = 1;
    for (var i = nk; i < 4 * (nr + 1); i++) {
      temp.setRange(0, 4, w, 4 * (i - 1));
      if (i % nk == 0) {
        // RotWord, SubWord, XOR Rcon[i / Nk]
        final t0 = temp[0];
        temp.setRange(0, 3, temp, 1);
        temp[3] = t0;
        _subWord(temp);
        temp[0] ^= rcon;
        rcon = (rcon << 1) ^ (0x11b & -(rcon >> 7)); // public value
      } else if (nk > 6 && i % nk == 4) {
        _subWord(temp);
      }
      for (var j = 0; j < 4; j++) {
        w[4 * i + j] = w[4 * (i - nk) + j] ^ temp[j];
      }
    }
    final rk = _planes(8 * (nr + 1));
    final p = _planes();
    for (var r = 0; r <= nr; r++) {
      p.fillRange(0, 8, 0);
      for (var lane = 0; lane < _lanes; lane++) {
        _slice(w, 16 * r, p, 16 * lane);
      }
      rk.setRange(8 * r, 8 * r + 8, p);
    }
    p.fillRange(0, 8, 0);
    zeroize(w);
    zeroize(temp);
    return Aes._(nr, rk);
  }

  // SubWord on four bytes, through the same circuit.
  static void _subWord(Uint8List t) {
    final p = Uint32List(8);
    for (var k = 0; k < 4; k++) {
      for (var b = 0; b < 8; b++) {
        p[b] |= ((t[k] >> b) & 1) << k;
      }
    }
    sbox(p);
    for (var k = 0; k < 4; k++) {
      var v = 0;
      for (var b = 0; b < 8; b++) {
        v |= ((p[b] >> k) & 1) << b;
      }
      t[k] = v;
    }
    zeroize(p);
  }

  // Byte k of a block is row k % 4, column k ~/ 4 (FIPS 197, 3.4).
  // Adds the block at [off] to lane [lane] (0 or 16) of cleared planes.
  static void _slice(List<int> b, int off, List<int> p, int lane) {
    for (var k = 0; k < 16; k++) {
      final v = b[off + k];
      final pos = lane + 4 * (k & 3) + (k >> 2);
      for (var bit = 0; bit < 8; bit++) {
        p[bit] |= ((v >> bit) & 1) << pos;
      }
    }
  }

  static void _unslice(List<int> p, Uint8List out, int off, int lane) {
    for (var k = 0; k < 16; k++) {
      final pos = lane + 4 * (k & 3) + (k >> 2);
      var v = 0;
      for (var bit = 0; bit < 8; bit++) {
        v |= ((p[bit] >>> pos) & 1) << bit;
      }
      out[off + k] = v;
    }
  }

  @pragma('vm:prefer-inline')
  @pragma('dart2js:prefer-inline')
  void _addRoundKey(List<int> p, int round) {
    final k = _rk, off = 8 * round;
    for (var i = 0; i < 8; i++) {
      p[i] ^= k[off + i];
    }
  }

  // Row r (bits 4r .. 4r+3) rotated so that column c takes column
  // (c + r) mod 4 (ShiftRows), or the other way (InvShiftRows).
  @pragma('vm:prefer-inline')
  @pragma('dart2js:prefer-inline')
  static int _shiftRows(int w, bool inverse) {
    var out = w & _nib;
    for (var r = 1; r < 4; r++) {
      final nib = (w >>> (4 * r)) & _nib; // row r of every lane
      final s = inverse ? 4 - r : r;
      out |= (((nib >>> s) | (nib << (4 - s))) & _nib) << (4 * r);
    }
    return out;
  }

  // Row r takes row r + n (mod 4), n = 1, 2, 3, in each lane.
  @pragma('vm:prefer-inline')
  @pragma('dart2js:prefer-inline')
  static int _rows(int w, int n) =>
      ((w >>> (4 * n)) & _lo[n]) | ((w << (16 - 4 * n)) & _hi[n]);

  // Multiplication by x in GF(2^8) mod x^8 + x^4 + x^3 + x + 1, on planes.
  @pragma('vm:prefer-inline')
  @pragma('dart2js:prefer-inline')
  static void _xtime(List<int> x) {
    final hi = x[7];
    x[7] = x[6];
    x[6] = x[5];
    x[5] = x[4];
    x[4] = x[3] ^ hi;
    x[3] = x[2] ^ hi;
    x[2] = x[1];
    x[1] = x[0] ^ hi;
    x[0] = hi;
  }

  final List<int> _t = _planes();

  // s'_r = 2(s_r ^ s_{r+1}) ^ s_{r+1} ^ s_{r+2} ^ s_{r+3}.
  void _mixColumns(List<int> p) {
    final t = _t;
    for (var i = 0; i < 8; i++) {
      t[i] = p[i] ^ _rows(p[i], 1);
    }
    _xtime(t);
    for (var i = 0; i < 8; i++) {
      final a = p[i];
      p[i] = t[i] ^ _rows(a, 1) ^ _rows(a, 2) ^ _rows(a, 3);
    }
  }

  // a_r ^= 4(a_r ^ a_{r+2}), then MixColumns.
  void _invMixColumns(List<int> p) {
    final t = _t;
    for (var i = 0; i < 8; i++) {
      t[i] = p[i] ^ _rows(p[i], 2);
    }
    _xtime(t);
    _xtime(t);
    for (var i = 0; i < 8; i++) {
      p[i] ^= t[i];
    }
    _mixColumns(p);
  }

  /// Encrypts the 16 bytes of [input] at [inOff] into [out] at [outOff]
  /// (FIPS 197, 5.1).
  void encryptBlock(List<int> input, int inOff, Uint8List out, int outOff) =>
      encryptBlocks(input, inOff, out, outOff, 1);

  /// Decrypts one block (FIPS 197, 5.3: the inverse cipher).
  void decryptBlock(List<int> input, int inOff, Uint8List out, int outOff) =>
      decryptBlocks(input, inOff, out, outOff, 1);

  /// Encrypts [blocks] consecutive 16-byte blocks (ECB on whole blocks;
  /// for modes such as CTR and CBC decryption), four at a time on the VM
  /// and dart2wasm, two under dart2js.
  void encryptBlocks(
    List<int> input,
    int inOff,
    Uint8List out,
    int outOff,
    int blocks,
  ) {
    final p = _p;
    for (var b = 0; b < blocks; b += _lanes) {
      final n = blocks - b < _lanes ? blocks - b : _lanes;
      _load(input, inOff + 16 * b, n);
      _addRoundKey(p, 0);
      for (var round = 1; round <= rounds; round++) {
        _sub(p);
        for (var i = 0; i < 8; i++) {
          p[i] = _shiftRows(p[i], false);
        }
        if (round < rounds) _mixColumns(p);
        _addRoundKey(p, round);
      }
      _store(out, outOff + 16 * b, n);
    }
    _clear();
  }

  /// Decrypts [blocks] consecutive 16-byte blocks, several at a time.
  void decryptBlocks(
    List<int> input,
    int inOff,
    Uint8List out,
    int outOff,
    int blocks,
  ) {
    final p = _p;
    for (var b = 0; b < blocks; b += _lanes) {
      final n = blocks - b < _lanes ? blocks - b : _lanes;
      _load(input, inOff + 16 * b, n);
      _addRoundKey(p, rounds);
      for (var round = rounds - 1; round >= 0; round--) {
        for (var i = 0; i < 8; i++) {
          p[i] = _shiftRows(p[i], true);
        }
        _invSub(p);
        _addRoundKey(p, round);
        if (round > 0) _invMixColumns(p);
      }
      _store(out, outOff + 16 * b, n);
    }
    _clear();
  }

  // The input is read whole before the output is written, so [input] and
  // [out] may be the same buffer at the same offset.
  void _load(List<int> input, int off, int n) {
    _p.fillRange(0, 8, 0);
    for (var k = 0; k < n; k++) {
      _slice(input, off + 16 * k, _p, 16 * k);
    }
  }

  void _store(Uint8List out, int off, int n) {
    for (var k = 0; k < n; k++) {
      _unslice(_p, out, off + 16 * k, 16 * k);
    }
  }

  void _clear() {
    _p.fillRange(0, 8, 0);
    _t.fillRange(0, 8, 0);
  }

  /// Overwrites the round keys.
  void destroy() {
    _rk.fillRange(0, _rk.length, 0);
  }
}
