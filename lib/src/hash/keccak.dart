// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// The Keccak-p[1600, n_r] permutation and the sponge over it (FIPS 202,
/// sections 3 and 4), the base of SHA-3, SHAKE, cSHAKE, KMAC and
/// TurboSHAKE.
///
/// The state is 25 lanes of 64 bits. Where `int` is 64-bit (VM, dart2wasm)
/// a lane is an int; under dart2js it is a pair of 32-bit halves. The
/// choice is a compile-time constant ([wideInt]); both are tested against
/// each other on the VM, where both run.
library;

import 'dart:typed_data';

import '../foundation/bytes.dart';
import '../foundation/platform.dart';

const int _m = 0xffffffff;

// FIPS 202, 3.2.5: round constants RC[i_r] as (hi, lo) halves.
const List<int> _rc = [
  0x00000000, 0x00000001, 0x00000000, 0x00008082, 0x80000000, 0x0000808a, //
  0x80000000, 0x80008000, 0x00000000, 0x0000808b, 0x00000000, 0x80000001,
  0x80000000, 0x80008081, 0x80000000, 0x00008009, 0x00000000, 0x0000008a,
  0x00000000, 0x00000088, 0x00000000, 0x80008009, 0x00000000, 0x8000000a,
  0x00000000, 0x8000808b, 0x80000000, 0x0000008b, 0x80000000, 0x00008089,
  0x80000000, 0x00008003, 0x80000000, 0x00008002, 0x80000000, 0x00000080,
  0x00000000, 0x0000800a, 0x80000000, 0x8000000a, 0x80000000, 0x80008081,
  0x80000000, 0x00008080, 0x00000000, 0x80000001, 0x80000000, 0x80008008,
];

// FIPS 202, 3.2.2: rotation offsets r[x, y] for lane x + 5y.
const List<int> _rho = [
  0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, //
  25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

// FIPS 202, 3.2.3: pi moves lane x + 5y to lane y + 5((2x + 3y) mod 5).
final List<int> _pi = [
  for (var i = 0; i < 25; i++)
    (i ~/ 5) + 5 * ((2 * (i % 5) + 3 * (i ~/ 5)) % 5),
];

final List<int> _rc64 = List.generate(
  24,
  (i) => (_rc[2 * i] << 32) | _rc[2 * i + 1],
);

/// A Keccak-p[1600] state.
abstract class KeccakState {
  /// A zero state with the 64-bit ([wide]) or the 32-bit pair
  /// implementation; [wide] defaults to the platform's.
  factory KeccakState({bool? wide}) =>
      (wide ?? wideInt) ? _WideState() : _PairState();

  /// XORs [rate] bytes of [block] from [off] into the state (rate is a
  /// multiple of 8).
  void absorbBlock(List<int> block, int off, int rate);

  /// Writes the first [length] bytes of the state to [out] at [off].
  void extract(Uint8List out, int off, int length);

  /// Keccak-p[1600, rounds]: the last [rounds] rounds of Keccak-f[1600]
  /// (24 for SHA-3, 12 for TurboSHAKE).
  void permute(int rounds);

  KeccakState copy();

  void clear();
}

final class _WideState implements KeccakState {
  final List<int> a;
  // Int64List, not List<int>: on the VM a 64-bit lane in a plain list is
  // boxed when it does not fit a small integer, and the allocation makes
  // the time depend on the lanes.
  _WideState([List<int>? s]) : a = s ?? Int64List(25);

  @override
  void absorbBlock(List<int> block, int off, int rate) {
    for (var i = 0; i < rate ~/ 8; i++) {
      a[i] ^=
          load32LE(block, off + 8 * i) |
          (load32LE(block, off + 8 * i + 4) << 32);
    }
  }

  @override
  void extract(Uint8List out, int off, int length) {
    for (var i = 0; i < length; i++) {
      out[off + i] = (a[i >> 3] >>> (8 * (i & 7))) & 0xff;
    }
  }

  // Inlined: on the VM a 64-bit lane passed to a call is boxed when it
  // does not fit a small integer, which costs time only for such lanes.
  @pragma('vm:prefer-inline')
  static int _rotl(int x, int n) => n == 0 ? x : (x << n) | (x >>> (64 - n));

  @override
  void permute(int rounds) {
    final a = this.a;
    final c = Int64List(5), b = Int64List(25);
    for (var round = 24 - rounds; round < 24; round++) {
      // theta
      for (var x = 0; x < 5; x++) {
        c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
      }
      for (var x = 0; x < 5; x++) {
        final d = c[(x + 4) % 5] ^ _rotl(c[(x + 1) % 5], 1);
        for (var y = 0; y < 25; y += 5) {
          a[x + y] ^= d;
        }
      }
      // rho and pi
      for (var i = 0; i < 25; i++) {
        b[_pi[i]] = _rotl(a[i], _rho[i]);
      }
      // chi
      for (var y = 0; y < 25; y += 5) {
        for (var x = 0; x < 5; x++) {
          a[x + y] = b[x + y] ^ (~b[(x + 1) % 5 + y] & b[(x + 2) % 5 + y]);
        }
      }
      // iota
      a[0] ^= _rc64[round];
    }
  }

  @override
  KeccakState copy() => _WideState(Int64List.fromList(a));

  @override
  void clear() => a.fillRange(0, 25, 0);
}

final class _PairState implements KeccakState {
  final Uint32List h, l; // high and low halves of the 25 lanes
  _PairState([Uint32List? hh, Uint32List? ll])
    : h = hh ?? Uint32List(25),
      l = ll ?? Uint32List(25);

  @override
  void absorbBlock(List<int> block, int off, int rate) {
    for (var i = 0; i < rate ~/ 8; i++) {
      l[i] ^= load32LE(block, off + 8 * i);
      h[i] ^= load32LE(block, off + 8 * i + 4);
    }
  }

  @override
  void extract(Uint8List out, int off, int length) {
    for (var i = 0; i < length; i++) {
      final k = i & 7;
      final w = k < 4 ? l[i >> 3] : h[i >> 3];
      out[off + i] = (w >>> (8 * (k & 3))) & 0xff;
    }
  }

  @override
  void permute(int rounds) {
    final h = this.h, l = this.l;
    final ch = Uint32List(5), cl = Uint32List(5);
    final bh = Uint32List(25), bl = Uint32List(25);
    for (var round = 24 - rounds; round < 24; round++) {
      // theta
      for (var x = 0; x < 5; x++) {
        ch[x] = h[x] ^ h[x + 5] ^ h[x + 10] ^ h[x + 15] ^ h[x + 20];
        cl[x] = l[x] ^ l[x + 5] ^ l[x + 10] ^ l[x + 15] ^ l[x + 20];
      }
      for (var x = 0; x < 5; x++) {
        final p = (x + 4) % 5, q = (x + 1) % 5;
        // D = C[x-1] ^ rotl(C[x+1], 1)
        final dh = ch[p] ^ (((ch[q] << 1) | (cl[q] >>> 31)) & _m);
        final dl = cl[p] ^ (((cl[q] << 1) | (ch[q] >>> 31)) & _m);
        for (var y = 0; y < 25; y += 5) {
          h[x + y] ^= dh;
          l[x + y] ^= dl;
        }
      }
      // rho and pi
      for (var i = 0; i < 25; i++) {
        final n = _rho[i], j = _pi[i];
        final xh = h[i], xl = l[i];
        if (n == 0) {
          bh[j] = xh;
          bl[j] = xl;
        } else if (n < 32) {
          bh[j] = ((xh << n) | (xl >>> (32 - n))) & _m;
          bl[j] = ((xl << n) | (xh >>> (32 - n))) & _m;
        } else {
          final k = n - 32; // n is never 32
          bh[j] = ((xl << k) | (xh >>> (32 - k))) & _m;
          bl[j] = ((xh << k) | (xl >>> (32 - k))) & _m;
        }
      }
      // chi
      for (var y = 0; y < 25; y += 5) {
        for (var x = 0; x < 5; x++) {
          final p = (x + 1) % 5 + y, q = (x + 2) % 5 + y;
          h[x + y] = bh[x + y] ^ ((bh[p] ^ _m) & bh[q]);
          l[x + y] = bl[x + y] ^ ((bl[p] ^ _m) & bl[q]);
        }
      }
      // iota
      h[0] ^= _rc[2 * round];
      l[0] ^= _rc[2 * round + 1];
    }
  }

  @override
  KeccakState copy() =>
      _PairState(Uint32List.fromList(h), Uint32List.fromList(l));

  @override
  void clear() {
    h.fillRange(0, 25, 0);
    l.fillRange(0, 25, 0);
  }
}

/// A sponge over Keccak-p[1600, rounds] with [rate] bytes and the domain
/// separation bits [suffix] (FIPS 202, 4 and B.2: the suffix byte holds the
/// domain bits followed by the first 1 of pad10*1).
final class KeccakSponge {
  final int rate;
  final int suffix;
  final int rounds;
  final KeccakState _s;
  final Uint8List _buf;
  int _pos = 0;
  bool _squeezing = false;

  KeccakSponge(this.rate, this.suffix, {this.rounds = 24, bool? wide})
    : _s = KeccakState(wide: wide),
      _buf = Uint8List(rate);

  KeccakSponge._copy(KeccakSponge o)
    : rate = o.rate,
      suffix = o.suffix,
      rounds = o.rounds,
      _s = o._s.copy(),
      _buf = Uint8List.fromList(o._buf),
      _pos = o._pos,
      _squeezing = o._squeezing;

  KeccakSponge copy() => KeccakSponge._copy(this);

  void absorb(List<int> data) {
    if (_squeezing) throw StateError('input after output');
    var i = 0;
    final n = data.length;
    if (_pos > 0) {
      while (_pos < rate && i < n) {
        _buf[_pos++] = data[i++];
      }
      if (_pos < rate) return;
      _s.absorbBlock(_buf, 0, rate);
      _s.permute(rounds);
      _pos = 0;
    }
    while (n - i >= rate) {
      _s.absorbBlock(data, i, rate);
      _s.permute(rounds);
      i += rate;
    }
    while (i < n) {
      _buf[_pos++] = data[i++];
    }
  }

  void _pad() {
    _buf.fillRange(_pos, rate, 0);
    _buf[_pos] ^= suffix;
    _buf[rate - 1] ^= 0x80;
    _s.absorbBlock(_buf, 0, rate);
    _s.permute(rounds);
    _s.extract(_buf, 0, rate);
    _pos = 0;
    _squeezing = true;
  }

  /// The next [length] bytes of output.
  Uint8List squeeze(int length) {
    if (length < 0) throw ArgumentError.value(length, 'length');
    if (!_squeezing) _pad();
    final out = Uint8List(length);
    var i = 0;
    while (i < length) {
      if (_pos == rate) {
        _s.permute(rounds);
        _s.extract(_buf, 0, rate);
        _pos = 0;
      }
      final n = (length - i < rate - _pos) ? length - i : rate - _pos;
      out.setRange(i, i + n, _buf, _pos);
      i += n;
      _pos += n;
    }
    return out;
  }

  void clear() {
    _s.clear();
    _buf.fillRange(0, rate, 0);
  }
}
