// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Argon2id, version 0x13 (RFC 9106), written from the RFC.
///
/// Memory is a list of 1 KiB blocks of 128 64-bit words. Two
/// implementations, chosen at compile time ([wideInt]): native 64-bit ints
/// on the VM and dart2wasm (one Int64List; arithmetic wraps mod 2^64
/// there), 32-bit halves under dart2js (one Uint32List, word i as
/// lo = [2i], hi = [2i + 1]; every intermediate value is an exact
/// JavaScript number below 2^53, 32 × 32-bit products are split into
/// 16-bit halves). The lanes are filled one after another in one isolate;
/// the result does not depend on the order within a slice.
///
/// The first half of the first pass uses data-independent addressing
/// (Argon2i), the rest data-dependent addressing (Argon2d), as Argon2id
/// is defined: memory access then depends on the password by design.
library;

import 'dart:typed_data';

import '../foundation/bytes.dart';
import '../foundation/platform.dart';
import 'blake2b.dart';

const int _version = 0x13;
const int _typeId = 2; // Argon2id
const int _syncPoints = 4;
const int _two32 = 0x100000000;

/// Argon2id of [password] with [salt] (at least 8 bytes), [memoryKiB]
/// (at least 8 · [parallelism]), [iterations] (at least 1) and
/// [parallelism] lanes (1 .. 2^24 − 1); [length] bytes (at least 4).
/// Optional [secret] (K) and [associatedData] (X), RFC 9106, 3.1.
Uint8List argon2id(
  List<int> password,
  List<int> salt, {
  required int memoryKiB,
  required int iterations,
  required int parallelism,
  required int length,
  List<int> secret = const [],
  List<int> associatedData = const [],
}) => argon2idWith(
  password,
  salt,
  memoryKiB: memoryKiB,
  iterations: iterations,
  parallelism: parallelism,
  length: length,
  secret: secret,
  associatedData: associatedData,
  wide: wideInt,
);

/// [argon2id] with the implementation chosen by [wide] (tests compare
/// both on the VM; [wide] must be false under dart2js).
Uint8List argon2idWith(
  List<int> password,
  List<int> salt, {
  required int memoryKiB,
  required int iterations,
  required int parallelism,
  required int length,
  List<int> secret = const [],
  List<int> associatedData = const [],
  required bool wide,
}) {
  if (parallelism < 1 || parallelism > 0xffffff) {
    throw ArgumentError('Argon2 parallelism must be 1 .. 2^24 - 1');
  }
  if (length < 4) throw ArgumentError('Argon2 output must be 4 bytes or more');
  if (salt.length < 8) {
    throw ArgumentError('Argon2 salt must be 8 bytes or more');
  }
  if (iterations < 1) throw ArgumentError('Argon2 needs 1 iteration or more');
  if (memoryKiB < 8 * parallelism) {
    throw ArgumentError('Argon2 memory must be 8 KiB per lane or more');
  }
  if (memoryKiB > 0xffffffff ||
      length > 0xffffffff ||
      iterations > 0xffffffff) {
    throw ArgumentError('Argon2 parameter above 2^32 - 1');
  }
  // RFC 9106, 3.2, step 1.
  final h0 = blake2b(64, [
    _le32(parallelism),
    _le32(length),
    _le32(memoryKiB),
    _le32(iterations),
    _le32(_version),
    _le32(_typeId),
    _le32(password.length),
    password,
    _le32(salt.length),
    salt,
    _le32(secret.length),
    secret,
    _le32(associatedData.length),
    associatedData,
  ]);
  final lanes = parallelism;
  final segment = memoryKiB ~/ (_syncPoints * lanes);
  final laneLength = segment * _syncPoints;
  final blocks = laneLength * lanes;
  final _Memory mem = wide ? _WideMemory(blocks) : _PairMemory(blocks);
  final ctx = _Context(
    mem: mem,
    lanes: lanes,
    laneLength: laneLength,
    segment: segment,
    blocks: blocks,
    passes: iterations,
  );
  try {
    // Steps 3 and 4.
    final block = Uint8List(1024);
    for (var l = 0; l < lanes; l++) {
      for (var j = 0; j < 2; j++) {
        _hashPrime(block, [h0, _le32(j), _le32(l)]);
        mem.loadBlock(l * laneLength + j, block);
      }
    }
    // Steps 5 and 6.
    for (var pass = 0; pass < iterations; pass++) {
      for (var slice = 0; slice < _syncPoints; slice++) {
        for (var l = 0; l < lanes; l++) {
          ctx.fillSegment(pass, slice, l);
        }
      }
    }
    // Step 7.
    mem.finalBlock(laneLength, lanes, block);
    final out = Uint8List(length);
    _hashPrime(out, [block]);
    zeroize(block);
    return out;
  } finally {
    zeroize(h0);
    mem.wipe();
  }
}

Uint8List _le32(int v) => Uint8List(4)
  ..[0] = v & 0xff
  ..[1] = (v >> 8) & 0xff
  ..[2] = (v >> 16) & 0xff
  ..[3] = (v >> 24) & 0xff;

/// H' (RFC 9106, 3.3): fills [out] (any length ≥ 1) from [parts].
void _hashPrime(Uint8List out, List<List<int>> parts) {
  final t = out.length;
  final x = [_le32(t), ...parts];
  if (t <= 64) {
    out.setAll(0, blake2b(t, x));
    return;
  }
  final r = (t + 31) ~/ 32 - 2;
  var v = blake2b(64, x);
  out.setRange(0, 32, v);
  for (var i = 1; i < r; i++) {
    final next = blake2b(64, [v]);
    zeroize(v);
    v = next;
    out.setRange(32 * i, 32 * i + 32, v);
  }
  final last = blake2b(t - 32 * r, [v]);
  out.setRange(32 * r, t, last);
  zeroize(v);
  zeroize(last);
}

final class _Context {
  final _Memory mem;
  final int lanes, laneLength, segment, blocks, passes;
  _Context({
    required this.mem,
    required this.lanes,
    required this.laneLength,
    required this.segment,
    required this.blocks,
    required this.passes,
  });

  // RFC 9106, 3.4 (indexing) for one segment of lane [l].
  void fillSegment(int pass, int slice, int l) {
    final independent = pass == 0 && slice < 2;
    if (independent) mem.startAddresses(pass, l, slice, blocks, passes);
    final start = pass == 0 && slice == 0 ? 2 : 0;
    for (var i = start; i < segment; i++) {
      final cur = l * laneLength + slice * segment + i;
      final prev = (slice * segment + i == 0) ? cur + laneLength - 1 : cur - 1;
      // J1 and J2: from the address block (Argon2i part) or from the
      // first word of the previous block (Argon2d part).
      final int j1, j2;
      if (independent) {
        if (i % 128 == 0 || i == start) mem.nextAddresses(i);
        j1 = mem.addressLo(i % 128);
        j2 = mem.addressHi(i % 128);
      } else {
        j1 = mem.wordLo(prev, 0);
        j2 = mem.wordHi(prev, 0);
      }
      // 3.4.1.1: the lane.
      final refLane = pass == 0 && slice == 0 ? l : j2 % lanes;
      final sameLane = refLane == l;
      // 3.4.1.2: the reference set and the block in it.
      final int area;
      if (pass == 0) {
        area = slice * segment + (sameLane ? i - 1 : (i == 0 ? -1 : 0));
      } else {
        area = laneLength - segment + (sameLane ? i - 1 : (i == 0 ? -1 : 0));
      }
      final x = _mulHi32(j1, j1);
      final y = _mulHi32(area, x);
      final z = area - 1 - y;
      final startPos = pass == 0 || slice == _syncPoints - 1
          ? 0
          : (slice + 1) * segment;
      final ref = refLane * laneLength + (startPos + z) % laneLength;
      mem.compress(prev, ref, cur, pass > 0);
    }
  }
}

// floor(a · b / 2^32) for 0 <= a, b < 2^32, exact on every platform.
int _mulHi32(int a, int b) {
  if (wideInt) return (a * b) >>> 32;
  final a0 = a & 0xffff, a1 = a >>> 16, b0 = b & 0xffff, b1 = b >>> 16;
  final mid = a0 * b1 + a1 * b0; // < 2^33
  final low = a0 * b0 + (mid % 0x10000) * 0x10000; // < 2^33
  return a1 * b1 + mid ~/ 0x10000 + low ~/ _two32;
}

abstract class _Memory {
  void loadBlock(int index, Uint8List bytes);
  int wordLo(int block, int word);
  int wordHi(int block, int word);

  /// B[cur] = G(B[prev], B[ref]), XORed into B[cur] when [xorInto].
  void compress(int prev, int ref, int cur, bool xorInto);

  /// Prepares the address input block Z (RFC 9106, 3.4.1.2).
  void startAddresses(int pass, int lane, int slice, int blocks, int passes);

  /// Counter + 1 and a new address block.
  void nextAddresses(int index);
  int addressLo(int k);
  int addressHi(int k);

  /// XOR of the last block of every lane, as bytes, into [out].
  void finalBlock(int laneLength, int lanes, Uint8List out);
  void wipe();
}

// ---------------------------------------------------------------- 64-bit

final class _WideMemory implements _Memory {
  final Int64List m;
  final Int64List _r = Int64List(128), _q = Int64List(128);
  final Int64List _z = Int64List(128), _addr = Int64List(128);

  _WideMemory(int blocks) : m = Int64List(128 * blocks);

  @override
  void loadBlock(int index, Uint8List b) {
    for (var k = 0; k < 128; k++) {
      m[128 * index + k] = load32LE(b, 8 * k) | (load32LE(b, 8 * k + 4) << 32);
    }
  }

  @override
  int wordLo(int block, int word) => m[128 * block + word] & 0xffffffff;
  @override
  int wordHi(int block, int word) =>
      (m[128 * block + word] >>> 32) & 0xffffffff;

  @override
  void compress(int prev, int ref, int cur, bool xorInto) {
    final r = _r, q = _q;
    final p0 = 128 * prev, f0 = 128 * ref;
    for (var k = 0; k < 128; k++) {
      r[k] = m[p0 + k] ^ m[f0 + k];
    }
    _g(r, q);
    final c0 = 128 * cur;
    if (xorInto) {
      for (var k = 0; k < 128; k++) {
        m[c0 + k] ^= q[k];
      }
    } else {
      for (var k = 0; k < 128; k++) {
        m[c0 + k] = q[k];
      }
    }
  }

  // RFC 9106, 3.5: Q = P on rows and columns of R; out = Q ^ R.
  void _g(Int64List r, Int64List out) {
    out.setAll(0, r);
    for (var i = 0; i < 8; i++) {
      final b = 16 * i;
      _p(
        out,
        b,
        b + 1,
        b + 2,
        b + 3,
        b + 4,
        b + 5,
        b + 6,
        b + 7,
        b + 8,
        b + 9,
        b + 10,
        b + 11,
        b + 12,
        b + 13,
        b + 14,
        b + 15,
      );
    }
    for (var i = 0; i < 8; i++) {
      final b = 2 * i;
      _p(
        out,
        b,
        b + 1,
        b + 16,
        b + 17,
        b + 32,
        b + 33,
        b + 48,
        b + 49,
        b + 64,
        b + 65,
        b + 80,
        b + 81,
        b + 96,
        b + 97,
        b + 112,
        b + 113,
      );
    }
    for (var k = 0; k < 128; k++) {
      out[k] ^= r[k];
    }
  }

  static int _rot(int x, int n) => (x >>> n) | (x << (64 - n));

  // GB (RFC 9106, 3.6).
  static void _gb(Int64List v, int a, int b, int c, int d) {
    var va = v[a], vb = v[b], vc = v[c], vd = v[d];
    va = va + vb + 2 * (va & 0xffffffff) * (vb & 0xffffffff);
    vd = _rot(vd ^ va, 32);
    vc = vc + vd + 2 * (vc & 0xffffffff) * (vd & 0xffffffff);
    vb = _rot(vb ^ vc, 24);
    va = va + vb + 2 * (va & 0xffffffff) * (vb & 0xffffffff);
    vd = _rot(vd ^ va, 16);
    vc = vc + vd + 2 * (vc & 0xffffffff) * (vd & 0xffffffff);
    vb = _rot(vb ^ vc, 63);
    v[a] = va;
    v[b] = vb;
    v[c] = vc;
    v[d] = vd;
  }

  // P on the sixteen 64-bit words v0 .. v15 at the given positions.
  static void _p(
    Int64List v,
    int v0,
    int v1,
    int v2,
    int v3,
    int v4,
    int v5,
    int v6,
    int v7,
    int v8,
    int v9,
    int v10,
    int v11,
    int v12,
    int v13,
    int v14,
    int v15,
  ) {
    _gb(v, v0, v4, v8, v12);
    _gb(v, v1, v5, v9, v13);
    _gb(v, v2, v6, v10, v14);
    _gb(v, v3, v7, v11, v15);
    _gb(v, v0, v5, v10, v15);
    _gb(v, v1, v6, v11, v12);
    _gb(v, v2, v7, v8, v13);
    _gb(v, v3, v4, v9, v14);
  }

  @override
  void startAddresses(int pass, int lane, int slice, int blocks, int passes) {
    _z.fillRange(0, 128, 0);
    _z[0] = pass;
    _z[1] = lane;
    _z[2] = slice;
    _z[3] = blocks;
    _z[4] = passes;
    _z[5] = _typeId;
  }

  @override
  void nextAddresses(int index) {
    _z[6] += 1;
    // address block = G(ZERO, G(ZERO, Z)); G(0, X) is P applied to X, ^ X.
    _g(_z, _q);
    _g(_q, _addr);
  }

  @override
  int addressLo(int k) => _addr[k] & 0xffffffff;
  @override
  int addressHi(int k) => (_addr[k] >>> 32) & 0xffffffff;

  @override
  void finalBlock(int laneLength, int lanes, Uint8List out) {
    final c = Int64List(128);
    for (var l = 0; l < lanes; l++) {
      final b = 128 * (l * laneLength + laneLength - 1);
      for (var k = 0; k < 128; k++) {
        c[k] ^= m[b + k];
      }
    }
    for (var k = 0; k < 128; k++) {
      store32LE(out, 8 * k, c[k] & 0xffffffff);
      store32LE(out, 8 * k + 4, (c[k] >>> 32) & 0xffffffff);
    }
    c.fillRange(0, 128, 0);
  }

  @override
  void wipe() {
    m.fillRange(0, m.length, 0);
    for (final t in [_r, _q, _z, _addr]) {
      t.fillRange(0, 128, 0);
    }
  }
}

// ---------------------------------------------------------------- pairs

final class _PairMemory implements _Memory {
  final Uint32List m;
  final Uint32List _r = Uint32List(256), _q = Uint32List(256);
  final Uint32List _z = Uint32List(256), _addr = Uint32List(256);

  _PairMemory(int blocks) : m = Uint32List(256 * blocks);

  @override
  void loadBlock(int index, Uint8List b) {
    for (var k = 0; k < 256; k++) {
      m[256 * index + k] = load32LE(b, 4 * k);
    }
  }

  @override
  int wordLo(int block, int word) => m[256 * block + 2 * word];
  @override
  int wordHi(int block, int word) => m[256 * block + 2 * word + 1];

  @override
  void compress(int prev, int ref, int cur, bool xorInto) {
    final r = _r, q = _q;
    final p0 = 256 * prev, f0 = 256 * ref;
    for (var k = 0; k < 256; k++) {
      r[k] = m[p0 + k] ^ m[f0 + k];
    }
    _g(r, q);
    final c0 = 256 * cur;
    if (xorInto) {
      for (var k = 0; k < 256; k++) {
        m[c0 + k] ^= q[k];
      }
    } else {
      for (var k = 0; k < 256; k++) {
        m[c0 + k] = q[k];
      }
    }
  }

  void _g(Uint32List r, Uint32List out) {
    out.setAll(0, r);
    for (var i = 0; i < 8; i++) {
      final b = 16 * i;
      _p(
        out,
        b,
        b + 1,
        b + 2,
        b + 3,
        b + 4,
        b + 5,
        b + 6,
        b + 7,
        b + 8,
        b + 9,
        b + 10,
        b + 11,
        b + 12,
        b + 13,
        b + 14,
        b + 15,
      );
    }
    for (var i = 0; i < 8; i++) {
      final b = 2 * i;
      _p(
        out,
        b,
        b + 1,
        b + 16,
        b + 17,
        b + 32,
        b + 33,
        b + 48,
        b + 49,
        b + 64,
        b + 65,
        b + 80,
        b + 81,
        b + 96,
        b + 97,
        b + 112,
        b + 113,
      );
    }
    for (var k = 0; k < 256; k++) {
      out[k] ^= r[k];
    }
  }

  // x + y + 2 · lo(x) · lo(y) mod 2^64 on halves; returns via _h/_l.
  static int _h = 0, _l = 0;
  static void _blamka(int xl, int xh, int yl, int yh) {
    final a0 = xl & 0xffff, a1 = xl >>> 16, b0 = yl & 0xffff, b1 = yl >>> 16;
    final mid = a0 * b1 + a1 * b0; // < 2^33
    final low = a0 * b0 + (mid % 0x10000) * 0x10000; // < 2^33
    final pl = low % _two32;
    final ph = a1 * b1 + mid ~/ 0x10000 + low ~/ _two32; // < 2^32
    // 2 · product
    final dl = pl * 2;
    final dh = ph * 2 + dl ~/ _two32;
    final sl = xl + yl + dl % _two32; // < 2^34
    _l = sl % _two32;
    _h = (xh + yh + dh % _two32 + sl ~/ _two32) % _two32;
  }

  static void _gb(Uint32List v, int a, int b, int c, int d) {
    var al = v[2 * a], ah = v[2 * a + 1], bl = v[2 * b], bh = v[2 * b + 1];
    var cl = v[2 * c], ch = v[2 * c + 1], dl = v[2 * d], dh = v[2 * d + 1];
    _blamka(al, ah, bl, bh);
    al = _l;
    ah = _h;
    // d = rotr(d ^ a, 32)
    var tl = dl ^ al, th = dh ^ ah;
    dl = th;
    dh = tl;
    _blamka(cl, ch, dl, dh);
    cl = _l;
    ch = _h;
    // b = rotr(b ^ c, 24)
    tl = bl ^ cl;
    th = bh ^ ch;
    bl = ((tl >>> 24) | (th << 8)) & 0xffffffff;
    bh = ((th >>> 24) | (tl << 8)) & 0xffffffff;
    _blamka(al, ah, bl, bh);
    al = _l;
    ah = _h;
    // d = rotr(d ^ a, 16)
    tl = dl ^ al;
    th = dh ^ ah;
    dl = ((tl >>> 16) | (th << 16)) & 0xffffffff;
    dh = ((th >>> 16) | (tl << 16)) & 0xffffffff;
    _blamka(cl, ch, dl, dh);
    cl = _l;
    ch = _h;
    // b = rotr(b ^ c, 63) = rotl 1
    tl = bl ^ cl;
    th = bh ^ ch;
    bl = ((tl << 1) | (th >>> 31)) & 0xffffffff;
    bh = ((th << 1) | (tl >>> 31)) & 0xffffffff;
    v[2 * a] = al;
    v[2 * a + 1] = ah;
    v[2 * b] = bl;
    v[2 * b + 1] = bh;
    v[2 * c] = cl;
    v[2 * c + 1] = ch;
    v[2 * d] = dl;
    v[2 * d + 1] = dh;
  }

  static void _p(
    Uint32List v,
    int v0,
    int v1,
    int v2,
    int v3,
    int v4,
    int v5,
    int v6,
    int v7,
    int v8,
    int v9,
    int v10,
    int v11,
    int v12,
    int v13,
    int v14,
    int v15,
  ) {
    _gb(v, v0, v4, v8, v12);
    _gb(v, v1, v5, v9, v13);
    _gb(v, v2, v6, v10, v14);
    _gb(v, v3, v7, v11, v15);
    _gb(v, v0, v5, v10, v15);
    _gb(v, v1, v6, v11, v12);
    _gb(v, v2, v7, v8, v13);
    _gb(v, v3, v4, v9, v14);
  }

  @override
  void startAddresses(int pass, int lane, int slice, int blocks, int passes) {
    _z.fillRange(0, 256, 0);
    _z[0] = pass;
    _z[2] = lane;
    _z[4] = slice;
    _z[6] = blocks;
    _z[8] = passes;
    _z[10] = _typeId;
  }

  @override
  void nextAddresses(int index) {
    _z[12] += 1; // the counter stays below 2^32
    _g(_z, _q);
    _g(_q, _addr);
  }

  @override
  int addressLo(int k) => _addr[2 * k];
  @override
  int addressHi(int k) => _addr[2 * k + 1];

  @override
  void finalBlock(int laneLength, int lanes, Uint8List out) {
    final c = Uint32List(256);
    for (var l = 0; l < lanes; l++) {
      final b = 256 * (l * laneLength + laneLength - 1);
      for (var k = 0; k < 256; k++) {
        c[k] ^= m[b + k];
      }
    }
    for (var k = 0; k < 256; k++) {
      store32LE(out, 4 * k, c[k]);
    }
    c.fillRange(0, 256, 0);
  }

  @override
  void wipe() {
    m.fillRange(0, m.length, 0);
    for (final t in [_r, _q, _z, _addr]) {
      t.fillRange(0, 256, 0);
    }
  }
}
