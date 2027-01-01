// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Timing checks of constant-time code in the style of dudect (Reparaz,
/// Balasch, Verbauwhede, 2017): two classes of inputs are measured in random
/// order and compared with Welch's t-test, the slowest 5% of each class
/// dropped. |t| below 4.5 means no difference was detected at this number
/// of measurements; it is evidence, not a proof of constant time. Each check
/// that can have one is paired with a variable-time control that the test
/// must catch.
///
/// Checks (class 0 vs class 1):
/// * ctEquals, 32 and 256 bytes: inputs differ only in the last byte vs only
///   in the first byte (both return false). Control: early-exit comparison.
///   Baseline A/A: the same input in both classes — shows how large |t|
///   gets from the measurement alone (memory layout, JIT, the machine).
/// * AES-128 block encryption (fixed key): fixed all-zero plaintext vs
///   random plaintexts.
/// * P-256 scalar multiplication (publicKey = d·G): fixed d = 1 vs random d.
/// * P-256 private-key check (1 <= d < n, also run on every nonce): d with
///   31 leading zero bytes vs random d. Control: an "is zero" check that
///   stops at the first non-zero byte (the class of RUSTSEC-2026-0625).
/// * ECDSA P-256 signing with a given nonce (the nonce path: range check,
///   k·G, k^-1): k with 16 leading zero bytes vs random k — leading zeros of
///   the nonce are what lattice attacks (Minerva, TPM-Fail) feed on.
/// * Modular exponentiation with a secret exponent, 1024-bit modulus (the
///   size of each CRT half of RSA-2048): fixed exponent 1 (padded to the
///   full length) vs random exponents. Control: BigInt.modPow.
///
/// * ML-DSA-65 and ML-DSA-87 signing (one attempt run to the end: key
///   decoding, NTTs, HighBits/Decompose, the rejection checks, MakeHint,
///   the packing of z) and the private-key consistency check: one fixed key
///   vs random keys (the class of RUSTSEC-2026-0710 and RUSTSEC-2026-0707,
///   where compilers turned Decompose and the sign masks of bit packing into
///   branches). Control: Decompose written with a branch, all-zero
///   coefficients vs random ones. Whole signatures are not compared: the
///   number of attempts depends on the key by design (FIPS 204), and key
///   generation samples s1 and s2 by rejection, which shows only which
///   SHAKE output was rejected. The same steps are also measured one
///   polynomial at a time (Decompose with MakeHint and the rejection
///   checks, z with its check, the packing of z, private-key decoding),
///   against fixed and all-zero inputs.
///
/// Run the same file on every compiler (tool/timing/run_all.sh does all four):
///   dart run tool/timing/ct_timing.dart [scale]                  (VM, JIT)
///   dart compile exe tool/timing/ct_timing.dart -o t && ./t       (AOT)
///   dart compile js -O2 tool/timing/ct_timing.dart -o ct.js && node ct.js
///   dart compile wasm -O2 tool/timing/ct_timing.dart -o out/ct.wasm &&
///     node tool/timing/run_wasm.mjs out
/// [scale] multiplies the number of measurements (default 1); a second
/// argument (or -DCT_ONLY=...) runs only the checks whose name contains it. Under dart2js
/// `main` gets no arguments in Node, so the default is used there.
library;

import 'dart:math';
import 'dart:typed_data';

import 'package:castellum/src/cipher/aes.dart';
import 'package:castellum/src/cipher/aead.dart';
import 'package:castellum/src/hash/mac.dart';
import 'package:castellum/src/hash/sha3.dart';
import 'package:castellum/src/kdf/blake2b.dart';
import 'package:castellum/src/primitives/aes_gcm.dart';
import 'package:castellum/src/primitives/aes_gcm_siv.dart';
import 'package:castellum/src/primitives/eddsa.dart';
import 'package:castellum/src/primitives/xdh.dart';
import 'package:castellum/src/cipher/poly1305.dart';
import 'package:castellum/src/ec/curve.dart';
import 'package:castellum/src/ec/ecdsa.dart';
import 'package:castellum/src/foundation/bytes.dart';
import 'package:castellum/src/hash/sha256.dart';
import 'package:castellum/src/hash/sha512.dart';
import 'package:castellum/src/math/ct_mod.dart';
import 'package:castellum/src/math/ct_nat.dart';
import 'package:castellum/src/primitives/ml_dsa.dart';
import 'package:castellum/src/primitives/ml_kem.dart';

import 'clock_io.dart' if (dart.library.js_interop) 'clock_js.dart';

/// Control: the comparison a compiler might produce from ctEquals if it
/// optimised the loop into an early exit.
bool earlyExit(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

/// Control: a zero check that stops at the first non-zero byte.
bool earlyZero(List<int> a) {
  for (final v in a) {
    if (v != 0) return false;
  }
  return true;
}

class Stats {
  final List<double> x = [];
  void add(double v) => x.add(v);

  /// Mean and variance after dropping the slowest [crop] share (interrupts,
  /// GC), as dudect does.
  (double, double, int) summary(double crop) {
    final s = List<double>.of(x)..sort();
    final n = (s.length * (1 - crop)).floor();
    var m = 0.0;
    for (var i = 0; i < n; i++) {
      m += s[i];
    }
    m /= n;
    var v = 0.0;
    for (var i = 0; i < n; i++) {
      v += (s[i] - m) * (s[i] - m);
    }
    return (m, v / (n - 1), n);
  }
}

double welch(Stats a, Stats b, double crop) {
  final (ma, va, na) = a.summary(crop);
  final (mb, vb, nb) = b.summary(crop);
  return (ma - mb) / sqrt(va / na + vb / nb);
}

/// Control: ML-DSA Decompose (gamma2 = (q - 1)/32) written with branches,
/// the way a compiler might turn the masked version into jumps.
int branchyDecompose(Int32List a) {
  var acc = 0;
  for (var i = 0; i < a.length; i++) {
    final r = a[i];
    var a1 = (r + 127) >> 7;
    a1 = ((a1 * 1025 + (1 << 21)) >> 22) & 15;
    var a0 = r - a1 * 2 * 261888;
    if (a0 > 4190208) a0 -= 8380417;
    if (a0 < 0) acc += 1;
    acc += a1 + a0;
  }
  return acc;
}

int sink = 0;

/// Only checks whose name contains this run: the second argument, or
/// -DCT_ONLY=... at compile time (dart2js and dart2wasm get no arguments).
String only = const String.fromEnvironment('CT_ONLY');
final Random rnd = Random(20261225);

Uint8List randomBytes(int n) {
  final b = Uint8List(n);
  for (var i = 0; i < n; i++) {
    b[i] = rnd.nextInt(256);
  }
  return b;
}

String _ns(double v) => v >= 1e6
    ? '${(v / 1e6).toStringAsFixed(3)} ms'
    : v >= 1e3
    ? '${(v / 1e3).toStringAsFixed(2)} µs'
    : '${v.toStringAsFixed(2)} ns';

/// Touches 2 MiB, one byte per 64-byte line, so that the caches are in
/// the same state before every sample whatever memory the input was copied
/// from (where it came from showed up under dart2wasm, with either sign,
/// while single inputs with different values did not differ).
final Uint8List _scrubBuffer = Uint8List(2 << 20);
void _scrubCaches() {
  for (var i = 0; i < _scrubBuffer.length; i += 64) {
    _scrubBuffer[i]++;
  }
}

/// A copy of a measurement input in new memory, or null for other types.
Object? _copyInput(Object x) => switch (x) {
  Uint8List b => Uint8List.fromList(b),
  Int32List b => Int32List.fromList(b),
  List<Int32List> b => <Int32List>[for (final e in b) Int32List.fromList(e)],
  List<int> b => List<int>.of(b),
  _ => null,
};

/// Measures [op] on inputs of class 0 ([fixed]) and class 1 (taken in turn
/// from [random]), in random order, [batch] calls per sample. [prepare]
/// copies the chosen input into the working buffers before the clock starts,
/// so that both classes run on the same memory and only the values differ.
/// Class 0 takes its input in turn from [fixedPool], copies of the fixed
/// input each in its own memory, as many as [random] has (made here for
/// byte lists, Int32List and lists of them when not given): then copying
/// the input touches as much memory in both classes. dart2wasm showed a
/// difference from that alone (the fixed input vs 64 copies of one other
/// input, t = -11.8; with 64 copies of the fixed input, t = -0.3).
void measure(
  String name,
  void Function(Object input) prepare,
  void Function() op,
  Object fixed,
  List<Object> random,
  int samples,
  int batch, {
  int warmup = 200,
  List<Object>? fixedPool,
  bool scrub = false,
}) {
  if (only.isNotEmpty && !name.contains(only)) return;
  if (fixedPool == null && random.length > 1) {
    final copies = [for (var i = 0; i < random.length; i++) _copyInput(fixed)];
    if (copies.every((c) => c != null)) fixedPool = copies.cast<Object>();
  }
  final c0 = Stats(), c1 = Stats();
  for (var i = 0; i < warmup; i++) {
    prepare((i & 1) == 0 ? fixed : random[i % random.length]);
    op();
  }
  var r = 0, f = 0;
  for (var s = 0; s < samples; s++) {
    final cls = rnd.nextInt(2);
    prepare(
      cls == 0
          ? (fixedPool == null ? fixed : fixedPool[f++ % fixedPool.length])
          : random[r++ % random.length],
    );
    if (scrub) _scrubCaches();
    final t0 = nowNs();
    for (var k = 0; k < batch; k++) {
      op();
    }
    final dt = (nowNs() - t0) / batch;
    (cls == 0 ? c0 : c1).add(dt);
  }
  final (m0, _, n0) = c0.summary(0.05);
  final (m1, _, n1) = c1.summary(0.05);
  final t = welch(c0, c1, 0.05);
  print(
    '${name.padRight(32)} n=${n0 + n1} batch=$batch  '
    'class0=${_ns(m0)}  class1=${_ns(m1)}  t=${t.toStringAsFixed(2)}  '
    '${t.abs() < 4.5 ? "no difference detected" : "DIFFERENCE"}',
  );
}

void main(List<String> args) {
  final scale = args.isNotEmpty ? double.parse(args[0]) : 1.0;
  if (args.length > 1) only = args[1];
  int n(int base) => max(100, (base * scale).round());

  // ctEquals: where the first difference sits.
  for (final len in [32, 256]) {
    final a = randomBytes(len);
    final last = Uint8List.fromList(a)..[len - 1] ^= 0x5a;
    final first = Uint8List.fromList(a)..[0] ^= 0x5a;
    final b = Uint8List(len);
    void put(Object x) => b.setAll(0, x as List<int>);
    measure(
      'ctEquals $len B',
      put,
      () => sink += ctEquals(a, b) ? 1 : 0,
      last,
      [first],
      n(100000),
      64,
      warmup: 20000,
    );
    measure(
      'baseline A/A: ctEquals $len B',
      put,
      () => sink += ctEquals(a, b) ? 1 : 0,
      last,
      [Uint8List.fromList(last)],
      n(100000),
      64,
      warmup: 20000,
    );
    measure(
      'control: early exit $len B',
      put,
      () => sink += earlyExit(a, b) ? 1 : 0,
      last,
      [first],
      n(100000),
      64,
      warmup: 20000,
    );
  }

  // AES-128: fixed vs random plaintext under a fixed key.
  final aes = Aes(randomBytes(16));
  final out = Uint8List(16);
  final pt = Uint8List(16);
  measure(
    'AES-128 block',
    (x) => pt.setAll(0, x as List<int>),
    () {
      aes.encryptBlock(pt, 0, out, 0);
      sink += out[0];
    },
    Uint8List(16),
    [for (var i = 0; i < 1024; i++) randomBytes(16)],
    n(20000),
    16,
    warmup: 2000,
  );

  // P-256: d·G for fixed d = 1 vs random d.
  final c = EcCurve.p256;
  final one = Uint8List(32)..[31] = 1;
  final ds = <Object>[];
  while (ds.length < 256) {
    final k = randomBytes(32);
    try {
      c.checkPrivateKey(k);
      ds.add(k);
    } on Object {
      // out of range: draw again
    }
  }
  final d = Uint8List(32);
  measure(
    'P-256 d·G',
    (x) => d.setAll(0, x as List<int>),
    () => sink += c.publicKey(d)[1],
    one,
    ds,
    n(1500),
    1,
    warmup: 50,
  );

  // P-256 private-key / nonce range check: leading zero bytes vs random.
  final lead = Uint8List(32)..[31] = 1;
  final dk = Uint8List(32);
  void putD(Object x) => dk.setAll(0, x as List<int>);
  measure(
    'P-256 checkPrivateKey',
    putD,
    () => sink += c.checkPrivateKey(dk)[31],
    lead,
    ds,
    n(100000),
    16,
    warmup: 20000,
  );
  measure(
    'control: early-exit is-zero',
    putD,
    () => sink += earlyZero(dk) ? 1 : 0,
    lead,
    ds,
    n(100000),
    16,
    warmup: 20000,
  );

  // ECDSA P-256 signing with a given nonce: 16 leading zero bytes vs random.
  final ecdsa = Ecdsa(c, Sha256.sha256);
  final key = ds[0] as List<int>;
  final digest = randomBytes(32);
  final kLead = Uint8List(32)..setRange(16, 32, randomBytes(16));
  kLead[16] |= 1;
  final kk = Uint8List(32);
  measure(
    'ECDSA P-256 sign, nonce',
    (x) => kk.setAll(0, x as List<int>),
    () => sink += ecdsa.signDigestWithNonceForTest(key, digest, kk)[0],
    kLead,
    ds.sublist(1),
    n(1500),
    1,
    warmup: 50,
  );

  // Secret-exponent modular exponentiation, 1024-bit odd modulus.
  final mBytes = randomBytes(128)
    ..[0] |= 0x80
    ..[127] |= 1;
  final m = BigInt.parse(
    mBytes.map((x) => x.toRadixString(16).padLeft(2, '0')).join(),
    radix: 16,
  );
  final f = CtModField(m);
  final base = f.fromBytesBE(randomBytes(127));
  final r = f.zero();
  final eOne = Uint8List(128)..[127] = 1;
  final es = <Object>[for (var i = 0; i < 64; i++) randomBytes(128)];
  final e = Uint8List(128);
  measure(
    'powSecret 1024-bit',
    (x) => e.setAll(0, x as List<int>),
    () {
      f.powSecret(r, base, e);
      sink += r[0];
    },
    eOne,
    es,
    n(600),
    1,
    warmup: 20,
  );
  final bBase = f.toBigInt(base);
  BigInt big(List<int> b) => BigInt.parse(
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join(),
    radix: 16,
  );
  final bigOne = big(eOne);
  final bigEs = <Object>[for (final x in es) big(x as List<int>)];
  var be = bigOne;
  measure(
    'control: BigInt.modPow 1024-bit',
    (x) => be = x as BigInt,
    () => sink += bBase.modPow(be, m).isOdd ? 1 : 0,
    bigOne,
    bigEs,
    n(600),
    1,
    warmup: 20,
  );

  // SHA-512, one 128-byte block: all zeros vs random. Its 64-bit additions
  // on 32-bit halves are where dart2js once branched on the values.
  final blk = Uint8List(128);
  measure(
    'SHA-512 128 B',
    (x) => blk.setAll(0, x as List<int>),
    () => sink += (Sha512.sha512.start()..add(blk)).close()[0],
    Uint8List(128),
    [for (var i = 0; i < 64; i++) randomBytes(128)],
    n(20000),
    4,
    warmup: 2000,
  );

  // Poly1305 over 64 bytes: key with r = 0 (all limbs zero) vs random key.
  final msg = randomBytes(64);
  final pk = Uint8List(32);
  measure(
    'Poly1305 64 B, key',
    (x) => pk.setAll(0, x as List<int>),
    () => sink += (Poly1305(pk)..add(msg)).close()[0],
    Uint8List(32)..setRange(16, 32, randomBytes(16)),
    [for (var i = 0; i < 64; i++) randomBytes(32)],
    n(20000),
    4,
    warmup: 2000,
  );

  // ML-KEM-768 decapsulation: the valid ciphertext vs ciphertexts with one
  // byte changed (the implicit-rejection comparison of FIPS 203).
  final kem = MlKem.mlKem768;
  final (ek, dkKem) = kem.keyPairFromSeed(randomBytes(MlKem.seedLength));
  final (ctValid, _) = kem.encapsulateDeterministic(ek, randomBytes(32));
  final rnd = Random(3);
  final ctBad = <Object>[
    for (var i = 0; i < 64; i++)
      Uint8List.fromList(ctValid)
        ..[rnd.nextInt(ctValid.length)] ^= 1 + rnd.nextInt(255),
  ];
  final ct = Uint8List(ctValid.length);
  measure(
    'ML-KEM-768 decapsulate',
    (x) => ct.setAll(0, x as List<int>),
    () => sink += kem.decapsulate(dkKem, ct)[0],
    ctValid,
    ctBad,
    n(1500),
    1,
    warmup: 50,
  );

  // Secret keys of the other primitives: one fixed random key vs random
  // keys (dudect's fixed-vs-random: a branch or a boxed value that depends
  // on the key shows up as the fixed key being predicted or cached).
  List<Object> keys(int n) => [for (var i = 0; i < 64; i++) randomBytes(n)];
  final kb32 = Uint8List(32), fixed32 = randomBytes(32);
  void putKey(Object x) => kb32.setAll(0, x as List<int>);
  final msg64 = randomBytes(64);
  final nonce12 = randomBytes(12);
  measure(
    'HMAC-SHA-256 64 B, key',
    putKey,
    () => sink += Hmac(Sha256.sha256, kb32).mac(msg64)[0],
    fixed32,
    keys(32),
    n(20000),
    4,
    warmup: 2000,
  );
  measure(
    'ChaCha20-Poly1305 64 B, key',
    putKey,
    () => sink += chacha20Poly1305Seal(kb32, nonce12, msg64)[0],
    fixed32,
    keys(32),
    n(20000),
    4,
    warmup: 2000,
  );
  measure(
    'AES-256-GCM 64 B, key',
    putKey,
    () => sink += AesGcm(kb32).encrypt(nonce12, msg64)[0],
    fixed32,
    keys(32),
    n(5000),
    2,
    warmup: 500,
  );
  measure(
    'AES-256-GCM-SIV 64 B, key',
    putKey,
    () => sink += AesGcmSiv(kb32).encrypt(nonce12, msg64)[0],
    fixed32,
    keys(32),
    n(5000),
    2,
    warmup: 500,
  );
  measure(
    'SHA3-256 128 B',
    (x) => blk.setAll(0, x as List<int>),
    () => sink += (Sha3.sha3_256.start()..add(blk)).close()[0],
    Uint8List(128),
    [for (var i = 0; i < 64; i++) randomBytes(128)],
    n(20000),
    4,
    warmup: 2000,
  );
  measure(
    'BLAKE2b-256 128 B',
    (x) => blk.setAll(0, x as List<int>),
    () => sink += blake2b(32, [blk])[0],
    Uint8List(128),
    [for (var i = 0; i < 64; i++) randomBytes(128)],
    n(20000),
    4,
    warmup: 2000,
  );
  measure(
    'Ed25519 sign, seed',
    putKey,
    () => sink += Ed25519.instance.sign(kb32, msg64)[0],
    fixed32,
    keys(32),
    n(1500),
    1,
    warmup: 50,
  );
  final peer25519 = X25519.instance.publicKey(randomBytes(32));
  measure(
    'X25519, private key',
    putKey,
    () => sink += X25519.instance.sharedSecret(kb32, peer25519)[0],
    fixed32,
    keys(32),
    n(1500),
    1,
    warmup: 50,
  );
  final kb57 = Uint8List(57), kb56 = Uint8List(56);
  measure(
    'Ed448 sign, seed',
    (x) => kb57.setAll(0, x as List<int>),
    () => sink += Ed448.instance.sign(kb57, msg64)[0],
    randomBytes(57),
    keys(57),
    n(600),
    1,
    warmup: 20,
  );
  final peer448 = X448.instance.publicKey(randomBytes(56));
  measure(
    'X448, private key',
    (x) => kb56.setAll(0, x as List<int>),
    () => sink += X448.instance.sharedSecret(kb56, peer448)[0],
    randomBytes(56),
    keys(56),
    n(600),
    1,
    warmup: 20,
  );

  // RSA without BigInt on secrets (key generation and key checks): the
  // fixed-length building blocks on 1024-bit values (one prime of RSA-2048),
  // a fixed random input vs random inputs.
  Uint8List odd128() => randomBytes(128)
    ..[0] |= 0xc0
    ..[127] |= 1;
  final modFixed = odd128();
  final mods = <Object>[for (var i = 0; i < 32; i++) odd128()];
  final mb = Uint8List(128);
  measure(
    'CtModField.secret 1024-bit, modulus',
    (x) => mb.setAll(0, x as List<int>),
    () => sink += CtModField.secret(mb).one()[0],
    modFixed,
    mods,
    n(600),
    1,
    warmup: 20,
  );
  final l = natLimbs(128);
  final na = Int32List(l), nb = Int32List(l);
  void putPair(Object x) {
    final b = x as List<int>;
    na.setAll(0, natFromBytesBE(b.sublist(0, 128), l));
    nb.setAll(0, natFromBytesBE(b.sublist(128), l));
  }

  List<int> pair() => [...odd128(), ...odd128()];
  final pairFixed = pair();
  final pairs = <Object>[for (var i = 0; i < 32; i++) pair()];
  measure(
    'gcd 1024-bit',
    putPair,
    () => sink += natGcd(na, nb)[0],
    pairFixed,
    pairs,
    n(600),
    1,
    warmup: 20,
  );
  measure(
    'inverse mod 1024-bit',
    putPair,
    () => sink += natModInverse(na, nb).$1[0],
    pairFixed,
    pairs,
    n(600),
    1,
    warmup: 20,
  );
  final quo = Int32List(l), rem = Int32List(l);
  measure(
    'divmod 1024 / 1024-bit',
    putPair,
    () {
      natDivMod(quo, rem, na, nb);
      sink += rem[0];
    },
    pairFixed,
    pairs,
    n(600),
    1,
    warmup: 20,
  );
  // ML-DSA (RUSTSEC-2026-0710, RUSTSEC-2026-0707): one signing attempt and
  // the private-key check, one fixed key vs random keys.
  for (final p in [MlDsa.mlDsa65, MlDsa.mlDsa87]) {
    Uint8List skOf() => p.keyPairFromSeed(randomBytes(MlDsa.seedLength)).$2;
    final skFixed = skOf();
    final sks = <Object>[for (var i = 0; i < 24; i++) skOf()];
    final skb = Uint8List(skFixed.length);
    final mu = randomBytes(64), rnd32 = randomBytes(32);
    measure(
      '${p.name} sign attempt, key',
      (x) => skb.setAll(0, x as List<int>),
      () => sink += mlDsaSignAttemptForTest(p, skb, mu, rnd32)[0],
      skFixed,
      sks,
      n(500),
      1,
      warmup: 30,
    );
    measure(
      '${p.name} private-key check',
      (x) => skb.setAll(0, x as List<int>),
      () => sink += p.publicKeyFromPrivateKey(skb)[0],
      skFixed,
      sks,
      n(500),
      1,
      warmup: 30,
    );
  }
  // The same steps one polynomial at a time (many more measurements, so a
  // branch of a few nanoseconds per coefficient shows): fixed random inputs
  // vs random ones, and all-zero inputs (every sign bit and every Decompose
  // case the same) vs random ones.
  Int32List polyQ() =>
      Int32List.fromList([for (var j = 0; j < 256; j++) rnd.nextInt(8380417)]);
  Int32List polySmall(int bound) => Int32List.fromList([
    for (var j = 0; j < 256; j++)
      (rnd.nextInt(2 * bound + 1) - bound) % 8380417,
  ]);
  for (final p in [MlDsa.mlDsa65, MlDsa.mlDsa87]) {
    final w = Int32List(256), cs2 = Int32List(256), ct0 = Int32List(256);
    final hints = Int32List(256);
    List<Int32List> triple() => [polyQ(), polySmall(p.beta), polySmall(4096)];
    void putTriple(Object x) {
      final t = x as List<Int32List>;
      w.setAll(0, t[0]);
      cs2.setAll(0, t[1]);
      ct0.setAll(0, t[2]);
    }

    final triples = <Object>[for (var i = 0; i < 64; i++) triple()];
    measure(
      '${p.name} Decompose+MakeHint row, A/A',
      putTriple,
      () => sink += mlDsaHintRowForTest(p, w, cs2, ct0, hints),
      triples[0],
      [triples[0]],
      n(20000),
      4,
      warmup: 2000,
      scrub: true,
    );
    for (final (label, fixed) in [
      ('fixed', triple()),
      ('zero', [Int32List(256), Int32List(256), Int32List(256)]),
    ]) {
      measure(
        '${p.name} Decompose+MakeHint row, $label',
        putTriple,
        () => sink += mlDsaHintRowForTest(p, w, cs2, ct0, hints),
        fixed,
        triples,
        n(20000),
        4,
        warmup: 2000,
        scrub: true,
      );
    }
    final y = Int32List(256), cs1 = Int32List(256), z = Int32List(256);
    List<Int32List> pair() => [polySmall(p.gamma1 - 1), polySmall(p.beta)];
    void putPair2(Object x) {
      final t = x as List<Int32List>;
      y.setAll(0, t[0]);
      cs1.setAll(0, t[1]);
    }

    final yPairs = <Object>[for (var i = 0; i < 64; i++) pair()];
    for (final (label, fixed) in [
      ('fixed', pair()),
      ('zero', [Int32List(256), Int32List(256)]),
    ]) {
      measure(
        '${p.name} z row + check, $label',
        putPair2,
        () => sink += mlDsaZRowForTest(p, y, cs1, z),
        fixed,
        yPairs,
        n(20000),
        4,
        warmup: 2000,
        scrub: true,
      );
    }
    // Baseline A/A for the short ML-DSA steps: the same input in both
    // classes, how large |t| gets from the measurement alone.
    measure(
      '${p.name} z row + check, A/A',
      putPair2,
      () => sink += mlDsaZRowForTest(p, y, cs1, z),
      yPairs[0],
      [yPairs[0]],
      n(20000),
      4,
      warmup: 2000,
      scrub: true,
    );
    final zIn = Int32List(256);
    final zOut = Uint8List(32 * 20);
    final zs = <Object>[
      for (var i = 0; i < 64; i++) polySmall(p.gamma1 - p.beta - 1),
    ];
    for (final (label, fixed) in [
      ('fixed', polySmall(p.gamma1 - p.beta - 1)),
      ('zero', Int32List(256)),
    ]) {
      measure(
        '${p.name} pack z, $label',
        (x) => zIn.setAll(0, x as List<int>),
        () {
          mlDsaPackZForTest(p, zIn, zOut);
          sink += zOut[7];
        },
        fixed,
        zs,
        n(20000),
        4,
        warmup: 2000,
        scrub: true,
      );
    }
    Uint8List skOf() => p.keyPairFromSeed(randomBytes(MlDsa.seedLength)).$2;
    final skb = Uint8List(skOf().length);
    measure(
      '${p.name} private-key decoding',
      (x) => skb.setAll(0, x as List<int>),
      () => sink += mlDsaSkDecodeForTest(p, skb),
      skOf(),
      [for (var i = 0; i < 24; i++) skOf()],
      n(5000),
      1,
      warmup: 200,
      scrub: true,
    );
  }
  final polyIn = Int32List(256);
  final polyZero = Int32List(256);
  final polys = <Object>[
    for (var i = 0; i < 64; i++)
      Int32List.fromList([for (var j = 0; j < 256; j++) rnd.nextInt(8380417)]),
  ];
  measure(
    'control: ML-DSA Decompose, branches',
    (x) => polyIn.setAll(0, x as List<int>),
    () => sink += branchyDecompose(polyIn),
    polyZero,
    polys,
    n(20000),
    4,
    warmup: 2000,
    scrub: true,
  );
  print('sink=${sink & 1}');
}
