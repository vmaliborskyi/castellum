// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

/// Castellum self-test for Cloudflare Workers (workerd). Compiled with
/// dart2js into a module worker by tool/workers/run.mjs. Each request runs
/// one case (?case=name); an empty case lists the case names. Results go
/// back through globalThis.castellumReport as JSON.
///
/// Random bytes are only taken inside a request: workerd refuses
/// crypto.getRandomValues at global scope, so the worker defers main().
library;

import 'dart:convert';
import 'dart:js_interop';
import 'dart:typed_data';

import 'package:castellum/core.dart';
import 'package:castellum/primitives.dart' show CompositeMlDsa;
import 'package:castellum/safe.dart';
import 'package:castellum_test_vectors/primitives/data/composite_vectors.dart';

@JS('castellumCase')
external JSString get _case;

@JS('castellumReport')
external void _report(JSString json);

Uint8List _h(String s) {
  final out = Uint8List(s.length ~/ 2);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(s.substring(2 * i, 2 * i + 2), radix: 16);
  }
  return out;
}

String _x(List<int> b) =>
    b.map((v) => v.toRadixString(16).padLeft(2, '0')).join();

Uint8List _u(String s) => Uint8List.fromList(utf8.encode(s));

final _crypto = Crypto.standard;

// X25519 and Ed25519 alone are allowed for compatibility only (hybrid rule).
final _compat = Crypto(policy: const Policy.compatibility());

class _Fail implements Exception {
  final String m;
  _Fail(this.m);
  @override
  String toString() => m;
}

void _eq(String what, List<int> got, String want) {
  if (_x(got) != want) throw _Fail('$what: got ${_x(got)}, want $want');
}

void _true(String what, bool v) {
  if (!v) throw _Fail(what);
}

Future<void> _throws<T extends Object>(
  String what,
  Future<Object?> Function() f,
) async {
  try {
    await f();
  } on T {
    return;
  }
  throw _Fail('$what: no ${T.toString()}');
}

final _c65 = CompositeMlDsa.mlDsa65Ed25519;
final _c87 = CompositeMlDsa.mlDsa87Ed448;
final _m4k = Uint8List(4096)..fillRange(0, 4096, 0x5a);
final _m100k = Uint8List(100 * 1024)..fillRange(0, 100 * 1024, 0xa5);

class _Bench {
  final Uint8List pk65, sk65, pk87, sk87;
  late final s65a = _c65.sign(sk65, _m4k);
  late final s65b = _c65.sign(sk65, _m100k);
  late final s87a = _c87.sign(sk87, _m4k);
  late final s87b = _c87.sign(sk87, _m100k);
  _Bench._(this.pk65, this.sk65, this.pk87, this.sk87);
  factory _Bench() {
    final (pk65, sk65) = _c65.generateKeyPair();
    final (pk87, sk87) = _c87.generateKeyPair();
    return _Bench._(pk65, sk65, pk87, sk87);
  }
}

_Bench? _benchState;
_Bench get _bench => _benchState ??= _Bench();

final Map<String, Future<void> Function()> _cases = {
  'random': () async {
    final r = _crypto.random();
    final a = await r.bytes(32), b = await r.bytes(32);
    _true('random differs', _x(a) != _x(b));
    _true('random not zero', a.any((v) => v != 0));
  },
  'sha2-sha3': () async {
    _eq(
      'SHA-256(abc)',
      await _crypto.hash('SHA-256').digest(_u('abc')),
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
    _eq(
      'SHA3-256(abc)',
      await _crypto.hash('SHA3-256').digest(_u('abc')),
      '3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532',
    );
  },
  'hmac-hkdf': () async {
    // RFC 4231 test case 1 and RFC 5869 test case 1 (the core refuses
    // HMAC keys shorter than 16 bytes, so not test case 2).
    final mac = _crypto.mac('HMAC-SHA-256');
    final key = SecretKey(
      mac.info,
      _h('0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b'),
    );
    _eq(
      'HMAC-SHA-256',
      await mac.compute(key, _u('Hi There')),
      'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7',
    );
    _true(
      'HMAC verify refuses a wrong tag',
      !await mac.verify(key, _u('Hi There'), Uint8List(32)),
    );
    final okm = await _crypto
        .kdf('HKDF-SHA-256')
        .derive(
          _h('0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b'),
          salt: _h('000102030405060708090a0b0c'),
          info: _h('f0f1f2f3f4f5f6f7f8f9'),
          length: 42,
        );
    _eq(
      'HKDF-SHA-256',
      okm,
      '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf'
          '34007208d5b887185865',
    );
  },
  'aead': () async {
    for (final id in [
      'AES-256-GCM-SIV',
      'AES-256-GCM',
      'ChaCha20-Poly1305',
      'XChaCha20-Poly1305',
    ]) {
      final a = _crypto.aead(id);
      final k = await a.newKey();
      final n = await _crypto.random().bytes(a.nonceLength);
      final ct = await a.seal(k, n, _u('hello workers'), aad: _u('ad'));
      _eq(
        '$id round trip',
        await a.open(k, n, ct, aad: _u('ad')),
        _x(_u('hello workers')),
      );
      final bad = Uint8List.fromList(ct)..[0] ^= 1;
      await _throws<DecryptionFailed>(
        '$id forged',
        () => a.open(k, n, bad, aad: _u('ad')),
      );
      await _throws<DecryptionFailed>(
        '$id wrong aad',
        () => a.open(k, n, ct, aad: _u('AD')),
      );
    }
  },
  'x25519-ed25519': () async {
    // RFC 7748 6.1 and RFC 8032 7.1 test 1.
    final ka = _compat.keyAgreement('X25519');
    final shared = await ka.agree(
      PrivateKey(
        ka.info,
        _h('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a'),
      ),
      PublicKey(
        ka.info,
        _h('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f'),
      ),
    );
    _eq(
      'X25519',
      shared,
      '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742',
    );
    final s = _compat.signature('Ed25519');
    final sk = PrivateKey(
      s.info,
      _h('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60'),
    );
    final sig = await s.sign(sk, Uint8List(0));
    _eq(
      'Ed25519',
      sig,
      'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155'
          '5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b',
    );
  },
  'ml-kem': () async {
    final k = _crypto.kem('ML-KEM-768');
    final pair = await k.generateKeyPair();
    final (ct, ss) = await k.encapsulate(pair.publicKey);
    _eq('ML-KEM-768', await k.decapsulate(pair.privateKey, ct), _x(ss));
    final bad = Uint8List.fromList(ct)..[5] ^= 1;
    _true(
      'ML-KEM-768 implicit rejection',
      _x(await k.decapsulate(pair.privateKey, bad)) != _x(ss),
    );
  },
  'ml-dsa': () async {
    final s = _crypto.signature('ML-DSA-65');
    final pair = await s.generateKeyPair();
    final sig = await s.sign(pair.privateKey, _u('m'));
    _true('ML-DSA-65 verifies', await s.verify(pair.publicKey, _u('m'), sig));
    final bad = Uint8List.fromList(sig)..[7] ^= 1;
    _true(
      'ML-DSA-65 refuses a forged signature',
      !await s.verify(pair.publicKey, _u('m'), bad),
    );
  },
  'composite': () async {
    // RFC 10073 appendix E: MLDSA65-Ed25519-SHA512.
    final data = jsonDecode(compositeVectorsJson) as Map<String, dynamic>;
    final m = base64.decode(data['m'] as String);
    final t = (data['tests'] as List).cast<Map<String, dynamic>>().firstWhere(
      (t) => t['tcId'] == 'id-MLDSA65-Ed25519-SHA512',
    );
    final s = _crypto.signature('MLDSA65-Ed25519-SHA512');
    final pk = PublicKey(s.info, base64.decode(t['pk'] as String));
    final sig = base64.decode(t['s'] as String);
    _true('composite vector verifies', await s.verify(pk, m, sig));
    _true(
      'composite without the Ed25519 part',
      !await s.verify(pk, m, sig.sublist(0, 3309)),
    );
    final own = await s.generateKeyPair();
    final mine = await s.sign(own.privateKey, m);
    _true('composite own signature', await s.verify(own.publicKey, m, mine));
  },
  // Timing cases: one operation each, so that the wall time of the request
  // shows its cost (workerd freezes clocks inside a request).
  'empty': () async {},
  // Benchmark cases (`node run.mjs bench`; skipped by the self-test): one
  // operation per request on keys and signatures made once per isolate.
  'bench-keygen-65': () async => _c65.generateKeyPair(),
  'bench-keygen-87': () async => _c87.generateKeyPair(),
  'bench-sign-65-4k': () async => _c65.sign(_bench.sk65, _m4k),
  'bench-sign-87-4k': () async => _c87.sign(_bench.sk87, _m4k),
  'bench-verify-65-4k': () async =>
      _true('verify', _c65.verify(_bench.pk65, _m4k, _bench.s65a)),
  'bench-verify-65-100k': () async =>
      _true('verify', _c65.verify(_bench.pk65, _m100k, _bench.s65b)),
  'bench-verify-87-4k': () async =>
      _true('verify', _c87.verify(_bench.pk87, _m4k, _bench.s87a)),
  'bench-verify-87-100k': () async =>
      _true('verify', _c87.verify(_bench.pk87, _m100k, _bench.s87b)),
  'composite-verify': () async {
    final data = jsonDecode(compositeVectorsJson) as Map<String, dynamic>;
    final m = base64.decode(data['m'] as String);
    final t = (data['tests'] as List).cast<Map<String, dynamic>>().firstWhere(
      (t) => t['tcId'] == 'id-MLDSA65-Ed25519-SHA512',
    );
    final s = _crypto.signature('MLDSA65-Ed25519-SHA512');
    final pk = PublicKey(s.info, base64.decode(t['pk'] as String));
    _true('verify', await s.verify(pk, m, base64.decode(t['s'] as String)));
  },
  'argon2id-once': () async {
    await _crypto
        .passwordKdf('Argon2id')
        .derive(
          _u('password'),
          Uint8List(16),
          const PasswordKdfParameters(memoryKiB: 19456, iterations: 2),
          length: 32,
        );
  },
  'hpke': () async {
    final h = Hpke(
      _crypto,
      kem: Algorithms.byId('X-Wing')!,
      kdf: Algorithms.byId('HKDF-SHA-256')!,
      aead: Algorithms.byId('ChaCha20-Poly1305')!,
    );
    final pair = await _crypto.kem('X-Wing').generateKeyPair();
    final (enc, ct) = await h.seal(pair.publicKey, _u('secret'), aad: _u('a'));
    _eq(
      'HPKE X-Wing',
      await h.open(pair.privateKey, enc, ct, aad: _u('a')),
      _x(_u('secret')),
    );
    final bad = Uint8List.fromList(ct)..[0] ^= 1;
    await _throws<DecryptionFailed>(
      'HPKE forged',
      () => h.open(pair.privateKey, enc, bad, aad: _u('a')),
    );
  },
  'argon2id': () async {
    // OWASP minimum m = 19 MiB, t = 2, p = 1.
    final a = _crypto.passwordKdf('Argon2id');
    final salt = await _crypto.random().bytes(16);
    const p = PasswordKdfParameters(memoryKiB: 19456, iterations: 2);
    final k1 = await a.derive(_u('password'), salt, p, length: 32);
    final k2 = await a.derive(_u('password'), salt, p, length: 32);
    _eq('Argon2id deterministic', k1, _x(k2));
  },
  'safe-keyset': () async {
    final ks = await KeySetManager.generate(Templates.aead);
    final aead = await ks.aead();
    final box = await aead.encrypt(_u('data'), associatedData: _u('id'));
    _eq(
      'safe Aead',
      await aead.decrypt(box, associatedData: _u('id')),
      _x(_u('data')),
    );
    final bad = Uint8List.fromList(box)..[box.length - 1] ^= 1;
    await _throws<DecryptionFailed>(
      'safe Aead forged',
      () => aead.decrypt(bad, associatedData: _u('id')),
    );
    final sks = await KeySetManager.generate(Templates.signature);
    final sig = await (await sks.signer()).sign(_u('doc'));
    final v = await sks.publicKeySet().verifier();
    await v.verify(sig, _u('doc'));
    await _throws<SignatureInvalid>(
      'safe Verifier forged',
      () => v.verify(Uint8List.fromList(sig)..[9] ^= 1, _u('doc')),
    );
  },
};

Future<void> main() async {
  final name = _case.toDart;
  if (name.isEmpty) {
    _report(jsonEncode({'cases': _cases.keys.toList()}).toJS);
    return;
  }
  final f = _cases[name];
  if (f == null) {
    _report(jsonEncode({'case': name, 'ok': false, 'error': 'unknown'}).toJS);
    return;
  }
  try {
    await f();
    _report(jsonEncode({'case': name, 'ok': true}).toJS);
  } catch (e, st) {
    _report(
      jsonEncode({
        'case': name,
        'ok': false,
        'error': '$e',
        'stack': '$st'.split('\n').take(8).join('\n'),
      }).toJS,
    );
  }
}
