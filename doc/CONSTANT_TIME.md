# Constant time in Castellum

Code that handles secrets (keys, nonces, plaintexts, passwords, shared
secrets) must take the same time and touch the same memory whatever the
secret values are. Dart gives no such guarantee and has no optimisation
barrier, so the rules below are about what each compiler makes of the
code, and they are checked on the compiled output and by measurement.

## Rules for code on secret data

1. **No branches, early exits or table lookups that depend on a secret.**
   Conditions are computed as 0/1 values and applied by arithmetic
   (`ctSelect`, `CtModField.select`, masks).
2. **No `~/`, `%` or `>>` on a value that may be negative or larger than
   32 bits, on any platform.** dart2js compiles these operators into
   helpers with a branch on the value:
   * `x >> k` tests `x > 0` first (`_shrOtherPositive`);
   * `x % m` tests whether the result is 0 and whether it is positive;
   * `x ~/ m` tests whether x fits in 32 bits.
   On the VM `~/` and `%` by a value that is not a compile-time constant
   are a hardware division, whose time depends on the operands on many
   processors. Use instead (lib/src/foundation):
   * `ctIsNegative(x)`: 1 if x < 0, for |x| < 2^31 (in place of
     `(x >> 31) & 1` and of masks like `q & (x >> 31)`, written as
     `q * ctIsNegative(x)`);
   * `ctShr(x, k)`: `x >> k` for 0 <= x < 2^31;
   * `lo32`, `hi32`, `shrExact`: low and high parts of 0 <= x < 2^53
     (`x & mask` is exact on every platform; the high part is a shift on
     the VM and in wasm, and an exact floating-point division by a power
     of two under dart2js, whose `Math.floor` takes one path for every
     quotient below 2^31).
   A plain `>>` is fine where dart2js can see the value is non-negative,
   for example right after `&`, or where the value is always positive.
3. **Secret integers live in typed lists** (`Uint8List`, `Uint32List`,
   `Int32List`, `Int64List`), never in a plain `List<int>`. On the VM a
   value in a `List<int>` that does not fit a small integer is boxed (an
   allocation), and under dart2js a number of 2^31 or more in a plain
   array is a heap number in V8. Either way the time depends on the value.
   Each such list must also have one concrete type the compiler can see:
   AOT reads a `List<int>` of unknown type (a `List<List<int>>` of round
   keys, a field that is an `Int64List` or a `Uint32List`) through an
   interface call that returns a boxed integer. Found in AES and fixed by
   keeping the round keys in one typed list.
4. **Secret values do not pass through calls that are not inlined.** A
   call boxes its arguments and result the same way: on the VM a 64-bit
   value beyond the small-integer range, under dart2js (V8) a number of
   2^31 or more. Helpers that take or return secret words are marked
   `@pragma('vm:prefer-inline')` and `@pragma('dart2js:prefer-inline')`,
   and functions that work on secret arrays take indices, not values
   (BLAKE2b's G). Measured: SHA-512 under dart2js went from 60 µs with a
   20% difference between zero and random input to 11 µs with none.
5. **BigInt only at the boundary.** Dart's BigInt is variable time; it is
   used for public values (curve constants, decoding public keys and
   signatures, verification) and where the public API takes or returns a
   BigInt.

## How it is checked

* `tool/ct_audit/run.sh` compiles every test into one program with
  dart2js and maps each helper call from rule 2 back to our source
  through the source map. Every hit must be listed in
  `tool/ct_audit/allowlist.txt` with the reason it is safe (a public
  value, or one that is always positive); an unlisted hit fails the scan.
  A changed line drops out of the list and must be judged again.
* `tool/timing` measures secret-dependent operations in the style of
  dudect on the VM, AOT, dart2js and dart2wasm in Node, in Chrome, and in
  a Flutter app on Android (`tool/timing/flutter_app`), with variable-time
  controls that the test must catch (see its README). Keys are measured
  fixed-vs-random: a fixed key that runs faster or slower than random keys
  means a branch or a boxed value that depends on the key (this is how the
  boxed lanes of AES on the VM were found).
* `tool/ct_audit/aot_mldsa.sh` compiles ML-DSA with Dart AOT and lists
  every conditional jump in the signing steps on secret data (z and its
  check, Decompose with MakeHint and the rejection checks, the packing of
  z): they may only be loop bounds, bounds checks and the runtime's own
  checks. This is the class of RUSTSEC-2026-0710 (orion) and
  RUSTSEC-2026-0707 (fips204), where the compiler turned constant-time
  Decompose and sign masks into branches; Castellum's AOT code has none
  (checked 2027-01-01, Dart 3.14.5, x86-64). dart2wasm emits no branch in
  these steps either (wat listing read by hand); V8 and dart2js are
  covered by the timing checks.
* Operation counts that must not depend on the secret are checked in the
  tests (`CtModField` counts its field operations when assertions are on).

## Known limits

* **JavaScript engines.** Under dart2js constant time is best effort: the
  engine chooses number representations and optimisations at run time,
  which no source code controls. The guaranteed targets are the VM, AOT
  and dart2wasm.
* **Flutter on 64-bit phones** runs Dart with compressed pointers, where
  small integers are 31-bit, so rules 3 and 4 matter for values from 2^30.
  The timing suite runs in a Flutter release build on the Android emulator
  (x86_64); an arm64 build is made for real phones.
* **RSA**: key generation (bounds, trial division, gcd(p − 1, e),
  Miller–Rabin), the consistency checks of a private key, d, λ(n) and the
  CRT values work on fixed-length numbers in constant time
  (lib/src/math/ct_nat.dart, `CtModField.secret`); the private operation
  uses fields of the secret primes set up without BigInt. A refused
  candidate is discarded, so only the number of tries can be seen.
  Miller–Rabin always does the squarings for 2^64 ‖ p − 1; a candidate with
  more (one in 2^64) is refused.
* **ML-DSA**: key generation samples s1 and s2 by rejection (FIPS 204,
  RejBoundedPoly), as every implementation does: the time shows which
  SHAKE output was refused, which says nothing about the accepted
  coefficients. Signing repeats until its checks pass, so the number of
  attempts depends on the key and the message by design; each attempt runs
  in constant time, rejected ones included, and the hints are encoded only
  once the signature is accepted (they are public then).
* **BigInt at the API boundary**: keys given or returned as BigInt (the
  RSA key classes, DER INTEGERs of private keys) are converted to and from
  fixed-length bytes once; that conversion reveals the length of the
  number, which the key encoding shows anyway.
