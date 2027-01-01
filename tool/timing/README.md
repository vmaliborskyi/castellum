# Timing checks of constant-time code

Dart gives no constant-time guarantee and has no optimisation barrier, so
constant-time code is checked on what the compilers actually produce
rather than assumed from the source.

`ct_timing.dart` measures in the style of dudect (Reparaz, Balasch,
Verbauwhede, 2017): two classes of inputs are measured in random order and
compared with Welch's t-test, the slowest 5% of each class dropped. Before
the clock starts, the chosen input is copied into the same working buffers,
so both classes run on the same memory and only the values differ; the
fixed input, too, is taken in turn from copies in separate memory, as many
as there are random inputs, so that copying costs the same in both classes
(the short ML-DSA checks also touch 2 MiB before every sample, see the
result of 2027.01.01). Every
check that can have one is paired with a variable-time control that the
test must catch, and `ctEquals` also has an A/A baseline (the same input
in both classes) that shows how large |t| gets from the measurement alone.

| Check | Class 0 | Class 1 | Control |
|---|---|---|---|
| `ctEquals`, 32 and 256 B | differs only in the last byte | differs only in the first byte | early-exit comparison; A/A baseline |
| AES-128 block (fixed key) | all-zero plaintext | random plaintexts | — |
| P-256 `publicKey` (d·G) | d = 1 | random d | — |
| P-256 `checkPrivateKey` (also run on every nonce) | d with 31 leading zero bytes | random d | early-exit is-zero |
| ECDSA P-256 signing with a given nonce | k with 16 leading zero bytes | random k | — |
| `powSecret`, 1024-bit modulus (one CRT half of RSA-2048) | exponent 1, padded | random exponents | `BigInt.modPow` |
| SHA-512, SHA3-256, BLAKE2b-256, one 128-byte block | all zeros | random blocks | — |
| Poly1305 over 64 B | key with r = 0 | random keys | — |
| ML-KEM-768 decapsulation | the valid ciphertext | one byte changed (implicit rejection) | — |
| HMAC-SHA-256, ChaCha20-Poly1305, AES-256-GCM, AES-256-GCM-SIV (64 B) | one fixed random key | random keys | — |
| Ed25519 / Ed448 signing, X25519 / X448 | one fixed random key | random keys | — |
| `CtModField.secret`, gcd, modular inverse, division (1024-bit; RSA key generation and key checks) | one fixed random input | random inputs | — |
| ML-DSA-65/87: one signing attempt, private-key check | one fixed key | random keys | — |
| ML-DSA-65/87, one polynomial: Decompose with MakeHint and the rejection checks; z with its check; packing of z; private-key decoding | fixed random input; all zeros | random inputs | Decompose with branches; A/A baselines |

`run_all.sh` runs the same file on the VM (JIT), AOT, dart2js and
dart2wasm, the last two in Node (where the clock is `performance.now()`):

    tool/timing/run_all.sh 1 dart node [only]

`only` (or `-DCT_ONLY=...` when compiling, the second argument of
`ct_timing.dart` on the VM and AOT) runs just the checks whose name
contains it, e.g. `ML-DSA`.

`browser/run_chrome.sh` runs the dart2js and dart2wasm builds in headless
Chrome from a local server with COOP/COEP headers (cross-origin isolated,
so `performance.now()` has its finest resolution):

    tool/timing/browser/run_chrome.sh dart google-chrome [only]

`flutter_app` runs the checks in a Flutter release build (AOT with the
phone's settings: compressed pointers, where small integers are 31-bit);
results go to the screen and to logcat (tag `flutter`). Build it with
Flutter after copying `ct_timing.dart`, `clock_io.dart` and `clock_js.dart`
into `flutter_app/lib/timing/` (`flutter create --platforms android .`
first); `--dart-define=CT_ONLY=...` selects checks.

Fixed-vs-random (dudect's original design) catches more than zero-vs-random:
a fixed input is the same every time, so any branch on it is predicted and
any value it boxes is boxed the same way; random inputs are not. That is how
the boxed 64-bit lanes of AES on the VM were found (2026.12.27).

The result is evidence, not a proof: it says no difference was detected
on this machine at this number of measurements.

## Result 2027.01.01 (ML-DSA, #311)

The class of RUSTSEC-2026-0710 (orion) and RUSTSEC-2026-0707 (fips204):
compilers turned constant-time ML-DSA code (Decompose, the sign masks of
bit packing) into branches. Dart 3.14.5, Node 26.15.1, Chrome 159, Intel
Xeon E5-2680 v4; Flutter 3.47.7 (Dart 3.13.5) release build on the Android
emulator. `run_all.sh 2 dart node ML-DSA` three times (twice the usual
measurements), `browser/run_chrome.sh dart google-chrome ML-DSA` twice,
the Flutter app built with `--dart-define=CT_ONLY=ML-DSA` three times.
Logs: `result-2027-01-01-mldsa.log`,
`result-2027-01-01-mldsa-android-emulator.log`.

| Check | VM (JIT) | AOT | dart2js, Node | dart2wasm, Node | Chrome js | Chrome wasm | Flutter, Android emulator |
|---|---|---|---|---|---|---|---|
| ML-DSA-65 sign attempt, key | −0.6 / 0.4 / −0.6 | −1.2 / −0.8 / 0.4 | 0.4 / 1.5 / 0.4 | 0.7 / −0.2 / −0.2 | −1.2 / −2.6 | −2.3 / 1.0 | −0.3 / 0.4 / −1.9 |
| ML-DSA-65 private-key check | −0.4 / −0.2 / −0.1 | 1.0 / −1.6 / 1.1 | −0.1 / −1.8 / −0.1 | 2.4 / −0.6 / 1.3 | −0.6 / 0.4 | −0.1 / −0.6 | 1.5 / −1.4 / −2.1 |
| ML-DSA-87 sign attempt, key | 1.2 / −2.0 / −0.5 | 1.8 / −1.1 / −0.4 | −1.5 / −1.4 / 1.0 | 2.2 / −2.4 / −0.3 | 0.8 / 0.7 | −1.3 / −0.7 | −1.7 / −0.4 / 1.2 |
| ML-DSA-87 private-key check | −0.8 / −1.1 / 1.1 | 0.3 / 0.0 / −1.1 | −0.1 / −0.8 / −1.0 | 0.9 / −1.2 / 2.7 | 1.6 / −2.7 | −1.0 / 0.9 | −0.1 / −2.1 / 1.7 |
| ML-DSA-65 Decompose+MakeHint row, A/A | 1.4 / −1.4 / 0.1 | −0.2 / −1.9 / −1.3 | −2.5 / −1.9 / −1.7 | 2.5 / 3.5 / 1.6 | 1.1 / −0.5 | 1.4 / 1.9 | 0.6 / −0.3 / −0.2 |
| ML-DSA-65 Decompose+MakeHint row, fixed | 1.4 / −1.8 / −1.4 | −0.1 / 1.2 / −1.5 | 0.7 / 0.7 / −0.7 | 2.1 / −0.5 / 2.7 | −1.6 / −0.9 | 1.8 / 0.8 | −2.5 / −0.5 / −2.7 |
| ML-DSA-65 Decompose+MakeHint row, zero | 1.0 / −1.2 / −2.7 | 0.8 / −0.3 / −1.4 | −2.2 / −0.7 / −1.0 | 2.0 / 3.2 / −0.1 | 0.2 / 2.2 | −0.1 / −1.2 | −0.1 / −0.8 / 0.7 |
| ML-DSA-65 z row + check, fixed | −0.5 / −2.3 / −7.4 | 3.2 / 0.6 / 1.2 | 0.9 / 0.4 / 1.1 | 0.7 / 0.4 / 0.3 | 1.3 / −0.2 | −1.7 / −2.2 | −2.7 / −1.9 / −0.3 |
| ML-DSA-65 z row + check, zero | 0.7 / −2.0 / 0.0 | 2.6 / 1.8 / 1.9 | −1.6 / −0.6 / 0.5 | 1.6 / 0.7 / −1.3 | −1.1 / −0.4 | 1.8 / 1.3 | −0.9 / −0.8 / 0.0 |
| ML-DSA-65 z row + check, A/A | −1.8 / 1.2 / −1.6 | 2.0 / −2.8 / 3.6 | −0.4 / 1.1 / 1.5 | −1.7 / 1.8 / −0.4 | 0.8 / 0.7 | 0.5 / 0.6 | 0.1 / 0.5 / 0.4 |
| ML-DSA-65 pack z, fixed | −1.0 / −1.6 / 2.5 | 2.8 / 3.1 / 0.4 | −0.4 / −0.5 / 0.1 | 2.4 / −0.3 / 1.6 | 0.5 / 0.6 | 1.8 / 0.3 | −1.2 / −0.7 / 3.8 |
| ML-DSA-65 pack z, zero | −0.9 / −2.2 / 1.6 | 4.7 / −1.4 / 4.5 | 0.1 / 1.6 / 2.1 | 0.3 / −1.4 / 2.0 | 0.5 / −1.8 | −1.4 / 2.8 | −2.0 / −2.6 / −0.2 |
| ML-DSA-65 private-key decoding | −1.4 / 0.4 / −0.5 | 0.0 / 2.9 / 1.1 | 0.6 / −5.2 / 2.5 | 0.2 / 1.0 / 1.3 | −0.5 / −0.4 | 0.1 / 0.4 | −0.6 / −2.4 / −1.3 |
| ML-DSA-87 Decompose+MakeHint row, A/A | 0.3 / −2.1 / 0.3 | 0.0 / −0.6 / 0.2 | 1.6 / 2.6 / 0.5 | −1.2 / 2.4 / −1.6 | −0.1 / 0.6 | 1.4 / −0.4 | −0.1 / 1.8 / 2.0 |
| ML-DSA-87 Decompose+MakeHint row, fixed | −0.2 / 1.8 / −4.5 | −2.2 / −2.1 / −0.9 | 0.5 / 0.4 / 0.2 | −0.1 / −1.1 / −0.3 | −1.3 / 0.7 | −1.0 / 0.8 | −1.2 / −2.8 / −1.3 |
| ML-DSA-87 Decompose+MakeHint row, zero | 3.3 / −0.1 / 0.3 | −0.7 / −0.8 / 1.7 | 0.1 / −1.1 / 2.8 | 0.9 / 0.6 / −1.8 | 0.7 / −0.5 | 0.9 / −0.7 | −0.9 / −1.3 / 0.0 |
| ML-DSA-87 z row + check, fixed | 0.5 / −0.5 / 7.7 | −1.6 / 3.5 / −0.8 | 1.6 / −3.3 / −1.9 | 0.5 / −0.2 / −1.5 | −1.1 / 0.6 | 0.6 / −0.6 | −0.8 / −2.8 / −0.9 |
| ML-DSA-87 z row + check, zero | 3.5 / 1.9 / −5.6 | 1.3 / −0.8 / 0.8 | 4.7 / −1.8 / −0.9 | −0.6 / 0.1 / 0.1 | 1.4 / 0.7 | −0.3 / −0.4 | −0.3 / −1.4 / 0.4 |
| ML-DSA-87 z row + check, A/A | 4.3 / −0.8 / 0.3 | −0.9 / 1.9 / −0.8 | 0.8 / −2.4 / 0.6 | −2.2 / −0.4 / −0.4 | 0.3 / 0.9 | −0.7 / 0.0 | −0.4 / −0.6 / 0.3 |
| ML-DSA-87 pack z, fixed | −1.0 / 0.5 / −2.4 | 4.2 / 1.8 / 2.6 | −2.2 / 0.4 / 3.0 | −0.8 / −0.8 / −2.9 | 2.0 / 0.4 | −1.7 / −1.8 | 0.1 / −0.6 / 1.9 |
| ML-DSA-87 pack z, zero | −1.8 / 0.5 / 0.0 | 0.7 / 0.2 / 2.3 | −0.1 / −2.1 / 1.3 | −0.3 / 0.8 / 2.6 | 0.1 / −1.4 | −0.7 / 2.8 | −0.8 / −0.9 / −0.6 |
| ML-DSA-87 private-key decoding | −0.4 / 0.9 / 1.7 | −3.0 / 1.7 / −1.7 | −0.4 / 1.7 / 1.2 | 0.9 / −0.1 / 2.1 | 0.4 / −0.8 | 1.7 / −1.1 | 0.1 / 1.3 / −3.0 |
| control: ML-DSA Decompose, branches | −1 204 / −1 135 / −1 097 | −290 / −1 179 / −924 | −927 / −367 / −798 | −201 / −169 / −149 | −78.8 / −77.4 | −7.5 / −9.2 | −159 / −328 / −369 |

How to read it:

* No difference in any ML-DSA check on any platform; the control
  (Decompose written with branches) is caught everywhere.
* Single exceedances with changing sign are noise, as the A/A rows show
  (up to 4.3 here, up to 33 on AOT in 2026.12.27): z on the VM (−7.4 and
  +7.7 in the same round), the packing of z on AOT (up to 4.7). The AOT
  machine code of these steps has no conditional jump other than its loop
  bound and bounds checks (`tool/ct_audit/aot_mldsa.sh`).
* The harness first showed a difference under dart2wasm, with a sign that
  followed the measurement setup rather than the data:
  `result-2027-01-01-mldsa-no-pool.log` (the fixed input vs a pool of 64
  random inputs: t = −16, the fixed input faster; even vs 64 copies of
  one other input, t = −11.8, while single inputs with different values
  never differed), `result-2027-01-01-mldsa-no-scrub.log` (with a pool of
  copies of the fixed input: t = +17, the fixed input slower). Where an
  input was copied from decided the cache state, not its values. Since
  then class 0 takes copies of the fixed input from a pool like class 1,
  and the short ML-DSA checks touch 2 MiB before every sample (`scrub`);
  the dart2wasm rows above are from that setup. The wasm code of these
  steps has no branch either (wat listing read by hand).

## Result 2026.12.27 (1.0.0-dev.2)

Dart 3.14.5, Node 26.15.1, Intel Xeon E5-2680 v4; Flutter 3.47.7 (Dart
3.13.5) release build on the Android emulator (Pixel 8 image, x86_64).
Three full rounds on each platform, t for rounds 1 / 2 / 3. Full logs:
`result-2026-12-27-after.log`, `result-2026-12-27-android-emulator.log`,
`result-2026-12-27-chrome.log`.

| Check | VM (JIT) | AOT | dart2js, Node | dart2wasm, Node |
|---|---|---|---|---|
| ctEquals 32 B | 0.0 / 1.3 / −2.6 | −8.5 / −4.1 / −32.5 | −0.8 / −1.7 / −2.3 | 1.1 / −0.4 / −1.4 |
| baseline A/A: ctEquals 32 B | −1.3 / 1.0 / −0.5 | −16.8 / 1.2 / −32.5 | −2.7 / −2.0 / −3.9 | 2.1 / 3.4 / −14.2 |
| control: early exit 32 B | 11 512 / 624 / 1 231 | 5 318 / 704 / 13 030 | 2 387 / 2 371 / 1 662 | 1 714 / 725 / 2 081 |
| ctEquals 256 B | 0.6 / 0.8 / −0.3 | −2.8 / 1.1 / −9.3 | 2.6 / 1.6 / −0.2 | −4.8 / −0.9 / 0.4 |
| baseline A/A: ctEquals 256 B | 1.1 / −0.1 / −1.1 | −0.5 / 1.7 / −3.4 | 1.3 / −1.8 / 1.6 | 0.4 / −3.4 / −2.5 |
| control: early exit 256 B | 4 706 / 7 389 / 4 135 | 3 595 / 38 466 / 5 258 | 8 595 / 2 537 / 2 306 | 2 828 / 3 532 / 854 |
| AES-128 block | 1.1 / −1.4 / −0.7 | −1.1 / 3.6 / 0.4 | −0.4 / 2.0 / 0.5 | −2.4 / −2.4 / 0.2 |
| P-256 d·G | 0.4 / −0.4 / −3.0 | −0.7 / −2.2 / −1.1 | 1.1 / 0.5 / 0.3 | −1.1 / 1.0 / −1.9 |
| P-256 checkPrivateKey | −1.0 / −4.9 / −1.4 | −1.0 / −2.0 / −0.1 | −3.5 / −5.5 / −6.3 | −2.8 / 1.7 / −1.1 |
| control: early-exit is-zero | 18 368 / 11 296 / 15 480 | 7 020 / 7 423 / 27 383 | 3 743 / 5 277 / 6 699 | 1 263 / 771 / 1 249 |
| ECDSA P-256 sign, nonce | −1.4 / 1.8 / 1.1 | 2.4 / −2.6 / 0.2 | 1.4 / 0.5 / −0.1 | −0.9 / 0.9 / 0.5 |
| powSecret 1024-bit | 1.6 / −0.6 / −2.0 | 0.8 / −0.1 / 2.6 | 1.1 / 2.4 / 3.0 | 2.5 / 0.6 / 4.0 |
| control: BigInt.modPow 1024-bit | −543 / −84.3 / −314 | −1 305 / −780 / −411 | −359 / −116 / −156 | −296 / −179 / −248 |
| SHA-512 128 B | 0.3 / 1.4 / 1.1 | −0.7 / 0.9 / 0.8 | 0.3 / −0.7 / −0.8 | 3.1 / −1.4 / 0.6 |
| Poly1305 64 B, key | −2.3 / −2.2 / −1.9 | −1.3 / 1.5 / 2.4 | −5.5 / −0.5 / −2.2 | 0.5 / −1.4 / −0.2 |
| ML-KEM-768 decapsulate | −1.6 / −0.2 / −1.6 | 0.2 / −1.6 / 0.8 | −1.5 / 0.9 / −1.4 | 1.4 / 0.4 / −1.6 |
| HMAC-SHA-256 64 B, key | −0.5 / 0.2 / −0.1 | −0.7 / 0.0 / −0.6 | 0.3 / 1.2 / −0.8 | −1.0 / −1.9 / −0.7 |
| ChaCha20-Poly1305 64 B, key | −1.8 / 0.8 / −0.1 | −0.8 / −0.5 / −1.1 | 0.6 / −0.6 / −0.3 | 0.3 / −0.4 / 0.6 |
| AES-256-GCM 64 B, key | 2.0 / −0.7 / −0.5 | 0.1 / −0.4 / 1.3 | −0.4 / −2.0 / −2.1 | −0.2 / −1.9 / −0.5 |
| AES-256-GCM-SIV 64 B, key | −2.1 / 0.8 / −0.6 | −1.2 / −0.4 / 1.5 | −0.8 / 2.9 / −2.7 | 0.4 / −0.7 / 1.0 |
| SHA3-256 128 B | 0.3 / 1.6 / −1.2 | 0.8 / 0.5 / −0.4 | −2.2 / −1.7 / −0.1 | −1.1 / 1.1 / 0.1 |
| BLAKE2b-256 128 B | −1.0 / −1.0 / 1.2 | 0.3 / −1.2 / 2.5 | −0.1 / −1.5 / −1.8 | −1.6 / 0.4 / −1.0 |
| Ed25519 sign, seed | −1.8 / 0.4 / −1.4 | −1.7 / 1.0 / −1.9 | 2.1 / 1.8 / 0.6 | 0.5 / 0.0 / 0.1 |
| X25519, private key | 0.1 / 2.1 / 1.7 | −1.2 / −0.4 / 0.0 | 0.3 / 2.2 / −1.8 | 0.8 / 0.3 / −2.5 |
| Ed448 sign, seed | −0.1 / 1.3 / −1.7 | 1.6 / 0.2 / 0.9 | −1.0 / −0.9 / −0.2 | −0.5 / 0.3 / 1.7 |
| X448, private key | −0.3 / 1.6 / −0.3 | −1.2 / −1.1 / 0.2 | 0.7 / −0.7 / 0.9 | −0.7 / −0.1 / 1.5 |
| CtModField.secret 1024-bit, modulus | 2.1 / −1.6 / −1.0 | 0.5 / −0.7 / 1.9 | 1.0 / 0.7 / −0.7 | −0.9 / −1.3 / −0.5 |
| gcd 1024-bit | 1.9 / 0.1 / −0.4 | −0.8 / −1.4 / −0.2 | 0.0 / 1.0 / −0.3 | 0.3 / 0.2 / 2.8 |
| inverse mod 1024-bit | −1.2 / 0.0 / −0.7 | 0.9 / 1.7 / 0.9 | 0.9 / 0.5 / 0.3 | −0.3 / 0.6 / 1.0 |
| divmod 1024 / 1024-bit | −0.3 / −0.9 / 0.5 | −0.3 / −0.7 / −1.9 | 1.2 / −0.4 / 0.3 | −0.9 / −0.3 / 0.2 |

Headless Chrome 159 (cross-origin isolated), two rounds:

| Check | dart2js, Chrome | dart2wasm, Chrome |
|---|---|---|
| ctEquals 32 B | 1.2 / 0.2 | −0.7 / 0.4 |
| baseline A/A: ctEquals 32 B | −1.1 / −0.5 | −0.8 / 0.9 |
| control: early exit 32 B | 194 / 231 | 167 / 180 |
| ctEquals 256 B | 1.5 / 1.2 | 0.1 / −2.1 |
| baseline A/A: ctEquals 256 B | 0.2 / 0.1 | 0.4 / −1.1 |
| control: early exit 256 B | 1 539 / 814 | 1 229 / 1 560 |
| AES-128 block | 1.0 / −1.4 | 0.3 / 1.0 |
| P-256 d·G | 0.8 / −2.1 | 1.4 / 1.1 |
| P-256 checkPrivateKey | 0.4 / −0.8 | 1.3 / 1.3 |
| control: early-exit is-zero | 38.3 / 38.6 | 252 / 242 |
| ECDSA P-256 sign, nonce | −1.2 / 1.1 | −1.7 / 0.2 |
| powSecret 1024-bit | 3.3 / 1.4 | 0.3 / −0.8 |
| control: BigInt.modPow 1024-bit | −662 / −287 | −1 100 / −654 |
| SHA-512 128 B | 1.8 / −0.5 | 1.0 / 0.5 |
| Poly1305 64 B, key | 2.4 / 5.3 | 0.7 / −1.0 |
| ML-KEM-768 decapsulate | 0.7 / 0.2 | 0.1 / 0.7 |
| HMAC-SHA-256 64 B, key | 1.7 / −2.3 | −0.9 / 1.4 |
| ChaCha20-Poly1305 64 B, key | −0.1 / −2.5 | −0.2 / 0.3 |
| AES-256-GCM 64 B, key | 0.8 / 0.5 | −0.2 / −1.7 |
| AES-256-GCM-SIV 64 B, key | −0.2 / −0.1 | 1.4 / −0.4 |
| SHA3-256 128 B | −0.5 / 0.4 | −2.4 / 0.4 |
| BLAKE2b-256 128 B | −0.2 / −0.1 | 0.1 / −2.1 |
| Ed25519 sign, seed | 0.7 / −0.5 | −0.1 / 0.3 |
| X25519, private key | −4.7 / 2.1 | 0.0 / 1.0 |
| Ed448 sign, seed | 0.7 / −2.1 | −0.6 / −0.5 |
| X448, private key | −0.6 / 0.4 | 0.1 / 2.5 |
| CtModField.secret 1024-bit, modulus | 1.2 / 0.7 | −1.1 / −1.1 |
| gcd 1024-bit | −0.5 / −2.7 | 1.3 / 0.7 |
| inverse mod 1024-bit | −1.6 / −1.0 | −1.0 / −1.1 |
| divmod 1024 / 1024-bit | 0.8 / 0.8 | −1.2 / 0.9 |

Flutter release build, Android emulator:

| Check | Flutter, Android emulator |
|---|---|
| ctEquals 32 B | 1.3 / 0.5 / 0.3 |
| baseline A/A: ctEquals 32 B | −0.2 / 1.2 / 0.9 |
| control: early exit 32 B | 828 / 873 / 908 |
| ctEquals 256 B | −2.3 / −1.7 / −0.8 |
| baseline A/A: ctEquals 256 B | 0.5 / −0.5 / −2.0 |
| control: early exit 256 B | 2 027 / 1 955 / 1 898 |
| AES-128 block | 0.0 / 0.1 / 1.4 |
| P-256 d·G | 1.0 / 0.2 / −0.6 |
| P-256 checkPrivateKey | 0.7 / 0.1 / 1.1 |
| control: early-exit is-zero | 329 / 349 / 356 |
| ECDSA P-256 sign, nonce | −2.2 / 0.1 / −1.9 |
| powSecret 1024-bit | 0.9 / −1.2 / 0.1 |
| control: BigInt.modPow 1024-bit | −200 / −262 / −251 |
| SHA-512 128 B | −1.3 / 2.6 / 1.3 |
| Poly1305 64 B, key | 1.1 / −2.3 / −1.4 |
| ML-KEM-768 decapsulate | 2.2 / 2.0 / −0.5 |
| HMAC-SHA-256 64 B, key | 1.5 / −1.3 / −1.7 |
| ChaCha20-Poly1305 64 B, key | 0.2 / −3.5 / −2.5 |
| AES-256-GCM 64 B, key | −0.5 / 1.3 / 1.6 |
| AES-256-GCM-SIV 64 B, key | 0.3 / 2.9 / 1.6 |
| SHA3-256 128 B | 0.0 / −0.8 / 0.4 |
| BLAKE2b-256 128 B | 1.0 / 0.7 / 0.4 |
| Ed25519 sign, seed | 1.5 / 0.2 / −0.1 |
| X25519, private key | −0.5 / 1.5 / 0.3 |
| Ed448 sign, seed | −0.9 / −0.9 / 0.3 |
| X448, private key | −0.6 / 1.8 / 0.8 |
| CtModField.secret 1024-bit, modulus | −0.7 / −1.1 / −1.7 |
| gcd 1024-bit | −0.9 / −2.0 / 0.6 |
| inverse mod 1024-bit | 1.5 / 1.6 / −0.4 |
| divmod 1024 / 1024-bit | 0.6 / −0.6 / 0.5 |

How to read it:

* The A/A baseline (identical inputs in both classes) reaches |t| of 14–33
  in some AOT and dart2wasm rounds, at a mean difference of 0.3 ns: that
  is the floor of the measurement at the nanosecond scale on this machine.
  `ctEquals` and the P-256 key check stay within it (largest mean
  difference 0.7 ns of 320 ns, 0.2%).
* Everything else stays at |t| ≤ 5.5 in all runs, while every
  variable-time control gives |t| in the tens to tens of thousands. The
  few runs just above 4.5 do not repeat and change sign between runs
  (Poly1305 under dart2js: −5.5 in Node, +5.3 in Chrome, |t| ≤ 2.4 in the
  other three runs; a mean difference below 1%), which is what noise looks
  like; a real dependence, such as the ones in the table below, gives the
  same sign in every run.

### What the measurements found before the fix

The same checks on 1.0.0-dev.1 and on intermediate states of the fix
(logs `result-2026-12-27-before.log`, `-step2.log`, `-step3.log`):

| Check | Platform | t before | Cause |
|---|---|---|---|
| P-256 `checkPrivateKey` (31 leading zero bytes vs random) | dart2js | −16.7 / −76.2 | `>>` on a negative borrow: dart2js branches on the sign |
| SHA-512, zero vs random block | VM (JIT) | −96 (probe; zero block 20% faster) | 64-bit words in a plain `List<int>` boxed |
| SHA-512, zero vs random block | dart2js | −133 / −115 / −125 | 32-bit halves of 2^31 or more passed to rotation helpers that were not inlined: heap numbers in V8 |
| Poly1305, key with r = 0 vs random | dart2js | 8.9 / 20.5 / 24.2 | limbs above 2^31 stored in a plain array |
| AES-256-GCM-SIV, fixed vs random key | AOT | −12.3 / −4.6 / −1.7 | round keys in a `List<List<int>>`: AOT read the 64-bit planes through an interface call that boxes |
| AES-256-GCM, fixed vs random key | AOT | −3.7 / −5.8 / −3.2 | the same |

Each fix is in doc/CONSTANT_TIME.md as a rule; tool/ct_audit checks the
dart2js output for rule 2 automatically.

## Result 2026.12.25

Dart 3.14.5, Node 26.15.1, Intel Xeon E5-2680 v4. Three full rounds on
each platform; the numbers are t for rounds 1 / 2 / 3. Samples per round:
`ctEquals` 100 000 × 64 calls, AES 20 000 × 16, P-256 1 500, `powSecret`
600. Full log: `result-2026-12-25.log`.

| Check | VM (JIT) | AOT | dart2js, Node | dart2wasm, Node |
|---|---|---|---|---|
| `ctEquals` 32 B | −0.6 / −14.0 / −0.3 | 0.0 / 0.1 / 1.9 | −0.2 / −0.8 / 0.3 | −1.7 / −4.6 / −0.7 |
| A/A baseline 32 B | −2.2 / −2.7 / 0.1 | −1.1 / 12.4 / −1.5 | −4.8 / −3.2 / −5.0 | −16.1 / 1.7 / −21.5 |
| control: early exit 32 B | 1 401 / 79 041 / 8 311 | 8 105 / 14 259 / 7 975 | 2 215 / 2 173 / 2 287 | 2 982 / 2 866 / 385 |
| `ctEquals` 256 B | 1.0 / −2.3 / 0.7 | −0.3 / 2.3 / 2.3 | 1.1 / −2.8 / −1.0 | −1.6 / 0.3 / −2.1 |
| A/A baseline 256 B | −1.2 / −0.1 / 3.1 | 0.5 / 2.2 / −4.5 | 1.0 / 2.8 / 1.6 | −3.3 / 2.7 / −0.4 |
| control: early exit 256 B | 1 878 / 1 778 / 11 579 | 887 / 2 319 / 1 166 | 8 636 / 3 785 / 1 660 | 2 088 / 1 618 / 1 574 |
| AES-128 block | −1.4 / 2.8 / 1.2 | 1.2 / 0.9 / 0.1 | 1.3 / 1.0 / −0.5 | 1.0 / 1.7 / 1.8 |
| P-256 d·G | 3.1 / −3.4 / 0.4 | 0.4 / −0.7 / −0.2 | 3.0 / −1.1 / 0.3 | −0.7 / 0.2 / −4.3 |
| `powSecret` 1024-bit | −2.9 / 0.7 / −1.0 | −1.2 / 2.6 / −0.7 | 4.7 / −1.1 / 0.3 | 0.8 / −0.6 / 0.5 |
| control: `BigInt.modPow` | −738 / −786 / −367 | −289 / −1 287 / −450 | −937 / −779 / −570 | −1 107 / −641 / −999 |

How to read it:

* At the nanosecond scale of `ctEquals` the measurement itself is noisy:
  the A/A baseline, with identical inputs in both classes, reaches |t| of
  12–21 in some rounds. `ctEquals` stays within that range (its largest
  mean difference is 0.4 ns of about 60 ns, 0.65%), while the early-exit
  control differs by 34–389 ns (83–100%) and gives t in the hundreds to
  tens of thousands.
* AES, P-256 and `powSecret` stay at |t| ≤ 4.7 in all 36 runs (one run of
  `powSecret` under dart2js at 4.7, the other two at 1.1 and 0.3), while
  `BigInt.modPow`, the variable-time control, gives |t| of 289–1 287.
* AES and P-256 have no variable-time control in this suite; their result
  shows no difference, not the sensitivity of the test for them.

The compiled code was also read for `ctEquals`: in the dart2js output it
stays a loop that ORs every byte into one value and compares it once at
the end (the only branch inside is the bounds check on the public length),
and in the AOT machine code the loop has no exit that depends on the data.

Under dart2js in Node the output needs `self` defined, as the test runner's
preamble does; `run_all.sh` adds that line.
