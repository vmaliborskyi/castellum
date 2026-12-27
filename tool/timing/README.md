# Timing checks of constant-time code

Dart gives no constant-time guarantee and has no optimisation barrier, so
constant-time code is checked on what the compilers actually produce
rather than assumed from the source.

`ct_timing.dart` measures in the style of dudect (Reparaz, Balasch,
Verbauwhede, 2017): two classes of inputs are measured in random order and
compared with Welch's t-test, the slowest 5% of each class dropped. Before
the clock starts, the chosen input is copied into the same working buffers,
so both classes run on the same memory and only the values differ. Every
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

`run_all.sh` runs the same file on the VM (JIT), AOT, dart2js and
dart2wasm, the last two in Node (where the clock is `performance.now()`):

    tool/timing/run_all.sh 1 dart node

`browser/run_chrome.sh` runs the dart2js and dart2wasm builds in headless
Chrome from a local server with COOP/COEP headers (cross-origin isolated,
so `performance.now()` has its finest resolution):

    tool/timing/browser/run_chrome.sh dart google-chrome

`flutter_app` runs the checks in a Flutter release build (AOT with the
phone's settings: compressed pointers, where small integers are 31-bit);
results go to the screen and to logcat (tag `flutter`). Build it with
Flutter after copying `ct_timing.dart`, `clock_io.dart` and `clock_js.dart`
into `flutter_app/lib/timing/` (`flutter create --platforms android .`
first).

Fixed-vs-random (dudect's original design) catches more than zero-vs-random:
a fixed input is the same every time, so any branch on it is predicted and
any value it boxes is boxed the same way; random inputs are not. That is how
the boxed 64-bit lanes of AES on the VM were found (2026.12.27).

The result is evidence, not a proof: it says no difference was detected
on this machine at this number of measurements.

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
