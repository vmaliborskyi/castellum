# Timing check of constant-time code

Dart gives no constant-time guarantee and has no optimisation barrier, so
the constant-time code is checked on what the compilers produce, not
assumed from the source.

`ct_timing.dart` measures `ctEquals` in the style of dudect (Reparaz,
Balasch, Verbauwhede, 2017): inputs that differ only in the last byte and
inputs that differ only in the first byte are measured in random order and
compared with Welch's t-test (the slowest 5% of each class dropped). Both
classes return `false`, so the only thing that changes is where the
difference sits. An early-exit comparison is measured the same way as a
control: the test must detect it. |t| < 4.5 means no difference was
detected at this number of measurements; it is evidence, not a proof.

`run_all.sh` runs the same file on the VM (JIT), AOT, dart2js and
dart2wasm (both in Node; there the clock is `performance.now()`):

    tool/timing/run_all.sh 100000 dart node

## Result 2026.12.25

Dart 3.14.5, Node 26.15.1, Intel Xeon E5-2680 v4; 100 000 samples of 64
calls (dart2js: 20 000), full log in `result-2026-12-25.log`.

| Platform | ctEquals, 32 B | ctEquals, 256 B | early exit, 32 B | early exit, 256 B |
|---|---|---|---|---|
| VM (JIT) | t = −0.26 | t = −2.82 | t = 510 | t = 1450 |
| AOT | t = −1.05 | t = −1.23 | t = 2532 | t = 3252 |
| dart2js, Node | t = −0.53 | t = −0.27 | t = 345 | t = 815 |
| dart2wasm, Node | t = 0.12 | t = −0.45 | t = 606 | t = 2916 |

The compiled code was also read: in the dart2js output `ctEquals` stays a
loop that ORs every byte into one value and compares it once at the end
(the only branch inside is the bounds check on the public length), and in
the AOT machine code the loop has no exit that depends on the data.

So far this covers `ctEquals`. AES, scalar multiplication and RSA are not
measured this way yet.
