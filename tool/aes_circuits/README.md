# AES S-box circuits

The two straight-line programs from which lib/src/cipher/aes_sbox.g.dart is
generated, as published by the Circuit Minimization Team (Joan Boyar and
René Peralta) at http://www.cs.yale.edu/homes/peralta/CircuitStuff/CMT.html,
downloaded 2026.12.22:

| File | What | SHA-256 |
|---|---|---|
| SLP_AES_113.txt | forward S-box, 113 gates (J. Boyar, R. Peralta, "A new combinational logic minimization technique with applications to cryptology", SEA 2010; eprint 2009/191) | de1d21c85eaa1e4146f24b59a4f8bae515757f2a7d0011527841ebb5518b55c0 |
| Sinv.txt | inverse S-box, 121 gates | 5626e06918b587a97521e8d9bd08aaa59650af08acf2c382367768ad1d92efec |

`+` is XOR, `x` is AND, `#` is XNOR. U0 and S0 are the most significant
bits. Regenerate with `python3 tool/aes_circuits/gen.py`.
