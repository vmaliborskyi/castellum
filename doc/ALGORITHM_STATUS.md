# Algorithm status outside Castellum

Castellum implements algorithms. Whether a given use of an algorithm is
still acceptable is decided outside the library: by standards bodies,
regulators and the platforms that verify what you produce. This file
records what they say, with dates and links, so the changes are visible
next to the code.

It does not change anything by itself. Defaults change only in a release,
and every such change is listed in [CHANGELOG.md](../CHANGELOG.md).

Last checked: 2026-12-31.

## Status by algorithm

| Algorithm in Castellum | Status outside (date) | What it means here |
|---|---|---|
| ECDSA P-256, ECDH P-256, Ed25519 | NIST: deprecated now; after 2027-12-31 disallowed for new signatures and new key establishment, verification of existing signatures stays allowed (2026-12-30) | Already compatibility-only, off by default. Still fine as one half of a hybrid: Composite ML-DSA with Ed25519 or P-256, X-Wing, MLKEM768-P256. NIST allows that as long as the other component (ML-DSA, ML-KEM) is approved. |
| X25519 | Not named by NIST; falls under the same rule for curves below 384 bits | As above: alone only for compatibility; inside X-Wing and HPKE hybrids it is fine. |
| P-384, P-521, Ed448, X448, RSA (2048 bits and more) | NIST: acceptable until 2028-12-31, deprecated from 2029, signing disallowed after 2032-12-31 (2026-12-30); X448 is not named and falls under the same rule | Compatibility-only, off by default. Inside Composite ML-DSA (for example MLDSA87-Ed448) and MLKEM1024-P384 they follow the hybrid rule above. |
| ML-KEM-768/1024, ML-DSA-65/87 | NIST: approved (FIPS 203, FIPS 204). EU ECCG ACM 3.0: accepted only in a hybrid with a classical algorithm (2026-12-03) | Products that will be certified under the EU scheme (EUCC) should use the hybrids: Composite ML-DSA, X-Wing, MLKEM768-P256, MLKEM1024-P384. ML-DSA and ML-KEM on their own stay correct elsewhere. |
| AES-128/192/256, AES-GCM, AES-GCM-SIV | NIST: acceptable (2026-12-30) | No change. |

## Sources

- USG Follow-Up Joint Statement on Post-Quantum Cryptography (ODNI, ONCD,
  NSA, CISA, NIST), 2026-12-30:
  <https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography>
- NIST Cryptographic Algorithm Transitions (supersedes the dates in
  SP 800-131A and NIST IR 8547), 2026-12-30:
  <https://csrc.nist.gov/projects/crypto-transitions>,
  timelines: <https://csrc.nist.gov/projects/crypto-transitions/timelines>
- ECCG Agreed Cryptographic Mechanisms 3.0, 2026-12-03:
  <https://certification.enisa.europa.eu/document/download/66de2afa-4863-4115-8253-855a557b6967_en?filename=202612-eccg-acm-3.0.pdf>

## Log

- 2026-12-31: file added. NIST deprecated curves below 384 bits
  (P-256, Ed25519) and moved the dates for P-384, P-521, Ed448 and RSA;
  ECCG ACM 3.0 recorded.
