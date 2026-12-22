# NIST CAVP vectors

From the Cryptographic Algorithm Validation Program
(https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program),
downloaded 2026.12.22. NIST test vectors are works of the US Government
and not subject to copyright in the United States. Imported with
`dart run tool/cavp_import.dart <dir>` (SHA, SHA-3, SHAKE, AES, GCM into
`test/cavp/data`) and `dart run tool/cavp_rsa_import.dart <dir>` (RSA, into
`test/rsa/data`); ECDSA vectors are in `test/ec/data`.

| Archive | SHA-256 | Used |
|---|---|---|
| shabytetestvectors.zip | 929ef80b7b3418aca026643f6f248815913b60e01741a44bba9e118067f4c9b8 | SHA-1, SHA-224/256/384/512: ShortMsg, LongMsg, Monte |
| sha-3bytetestvectors.zip | cd07701af2e47f5cc889d642528b4bf11f8b6eb55797c7307a96828ed8d8fc8c | SHA3-256/384/512: ShortMsg, LongMsg, Monte |
| shakebytetestvectors.zip | debfebc3157b3ceea002b84ca38476420389a3bf7e97dc5f53ea4689a16de4c7 | SHAKE128/256: ShortMsg, LongMsg, VariableOut |
| KAT_AES.zip | a203b16c9246b2ebae31dee5de21a606be80cf78ceabaca37150236fa098eb60 | ECB GFSbox, KeySbox, VarKey, VarTxt, 128/192/256 |
| gcmtestvectors.zip | f9fc479e134cde2980b3bb7cddbcb567b2cd96fd753835243ed067699f26a023 | encryption (external IV) and decryption, 128-bit tags |
| 186-3rsatestvectors.zip | 8405aeb3572a4f98ed4b1a3ccb3f2f49e725462dd28ec4759d6a15d88855d19c | RSA: SigGenPSS, SigVerPSS, SigGen15/SigVer15, KeyGen A.1.3 |
| 186-4ecdsatestvectors.zip | fe47cc92b4cee418236125c9ffbcd9bb01c8c34e74a4ba195d954bcb72824752 | ECDSA P-256/384/521: SigVer, SigGen, PKV, KeyPair |
