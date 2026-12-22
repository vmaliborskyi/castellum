# Wycheproof test vectors

Vectors from Project Wycheproof (https://github.com/C2SP/wycheproof),
licensed under the Apache License 2.0 (see LICENSE in this directory),
imported from commit cb2308fa39a7451e03405ef4796d62dc9924d82d (2026.12.14),
directory `testvectors_v1`. They are turned into Dart sources by
`tool/wycheproof_import.dart`, so that the same vectors run on the VM, in
browsers and in Node; the data files are in `test/wycheproof/data` and
`packages/castellum_test_vectors/lib/wycheproof/data`.

To update: check out a newer Wycheproof, run
`dart run tool/wycheproof_import.dart <checkout>`, record the commit here,
and run the tests on all platforms.
