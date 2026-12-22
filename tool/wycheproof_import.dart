// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

// Imports Wycheproof test vectors (https://github.com/C2SP/wycheproof,
// Apache License 2.0) into test/wycheproof/data/ as Dart sources, so that
// the same vectors run on the VM, in browsers and in Node (there is no file
// access on the web).
//
// Usage: dart run tool/wycheproof_import.dart <wycheproof checkout>
//            [<output directory> [<file> ...]]
// (default: test/wycheproof/data and every file of the list; the vectors
// the core uses live in packages/castellum_test_vectors/lib/wycheproof/data)
//
// The list of imported files is kept here; re-run after updating the
// checkout and record its commit in test/wycheproof/README.md.

import 'dart:io';

const files = [
  'aes_gcm_test.json',
  'aes_cbc_pkcs5_test.json',
  'aes_ccm_test.json',
  'aes_eax_test.json',
  'chacha20_poly1305_test.json',
  'aes_cmac_test.json',
  'hmac_sha256_test.json',
  'hmac_sha384_test.json',
  'hmac_sha512_test.json',
  'hkdf_sha256_test.json',
  'hkdf_sha384_test.json',
  'hkdf_sha512_test.json',
  'ecdsa_secp256r1_sha256_test.json',
  'ecdsa_secp384r1_sha384_test.json',
  'ecdsa_secp256k1_sha256_test.json',
  'ecdh_secp256r1_ecpoint_test.json',
  'ecdh_secp384r1_ecpoint_test.json',
  'ecdh_secp256k1_test.json',
  'rsa_signature_2048_sha256_test.json',
  'rsa_signature_2048_sha224_test.json',
  'rsa_signature_2048_sha384_test.json',
  'rsa_signature_2048_sha512_test.json',
  'rsa_signature_2048_sha512_224_test.json',
  'rsa_signature_2048_sha512_256_test.json',
  'rsa_signature_2048_sha3_224_test.json',
  'rsa_signature_2048_sha3_256_test.json',
  'rsa_signature_2048_sha3_384_test.json',
  'rsa_signature_2048_sha3_512_test.json',
  'rsa_signature_3072_sha256_test.json',
  'rsa_signature_3072_sha384_test.json',
  'rsa_signature_3072_sha512_test.json',
  'rsa_signature_3072_sha512_256_test.json',
  'rsa_signature_3072_sha3_256_test.json',
  'rsa_signature_3072_sha3_384_test.json',
  'rsa_signature_3072_sha3_512_test.json',
  'rsa_signature_4096_sha256_test.json',
  'rsa_signature_4096_sha384_test.json',
  'rsa_signature_4096_sha512_test.json',
  'rsa_signature_4096_sha512_256_test.json',
  'rsa_pss_2048_sha256_mgf1_32_test.json',
  'rsa_oaep_2048_sha256_mgf1sha256_test.json',
  'rsa_pkcs1_2048_test.json',
  'rsa_oaep_2048_sha1_mgf1sha1_test.json',
  'rsa_oaep_2048_sha224_mgf1sha1_test.json',
  'rsa_oaep_2048_sha224_mgf1sha224_test.json',
  'rsa_oaep_2048_sha256_mgf1sha1_test.json',
  'rsa_oaep_2048_sha384_mgf1sha1_test.json',
  'rsa_oaep_2048_sha384_mgf1sha384_test.json',
  'rsa_oaep_2048_sha512_224_mgf1sha1_test.json',
  'rsa_oaep_2048_sha512_224_mgf1sha512_224_test.json',
  'rsa_oaep_2048_sha512_mgf1sha1_test.json',
  'rsa_oaep_2048_sha512_mgf1sha512_test.json',
  'rsa_oaep_3072_sha256_mgf1sha1_test.json',
  'rsa_oaep_3072_sha256_mgf1sha256_test.json',
  'rsa_oaep_3072_sha512_256_mgf1sha1_test.json',
  'rsa_oaep_3072_sha512_256_mgf1sha512_256_test.json',
  'rsa_oaep_3072_sha512_mgf1sha1_test.json',
  'rsa_oaep_3072_sha512_mgf1sha512_test.json',
  'rsa_oaep_4096_sha256_mgf1sha1_test.json',
  'rsa_oaep_4096_sha256_mgf1sha256_test.json',
  'rsa_oaep_4096_sha512_mgf1sha1_test.json',
  'rsa_oaep_4096_sha512_mgf1sha512_test.json',
  'rsa_oaep_misc_test.json',
  'kmac128_no_customization_test.json',
  'kmac256_no_customization_test.json',
  'ecdh_secp224r1_test.json',
  'ecdh_secp256r1_test.json',
  'ecdh_secp384r1_test.json',
  'ecdh_secp521r1_test.json',
  'ecdh_brainpoolP224r1_test.json',
  'ecdh_brainpoolP256r1_test.json',
  'ecdh_brainpoolP320r1_test.json',
  'ecdh_brainpoolP384r1_test.json',
  'ecdh_brainpoolP512r1_test.json',
  'ecdh_secp224r1_pem_test.json',
  'ecdh_secp256r1_pem_test.json',
  'ecdh_secp384r1_pem_test.json',
  'ecdh_secp521r1_pem_test.json',
  'x25519_test.json',
  'x448_test.json',
  'ed25519_test.json',
  'ed448_test.json',
  'x25519_asn_test.json',
  'x25519_pem_test.json',
  'x448_asn_test.json',
  'x448_pem_test.json',
  'aes_gcm_siv_test.json',
  'mlkem_512_test.json',
  'mlkem_512_keygen_seed_test.json',
  'mlkem_512_encaps_test.json',
  'mlkem_512_semi_expanded_decaps_test.json',
  'mlkem_768_test.json',
  'mlkem_768_keygen_seed_test.json',
  'mlkem_768_encaps_test.json',
  'mlkem_768_semi_expanded_decaps_test.json',
  'mlkem_1024_test.json',
  'mlkem_1024_keygen_seed_test.json',
  'mlkem_1024_encaps_test.json',
  'mlkem_1024_semi_expanded_decaps_test.json',
  'mldsa_44_sign_seed_test.json',
  'mldsa_44_sign_noseed_test.json',
  'mldsa_44_verify_test.json',
  'mldsa_65_sign_seed_test.json',
  'mldsa_65_sign_noseed_test.json',
  'mldsa_65_verify_test.json',
  'mldsa_87_sign_seed_test.json',
  'mldsa_87_sign_noseed_test.json',
  'mldsa_87_verify_test.json',
  'hpke_x25519_decrypt_test.json',
  'hpke_x25519_encap_test.json',
  'hpke_x25519_sequence_test.json',
  'hpke_mlkem512_decrypt_test.json',
  'hpke_mlkem512_encap_test.json',
  'hpke_mlkem512_sequence_test.json',
  'hpke_mlkem768_decrypt_test.json',
  'hpke_mlkem768_encap_test.json',
  'hpke_mlkem768_sequence_test.json',
  'hpke_mlkem1024_decrypt_test.json',
  'hpke_mlkem1024_encap_test.json',
  'hpke_mlkem1024_sequence_test.json',
  'xchacha20_poly1305_test.json',
  'ecdsa_secp256r1_sha256_p1363_test.json',
  'ecdsa_secp256r1_sha512_test.json',
  'ecdsa_secp256r1_sha512_p1363_test.json',
  'ecdsa_secp256r1_sha3_256_test.json',
  'ecdsa_secp256r1_sha3_512_test.json',
  'ecdsa_secp384r1_sha256_test.json',
  'ecdsa_secp384r1_sha384_p1363_test.json',
  'ecdsa_secp384r1_sha512_test.json',
  'ecdsa_secp384r1_sha512_p1363_test.json',
  'ecdsa_secp384r1_sha3_384_test.json',
  'ecdsa_secp384r1_sha3_512_test.json',
  'ecdsa_secp521r1_sha512_test.json',
  'ecdsa_secp521r1_sha512_p1363_test.json',
  'ecdsa_secp521r1_sha3_512_test.json',
  'ecdh_secp521r1_ecpoint_test.json',
  'rsa_pss_2048_sha1_mgf1_20_test.json',
  'rsa_pss_2048_sha256_mgf1_0_test.json',
  'rsa_pss_2048_sha256_mgf1sha1_20_test.json',
  'rsa_pss_2048_sha384_mgf1_48_test.json',
  'rsa_pss_3072_sha256_mgf1_32_test.json',
  'rsa_pss_4096_sha256_mgf1_32_test.json',
  'rsa_pss_4096_sha384_mgf1_48_test.json',
  'rsa_pss_4096_sha512_mgf1_32_test.json',
  'rsa_pss_4096_sha512_mgf1_64_test.json',
  'rsa_pss_misc_test.json',
  'rsa_signature_8192_sha256_test.json',
  'rsa_signature_8192_sha384_test.json',
  'rsa_signature_8192_sha512_test.json',
];

void main(List<String> args) {
  if (args.isEmpty) {
    stderr.writeln(
      'usage: dart run tool/wycheproof_import.dart <wycheproof> '
      '[<output directory> [<file> ...]]',
    );
    exit(64);
  }
  final out = Directory(args.length > 1 ? args[1] : 'test/wycheproof/data')
    ..createSync(recursive: true);
  final only = args.skip(2).toSet();
  for (final name in files) {
    if (only.isNotEmpty && !only.contains(name)) continue;
    final json = File('${args[0]}/testvectors_v1/$name').readAsStringSync();
    if (json.contains("'''")) {
      throw StateError("$name contains ''' and cannot be embedded");
    }
    final ident = _ident(name);
    File(
      '${out.path}/${name.replaceAll('_test.json', '_vectors.dart').toLowerCase()}',
    ).writeAsStringSync(
      '// SPDX-License-Identifier: Apache-2.0\n'
      '// Generated by tool/wycheproof_import.dart from Wycheproof '
      'testvectors_v1/$name.\n'
      '// Wycheproof is licensed under the Apache License 2.0; see '
      'test/wycheproof/LICENSE.\n'
      '// Do not edit.\n\n'
      "const String $ident = r'''\n$json''';\n",
    );
    stdout.writeln('$name -> $ident');
  }
}

String _ident(String file) {
  final parts = file.replaceAll('.json', '').split('_');
  final tail = parts.skip(1).map((p) => p[0].toUpperCase() + p.substring(1));
  return '${parts.first}${tail.join()}Json';
}
