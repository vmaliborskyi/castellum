// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy
// GENERATED list of the Wycheproof RSA files for test/rsa. Do not edit.
library;

import 'package:castellum_test_vectors/wycheproof/data/rsa_oaep_2048_sha1_mgf1sha1_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_oaep_2048_sha224_mgf1sha1_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_oaep_2048_sha224_mgf1sha224_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_oaep_2048_sha256_mgf1sha1_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_oaep_2048_sha256_mgf1sha256_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_oaep_2048_sha384_mgf1sha1_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_oaep_2048_sha384_mgf1sha384_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_oaep_2048_sha512_mgf1sha1_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_oaep_2048_sha512_mgf1sha512_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_oaep_3072_sha256_mgf1sha1_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_oaep_3072_sha256_mgf1sha256_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_oaep_3072_sha512_mgf1sha1_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_oaep_3072_sha512_mgf1sha512_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_oaep_4096_sha256_mgf1sha1_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_oaep_4096_sha256_mgf1sha256_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_oaep_4096_sha512_mgf1sha1_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_oaep_4096_sha512_mgf1sha512_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_oaep_misc_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_pss_2048_sha1_mgf1_20_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_pss_2048_sha256_mgf1_0_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_pss_2048_sha256_mgf1_32_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_pss_2048_sha256_mgf1sha1_20_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_pss_2048_sha384_mgf1_48_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_pss_3072_sha256_mgf1_32_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_pss_4096_sha256_mgf1_32_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_pss_4096_sha384_mgf1_48_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_pss_4096_sha512_mgf1_32_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_pss_4096_sha512_mgf1_64_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_pss_misc_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_signature_2048_sha256_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_signature_2048_sha384_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_signature_2048_sha512_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_signature_3072_sha256_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_signature_3072_sha384_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_signature_3072_sha512_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_signature_4096_sha256_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_signature_4096_sha384_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_signature_4096_sha512_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_signature_8192_sha256_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_signature_8192_sha384_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/rsa_signature_8192_sha512_vectors.dart';

const oaepFiles = <(String, String)>[
  ('rsa_oaep_2048_sha1_mgf1sha1', rsaOaep2048Sha1Mgf1sha1TestJson),
  ('rsa_oaep_2048_sha224_mgf1sha1', rsaOaep2048Sha224Mgf1sha1TestJson),
  ('rsa_oaep_2048_sha224_mgf1sha224', rsaOaep2048Sha224Mgf1sha224TestJson),
  ('rsa_oaep_2048_sha256_mgf1sha1', rsaOaep2048Sha256Mgf1sha1TestJson),
  ('rsa_oaep_2048_sha256_mgf1sha256', rsaOaep2048Sha256Mgf1sha256TestJson),
  ('rsa_oaep_2048_sha384_mgf1sha1', rsaOaep2048Sha384Mgf1sha1TestJson),
  ('rsa_oaep_2048_sha384_mgf1sha384', rsaOaep2048Sha384Mgf1sha384TestJson),
  ('rsa_oaep_2048_sha512_mgf1sha1', rsaOaep2048Sha512Mgf1sha1TestJson),
  ('rsa_oaep_2048_sha512_mgf1sha512', rsaOaep2048Sha512Mgf1sha512TestJson),
  ('rsa_oaep_3072_sha256_mgf1sha1', rsaOaep3072Sha256Mgf1sha1TestJson),
  ('rsa_oaep_3072_sha256_mgf1sha256', rsaOaep3072Sha256Mgf1sha256TestJson),
  ('rsa_oaep_3072_sha512_mgf1sha1', rsaOaep3072Sha512Mgf1sha1TestJson),
  ('rsa_oaep_3072_sha512_mgf1sha512', rsaOaep3072Sha512Mgf1sha512TestJson),
  ('rsa_oaep_4096_sha256_mgf1sha1', rsaOaep4096Sha256Mgf1sha1TestJson),
  ('rsa_oaep_4096_sha256_mgf1sha256', rsaOaep4096Sha256Mgf1sha256TestJson),
  ('rsa_oaep_4096_sha512_mgf1sha1', rsaOaep4096Sha512Mgf1sha1TestJson),
  ('rsa_oaep_4096_sha512_mgf1sha512', rsaOaep4096Sha512Mgf1sha512TestJson),
  ('rsa_oaep_misc', rsaOaepMiscTestJson),
];

const pssFiles = <(String, String)>[
  ('rsa_pss_2048_sha1_mgf1_20', rsaPss2048Sha1Mgf120TestJson),
  ('rsa_pss_2048_sha256_mgf1_0', rsaPss2048Sha256Mgf10TestJson),
  ('rsa_pss_2048_sha256_mgf1_32', rsaPss2048Sha256Mgf132TestJson),
  ('rsa_pss_2048_sha256_mgf1sha1_20', rsaPss2048Sha256Mgf1sha120TestJson),
  ('rsa_pss_2048_sha384_mgf1_48', rsaPss2048Sha384Mgf148TestJson),
  ('rsa_pss_3072_sha256_mgf1_32', rsaPss3072Sha256Mgf132TestJson),
  ('rsa_pss_4096_sha256_mgf1_32', rsaPss4096Sha256Mgf132TestJson),
  ('rsa_pss_4096_sha384_mgf1_48', rsaPss4096Sha384Mgf148TestJson),
  ('rsa_pss_4096_sha512_mgf1_32', rsaPss4096Sha512Mgf132TestJson),
  ('rsa_pss_4096_sha512_mgf1_64', rsaPss4096Sha512Mgf164TestJson),
  ('rsa_pss_misc', rsaPssMiscTestJson),
];

const pkcs1SignatureFiles = <(String, String)>[
  ('rsa_signature_2048_sha256', rsaSignature2048Sha256TestJson),
  ('rsa_signature_2048_sha384', rsaSignature2048Sha384TestJson),
  ('rsa_signature_2048_sha512', rsaSignature2048Sha512TestJson),
  ('rsa_signature_3072_sha256', rsaSignature3072Sha256TestJson),
  ('rsa_signature_3072_sha384', rsaSignature3072Sha384TestJson),
  ('rsa_signature_3072_sha512', rsaSignature3072Sha512TestJson),
  ('rsa_signature_4096_sha256', rsaSignature4096Sha256TestJson),
  ('rsa_signature_4096_sha384', rsaSignature4096Sha384TestJson),
  ('rsa_signature_4096_sha512', rsaSignature4096Sha512TestJson),
  ('rsa_signature_8192_sha256', rsaSignature8192Sha256TestJson),
  ('rsa_signature_8192_sha384', rsaSignature8192Sha384TestJson),
  ('rsa_signature_8192_sha512', rsaSignature8192Sha512TestJson),
];
