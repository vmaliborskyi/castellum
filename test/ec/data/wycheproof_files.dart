// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy
// GENERATED list of the Wycheproof files for test/ec (curves P-256, P-384,
// P-521). Do not edit.
library;

import 'package:castellum_test_vectors/wycheproof/data/ecdh_secp256r1_ecpoint_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/ecdh_secp384r1_ecpoint_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/ecdh_secp521r1_ecpoint_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/ecdsa_secp256r1_sha256_p1363_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/ecdsa_secp256r1_sha256_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/ecdsa_secp256r1_sha3_256_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/ecdsa_secp256r1_sha3_512_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/ecdsa_secp256r1_sha512_p1363_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/ecdsa_secp256r1_sha512_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/ecdsa_secp384r1_sha256_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/ecdsa_secp384r1_sha384_p1363_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/ecdsa_secp384r1_sha384_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/ecdsa_secp384r1_sha3_384_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/ecdsa_secp384r1_sha3_512_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/ecdsa_secp384r1_sha512_p1363_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/ecdsa_secp384r1_sha512_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/ecdsa_secp521r1_sha3_512_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/ecdsa_secp521r1_sha512_p1363_vectors.dart';
import 'package:castellum_test_vectors/wycheproof/data/ecdsa_secp521r1_sha512_vectors.dart';

const ecdsaFiles = <(String, String)>[
  ('ecdsa_secp256r1_sha256_p1363', ecdsaSecp256r1Sha256P1363TestJson),
  ('ecdsa_secp256r1_sha256', ecdsaSecp256r1Sha256TestJson),
  ('ecdsa_secp256r1_sha3_256', ecdsaSecp256r1Sha3256TestJson),
  ('ecdsa_secp256r1_sha3_512', ecdsaSecp256r1Sha3512TestJson),
  ('ecdsa_secp256r1_sha512_p1363', ecdsaSecp256r1Sha512P1363TestJson),
  ('ecdsa_secp256r1_sha512', ecdsaSecp256r1Sha512TestJson),
  ('ecdsa_secp384r1_sha256', ecdsaSecp384r1Sha256TestJson),
  ('ecdsa_secp384r1_sha384_p1363', ecdsaSecp384r1Sha384P1363TestJson),
  ('ecdsa_secp384r1_sha384', ecdsaSecp384r1Sha384TestJson),
  ('ecdsa_secp384r1_sha3_384', ecdsaSecp384r1Sha3384TestJson),
  ('ecdsa_secp384r1_sha3_512', ecdsaSecp384r1Sha3512TestJson),
  ('ecdsa_secp384r1_sha512_p1363', ecdsaSecp384r1Sha512P1363TestJson),
  ('ecdsa_secp384r1_sha512', ecdsaSecp384r1Sha512TestJson),
  ('ecdsa_secp521r1_sha3_512', ecdsaSecp521r1Sha3512TestJson),
  ('ecdsa_secp521r1_sha512_p1363', ecdsaSecp521r1Sha512P1363TestJson),
  ('ecdsa_secp521r1_sha512', ecdsaSecp521r1Sha512TestJson),
];

const ecdhFiles = <(String, String)>[
  ('ecdh_secp256r1_ecpoint', ecdhSecp256r1EcpointTestJson),
  ('ecdh_secp384r1_ecpoint', ecdhSecp384r1EcpointTestJson),
  ('ecdh_secp521r1_ecpoint', ecdhSecp521r1EcpointTestJson),
];
