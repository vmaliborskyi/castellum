// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Vitaliy Maliborskiy

// Encrypt with a key set, store the key set under a password, sign with a
// hybrid post-quantum signature, and hash a password.
import 'dart:convert';

import 'package:castellum/safe.dart';

Future<void> main() async {
  // Authenticated encryption (AES-256-GCM-SIV, key-committing).
  final keys = await KeySetManager.generate(Templates.aead);
  final aead = await keys.aead();
  final userId = utf8.encode('user-42');
  final box = await aead.encrypt(
    utf8.encode('the secret'),
    associatedData: userId,
  );
  print(utf8.decode(await aead.decrypt(box, associatedData: userId)));

  // The key set is stored only encrypted, here under a password.
  final stored = await keys.encryptWithPassword('correct horse battery');
  final again = await KeySet.decryptWithPassword(
    stored,
    'correct horse battery',
  );
  print(
    utf8.decode(
      await (await again.aead()).decrypt(box, associatedData: userId),
    ),
  );

  // Hybrid post-quantum signature (ML-DSA-65 + Ed25519, RFC 10073).
  final signing = await KeySetManager.generate(Templates.signature);
  final message = utf8.encode('signed message');
  final signature = await (await signing.signer()).sign(message);
  await (await signing.publicKeySet().verifier()).verify(signature, message);
  print('signature verified');

  // Password hashing (Argon2id).
  const hasher = PasswordHasher(PasswordHashing.argon2idOwaspMin);
  final hash = await hasher.hash('hunter2');
  print(await hasher.verify('hunter2', hash));
}
