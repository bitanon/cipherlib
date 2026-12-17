// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

@Tags(['vm-only'])
library;

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';
import 'package:cryptography/cryptography.dart' as crypto;
import 'package:test/test.dart';

void main() {
  group('X25519', () {
    const x25519 = X25519();
    final other = crypto.X25519();

    test('cryptography: public keys of the same private key', () async {
      for (int i = 0; i < 100; i++) {
        final seed = randomBytes(32);
        final keys = await other.newKeyPairFromSeed(seed);
        final public = await keys.extractPublicKey();
        expect(toHex(x25519.publicKey(seed)), toHex(public.bytes),
            reason: '[round: $i]');
        expect(toHex(x25519.keygen(seed: seed).publicKey), toHex(public.bytes),
            reason: 'keygen [round: $i]');
      }
    });

    test('cryptography: one shared secret from either side', () async {
      for (int i = 0; i < 100; i++) {
        final mine = x25519.keygen();
        final theirs = await other.newKeyPair();
        final theirPublic = await theirs.extractPublicKey();
        final secret = x25519.sharedSecret(mine.privateKey, theirPublic.bytes);
        final expected = await other.sharedSecretKey(
          keyPair: theirs,
          remotePublicKey: crypto.SimplePublicKey(
            mine.publicKey,
            type: crypto.KeyPairType.x25519,
          ),
        );
        expect(secret.hex(), toHex(await expected.extractBytes()),
            reason: '[round: $i]');
      }
    });
  });
}
