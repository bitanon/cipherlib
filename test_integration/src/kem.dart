import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';

import 'harness.dart';

/// ML-KEM at every level and X-Wing, through the `KEMBase` interface:
/// sizes, key generation (random and from a seed), encapsulation and
/// decapsulation, and implicit rejection of a tampered cipher text.
void kemApi() {
  section('ML-KEM and X-Wing');
  final kems = <KEMBase>[
    MLKEM.kem512(),
    MLKEM.kem768(),
    MLKEM.kem1024(),
    const XWing(),
  ];
  for (final kem in kems) {
    final name = kem.name;
    final keys = run('$name.keygen', () => kem.keygen());
    if (keys == null) continue;
    check('$name.encapsulationKeySize', keys.encapsulationKey.length,
        kem.encapsulationKeySize);
    check('$name.decapsulationKeySize', keys.decapsulationKey.length,
        kem.decapsulationKeySize);

    final secret = run('$name.encaps', () => kem.encaps(keys.encapsulationKey));
    if (secret == null) continue;
    check('$name.cipherTextSize', secret.cipherText.length, kem.cipherTextSize);
    check('$name.sharedSecretSize', secret.sharedSecret.length,
        kem.sharedSecretSize);
    check(
      '$name.decaps',
      kem.decaps(keys.decapsulationKey, secret.cipherText).bytes,
      secret.sharedSecret.bytes,
    );
    final bad = Uint8List.fromList(secret.cipherText)..[0] ^= 1;
    check(
      '$name.decaps (tampered) rejects',
      kem.decaps(keys.decapsulationKey, bad).isEqual(secret.sharedSecret),
      false,
    );

    // A seed of seedSize bytes fully determines the key pair.
    final seed = bytes(kem.seedSize);
    check(
      '$name.keygen(seed:) is deterministic',
      kem.keygen(seed: seed).encapsulationKey,
      kem.keygen(seed: seed).encapsulationKey,
    );
    checkThrows<ArgumentError>(
        '$name.keygen(short seed)', () => kem.keygen(seed: bytes(10)));
  }

  // The parameters of MLKEM.
  final kem = MLKEM.kem768();
  check('MLKEM.kem768 k', kem.k, 3);
  check('MLKEM.kem768 eta1/du/dv', [kem.eta1, kem.du, kem.dv], [2, 10, 4]);
}

/// X25519: sizes, key pairs (random and from a seed), the public key of a
/// private key, one shared secret from either side, and the refusal of a
/// point of small order.
void x25519Api() {
  section('X25519');
  const x = X25519();
  check('X25519.name', x.name, 'X25519');
  final alice = run('X25519.keygen', () => x.keygen());
  final bob = run('X25519.keygen(seed:)', () => x.keygen(seed: bytes(32, 3)));
  if (alice == null || bob == null) return;
  check('X25519.privateKeySize', alice.privateKey.length, x.privateKeySize);
  check('X25519.publicKeySize', alice.publicKey.length, x.publicKeySize);
  check('X25519KeyPair.privateKey is the seed', bob.privateKey, bytes(32, 3));
  check('X25519.publicKey', x.publicKey(bob.privateKey), bob.publicKey);

  final ab = x.sharedSecret(alice.privateKey, bob.publicKey);
  final ba = x.sharedSecret(bob.privateKey, alice.publicKey);
  check('X25519.sharedSecretSize', ab.length, x.sharedSecretSize);
  check('X25519.sharedSecret from either side', ab.bytes, ba.bytes);

  final keys = X25519KeyPair(bob.privateKey, bob.publicKey);
  check('X25519KeyPair', x.sharedSecret(keys.privateKey, alice.publicKey).bytes,
      ab.bytes);

  // u = 1 has order 4: its shared secret is all zero, which is refused
  checkThrows<ArgumentError>('X25519.sharedSecret(small order)',
      () => x.sharedSecret(alice.privateKey, Uint8List(32)..[0] = 1));
  checkThrows<ArgumentError>(
      'X25519.keygen(short seed)', () => x.keygen(seed: bytes(31)));
}
