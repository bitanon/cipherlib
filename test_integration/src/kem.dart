import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';

import 'harness.dart';

/// ML-KEM at every level, X-Wing and MLKEM1024-P384, through the `KEMBase`
/// interface: sizes, key generation (random and from a seed), encapsulation
/// and decapsulation, and implicit rejection of a tampered cipher text.
void kemApi() {
  section('ML-KEM, X-Wing and MLKEM1024-P384');
  final kems = <KEMBase>[
    MLKEM.kem512(),
    MLKEM.kem768(),
    MLKEM.kem1024(),
    const XWing(),
    const MLKEM1024P384(),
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

  // MLKEM1024-P384 refuses a P-384 point off the curve, on either side.
  const hybrid = MLKEM1024P384();
  check('MLKEM1024P384.name', hybrid.name, 'MLKEM1024-P384');
  final keys = hybrid.keygen(seed: bytes(32, 5));
  final ek = Uint8List.fromList(keys.encapsulationKey)..[1664] ^= 1;
  checkThrows<ArgumentError>(
      'MLKEM1024P384.encaps(off the curve)', () => hybrid.encaps(ek));
  final ct = Uint8List.fromList(hybrid.encaps(keys.encapsulationKey).cipherText)
    ..[1664] ^= 1;
  checkThrows<ArgumentError>('MLKEM1024P384.decaps(off the curve)',
      () => hybrid.decaps(keys.decapsulationKey, ct));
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
  check('KeyPair.privateKey is the seed', bob.privateKey, bytes(32, 3));
  check('X25519.publicKey', x.publicKey(bob.privateKey), bob.publicKey);

  final ab = x.sharedSecret(alice.privateKey, bob.publicKey);
  final ba = x.sharedSecret(bob.privateKey, alice.publicKey);
  check('X25519.sharedSecretSize', ab.length, x.sharedSecretSize);
  check('X25519.sharedSecret from either side', ab.bytes, ba.bytes);

  final keys = KeyPair(bob.privateKey, bob.publicKey);
  check('KeyPair', x.sharedSecret(keys.privateKey, alice.publicKey).bytes,
      ab.bytes);

  // u = 1 has order 4: its shared secret is all zero, which is refused
  checkThrows<ArgumentError>('X25519.sharedSecret(small order)',
      () => x.sharedSecret(alice.privateKey, Uint8List(32)..[0] = 1));
  checkThrows<ArgumentError>(
      'X25519.keygen(short seed)', () => x.keygen(seed: bytes(31)));
}

/// ECDH on P-256, P-384 and P-521: sizes, key pairs (random and from a
/// seed), the public key of a private key, one shared secret from either
/// side, a compressed public key, and the refusal of a point off the curve.
void ecdhApi() {
  section('ECDH');
  const curves = {
    'ECDH.p256()': (ECDH.p256(), 'ECDH/P-256', 32),
    'ECDH.p384()': (ECDH.p384(), 'ECDH/P-384', 48),
    'ECDH.p521()': (ECDH.p521(), 'ECDH/P-521', 66),
  };
  curves.forEach((label, curve) {
    final (e, name, size) = curve;
    check('$label.name', e.name, name);
    final alice = run('$label.keygen', () => e.keygen());
    final bob =
        run('$label.keygen(seed:)', () => e.keygen(seed: bytes(size + 8, 3)));
    if (alice == null || bob == null) return;
    check('$label.privateKeySize', alice.privateKey.length, e.privateKeySize);
    check('$label.privateKeySize, by curve', e.privateKeySize, size);
    check('$label.publicKeySize', alice.publicKey.length, e.publicKeySize);
    check('$label.publicKeySize, by curve', e.publicKeySize, 1 + 2 * size);
    check('$label.seedSize', e.seedSize, size + 8);
    check('$label.keygen(seed:) again',
        e.keygen(seed: bytes(size + 8, 3)).privateKey, bob.privateKey);
    check('$label.publicKey', e.publicKey(bob.privateKey), bob.publicKey);

    final ab = e.sharedSecret(alice.privateKey, bob.publicKey);
    final ba = e.sharedSecret(bob.privateKey, alice.publicKey);
    check('$label.sharedSecretSize', ab.length, e.sharedSecretSize);
    check('$label.sharedSecretSize, by curve', e.sharedSecretSize, size);
    check('$label.sharedSecret from either side', ab.bytes, ba.bytes);

    // 02 or 03 by the parity of y, then x
    final pk = bob.publicKey;
    final compressed = [2 + (pk[2 * size] & 1), ...pk.sublist(1, 1 + size)];
    check('$label.sharedSecret(compressed)',
        e.sharedSecret(alice.privateKey, compressed).bytes, ab.bytes);

    final offCurve = Uint8List.fromList(pk)..[2 * size] ^= 1;
    checkThrows<ArgumentError>('$label.sharedSecret(off the curve)',
        () => e.sharedSecret(alice.privateKey, offCurve));
    checkThrows<ArgumentError>('$label.sharedSecret(a key of another curve)',
        () => e.sharedSecret(alice.privateKey, Uint8List(2 * size + 9)));
    checkThrows<ArgumentError>(
        '$label.publicKey(zero)', () => e.publicKey(Uint8List(size)));
    checkThrows<ArgumentError>(
        '$label.keygen(short seed)', () => e.keygen(seed: bytes(size)));
  });
}

/// DH in the groups of RFC 7919 and RFC 3526: sizes, key pairs (random and
/// from a seed), the public key of a private key, one shared secret from
/// either side, a private key as long as the prime, and the refusal of a
/// public key outside the group.
void dhApi() {
  section('DH');
  const groups = {
    'DH.ffdhe2048()': (DH.ffdhe2048(), 'DH/ffdhe2048', 256, 29),
    'DH.ffdhe3072()': (DH.ffdhe3072(), 'DH/ffdhe3072', 384, 35),
    'DH.ffdhe4096()': (DH.ffdhe4096(), 'DH/ffdhe4096', 512, 41),
    'DH.ffdhe6144()': (DH.ffdhe6144(), 'DH/ffdhe6144', 768, 47),
    'DH.ffdhe8192()': (DH.ffdhe8192(), 'DH/ffdhe8192', 1024, 50),
    'DH.modp2048()': (DH.modp2048(), 'DH/modp2048', 256, 29),
    'DH.modp3072()': (DH.modp3072(), 'DH/modp3072', 384, 35),
    'DH.modp4096()': (DH.modp4096(), 'DH/modp4096', 512, 41),
    'DH.modp6144()': (DH.modp6144(), 'DH/modp6144', 768, 47),
    'DH.modp8192()': (DH.modp8192(), 'DH/modp8192', 1024, 50),
  };
  groups.forEach((label, group) {
    final (dh, name, size, exponent) = group;
    check('$label.name', dh.name, name);
    final alice = run('$label.keygen', () => dh.keygen());
    final bob = run(
        '$label.keygen(seed:)', () => dh.keygen(seed: bytes(exponent + 8, 3)));
    if (alice == null || bob == null) return;
    check('$label.privateKeySize', alice.privateKey.length, dh.privateKeySize);
    check('$label.privateKeySize, by group', dh.privateKeySize, exponent);
    check('$label.publicKeySize', alice.publicKey.length, dh.publicKeySize);
    check('$label.publicKeySize, by group', dh.publicKeySize, size);
    check('$label.seedSize', dh.seedSize, exponent + 8);
    check('$label.keygen(seed:) again',
        dh.keygen(seed: bytes(exponent + 8, 3)).privateKey, bob.privateKey);
    check('$label.publicKey', dh.publicKey(bob.privateKey), bob.publicKey);

    final ab = dh.sharedSecret(alice.privateKey, bob.publicKey);
    final ba = dh.sharedSecret(bob.privateKey, alice.publicKey);
    check('$label.sharedSecretSize', ab.length, dh.sharedSecretSize);
    check('$label.sharedSecretSize, by group', dh.sharedSecretSize, size);
    check('$label.sharedSecret from either side', ab.bytes, ba.bytes);

    // the same private key with leading zeros, as long as the prime
    final long = Uint8List(size)..setAll(size - exponent, alice.privateKey);
    check('$label.sharedSecret(a long private key)',
        dh.sharedSecret(long, bob.publicKey).bytes, ab.bytes);

    // 1 and p - 1 have the orders 1 and 2
    final one = Uint8List(size)..[size - 1] = 1;
    checkThrows<ArgumentError>(
        '$label.sharedSecret(1)', () => dh.sharedSecret(alice.privateKey, one));
    checkThrows<ArgumentError>('$label.sharedSecret(a key of another group)',
        () => dh.sharedSecret(alice.privateKey, Uint8List(size + 1)));
    checkThrows<ArgumentError>(
        '$label.publicKey(zero)', () => dh.publicKey(Uint8List(exponent)));
    checkThrows<ArgumentError>(
        '$label.keygen(short seed)', () => dh.keygen(seed: bytes(exponent)));
  });
}
