import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/hashlib.dart' show md5, sha1, sha256, sha384, sha512;

import 'harness.dart';

/// ML-KEM at every level, X-Wing, MLKEM1024-P384, and FrodoKEM and
/// eFrodoKEM in every set, through the `KEMBase` interface: sizes, key
/// generation (random and from a seed), encapsulation and decapsulation,
/// and implicit rejection of a tampered cipher text.
void kemApi() {
  section('ML-KEM, X-Wing, MLKEM1024-P384 and FrodoKEM');
  final frodo = <String, KEMBase>{
    'FrodoKEM-640-AES': FrodoKEM.aes640(),
    'FrodoKEM-640-SHAKE': FrodoKEM.shake640(),
    'FrodoKEM-976-AES': FrodoKEM.aes976(),
    'FrodoKEM-976-SHAKE': FrodoKEM.shake976(),
    'FrodoKEM-1344-AES': FrodoKEM.aes1344(),
    'FrodoKEM-1344-SHAKE': FrodoKEM.shake1344(),
    'eFrodoKEM-640-AES': EFrodoKEM.aes640(),
    'eFrodoKEM-640-SHAKE': EFrodoKEM.shake640(),
    'eFrodoKEM-976-AES': EFrodoKEM.aes976(),
    'eFrodoKEM-976-SHAKE': EFrodoKEM.shake976(),
    'eFrodoKEM-1344-AES': EFrodoKEM.aes1344(),
    'eFrodoKEM-1344-SHAKE': EFrodoKEM.shake1344(),
  };
  frodo.forEach((name, kem) => check('$name, its name', kem.name, name));
  final kems = <KEMBase>[
    MLKEM.kem512(),
    MLKEM.kem768(),
    MLKEM.kem1024(),
    const XWing(),
    const MLKEM1024P384(),
    ...frodo.values,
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

  // FrodoKEM: the sizes of a set, a secret as long as its category, and the
  // AES and SHAKE128 sets of one size as two KEMs that do not work together.
  final frodoAes = FrodoKEM.aes640(), frodoShake = FrodoKEM.shake640();
  check('FrodoKEM.aes640 encapsulationKeySize', frodoAes.encapsulationKeySize,
      9616);
  check('FrodoKEM.aes640 decapsulationKeySize', frodoAes.decapsulationKeySize,
      19888);
  check('FrodoKEM.aes640 cipherTextSize', frodoAes.cipherTextSize, 9752);
  check('FrodoKEM.aes640 seedSize', frodoAes.seedSize, 64);
  check('EFrodoKEM.aes640 cipherTextSize', EFrodoKEM.aes640().cipherTextSize,
      9720);
  check('EFrodoKEM.aes640 seedSize', EFrodoKEM.aes640().seedSize, 48);
  check('FrodoKEM.aes640 sharedSecretSize', frodoAes.sharedSecretSize, 16);
  check('FrodoKEM.shake1344 sharedSecretSize',
      FrodoKEM.shake1344().sharedSecretSize, 32);
  final frodoKeys = frodoAes.keygen(seed: bytes(64, 11));
  final frodoSent = frodoAes.encaps(frodoKeys.encapsulationKey);
  check(
    'FrodoKEM.shake640.decaps(a cipher text of aes640) gives another secret',
    frodoShake
        .decaps(frodoKeys.decapsulationKey, frodoSent.cipherText)
        .isEqual(frodoSent.sharedSecret),
    false,
  );
  checkThrows<ArgumentError>(
      'FrodoKEM.aes640.decaps(a cipher text of eFrodoKEM)',
      () => frodoAes.decaps(frodoKeys.decapsulationKey, Uint8List(9720)));
  checkThrows<ArgumentError>('FrodoKEM.aes640.encaps(a short key)',
      () => frodoAes.encaps(Uint8List(9615)));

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

  // keys as DER and PEM: SubjectPublicKeyInfo and PKCS #8
  final spki = x.publicKeyToDer(bob.publicKey);
  final publicPem = x.publicKeyToPem(bob.publicKey);
  final pkcs8 = x.privateKeyToDer(bob.privateKey);
  final privatePem = x.privateKeyToPem(bob.privateKey);
  check('X25519.publicKeyFromDer', x.publicKeyFromDer(spki), bob.publicKey);
  check(
      'X25519.publicKeyFromPem', x.publicKeyFromPem(publicPem), bob.publicKey);
  check('X25519.privateKeyFromDer', x.privateKeyFromDer(pkcs8), bob.privateKey);
  check('X25519.privateKeyFromPem', x.privateKeyFromPem(privatePem),
      bob.privateKey);
  check('X25519.publicKeyToPem',
      publicPem.startsWith('-----BEGIN PUBLIC KEY-----\n'), true);
  check('X25519.privateKeyToPem',
      privatePem.startsWith('-----BEGIN PRIVATE KEY-----\n'), true);
  checkThrows<ArgumentError>('X25519.publicKeyFromDer(a private key)',
      () => x.publicKeyFromDer(pkcs8));
  checkThrows<ArgumentError>('X25519.privateKeyFromPem(a public key)',
      () => x.privateKeyFromPem(publicPem));
  checkThrows<ArgumentError>('X25519.privateKeyFromDer(cut)',
      () => x.privateKeyFromDer(pkcs8.sublist(1)));
  checkThrows<ArgumentError>(
      'X25519.publicKeyFromPem(not PEM)', () => x.publicKeyFromPem('key'));
  checkThrows<ArgumentError>(
      'X25519.publicKeyFromDer(a key of Ed25519())',
      () => x.publicKeyFromDer(
          const Ed25519().publicKeyToDer(const Ed25519().keygen().publicKey)));
  checkThrows<ArgumentError>(
      'X25519.publicKeyToDer(31 bytes)', () => x.publicKeyToDer(bytes(31)));
  checkThrows<ArgumentError>(
      'X25519.privateKeyToPem(33 bytes)', () => x.privateKeyToPem(bytes(33)));
}

/// ECDH on P-256, P-384, P-521, secp256k1 and the Brainpool curves: sizes,
/// key pairs (random and from a seed), the public key of a private key, one
/// shared secret from either side, a compressed public key, and the refusal
/// of a point off the curve.
void ecdhApi() {
  section('ECDH');
  const curves = {
    'ECDH.p256()': (ECDH.p256(), 'ECDH/P-256', 32),
    'ECDH.p384()': (ECDH.p384(), 'ECDH/P-384', 48),
    'ECDH.p521()': (ECDH.p521(), 'ECDH/P-521', 66),
    'ECDH.secp256k1()': (ECDH.secp256k1(), 'ECDH/secp256k1', 32),
    'ECDH.brainpoolP256r1()': (
      ECDH.brainpoolP256r1(),
      'ECDH/brainpoolP256r1',
      32
    ),
    'ECDH.brainpoolP384r1()': (
      ECDH.brainpoolP384r1(),
      'ECDH/brainpoolP384r1',
      48
    ),
    'ECDH.brainpoolP512r1()': (
      ECDH.brainpoolP512r1(),
      'ECDH/brainpoolP512r1',
      64
    ),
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

    // keys as DER and PEM: SubjectPublicKeyInfo and PKCS #8
    final spki = e.publicKeyToDer(pk);
    final publicPem = e.publicKeyToPem(pk);
    final pkcs8 = e.privateKeyToDer(bob.privateKey);
    final privatePem = e.privateKeyToPem(bob.privateKey);
    check('$label.publicKeyFromDer', e.publicKeyFromDer(spki), pk);
    check('$label.publicKeyFromPem', e.publicKeyFromPem(publicPem), pk);
    check(
        '$label.privateKeyFromDer', e.privateKeyFromDer(pkcs8), bob.privateKey);
    check('$label.privateKeyFromPem', e.privateKeyFromPem(privatePem),
        bob.privateKey);
    check('$label.publicKeyToPem',
        publicPem.startsWith('-----BEGIN PUBLIC KEY-----\n'), true);
    check('$label.privateKeyToPem',
        privatePem.startsWith('-----BEGIN PRIVATE KEY-----\n'), true);
    checkThrows<ArgumentError>('$label.publicKeyFromDer(a private key)',
        () => e.publicKeyFromDer(pkcs8));
    checkThrows<ArgumentError>('$label.privateKeyFromPem(a public key)',
        () => e.privateKeyFromPem(publicPem));
    checkThrows<ArgumentError>('$label.privateKeyFromDer(cut)',
        () => e.privateKeyFromDer(pkcs8.sublist(1)));
    checkThrows<ArgumentError>(
        '$label.publicKeyFromPem(not PEM)', () => e.publicKeyFromPem('key'));
    checkThrows<ArgumentError>(
        '$label.publicKeyFromDer(a key of X25519())',
        () => e.publicKeyFromDer(
            const X25519().publicKeyToDer(const X25519().keygen().publicKey)));
    final sec1 = e.privateKeyToDer(bob.privateKey, sec1: true);
    final sec1Pem = e.privateKeyToPem(bob.privateKey, sec1: true);
    check('$label.privateKeyToDer(sec1: true)', e.privateKeyFromDer(sec1),
        bob.privateKey);
    check('$label.privateKeyToPem(sec1: true)', e.privateKeyFromPem(sec1Pem),
        bob.privateKey);
    check('$label.privateKeyToPem(sec1: true), its label',
        sec1Pem.startsWith('-----BEGIN EC PRIVATE KEY-----\n'), true);
    checkThrows<ArgumentError>('$label.publicKeyToDer(off the curve)',
        () => e.publicKeyToDer(offCurve));
    checkThrows<ArgumentError>('$label.privateKeyToDer(zero key)',
        () => e.privateKeyToDer(Uint8List(size)));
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

/// RSA encryption: RSAES-OAEP with each hash, a label and another hash for
/// MGF1, and RSA-KEM with both of its key derivation functions.
void rsaEncryptionApi() {
  section('RSAES-OAEP and RSA-KEM');
  final pair = run('RSA.keygen(bits: 2048)', () => RSA.keygen(bits: 2048));
  if (pair == null) return;
  final private = pair.privateKey, public = pair.publicKey;
  final message = bytes(32, 7), label = bytes(12, 9);
  final hashes = {
    'sha1': (sha1, 20),
    'sha256': (sha256, 32),
    'sha384': (sha384, 48),
    'sha512': (sha512, 64),
  };
  for (final MapEntry(key: name, value: (hash, size)) in hashes.entries) {
    final oaep = RSAOAEP(hash);
    check('RSAOAEP($name).hash', identical(oaep.hash, hash), true);
    check('RSAOAEP($name).mgf1Hash', oaep.mgf1Hash, null);
    check('RSAOAEP($name).name', oaep.name, 'RSAES-OAEP-with-${hash.name}');
    check('RSAOAEP($name).maxMessageSize', oaep.maxMessageSize(public),
        256 - 2 * size - 2);
    final ct =
        run('RSAOAEP($name).encrypt', () => oaep.encrypt(public, message));
    if (ct != null) {
      check('RSAOAEP($name).encrypt length', ct.length, public.size);
      check('RSAOAEP($name).decrypt', oaep.decrypt(private, ct), message);
      check('RSAOAEP($name).encrypt is randomized',
          _differ(oaep.encrypt(public, message), ct), true);
      checkThrows<AuthenticationException>(
          'RSAOAEP($name).decrypt(a changed ciphertext)',
          () => oaep.decrypt(private, Uint8List.fromList(ct)..[40] ^= 1));
      checkThrows<AuthenticationException>(
          'RSAOAEP($name).decrypt(a short ciphertext)',
          () => oaep.decrypt(private, ct.sublist(1)));
      checkThrows<AuthenticationException>(
          'RSAOAEP($name).decrypt(a label not given)',
          () => oaep.decrypt(private, ct, label: label));
    }
    final sealed = run('RSAOAEP($name).encrypt(label:)',
        () => oaep.encrypt(public, message, label: label));
    if (sealed != null) {
      check('RSAOAEP($name).decrypt(label:)',
          oaep.decrypt(private, sealed, label: label), message);
      checkThrows<AuthenticationException>(
          'RSAOAEP($name).decrypt(without the label)',
          () => oaep.decrypt(private, sealed));
    }
    checkThrows<ArgumentError>('RSAOAEP($name).encrypt(a long message)',
        () => oaep.encrypt(public, bytes(256 - 2 * size - 1)));

    final mixed = RSAOAEP(hash, mgf1Hash: sha1);
    check('RSAOAEP($name, mgf1Hash: sha1).mgf1Hash',
        identical(mixed.mgf1Hash, sha1), true);
    final other = run('RSAOAEP($name, mgf1Hash: sha1).encrypt',
        () => mixed.encrypt(public, message));
    if (other != null) {
      check('RSAOAEP($name, mgf1Hash: sha1).decrypt',
          mixed.decrypt(private, other), message);
      if (name != 'sha1') {
        checkThrows<AuthenticationException>(
            'RSAOAEP($name).decrypt(MGF1 of another hash)',
            () => oaep.decrypt(private, other));
      }
    }

    if (name == 'sha1') continue;
    for (final (label, kem) in [
      ('RSAKEM($name)', RSAKEM(hash)),
      ('RSAKEM.kdf2($name)', RSAKEM.kdf2(hash)),
      ('RSAKEM($name, secretSize: 16)', RSAKEM(hash, secretSize: 16)),
      (
        'RSAKEM.kdf2($name, secretSize: 100)',
        RSAKEM.kdf2(hash, secretSize: 100)
      ),
    ]) {
      check('$label.hash', identical(kem.hash, hash), true);
      final sent = run('$label.encaps', () => kem.encaps(public));
      if (sent == null) continue;
      check('$label.encaps length', sent.cipherText.length, public.size);
      check('$label.secretSize', sent.sharedSecret.length, kem.secretSize);
      check('$label.decaps', kem.decaps(private, sent.cipherText).bytes,
          sent.sharedSecret.bytes);
      final bad = Uint8List.fromList(sent.cipherText)..[50] ^= 1;
      check('$label.decaps(a changed ciphertext) gives another secret',
          kem.decaps(private, bad).isEqual(sent.sharedSecret), false);
      checkThrows<ArgumentError>('$label.decaps(a short ciphertext)',
          () => kem.decaps(private, sent.cipherText.sublist(1)));
    }
  }
  check(
      'RSAOAEP(sha256, mgf1Hash: sha1).name',
      const RSAOAEP(sha256, mgf1Hash: sha1).name,
      'RSAES-OAEP-with-SHA-256-and-MGF1-SHA1');
  check('RSAKEM(sha256).name', const RSAKEM(sha256).name,
      'RSA-KEM-KDF3-with-SHA-256');
  check('RSAKEM.kdf2(sha512).name', const RSAKEM.kdf2(sha512).name,
      'RSA-KEM-KDF2-with-SHA-512');
  check('RSAKEM(sha256).secretSize', const RSAKEM(sha256).secretSize, 32);
  final kdf3 = const RSAKEM(sha256).encaps(public);
  check(
      'RSAKEM.kdf2 derives another secret than RSAKEM',
      const RSAKEM.kdf2(sha256)
          .decaps(private, kdf3.cipherText)
          .isEqual(kdf3.sharedSecret),
      false);
  checkThrows<ArgumentError>(
      'RSAOAEP(md5).name', () => const RSAOAEP(md5).name);
  checkThrows<ArgumentError>('RSAOAEP(sha256, mgf1Hash: md5).encrypt',
      () => const RSAOAEP(sha256, mgf1Hash: md5).encrypt(public, message));
  checkThrows<ArgumentError>(
      'RSAKEM(sha1).encaps', () => const RSAKEM(sha1).encaps(public));
  checkThrows<ArgumentError>('RSAKEM(sha256, secretSize: 0).encaps',
      () => const RSAKEM(sha256, secretSize: 0).encaps(public));

  final ct = const RSAOAEP(sha256).encrypt(public, message);
  private.dispose();
  checkThrows<StateError>('RSAOAEP.decrypt after dispose',
      () => const RSAOAEP(sha256).decrypt(private, ct));
  checkThrows<StateError>('RSAKEM.decaps after dispose',
      () => const RSAKEM(sha256).decaps(private, kdf3.cipherText));
}

/// Whether [a] and [b] differ
bool _differ(List<int> a, List<int> b) {
  if (a.length != b.length) return true;
  for (int i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return true;
  }
  return false;
}
