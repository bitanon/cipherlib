import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart' show fromHex;
import 'package:cipherlib/hashlib.dart'
    show
        Shake128,
        md5,
        sha1,
        sha224,
        sha256,
        sha384,
        sha3_224,
        sha3_256,
        sha3_384,
        sha3_512,
        sha512,
        sha512t224,
        sha512t256,
        shake128_256,
        shake256_512;

import 'harness.dart';

/// ECDSA on P-256, P-384, P-521, secp256k1 and the Brainpool curves in every
/// form, through the
/// `SignatureBase` interface: sizes, key pairs (random and from a seed),
/// signing and verifying, and the refusal of a changed message, another
/// key, a key off the curve and a private key out of range; then digests,
/// recovery ids and low-S. Then Schnorr, ML-DSA the same way, HashML-DSA,
/// SLH-DSA, the verification of LMS and HSS, and Ed25519.
void signaturesApi() {
  section('Signatures');
  const forms = {
    'ECDSA.p256()': ECDSA.p256(),
    'ECDSA.p256(der: true)': ECDSA.p256(der: true),
    'ECDSA.p256(deterministic: true)': ECDSA.p256(deterministic: true),
    'ECDSA.p256(der, deterministic)':
        ECDSA.p256(der: true, deterministic: true),
    'ECDSA.p384()': ECDSA.p384(),
    'ECDSA.p384(der: true)': ECDSA.p384(der: true),
    'ECDSA.p384(deterministic: true)': ECDSA.p384(deterministic: true),
    'ECDSA.p384(der, deterministic)':
        ECDSA.p384(der: true, deterministic: true),
    'ECDSA.p521()': ECDSA.p521(),
    'ECDSA.p521(der: true)': ECDSA.p521(der: true),
    'ECDSA.p521(deterministic: true)': ECDSA.p521(deterministic: true),
    'ECDSA.p521(der, deterministic)':
        ECDSA.p521(der: true, deterministic: true),
    'ECDSA.secp256k1()': ECDSA.secp256k1(),
    'ECDSA.secp256k1(der: true)': ECDSA.secp256k1(der: true),
    'ECDSA.secp256k1(deterministic: true)':
        ECDSA.secp256k1(deterministic: true),
    'ECDSA.secp256k1(der, deterministic)':
        ECDSA.secp256k1(der: true, deterministic: true),
    'ECDSA.secp256k1(lowS: true)': ECDSA.secp256k1(lowS: true),
    'ECDSA.brainpoolP256r1()': ECDSA.brainpoolP256r1(),
    'ECDSA.brainpoolP256r1(der: true)': ECDSA.brainpoolP256r1(der: true),
    'ECDSA.brainpoolP256r1(deterministic: true)':
        ECDSA.brainpoolP256r1(deterministic: true),
    'ECDSA.brainpoolP256r1(der, deterministic)':
        ECDSA.brainpoolP256r1(der: true, deterministic: true),
    'ECDSA.brainpoolP384r1()': ECDSA.brainpoolP384r1(),
    'ECDSA.brainpoolP384r1(der: true)': ECDSA.brainpoolP384r1(der: true),
    'ECDSA.brainpoolP384r1(deterministic: true)':
        ECDSA.brainpoolP384r1(deterministic: true),
    'ECDSA.brainpoolP384r1(der, deterministic)':
        ECDSA.brainpoolP384r1(der: true, deterministic: true),
    'ECDSA.brainpoolP512r1()': ECDSA.brainpoolP512r1(),
    'ECDSA.brainpoolP512r1(der: true)': ECDSA.brainpoolP512r1(der: true),
    'ECDSA.brainpoolP512r1(deterministic: true)':
        ECDSA.brainpoolP512r1(deterministic: true),
    'ECDSA.brainpoolP512r1(der, deterministic)':
        ECDSA.brainpoolP512r1(der: true, deterministic: true),
  };
  // the name, the bytes of a private key and of the longest DER signature
  const curves = {
    'p256': ('ECDSA/P-256/SHA-256', 32, 72),
    'p384': ('ECDSA/P-384/SHA-384', 48, 104),
    'p521': ('ECDSA/P-521/SHA-512', 66, 139),
    'secp256k1': ('ECDSA/secp256k1/SHA-256', 32, 72),
    'brainpoolP256r1': ('ECDSA/brainpoolP256r1/SHA-256', 32, 72),
    'brainpoolP384r1': ('ECDSA/brainpoolP384r1/SHA-384', 48, 104),
    'brainpoolP512r1': ('ECDSA/brainpoolP512r1/SHA-512', 64, 137),
  };
  forms.forEach((label, ECDSA e) {
    final SignatureBase s = e;
    final (name, size, der) = curves[label.substring(6, label.indexOf('('))]!;
    check('$label.name', s.name, name);
    final keys = run('$label.keygen', () => s.keygen());
    final seeded =
        run('$label.keygen(seed:)', () => s.keygen(seed: bytes(s.seedSize, 7)));
    if (keys == null || seeded == null) return;
    check('$label.privateKeySize', keys.privateKey.length, s.privateKeySize);
    check('$label.privateKeySize, by curve', s.privateKeySize, size);
    check('$label.publicKeySize', keys.publicKey.length, s.publicKeySize);
    check('$label.seedSize', s.seedSize, size + 8);
    check('$label.publicKey',
        _same(s.publicKey(keys.privateKey), keys.publicKey), true);
    final sig = run('$label.sign', () => s.sign(keys.privateKey, data));
    if (sig == null) return;
    check('$label.signatureSize', sig.length <= s.signatureSize, true);
    check('$label.signatureSize, raw or DER', s.signatureSize,
        e.der ? der : 2 * size);
    check('$label.verify', s.verify(keys.publicKey, data, sig), true);
    check('$label.verify(changed message)',
        s.verify(keys.publicKey, [...data, 0], sig), false);
    check('$label.verify(another key)', s.verify(seeded.publicKey, data, sig),
        false);
    final again = s.sign(keys.privateKey, data);
    check('$label.sign twice, the same only when deterministic',
        _same(again, sig), e.deterministic);
  });

  const each = {
    'ECDSA.p256()': (ECDSA.p256(), ECDSA.p256(der: true), 32),
    'ECDSA.p384()': (ECDSA.p384(), ECDSA.p384(der: true), 48),
    'ECDSA.p521()': (ECDSA.p521(), ECDSA.p521(der: true), 66),
    'ECDSA.secp256k1()': (ECDSA.secp256k1(), ECDSA.secp256k1(der: true), 32),
    'ECDSA.brainpoolP256r1()': (
      ECDSA.brainpoolP256r1(),
      ECDSA.brainpoolP256r1(der: true),
      32
    ),
    'ECDSA.brainpoolP384r1()': (
      ECDSA.brainpoolP384r1(),
      ECDSA.brainpoolP384r1(der: true),
      48
    ),
    'ECDSA.brainpoolP512r1()': (
      ECDSA.brainpoolP512r1(),
      ECDSA.brainpoolP512r1(der: true),
      64
    ),
  };
  each.forEach((label, curve) {
    final (e, inDer, size) = curve;
    check('$label.der', e.der, false);
    check('$label.deterministic', e.deterministic, false);
    final keys = e.keygen();
    final sig = e.sign(keys.privateKey, data);
    // 02 or 03 by the parity of y, then x
    final pk = keys.publicKey;
    final compressed = [2 + (pk[2 * size] & 1), ...pk.sublist(1, 1 + size)];
    check(
        '$label.verify(compressed key)', e.verify(compressed, data, sig), true);
    check('$label.verify(cut signature)',
        e.verify(pk, data, sig.sublist(0, 2 * size - 1)), false);
    check('$label.verify(the DER form)', inDer.verify(pk, data, sig), false);
    final offCurve = Uint8List.fromList(pk)..[2 * size] ^= 1;
    checkThrows<ArgumentError>(
        '$label.verify(off the curve)', () => e.verify(offCurve, data, sig));
    checkThrows<ArgumentError>('$label.verify(a key of another curve)',
        () => e.verify(Uint8List(2 * size + 9), data, sig));
    checkThrows<ArgumentError>(
        '$label.sign(zero key)', () => e.sign(Uint8List(size), data));
    checkThrows<ArgumentError>(
        '$label.publicKey(zero key)', () => e.publicKey(Uint8List(size)));
    checkThrows<ArgumentError>(
        '$label.keygen(short seed)', () => e.keygen(seed: bytes(size)));

    // keys as DER and PEM: SubjectPublicKeyInfo and PKCS #8
    final spki = e.publicKeyToDer(pk);
    final publicPem = e.publicKeyToPem(pk);
    final pkcs8 = e.privateKeyToDer(keys.privateKey);
    final privatePem = e.privateKeyToPem(keys.privateKey);
    check('$label.publicKeyFromDer', e.publicKeyFromDer(spki), pk);
    check('$label.publicKeyFromPem', e.publicKeyFromPem(publicPem), pk);
    check('$label.privateKeyFromDer', e.privateKeyFromDer(pkcs8),
        keys.privateKey);
    check('$label.privateKeyFromPem', e.privateKeyFromPem(privatePem),
        keys.privateKey);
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
        '$label.publicKeyFromDer(a key of Ed25519())',
        () => e.publicKeyFromDer(const Ed25519()
            .publicKeyToDer(const Ed25519().keygen().publicKey)));
    final sec1 = e.privateKeyToDer(keys.privateKey, sec1: true);
    final sec1Pem = e.privateKeyToPem(keys.privateKey, sec1: true);
    check('$label.privateKeyToDer(sec1: true)', e.privateKeyFromDer(sec1),
        keys.privateKey);
    check('$label.privateKeyToPem(sec1: true)', e.privateKeyFromPem(sec1Pem),
        keys.privateKey);
    check('$label.privateKeyToPem(sec1: true), its label',
        sec1Pem.startsWith('-----BEGIN EC PRIVATE KEY-----\n'), true);
    checkThrows<ArgumentError>('$label.publicKeyToDer(off the curve)',
        () => e.publicKeyToDer(offCurve));
    checkThrows<ArgumentError>('$label.privateKeyToDer(zero key)',
        () => e.privateKeyToDer(Uint8List(size)));
  });
  _ecdsaDigests();
  _schnorr();
  _mldsa();
  _slhdsa();
  _lms();
  _ed25519();
  _rsaKeys();
  _rsaSignatures();
}

/// ECDSA over a digest the caller made, the recovery id and the public key
/// it gives back, on each curve; then low-S on secp256k1.
void _ecdsaDigests() {
  final curves = {
    'ECDSA.p256': (
      const ECDSA.p256(),
      const ECDSA.p256(recoverable: true),
      const ECDSA.p256(der: true, recoverable: true),
      sha256.convert(data).bytes,
    ),
    'ECDSA.p384': (
      const ECDSA.p384(),
      const ECDSA.p384(recoverable: true),
      const ECDSA.p384(der: true, recoverable: true),
      sha384.convert(data).bytes,
    ),
    'ECDSA.p521': (
      const ECDSA.p521(),
      const ECDSA.p521(recoverable: true),
      const ECDSA.p521(der: true, recoverable: true),
      sha512.convert(data).bytes,
    ),
    'ECDSA.secp256k1': (
      const ECDSA.secp256k1(),
      const ECDSA.secp256k1(recoverable: true),
      const ECDSA.secp256k1(der: true, recoverable: true),
      sha256.convert(data).bytes,
    ),
    'ECDSA.brainpoolP256r1': (
      const ECDSA.brainpoolP256r1(),
      const ECDSA.brainpoolP256r1(recoverable: true),
      const ECDSA.brainpoolP256r1(der: true, recoverable: true),
      sha256.convert(data).bytes,
    ),
    'ECDSA.brainpoolP384r1': (
      const ECDSA.brainpoolP384r1(),
      const ECDSA.brainpoolP384r1(recoverable: true),
      const ECDSA.brainpoolP384r1(der: true, recoverable: true),
      sha384.convert(data).bytes,
    ),
    'ECDSA.brainpoolP512r1': (
      const ECDSA.brainpoolP512r1(),
      const ECDSA.brainpoolP512r1(recoverable: true),
      const ECDSA.brainpoolP512r1(der: true, recoverable: true),
      sha512.convert(data).bytes,
    ),
  };
  curves.forEach((label, curve) {
    final (e, r, derR, digest) = curve;
    final size = e.privateKeySize;
    final keys = e.keygen();
    final pk = keys.publicKey;
    check('$label().recoverable', e.recoverable, false);
    check('$label(recoverable: true).recoverable', r.recoverable, true);

    // a digest the caller made is the message hashed here
    final sig =
        run('$label().signDigest', () => e.signDigest(keys.privateKey, digest));
    if (sig == null) return;
    check('$label().verifyDigest', e.verifyDigest(pk, digest, sig), true);
    check('$label().verify(a signature of the digest)', e.verify(pk, data, sig),
        true);
    check('$label().verifyDigest(a signature of the message)',
        e.verifyDigest(pk, digest, e.sign(keys.privateKey, data)), true);
    checkThrows<ArgumentError>('$label().signDigest(short digest)',
        () => e.signDigest(keys.privateKey, digest.sublist(1)));
    checkThrows<ArgumentError>('$label().verifyDigest(long digest)',
        () => e.verifyDigest(pk, [...digest, 0], sig));

    // r, s, then the recovery id: one more byte
    final withId = run(
        '$label(recoverable: true).sign', () => r.sign(keys.privateKey, data));
    if (withId == null) return;
    check('$label(recoverable: true).signatureSize', r.signatureSize,
        2 * size + 1);
    check('$label(recoverable: true), its length', withId.length,
        r.signatureSize);
    check('$label(recoverable: true), its id', withId.last < 4, true);
    check('$label(recoverable: true).verify', r.verify(pk, data, withId), true);
    check('$label().verify(without the id)',
        e.verify(pk, data, withId.sublist(0, 2 * size)), true);
    check('$label(recoverable: true).verify(without the id)',
        r.verify(pk, data, withId.sublist(0, 2 * size)), false);
    final otherId = Uint8List.fromList(withId)..[2 * size] ^= 1;
    check('$label(recoverable: true).verify(another id)',
        r.verify(pk, data, otherId), false);
    check('$label().recoverPublicKey', e.recoverPublicKey(data, withId), pk);
    check('$label().recoverPublicKeyFromDigest',
        e.recoverPublicKeyFromDigest(digest, withId), pk);
    final other = e.recoverPublicKey(data, otherId);
    check('$label().recoverPublicKey(another id), another key',
        other == null || !_same(other, pk), true);
    check(
        '$label().recoverPublicKey(id of 4)',
        e.recoverPublicKey(data, Uint8List.fromList(withId)..[2 * size] = 4),
        null);
    check('$label().recoverPublicKey(without the id)',
        e.recoverPublicKey(data, withId.sublist(0, 2 * size)), null);
    final digestId = r.signDigest(keys.privateKey, digest);
    check('$label(recoverable: true).signDigest',
        e.recoverPublicKeyFromDigest(digest, digestId), pk);
    check('$label(recoverable: true).verifyDigest',
        r.verifyDigest(pk, digest, digestId), true);
    checkThrows<StateError>('$label(der, recoverable).sign',
        () => derR.sign(keys.privateKey, data));
    checkThrows<StateError>(
        '$label(der, recoverable).verify', () => derR.verify(pk, data, withId));
  });

  // low-S: sign keeps s at most half the order, and with lowS verify
  // refuses the rest, so no one can make a second signature from the first
  const low = ECDSA.secp256k1(deterministic: true, lowS: true);
  const any = ECDSA.secp256k1(deterministic: true);
  check('ECDSA.secp256k1(lowS: true).lowS', low.lowS, true);
  check('ECDSA.secp256k1().lowS', any.lowS, false);
  check('ECDSA.p256().lowS', const ECDSA.p256().lowS, false);
  // n - s for a signature r, s
  final n = BigInt.parse(
      'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141',
      radix: 16);
  final keys = low.keygen(seed: bytes(40, 9));
  final sig = low.sign(keys.privateKey, data);
  final s = BigInt.parse(
      sig.sublist(32).map((b) => b.toRadixString(16).padLeft(2, '0')).join(),
      radix: 16);
  check('ECDSA.secp256k1().sign, a low s', s <= n >> 1, true);
  check('ECDSA.secp256k1(lowS: true).verify',
      low.verify(keys.publicKey, data, sig), true);
  final flipped = (n - s).toRadixString(16).padLeft(64, '0');
  final high = Uint8List.fromList([
    ...sig.sublist(0, 32),
    for (int i = 0; i < 64; i += 2)
      int.parse(flipped.substring(i, i + 2), radix: 16),
  ]);
  check('ECDSA.secp256k1(lowS: true).verify(a high s)',
      low.verify(keys.publicKey, data, high), false);
  check('ECDSA.secp256k1().verify(a high s)',
      any.verify(keys.publicKey, data, high), true);
  check('ECDSA.secp256k1().sign, the same with or without lowS',
      _same(any.sign(keys.privateKey, data), sig), true);
}

/// Schnorr signatures of BIP 340, hedged and deterministic, through the
/// `SignatureBase` interface: x-only public keys, 64-byte signatures, and
/// the refusal of a changed message, another key and a key off the curve.
void _schnorr() {
  const forms = {
    'Schnorr()': Schnorr(),
    'Schnorr(deterministic: true)': Schnorr(deterministic: true),
  };
  forms.forEach((label, Schnorr e) {
    final SignatureBase s = e;
    check('$label.name', s.name, 'Schnorr/secp256k1/SHA-256');
    final keys = run('$label.keygen', () => s.keygen());
    final seeded =
        run('$label.keygen(seed:)', () => s.keygen(seed: bytes(s.seedSize, 7)));
    if (keys == null || seeded == null) return;
    check('$label.privateKeySize', keys.privateKey.length, s.privateKeySize);
    check('$label.privateKeySize, 32 bytes', s.privateKeySize, 32);
    check('$label.publicKeySize', keys.publicKey.length, s.publicKeySize);
    check('$label.publicKeySize, 32 bytes', s.publicKeySize, 32);
    check('$label.seedSize', s.seedSize, 40);
    check('$label.publicKey',
        _same(s.publicKey(keys.privateKey), keys.publicKey), true);
    // the x of the public key that ECDSA makes of the private key
    check(
        '$label.publicKey, the x of the ECDSA key',
        _same(const ECDSA.secp256k1().publicKey(keys.privateKey).sublist(1, 33),
            keys.publicKey),
        true);
    final sig = run('$label.sign', () => s.sign(keys.privateKey, data));
    if (sig == null) return;
    check('$label.signatureSize', sig.length, s.signatureSize);
    check('$label.signatureSize, 64 bytes', s.signatureSize, 64);
    check('$label.verify', s.verify(keys.publicKey, data, sig), true);
    check('$label.verify(changed message)',
        s.verify(keys.publicKey, [...data, 0], sig), false);
    check('$label.verify(another key)', s.verify(seeded.publicKey, data, sig),
        false);
    check('$label.verify(cut signature)',
        s.verify(keys.publicKey, data, sig.sublist(1)), false);
    check('$label.deterministic', e.deterministic,
        label.contains('deterministic'));
    check('$label.sign twice, the same only when deterministic',
        _same(s.sign(keys.privateKey, data), sig), e.deterministic);
    checkThrows<ArgumentError>('$label.verify(a 33-byte key)',
        () => s.verify([2, ...keys.publicKey], data, sig));
    // x = 5 is on no point of the curve
    checkThrows<ArgumentError>('$label.verify(off the curve)',
        () => s.verify(Uint8List(32)..[31] = 5, data, sig));
    checkThrows<ArgumentError>(
        '$label.sign(zero key)', () => s.sign(Uint8List(32), data));
    checkThrows<ArgumentError>(
        '$label.publicKey(zero key)', () => s.publicKey(Uint8List(32)));
    checkThrows<ArgumentError>(
        '$label.keygen(short seed)', () => s.keygen(seed: bytes(32)));
  });
}

/// ML-DSA in every set and form, through the `SignatureBase` interface,
/// with a context; then the refusal of a long context, a public key of
/// another length and a private key whose secret is out of range.
void _mldsa() {
  const sets = {
    'MLDSA.dsa44()': (MLDSA.dsa44(), MLDSA.dsa44(deterministic: true)),
    'MLDSA.dsa65()': (MLDSA.dsa65(), MLDSA.dsa65(deterministic: true)),
    'MLDSA.dsa87()': (MLDSA.dsa87(), MLDSA.dsa87(deterministic: true)),
  };
  // public key, private key and signature
  const sizes = {
    'MLDSA.dsa44()': '1312 2560 2420',
    'MLDSA.dsa65()': '1952 4032 3309',
    'MLDSA.dsa87()': '2592 4896 4627',
  };
  final context = bytes(12, 3);
  sets.forEach((label, pair) {
    final (MLDSA hedged, MLDSA det) = pair;
    final SignatureBase s = hedged;
    check('$label.name', s.name, 'ML-DSA-${label.substring(9, 11)}');
    check(
        '$label sizes',
        '${s.publicKeySize} ${s.privateKeySize} ${s.signatureSize}',
        sizes[label]);
    check('$label.seedSize', s.seedSize, 32);
    check('$label.deterministic', hedged.deterministic, false);
    check('$label(deterministic: true)', det.deterministic, true);
    final keys = run('$label.keygen', () => s.keygen());
    final seeded =
        run('$label.keygen(seed:)', () => s.keygen(seed: bytes(32, 7)));
    if (keys == null || seeded == null) return;
    check(
        '$label.keygen(seed:) twice',
        _same(s.keygen(seed: bytes(32, 7)).privateKey, seeded.privateKey),
        true);
    check('$label.publicKey',
        _same(s.publicKey(keys.privateKey), keys.publicKey), true);
    final sig = run('$label.sign',
        () => hedged.sign(keys.privateKey, data, context: context));
    if (sig == null) return;
    check('$label.signatureSize', sig.length, s.signatureSize);
    check('$label.verify',
        hedged.verify(keys.publicKey, data, sig, context: context), true);
    check('$label.verify(no context)', s.verify(keys.publicKey, data, sig),
        false);
    check(
        '$label.verify(changed message)',
        hedged.verify(keys.publicKey, [...data, 0], sig, context: context),
        false);
    check('$label.verify(another key)',
        hedged.verify(seeded.publicKey, data, sig, context: context), false);
    check(
        '$label.sign twice, hedged',
        _same(s.sign(keys.privateKey, data), s.sign(keys.privateKey, data)),
        false);
    final once = det.sign(keys.privateKey, data);
    check('$label.sign twice, deterministic',
        _same(once, det.sign(keys.privateKey, data)), true);
    check('$label.verify(deterministic)', s.verify(keys.publicKey, data, once),
        true);
  });

  const m = MLDSA.dsa65();
  final keys = m.keygen();
  final sig = m.sign(keys.privateKey, data);
  check('MLDSA.verify(cut signature)',
      m.verify(keys.publicKey, data, sig.sublist(0, 3308)), false);
  check('MLDSA.sign(255-byte context)',
      m.sign(keys.privateKey, data, context: bytes(255)).length, 3309);
  checkThrows<ArgumentError>('MLDSA.sign(256-byte context)',
      () => m.sign(keys.privateKey, data, context: bytes(256)));
  checkThrows<ArgumentError>('MLDSA.verify(256-byte context)',
      () => m.verify(keys.publicKey, data, sig, context: bytes(256)));
  checkThrows<ArgumentError>('MLDSA.verify(short public key)',
      () => m.verify(keys.publicKey.sublist(1), data, sig));
  checkThrows<ArgumentError>('MLDSA.sign(key of ML-DSA-44)',
      () => m.sign(const MLDSA.dsa44().keygen().privateKey, data));
  // the first coefficient of s1 as -11, below -eta
  final outOfRange = Uint8List.fromList(keys.privateKey)..[128] |= 0x0F;
  checkThrows<ArgumentError>(
      'MLDSA.sign(s1 out of range)', () => m.sign(outOfRange, data));
  checkThrows<ArgumentError>(
      'MLDSA.publicKey(s1 out of range)', () => m.publicKey(outOfRange));
  checkThrows<ArgumentError>(
      'MLDSA.keygen(short seed)', () => m.keygen(seed: bytes(31)));

  _hashMldsa();
}

/// HashML-DSA in every set, with each of its twelve hashes: the name, the
/// message and digest forms, and their agreement; then the refusal of
/// another hash, a digest of another length and a pure signature.
void _hashMldsa() {
  const sets = {
    'HashMLDSA.dsa44': HashMLDSA.dsa44,
    'HashMLDSA.dsa65': HashMLDSA.dsa65,
    'HashMLDSA.dsa87': HashMLDSA.dsa87,
  };
  // each hash with its name in HashMLDSA.name and its digest size
  const hashes = {
    'SHA-224': (sha224, 28),
    'SHA-256': (sha256, 32),
    'SHA-384': (sha384, 48),
    'SHA-512': (sha512, 64),
    'SHA-512/224': (sha512t224, 28),
    'SHA-512/256': (sha512t256, 32),
    'SHA3-224': (sha3_224, 28),
    'SHA3-256': (sha3_256, 32),
    'SHA3-384': (sha3_384, 48),
    'SHA3-512': (sha3_512, 64),
    'SHAKE-128/256': (shake128_256, 32),
    'SHAKE-256/512': (shake256_512, 64),
  };
  final context = bytes(9, 5);
  sets.forEach((label, make) {
    final level = label.substring(13);
    final pair = run('$label keys', () => make(sha512).keygen());
    if (pair == null) return;
    final other = make(sha512).keygen();
    check('$label keys, those of ML-DSA',
        _same(make(sha512).publicKey(pair.privateKey), pair.publicKey), true);
    hashes.forEach((name, h) {
      final (hash, size) = h;
      final hedged = make(hash);
      final det = make(hash, deterministic: true);
      final at = '$label($name)';
      check('$at.name', hedged.name, 'HashML-DSA-$level-with-$name');
      check('$at.preHash', identical(hedged.preHash, hash), true);
      check('$at.deterministic', '${hedged.deterministic} ${det.deterministic}',
          'false true');
      final digest = hash.convert(data).bytes;
      check('$at digest size', digest.length, size);
      final sig = run('$at.sign',
          () => hedged.sign(pair.privateKey, data, context: context));
      if (sig == null) return;
      check('$at.signatureSize', sig.length, hedged.signatureSize);
      check('$at.verify',
          hedged.verify(pair.publicKey, data, sig, context: context), true);
      check(
          '$at.verifyDigest',
          hedged.verifyDigest(pair.publicKey, digest, sig, context: context),
          true);
      final bySign = det.sign(pair.privateKey, data, context: context);
      final byDigest =
          det.signDigest(pair.privateKey, digest, context: context);
      check('$at.signDigest, deterministic', _same(bySign, byDigest), true);
      check('$at.verify(no context)', hedged.verify(pair.publicKey, data, sig),
          false);
      check('$at.verify(another key)',
          hedged.verify(other.publicKey, data, sig, context: context), false);
    });
  });

  const h = HashMLDSA.dsa65(sha512);
  final keys = h.keygen();
  final sig = h.sign(keys.privateKey, data);
  final plain = const MLDSA.dsa65().sign(keys.privateKey, data);
  check('HashMLDSA.verify(pure signature)',
      h.verify(keys.publicKey, data, plain), false);
  check('MLDSA.verify(HashML-DSA signature)',
      const MLDSA.dsa65().verify(keys.publicKey, data, sig), false);
  check(
      'HashMLDSA.verifyDigest(another hash of 64 bytes)',
      const HashMLDSA.dsa65(sha3_512)
          .verifyDigest(keys.publicKey, sha512.convert(data).bytes, sig),
      false);
  checkThrows<ArgumentError>('HashMLDSA(md5).sign',
      () => const HashMLDSA.dsa65(md5).sign(keys.privateKey, data));
  checkThrows<ArgumentError>(
      'HashMLDSA(Shake128(64)).name', () => HashMLDSA.dsa65(Shake128(64)).name);
  checkThrows<ArgumentError>('HashMLDSA.signDigest(short digest)',
      () => h.signDigest(keys.privateKey, bytes(63)));
  checkThrows<ArgumentError>('HashMLDSA.verifyDigest(long digest)',
      () => h.verifyDigest(keys.publicKey, bytes(65), sig));
  checkThrows<ArgumentError>('HashMLDSA.signDigest(256-byte context)',
      () => h.signDigest(keys.privateKey, bytes(64), context: bytes(256)));
}

/// SLH-DSA in its twelve sets through the `SignatureBase` interface: the
/// name, the sizes and a key pair of each; signing and verifying with a
/// context in the fastest set of each hash family; then the refusal of a
/// long context and of keys of another length.
void _slhdsa() {
  const sets = {
    'SLHDSA.sha2_128s()': SLHDSA.sha2_128s(),
    'SLHDSA.sha2_128f()': SLHDSA.sha2_128f(),
    'SLHDSA.sha2_192s()': SLHDSA.sha2_192s(),
    'SLHDSA.sha2_192f()': SLHDSA.sha2_192f(),
    'SLHDSA.sha2_256s()': SLHDSA.sha2_256s(),
    'SLHDSA.sha2_256f()': SLHDSA.sha2_256f(),
    'SLHDSA.shake_128s()': SLHDSA.shake_128s(),
    'SLHDSA.shake_128f()': SLHDSA.shake_128f(),
    'SLHDSA.shake_192s()': SLHDSA.shake_192s(),
    'SLHDSA.shake_192f()': SLHDSA.shake_192f(),
    'SLHDSA.shake_256s()': SLHDSA.shake_256s(),
    'SLHDSA.shake_256f()': SLHDSA.shake_256f(),
  };
  // public key, private key, signature and seed, by the end of the name
  const sizes = {
    '128s': '32 64 7856 48',
    '128f': '32 64 17088 48',
    '192s': '48 96 16224 72',
    '192f': '48 96 35664 72',
    '256s': '64 128 29792 96',
    '256f': '64 128 49856 96',
  };
  sets.forEach((label, SLHDSA d) {
    final SignatureBase s = d;
    // SLHDSA.sha2_128s() has the name SLH-DSA-SHA2-128s
    final set = label.substring(7, label.length - 2).split('_');
    check('$label.name', s.name, 'SLH-DSA-${set[0].toUpperCase()}-${set[1]}');
    check(
        '$label sizes',
        '${s.publicKeySize} ${s.privateKeySize} ${s.signatureSize} '
            '${s.seedSize}',
        sizes[set[1]]);
    check('$label.deterministic', d.deterministic, false);
    final keys = run('$label.keygen', () => s.keygen());
    final seeded =
        run('$label.keygen(seed:)', () => s.keygen(seed: bytes(s.seedSize, 7)));
    if (keys == null || seeded == null) return;
    check(
        '$label.keygen, the key sizes',
        '${keys.publicKey.length} ${keys.privateKey.length}',
        '${s.publicKeySize} ${s.privateKeySize}');
    check(
        '$label.keygen(seed:), the key starts with the seed',
        _same(seeded.privateKey.sublist(0, s.seedSize), bytes(s.seedSize, 7)),
        true);
    check('$label.publicKey',
        _same(s.publicKey(keys.privateKey), keys.publicKey), true);
  });

  // Signing takes hundreds of times longer in the other sets
  const fast = {
    'SLHDSA.sha2_128f()': (
      SLHDSA.sha2_128f(),
      SLHDSA.sha2_128f(deterministic: true)
    ),
    'SLHDSA.shake_128f()': (
      SLHDSA.shake_128f(),
      SLHDSA.shake_128f(deterministic: true)
    ),
  };
  final context = bytes(12, 3);
  fast.forEach((label, pair) {
    final (SLHDSA hedged, SLHDSA det) = pair;
    final SignatureBase s = hedged;
    check('$label(deterministic: true)', det.deterministic, true);
    final keys = s.keygen();
    final other = s.keygen();
    final sig = run('$label.sign',
        () => hedged.sign(keys.privateKey, data, context: context));
    if (sig == null) return;
    check('$label.signatureSize', sig.length, s.signatureSize);
    check('$label.verify',
        hedged.verify(keys.publicKey, data, sig, context: context), true);
    check('$label.verify(no context)', s.verify(keys.publicKey, data, sig),
        false);
    check(
        '$label.verify(changed message)',
        hedged.verify(keys.publicKey, [...data, 0], sig, context: context),
        false);
    check('$label.verify(another key)',
        hedged.verify(other.publicKey, data, sig, context: context), false);
    check(
        '$label.sign twice, hedged',
        _same(hedged.sign(keys.privateKey, data, context: context), sig),
        false);
    final once = det.sign(keys.privateKey, data);
    check('$label.sign twice, deterministic',
        _same(once, det.sign(keys.privateKey, data)), true);
    check('$label.verify(deterministic)', s.verify(keys.publicKey, data, once),
        true);
  });

  const d = SLHDSA.sha2_128f(deterministic: true);
  final keys = d.keygen();
  final sig = d.sign(keys.privateKey, data);
  check('SLHDSA.verify(cut signature)',
      d.verify(keys.publicKey, data, sig.sublist(0, 17087)), false);
  check('SLHDSA.verify(as another set)',
      const SLHDSA.shake_128f().verify(keys.publicKey, data, sig), false);
  check('SLHDSA.sign(255-byte context)',
      d.sign(keys.privateKey, data, context: bytes(255)).length, 17088);
  checkThrows<ArgumentError>('SLHDSA.sign(256-byte context)',
      () => d.sign(keys.privateKey, data, context: bytes(256)));
  checkThrows<ArgumentError>('SLHDSA.verify(256-byte context)',
      () => d.verify(keys.publicKey, data, sig, context: bytes(256)));
  checkThrows<ArgumentError>('SLHDSA.verify(short public key)',
      () => d.verify(keys.publicKey.sublist(1), data, sig));
  checkThrows<ArgumentError>('SLHDSA.sign(key of SLH-DSA-SHA2-192f)',
      () => d.sign(const SLHDSA.sha2_192f().keygen().privateKey, data));
  checkThrows<ArgumentError>('SLHDSA.publicKey(short key)',
      () => d.publicKey(keys.privateKey.sublist(1)));
  checkThrows<ArgumentError>(
      'SLHDSA.keygen(short seed)', () => d.keygen(seed: bytes(47)));
}

/// HSS and LMS, which verify only: a device checks an update against the
/// public key of its vendor, here the first test case of RFC 9858, a key of
/// one level on SHA-256/192. Then the refusal of a changed message or
/// signature, and of what is not a public key.
void _lms() {
  const hss = HSS();
  const lms = LMS();
  final publicKey = fromHex(
    '000000010000000a00000008202122232425262728292a2b2c2d2e2f2c571450'
    'aed99cfb4f4ac285da14882796618314508b12d2',
  );
  final signature = fromHex(
    '0000000000000005000000080b5040a18c1b5cabcbc85b047402ec6294a30dd8'
    'da8fc3dae13b9f0875f09361dc77fcc4481ea463c073716249719193614b835b'
    '4694c059f12d3aedd34f3db93f3580fb88743b8b3d0648c0537b7a50e433d7ea'
    '9d6672fffc5f42770feab4f98eb3f3b23fd2061e4d0b38f832860ae76673ad1a'
    '1a52a9005dcf1bfb56fe16ff723627612f9a48f790f3c47a67f870b81e919d99'
    '919c8db48168838cece0abfb683da48b9209868be8ec10c63d8bf80d36498dfc'
    '205dc45d0dd870572d6d8f1d90177cf5137b8bbf7bcb67a46f86f26cfa5a44cb'
    'caa4e18da099a98b0b3f96d5ac8ac375d8da2a7c248004ba11d7ac775b921835'
    '9cddab4cf8ccc6d54cb7e1b35a36ddc9265c087063d2fc6742a7177876476a32'
    '4b03295bfed99f2eaf1f38970583c1b2b616aad0f31cd7a4b1bb0a51e477e94a'
    '01bbb4d6f8866e2528a159df3d6ce244d2b6518d1f0212285a3c2d4a927054a1'
    'e1620b5b02aab0c8c10ed48ae518ea73cba81fcfff88bff461dac51e7ab4ca75'
    'f47a6259d24820b9995792d139f61ae2a8186ae4e3c9bfe0af2cc717f424f41a'
    'a67f03faedb0665115f2067a46843a4cbbd297d5e83bc1aafc18d1d03b3d894e'
    '8595a6526073f02ab0f08b99fd9eb208b59ff6317e5545e6f9ad5f9c183abd04'
    '3d5acd6eb2dd4da3f02dbc3167b468720a4b8b92ddfe7960998bb7a0ecf2a26a'
    '37598299413f7b2aecd39a30cec527b4d9710c4473639022451f50d01c045712'
    '5da0fa4429c07dad859c846cbbd93ab5b91b01bc770b089cfede6f651e86dd7c'
    '15989c8b5321dea9ca608c71fd862323072b827cee7a7e28e4e2b999647233c3'
    '456944bb7aef9187c96b3f5b79fb98bc76c3574dd06f0e95685e5b3aef3a54c4'
    '155fe3ad817749629c30adbe897c4f4454c86c490000000ae9ca10eaa811b22a'
    'e07fb195e3590a334ea64209942fbae338d19f152182c807d3c40b189d3fcbea'
    '942f44682439b191332d33ae0b761a2a8f984b56b2ac2fd4ab08223a69ed1f77'
    '19c7aa7e9eee96504b0e60c6bb5c942d695f0493eb25f80a5871cffd131d0e04'
    'ffe5065bc7875e82d34b40b69dd9f3c1',
  );
  final update = 'Test message for SHA256-192\n'.codeUnits;

  check('HSS().name', hss.name, 'HSS');
  check('LMS().name', lms.name, 'LMS');
  check('HSS().verify', hss.verify(publicKey, update, signature), true);
  check('HSS().verify(changed message)',
      hss.verify(publicKey, [...update, 0], signature), false);
  for (final at in [3, 7, 11, 40, signature.length - 1]) {
    final changed = Uint8List.fromList(signature)..[at] ^= 1;
    check('HSS().verify(signature changed at $at)',
        hss.verify(publicKey, update, changed), false);
  }
  check(
      'HSS().verify(cut signature)',
      hss.verify(publicKey, update, signature.sublist(0, signature.length - 1)),
      false);
  check('HSS().verify(empty signature)', hss.verify(publicKey, update, []),
      false);
  // a key of two levels has a signature of two
  final twoLevels = Uint8List.fromList(publicKey)..[3] = 2;
  check('HSS().verify(a key of two levels)',
      hss.verify(twoLevels, update, signature), false);
  checkThrows<ArgumentError>(
      'HSS().verify(a key of 9 levels)',
      () => hss.verify(
          Uint8List.fromList(publicKey)..[3] = 9, update, signature));
  checkThrows<ArgumentError>('HSS().verify(short public key)',
      () => hss.verify(publicKey.sublist(1), update, signature));
  checkThrows<ArgumentError>(
      'HSS().verify(unknown tree type)',
      () => hss.verify(
          Uint8List.fromList(publicKey)..[7] = 0xFF, update, signature));

  // the tree of a key of one level is an LMS key: 4 bytes fewer each
  final key = publicKey.sublist(4), sig = signature.sublist(4);
  check('LMS().verify', lms.verify(key, update, sig), true);
  check('LMS().verify(changed message)',
      lms.verify(key, update.sublist(1), sig), false);
  check('LMS().verify(the HSS signature)', lms.verify(key, update, signature),
      false);
  checkThrows<ArgumentError>('LMS().verify(the HSS public key)',
      () => lms.verify(publicKey, update, sig));
}

/// Ed25519 and Ed25519ph, deterministic and hedged, through the
/// `SignatureBase` interface, with and without a context; the 64-byte
/// private key; the digest forms of Ed25519ph; then the refusal of a long
/// context, a private key whose public half is another, and public keys of
/// small order, not canonical or off the curve.
void _ed25519() {
  const forms = {
    'Ed25519()': Ed25519(),
    'Ed25519(deterministic: false)': Ed25519(deterministic: false),
    'Ed25519ph()': Ed25519ph(),
    'Ed25519ph(deterministic: false)': Ed25519ph(deterministic: false),
  };
  final context = bytes(7, 3);
  forms.forEach((label, Ed25519 e) {
    final SignatureBase s = e;
    check('$label.name', s.name, e is Ed25519ph ? 'Ed25519ph' : 'Ed25519');
    check(
        '$label sizes',
        '${s.publicKeySize} ${s.privateKeySize} ${s.signatureSize} '
            '${s.seedSize}',
        '32 32 64 32');
    check('$label.deterministic', e.deterministic, !label.contains('false'));
    final keys = run('$label.keygen', () => s.keygen());
    final seeded =
        run('$label.keygen(seed:)', () => s.keygen(seed: bytes(32, 7)));
    if (keys == null || seeded == null) return;
    check('$label.keygen(seed:), the seed is the key',
        _same(seeded.privateKey, bytes(32, 7)), true);
    check('$label.publicKey',
        _same(s.publicKey(keys.privateKey), keys.publicKey), true);
    final full = [...keys.privateKey, ...keys.publicKey];
    check('$label.publicKey(64-byte key)',
        _same(s.publicKey(full), keys.publicKey), true);
    final sig = run('$label.sign', () => s.sign(keys.privateKey, data));
    if (sig == null) return;
    check('$label.signatureSize', sig.length, s.signatureSize);
    check('$label.verify', s.verify(keys.publicKey, data, sig), true);
    check('$label.verify(changed message)',
        s.verify(keys.publicKey, [...data, 0], sig), false);
    check('$label.verify(another key)', s.verify(seeded.publicKey, data, sig),
        false);
    check('$label.verify(a context)',
        e.verify(keys.publicKey, data, sig, context: context), false);
    final ctx = e.sign(keys.privateKey, data, context: context);
    check('$label.sign(context:)',
        e.verify(keys.publicKey, data, ctx, context: context), true);
    check('$label.sign twice, the same only when deterministic',
        _same(s.sign(keys.privateKey, data), sig), e.deterministic);
    check('$label.sign(64-byte key) verifies',
        s.verify(keys.publicKey, data, s.sign(full, data)), true);
  });

  const ed = Ed25519();
  const ph = Ed25519ph();
  final keys = ed.keygen(seed: bytes(32, 9));
  final pk = keys.publicKey;
  final sig = ed.sign(keys.privateKey, data);
  check('Ed25519ph.verify(Ed25519 signature)', ph.verify(pk, data, sig), false);
  final digest = sha512.convert(data).bytes;
  final byDigest = ph.signDigest(keys.privateKey, digest, context: context);
  check('Ed25519ph.signDigest',
      _same(byDigest, ph.sign(keys.privateKey, data, context: context)), true);
  check('Ed25519ph.verifyDigest',
      ph.verifyDigest(pk, digest, byDigest, context: context), true);
  check('Ed25519.verify(cut signature)',
      ed.verify(pk, data, sig.sublist(0, 63)), false);
  check('Ed25519.sign(255-byte context)',
      ed.sign(keys.privateKey, data, context: bytes(255)).length, 64);
  checkThrows<ArgumentError>('Ed25519.sign(256-byte context)',
      () => ed.sign(keys.privateKey, data, context: bytes(256)));
  checkThrows<ArgumentError>('Ed25519.sign(64-byte key, another public key)',
      () => ed.sign([...keys.privateKey, ...sig.sublist(0, 32)], data));
  checkThrows<ArgumentError>(
      'Ed25519.sign(33-byte key)', () => ed.sign(bytes(33), data));
  // the neutral point, of order 1
  checkThrows<ArgumentError>('Ed25519.verify(small-order key)',
      () => ed.verify([1, ...bytes(31)], data, sig));
  // y = p + 1, the neutral point again, not canonical
  checkThrows<ArgumentError>('Ed25519.verify(non-canonical key)',
      () => ed.verify([0xee, ...List.filled(30, 0xff), 0x7f], data, sig));
  // y = 2 has no x on the curve
  checkThrows<ArgumentError>('Ed25519.verify(key off the curve)',
      () => ed.verify([2, ...bytes(31)], data, sig));
  checkThrows<ArgumentError>('Ed25519ph.signDigest(short digest)',
      () => ph.signDigest(keys.privateKey, bytes(63)));
  checkThrows<ArgumentError>(
      'Ed25519.keygen(short seed)', () => ed.keygen(seed: bytes(31)));
  {
    // keys as DER and PEM: SubjectPublicKeyInfo and PKCS #8
    final spki = ed.publicKeyToDer(pk);
    final publicPem = ed.publicKeyToPem(pk);
    final pkcs8 = ed.privateKeyToDer(keys.privateKey);
    final privatePem = ed.privateKeyToPem(keys.privateKey);
    check('Ed25519.publicKeyFromDer', ed.publicKeyFromDer(spki), pk);
    check('Ed25519.publicKeyFromPem', ed.publicKeyFromPem(publicPem), pk);
    check('Ed25519.privateKeyFromDer', ed.privateKeyFromDer(pkcs8),
        keys.privateKey);
    check('Ed25519.privateKeyFromPem', ed.privateKeyFromPem(privatePem),
        keys.privateKey);
    check('Ed25519.publicKeyToPem',
        publicPem.startsWith('-----BEGIN PUBLIC KEY-----\n'), true);
    check('Ed25519.privateKeyToPem',
        privatePem.startsWith('-----BEGIN PRIVATE KEY-----\n'), true);
    checkThrows<ArgumentError>('Ed25519.publicKeyFromDer(a private key)',
        () => ed.publicKeyFromDer(pkcs8));
    checkThrows<ArgumentError>('Ed25519.privateKeyFromPem(a public key)',
        () => ed.privateKeyFromPem(publicPem));
    checkThrows<ArgumentError>('Ed25519.privateKeyFromDer(cut)',
        () => ed.privateKeyFromDer(pkcs8.sublist(1)));
    checkThrows<ArgumentError>(
        'Ed25519.publicKeyFromPem(not PEM)', () => ed.publicKeyFromPem('key'));
    checkThrows<ArgumentError>(
        'Ed25519.publicKeyFromDer(a key of X25519())',
        () => ed.publicKeyFromDer(
            const X25519().publicKeyToDer(const X25519().keygen().publicKey)));
    check('Ed25519.privateKeyToDer(64-byte key)',
        ed.privateKeyToDer([...keys.privateKey, ...pk]), pkcs8);
    checkThrows<ArgumentError>('Ed25519.publicKeyToDer(small-order key)',
        () => ed.publicKeyToDer([1, ...bytes(31)]));
    checkThrows<ArgumentError>(
        'Ed25519.publicKeyToPem(31 bytes)', () => ed.publicKeyToPem(bytes(31)));
    checkThrows<ArgumentError>('Ed25519.privateKeyToPem(33 bytes)',
        () => ed.privateKeyToPem(bytes(33)));
  }
  {
    // keys as DER and PEM: SubjectPublicKeyInfo and PKCS #8
    final spki = ph.publicKeyToDer(pk);
    final publicPem = ph.publicKeyToPem(pk);
    final pkcs8 = ph.privateKeyToDer(keys.privateKey);
    final privatePem = ph.privateKeyToPem(keys.privateKey);
    check('Ed25519ph.publicKeyFromDer', ph.publicKeyFromDer(spki), pk);
    check('Ed25519ph.publicKeyFromPem', ph.publicKeyFromPem(publicPem), pk);
    check('Ed25519ph.privateKeyFromDer', ph.privateKeyFromDer(pkcs8),
        keys.privateKey);
    check('Ed25519ph.privateKeyFromPem', ph.privateKeyFromPem(privatePem),
        keys.privateKey);
    check('Ed25519ph.publicKeyToPem',
        publicPem.startsWith('-----BEGIN PUBLIC KEY-----\n'), true);
    check('Ed25519ph.privateKeyToPem',
        privatePem.startsWith('-----BEGIN PRIVATE KEY-----\n'), true);
    checkThrows<ArgumentError>('Ed25519ph.publicKeyFromDer(a private key)',
        () => ph.publicKeyFromDer(pkcs8));
    checkThrows<ArgumentError>('Ed25519ph.privateKeyFromPem(a public key)',
        () => ph.privateKeyFromPem(publicPem));
    checkThrows<ArgumentError>('Ed25519ph.privateKeyFromDer(cut)',
        () => ph.privateKeyFromDer(pkcs8.sublist(1)));
    checkThrows<ArgumentError>('Ed25519ph.publicKeyFromPem(not PEM)',
        () => ph.publicKeyFromPem('key'));
    checkThrows<ArgumentError>(
        'Ed25519ph.publicKeyFromDer(a key of X25519())',
        () => ph.publicKeyFromDer(
            const X25519().publicKeyToDer(const X25519().keygen().publicKey)));
    check('Ed25519ph.privateKeyToDer(64-byte key)',
        ph.privateKeyToDer([...keys.privateKey, ...pk]), pkcs8);
    checkThrows<ArgumentError>('Ed25519ph.publicKeyToDer(small-order key)',
        () => ph.publicKeyToDer([1, ...bytes(31)]));
    checkThrows<ArgumentError>('Ed25519ph.publicKeyToPem(31 bytes)',
        () => ph.publicKeyToPem(bytes(31)));
    checkThrows<ArgumentError>('Ed25519ph.privateKeyToPem(33 bytes)',
        () => ph.privateKeyToPem(bytes(33)));
  }
}

/// RSA keys: a pair in each size, the numbers of a public key, every form
/// in DER and PEM read back to the same bytes, and what each refuses.
void _rsaKeys() {
  for (final bits in const [2048, 3072, 4096]) {
    final pair = run('RSA.keygen(bits: $bits)', () => RSA.keygen(bits: bits));
    if (pair == null) continue;
    final RSAKeyPair(:privateKey, :publicKey) = pair;
    check('RSA.keygen($bits).publicKey.bits', publicKey.bits, bits);
    check('RSA.keygen($bits).publicKey.size', publicKey.size, bits ~/ 8);
    check('RSA.keygen($bits).privateKey.bits', privateKey.bits, bits);
    check('RSA.keygen($bits).privateKey.publicKey',
        privateKey.publicKey.toSpki(), publicKey.toSpki());
    check('RSAPublicKey.modulus.length', publicKey.modulus.length, bits ~/ 8);
    check('RSAPublicKey.exponent', publicKey.exponent, [1, 0, 1]);
    privateKey.dispose();
  }
  final pair = run('RSA.keygen()', () => RSA.keygen());
  if (pair == null) return;
  final private = pair.privateKey, public = pair.publicKey;
  check('RSA.keygen().publicKey.bits', public.bits, 3072);

  // the public key, from its numbers and in its two forms
  final spki = public.toSpki(), pkcs1 = public.toPkcs1();
  check('RSAPublicKey(modulus, exponent)',
      RSAPublicKey(public.modulus, public.exponent).toSpki(), spki);
  check('RSAPublicKey.fromDer(toSpki)', RSAPublicKey.fromDer(spki).toSpki(),
      spki);
  check('RSAPublicKey.fromDer(toPkcs1)', RSAPublicKey.fromDer(pkcs1).toPkcs1(),
      pkcs1);
  final pem = public.toPem();
  check('RSAPublicKey.toPem', pem.startsWith('-----BEGIN PUBLIC KEY-----\n'),
      true);
  check(
      'RSAPublicKey.fromPem(toPem)', RSAPublicKey.fromPem(pem).toSpki(), spki);
  final pemPkcs1 = public.toPem(pkcs1: true);
  check('RSAPublicKey.toPem(pkcs1: true)',
      pemPkcs1.startsWith('-----BEGIN RSA PUBLIC KEY-----\n'), true);
  check('RSAPublicKey.fromPem(toPem(pkcs1: true))',
      RSAPublicKey.fromPem(pemPkcs1).toPkcs1(), pkcs1);

  // the private key, in its two forms
  final pkcs8 = private.toPkcs8(), privatePkcs1 = private.toPkcs1();
  final fromPkcs8 = RSAPrivateKey.fromDer(pkcs8);
  check('RSAPrivateKey.fromDer(toPkcs8)', fromPkcs8.toPkcs8(), pkcs8);
  check('RSAPrivateKey.fromDer(toPkcs8).publicKey',
      fromPkcs8.publicKey.toSpki(), spki);
  check('RSAPrivateKey.fromDer(toPkcs1)',
      RSAPrivateKey.fromDer(privatePkcs1).toPkcs1(), privatePkcs1);
  final privatePem = private.toPem();
  check('RSAPrivateKey.toPem',
      privatePem.startsWith('-----BEGIN PRIVATE KEY-----\n'), true);
  check('RSAPrivateKey.fromPem(toPem)',
      RSAPrivateKey.fromPem(privatePem).toPkcs8(), pkcs8);
  final privatePemPkcs1 = private.toPem(pkcs1: true);
  check('RSAPrivateKey.toPem(pkcs1: true)',
      privatePemPkcs1.startsWith('-----BEGIN RSA PRIVATE KEY-----\n'), true);
  check('RSAPrivateKey.fromPem(toPem(pkcs1: true))',
      RSAPrivateKey.fromPem(privatePemPkcs1).toPkcs1(), privatePkcs1);
  final made = RSAKeyPair(fromPkcs8, fromPkcs8.publicKey);
  check('RSAKeyPair(privateKey, publicKey)', made.publicKey.toSpki(), spki);

  // what each refuses
  checkThrows<ArgumentError>(
      'RSA.keygen(bits: 1024)', () => RSA.keygen(bits: 1024));
  checkThrows<ArgumentError>('RSAPublicKey(a modulus of 1016 bits)',
      () => RSAPublicKey(bytes(127, 3)..[126] |= 1, [1, 0, 1]));
  checkThrows<ArgumentError>('RSAPublicKey(an even modulus)',
      () => RSAPublicKey(public.modulus..[public.size - 1] &= 0xFE, [3]));
  checkThrows<ArgumentError>('RSAPublicKey(an even exponent)',
      () => RSAPublicKey(public.modulus, [1, 0, 0]));
  checkThrows<ArgumentError>('RSAPublicKey.fromDer(a cut key)',
      () => RSAPublicKey.fromDer(spki.sublist(0, spki.length - 1)));
  checkThrows<ArgumentError>(
      'RSAPublicKey.fromDer(a private key)', () => RSAPublicKey.fromDer(pkcs8));
  checkThrows<ArgumentError>('RSAPublicKey.fromPem(a private key)',
      () => RSAPublicKey.fromPem(privatePem));
  checkThrows<ArgumentError>(
      'RSAPrivateKey.fromPem(a public key)', () => RSAPrivateKey.fromPem(pem));
  checkThrows<ArgumentError>(
      'RSAPrivateKey.fromDer(a changed prime)',
      () => RSAPrivateKey.fromDer(
          Uint8List.fromList(pkcs8)..[pkcs8.length - 700] ^= 2));

  // a disposed key is not used again
  private.dispose();
  private.dispose();
  checkThrows<StateError>(
      'RSAPrivateKey.toPkcs8 after dispose', () => private.toPkcs8());
  checkThrows<StateError>(
      'RSAPrivateKey.toPem after dispose', () => private.toPem());
  check('RSAPrivateKey.publicKey after dispose', private.publicKey.toSpki(),
      spki);
}

bool _same(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (int i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

/// RSA signatures: both schemes with each hash, through messages and
/// digests, the salt lengths of RSASSA-PSS, and what each refuses.
void _rsaSignatures() {
  final pair = run('RSA.keygen(bits: 2048)', () => RSA.keygen(bits: 2048));
  if (pair == null) return;
  final private = pair.privateKey, public = pair.publicKey;
  final message = bytes(100, 7);
  final hashes = {'sha256': sha256, 'sha384': sha384, 'sha512': sha512};
  for (final MapEntry(key: name, value: hash) in hashes.entries) {
    final digest = hash.convert(message).bytes;

    final pss = RSAPSS(hash);
    check('RSAPSS($name).hash', identical(pss.hash, hash), true);
    check('RSAPSS($name).saltLength', pss.saltLength, null);
    check('RSAPSS($name).name', pss.name, 'RSASSA-PSS-with-${hash.name}');
    final sig = run('RSAPSS($name).sign', () => pss.sign(private, message));
    if (sig != null) {
      check('RSAPSS($name).sign length', sig.length, public.size);
      check('RSAPSS($name).verify', pss.verify(public, message, sig), true);
      check('RSAPSS($name).verifyDigest', pss.verifyDigest(public, digest, sig),
          true);
      check('RSAPSS($name).verify(another message)',
          pss.verify(public, bytes(100, 8), sig), false);
      check(
          'RSAPSS($name).verify(a changed signature)',
          pss.verify(public, message, Uint8List.fromList(sig)..[9] ^= 1),
          false);
      check('RSAPSS($name).verify(a short signature)',
          pss.verify(public, message, sig.sublist(1)), false);
      check('RSAPSS($name).sign is randomized',
          '${pss.sign(private, message)}' == '$sig', false);
    }
    final fromDigest =
        run('RSAPSS($name).signDigest', () => pss.signDigest(private, digest));
    if (fromDigest != null) {
      check('RSAPSS($name).signDigest verifies',
          pss.verify(public, message, fromDigest), true);
    }
    final short = RSAPSS(hash, saltLength: 0);
    check('RSAPSS($name, saltLength: 0).saltLength', short.saltLength, 0);
    final fixed = run('RSAPSS($name, saltLength: 0).sign',
        () => short.sign(private, message));
    if (fixed != null) {
      check('RSAPSS($name, saltLength: 0).sign repeats',
          short.sign(private, message), fixed);
      check('RSAPSS($name, saltLength: 0).verify',
          short.verify(public, message, fixed), true);
      check('RSAPSS($name).verify(a salt of 0 bytes)',
          pss.verify(public, message, fixed), false);
    }
    checkThrows<ArgumentError>('RSAPSS($name, saltLength: -1).sign',
        () => RSAPSS(hash, saltLength: -1).sign(private, message));
    checkThrows<ArgumentError>('RSAPSS($name, saltLength: 65).verify',
        () => RSAPSS(hash, saltLength: 65).verify(public, message, bytes(256)));
    checkThrows<ArgumentError>('RSAPSS($name).signDigest(a short digest)',
        () => pss.signDigest(private, digest.sublist(1)));
    checkThrows<ArgumentError>('RSAPSS($name).verifyDigest(a short digest)',
        () => pss.verifyDigest(public, digest.sublist(1), bytes(256)));

    final old = RSAPKCS1(hash);
    check('RSAPKCS1($name).hash', identical(old.hash, hash), true);
    check('RSAPKCS1($name).name', old.name,
        'RSASSA-PKCS1-v1_5-with-${hash.name}');
    final oldSig =
        run('RSAPKCS1($name).sign', () => old.sign(private, message));
    if (oldSig != null) {
      check('RSAPKCS1($name).sign length', oldSig.length, public.size);
      check('RSAPKCS1($name).sign repeats', old.sign(private, message), oldSig);
      check('RSAPKCS1($name).signDigest', old.signDigest(private, digest),
          oldSig);
      check(
          'RSAPKCS1($name).verify', old.verify(public, message, oldSig), true);
      check('RSAPKCS1($name).verifyDigest',
          old.verifyDigest(public, digest, oldSig), true);
      check('RSAPKCS1($name).verify(another message)',
          old.verify(public, bytes(100, 8), oldSig), false);
      check(
          'RSAPKCS1($name).verify(a changed signature)',
          old.verify(public, message, Uint8List.fromList(oldSig)..[9] ^= 1),
          false);
      check('RSAPSS($name).verify(a signature of the other scheme)',
          pss.verify(public, message, oldSig), false);
    }
    checkThrows<ArgumentError>('RSAPKCS1($name).signDigest(a short digest)',
        () => old.signDigest(private, digest.sublist(1)));
    checkThrows<ArgumentError>('RSAPKCS1($name).verifyDigest(a short digest)',
        () => old.verifyDigest(public, digest.sublist(1), bytes(256)));
  }

  // SHA-1 verifies old signatures and does not sign; other hashes throw
  check('RSAPSS(sha1).name', const RSAPSS(sha1).name, 'RSASSA-PSS-with-SHA1');
  check('RSAPSS(sha1).verify(zeros)',
      const RSAPSS(sha1).verify(public, message, bytes(256)), false);
  check('RSAPKCS1(sha1).verify(zeros)',
      const RSAPKCS1(sha1).verify(public, message, bytes(256)), false);
  checkThrows<ArgumentError>(
      'RSAPSS(sha1).sign', () => const RSAPSS(sha1).sign(private, message));
  checkThrows<ArgumentError>(
      'RSAPKCS1(sha1).sign', () => const RSAPKCS1(sha1).sign(private, message));
  checkThrows<ArgumentError>('RSAPSS(md5).name', () => const RSAPSS(md5).name);
  checkThrows<ArgumentError>(
      'RSAPKCS1(md5).sign', () => const RSAPKCS1(md5).sign(private, message));

  // a disposed key does not sign
  private.dispose();
  checkThrows<StateError>('RSAPSS.sign after dispose',
      () => const RSAPSS(sha256).sign(private, message));
  checkThrows<StateError>('RSAPKCS1.sign after dispose',
      () => const RSAPKCS1(sha256).sign(private, message));
}
