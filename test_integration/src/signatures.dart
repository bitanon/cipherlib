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
/// SLH-DSA, the verification of LMS, HSS, XMSS and XMSS^MT, and
/// Ed25519.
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
  _xmss();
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

/// XMSS and XMSS^MT, which verify only: a key of XMSS-SHA2_10_192 and one
/// of XMSSMT-SHA2_20/2_192, each with a signature made with go-xmssmt. Then
/// the refusal of a changed message or signature, of a leaf number past the
/// tree, and of what is not a public key of the scheme.
void _xmss() {
  const xmss = XMSS();
  const xmssmt = XMSSMT();
  final publicKey = fromHex(
    '0000000d30ed8b0da04b908ec55011c9609445f29077d17441baabd636593ae6'
    'e89ecfd5a330ca8fc5f19b3b0b8aa88ef31845bb',
  );
  final signature = fromHex(
    '00000005fb4563aaabffaa575c2662645e6087128d5532dd501a5cdb74661076'
    'c86af87c7d115016075eb7aa367c70c7f10bdb01270c75b52d555a2e51e5b15c'
    '55a51bf818af94017b6f0bfb12a3dc3a4db17f1c20a89ae0ac146c3264184509'
    'aa5d42b65018c6755f62d7bdc35661b7a2f7f05211043937eac40d97bc36c87a'
    '0a157d8e83331d73f53a254d3ec043f5c19a6555008405d7b1939a1e95410f01'
    '4acfc78b06899823fa5b3dcf5a457202cc4f89d0edf96c651378ffe07db52c42'
    '23a652d320c72e8386eaa1e7c8d26b0c58d830756d05c023f5505b940b1007c0'
    '06bc00ce4b9cfd07afd4db0662acc52e7c1c17f37080446605eb498c20a390cc'
    'db5c672e0825a8f1ec6a7ca8b59110261fda1249c95b2d74a6c76b46bbf0ea97'
    '786e8878638e07140a7b49afbcef3e56fc022dde4e962df5080622123f4e1fdb'
    'a584b0126e78258305b3a2b069a2c77c5a7713b1e9d787e84b27d264ad52bb02'
    '42041ce71f9b696bdc1ba04d8e178153587f770133d6714eb3bee2df93ef6a54'
    '027b654e468166aecf23684c1a6cbb4808affd5c9ced98a0cab0805bf00b48c6'
    '38e79f4285ffcbc9d071f17d2461d0ef646f13af6ab7815d41dc221ec30f426c'
    '886ca5c2656782a2e656db3cfc26bfcad929c0224f5b4352eed9a5089816f2e3'
    '55d24b18b7397f245ef7ca7de81b6bea9a83cfe45b44eb171af5fb37994b9d34'
    '97f381026af06c9c5e92806da37fd661ea23bcf19754541fd262e6da7fed1538'
    '63a4170b2a6c465b378ad2eef29029d031cc62b37fcec03347de2cbe91d05755'
    'e3a01b7effc13da2213067762519802173a2e9b09ff59ad39691ecaac2ec1454'
    '856bf154e14d7a44bdbd954dde82a1214318f38c4eacb9c0ea3ac5ad5de162c1'
    'e10b43b0aa347eff61aeb7765cdba99bbadd9ff204be33fc44e50926d48657d5'
    'e2f6d73939c91a216cafa0d5fe3992f60d54a1658cb0ca9ba74382df08325125'
    'b9777c0128a79f71f68bc41a7dbc6cab17392fb291e737e806a9950b074ce372'
    '1e5643cb3a41f50b3d70741ab2750bf89d0dbe7355d89cabde6ee81a51dcb8be'
    '8d1261aa4bb8ad22b94118fa5d2e6b6a75350f7694edb100973f597b5a129c21'
    '53734eca86773009936df7eaa4ee7e2e00b890026287214518bc3ad1615978d1'
    'e517ae77d0f541581b32cb75520ac18e43a91cd536d8dc5d4276592af745771c'
    'b5417d6e175c6de6120ec2c1159a21d57dae11acbd95600cc19de55005938d9c'
    'a366ba32c28440535dbebe239524f5503fc2004d9f5ea475d85a75744f6740c5'
    '15bbe1e299308295d17917d30bc0c41baca5d6a7f798acd65d07ed96aab12006'
    '3f7ff4c172c3f31f8fa4100f25db70024f22266acefddf199abff753d99609ae'
    'f48aff981cde03099e62ebf2ddfc5e485d217d6f70efe0033a203d7c9518f0f2'
    'e764c7a1eaa6806f6759ec8c2dc122f3dce65bf2ebd341f77e3247136cab664e'
    '1666782d9b671ca6d8e05ec4ba9ee036cc78d330ddc1b044dec2c609f3988d8a'
    '020509624c040bf2cd28be453dae1bf65d9f5faa7b03e001d1035182fd0bbd89'
    '599f7f100a1c4c0bd31faea65e9b06d052ac68de131486fbe549dd7aa1ec2941'
    '693ff907b2e3553de77ff1264c3a233c2861c66b1a71b614aabe2561380359a7'
    '3c8b4850544f33d715b4870966b5d3e8787834a768800a7a08caa52b11b53716'
    'e34e47d6de5740badda1cd78dc8243d7e2a4c37606d0adac8b78078f27fbeb96'
    '5140a509d6f984be62ac55ed2fd09ea13415beae055102e6668f92af83009f8c'
    '1faa0ee8324a4de90127d0fc89412e4b332417db0217755d3ffddf1ad667fa29'
    'e02a19340c745fe34aee0bcac6484766a3b804d05268385f4ba6fb9917e385e1'
    '8d4a52d6336006da2467fd4041da0c4afeb0bd1147589cf59b24f522c45cdce7'
    '4cde7c1ecbdc2493528f330a7bdab4cc76f393735bf90532a33dd79cf22a28b3'
    'e0ee224c88923214be9fd8d93016b3f944164415864cfad0f04bbf3722fb2c22'
    '73c5104b8783a25a00d0c7402ff0d2e22be8f82b0a3e4a75c34077792db8b7a5'
    'a672248d454f66693a04386b304e811e7e305f95',
  );
  final update = 'Test message for XMSS-SHA2_10_192'.codeUnits;

  check('XMSS().name', xmss.name, 'XMSS');
  check('XMSSMT().name', xmssmt.name, 'XMSSMT');
  check('XMSS().verify', xmss.verify(publicKey, update, signature), true);
  check('XMSS().verify(changed message)',
      xmss.verify(publicKey, [...update, 0], signature), false);
  for (final at in [3, 4, 28, 700, signature.length - 1]) {
    final changed = Uint8List.fromList(signature)..[at] ^= 1;
    check('XMSS().verify(signature changed at $at)',
        xmss.verify(publicKey, update, changed), false);
  }
  // the tree has 1024 leaves, and the signature the number 5
  check(
      'XMSS().verify(a leaf past the tree)',
      xmss.verify(publicKey, update, Uint8List.fromList(signature)..[2] = 4),
      false);
  check(
      'XMSS().verify(cut signature)',
      xmss.verify(
          publicKey, update, signature.sublist(0, signature.length - 1)),
      false);
  check('XMSS().verify(empty signature)', xmss.verify(publicKey, update, []),
      false);
  checkThrows<ArgumentError>('XMSS().verify(short public key)',
      () => xmss.verify(publicKey.sublist(1), update, signature));
  checkThrows<ArgumentError>(
      'XMSS().verify(unknown parameter set)',
      () => xmss.verify(
          Uint8List.fromList(publicKey)..[3] = 0x0C, update, signature));
  // XMSS^MT numbers its sets apart: 13 is none of them
  checkThrows<ArgumentError>('XMSSMT().verify(a key of XMSS)',
      () => xmssmt.verify(publicKey, update, signature));

  // a tree of height 20 in two layers, and a leaf number of 3 bytes
  final treeKey = fromHex(
    '00000021e679014bfa5550b419d189b5f36d7500f78643cc630f82654610a30c'
    'c135e0474aec08059b97f5e602734858c2b97b40',
  );
  final treeSignature = fromHex(
    '00c0de1a9f325c0a30b745e3e4016c9e13378b32f6d67fad1129809f2bca4e53'
    '59a68c72ac45102a3ab1bdc60fc07d09deccb3b02f02f24e8aff64bda8bf0537'
    'a18a26c54a66a23855bd49ccc1823f2db532e63a05953caf27c21351ebe6c512'
    '055ed9413c4c45c9593f3d7aca0e17d188a7c859cef1f8dd36402dc1520938e3'
    'a262f05b48cf62fefe459fc70d6eb55bf192d99055bcee81e846fd0c18d8174b'
    '1a30bae74736f824e126cc978d88548bddf5f9122b741ba76e56a217f077ab22'
    '299d0f453ba7b84feebe874c3f26b530e38d7357549765c412ab6a9c69a427cc'
    '58a18a95dd7544dfc9da84866014468a63c3802ed07a3c42d86a19bf614dca24'
    '293f3220ad4b03b2a8c5b21c9024ceef1be8920650f80d60fb96719cbdf30142'
    '63135c9e90e0f4f28175b5e7a8ae5c0015749918433d18e0c4198b8822d2b657'
    'ff10b1865a1a9a288540a88b9c8920846525dea98268e578032b2adafca0f58d'
    '340e8eb3dd976b5b52f4fb0097ebfdd6a3bb96a5abc6d0f541f0f09256f2c341'
    '76dc49a77060ab55c890efcd1bda8891ade99a08385aa00a73726c727671b59b'
    'a9a4fadfa01313b5493af59a8294078213906180c105573e0225468219ffd45e'
    '8adcd732521f68aa69fd071bb443a41bd676e8e8cdaa5f964e1e39d51a298f80'
    'e96f77da544f82ee1fcebe8bd3a076e6bb13f746223993b4acad514cac05c00b'
    'ce14f1d7f69b54781e34cce2a9fa97206b44fc3c88268703978466bd59fe6fe9'
    '84006a3b40bee8054d2786c378f742de2affda60a71faec4288109f42f31be1b'
    'eee665bac1b434d2d7b82de86cb26869a7f0cfb7848bb727a22b7af3fbba42f2'
    '8dbaf196a5bc04b1cd2b2fb1cdc668dd05b241da26762d83587ca6d34d871d18'
    'f7887ede2339a1dc9a0c7d4d3e6f4f622ebc832550264bb73ea5ab10e35bf803'
    '6e611e6112644d155de9a29645150847ebfbfe3010c2e4e698882b95dcb496fb'
    '770c21d440bfa6815b38483b8f39e3dcf99d37eee096a3f806cafef343b88545'
    '1d68e486d75ad6e9f3422437a8c82c202f7708cc0e95adfd729cc7694d7f170f'
    '6c987482b869c94645af54adf30a5343edd9b02d95a95608707444d0499be978'
    'd6a73167336997ca3a995e9d00d86ccca4382514098229132e30090140057354'
    '9fb868ce9b1ff93b17c96eefff38d3a3c77b7fe9295aec584141cd96745b63de'
    '939474b09b8f49e3d637979abfcd3fb78e77ed4cfda231757c95733f84968aca'
    '6936e42d07576bf62c20b4aaf35f0dae662653edde3eda09b2c2b211bc99fe89'
    'e10626e527c188dd519dca3a3464e7f4b0639e7081d1ac076eec07cbf5c1cdb2'
    'b68231b017c7a02ba42022ca4767204d7cff8b73cdc50cb85b6557673a1a222b'
    '78f3bce34826ec92bfe48802eeddb6febf5d68f799b4e6494e95101c20b8c6df'
    '72617bc569a4612201104c50af1c01372229e1a630cc1458656bc4c1df06ed8c'
    'bf2d973ea1a3bed3d8d19b7c89ba74b012617fc227589e78f439dffe8f393adc'
    '65b2d08867328d4964dc55931bd5a667905bf5ba574621186cbdd49076cfbfbd'
    '73f7ed33331068b275d03907198533daa7ddb984ccb6b64958a72c75d5ddd6e2'
    'a361c6f59a735d734a1cc09a8b557c3b38f7fc267f9a2d6f700c6987a7ce4c99'
    '80a2b3576eaefa38c0e9170ed8dd7cb75bb5f2d23911014022276940a7cf1c3b'
    'de74f7559854cec499fb27afc511418aad3886a3a4ba5af8292baa244a981abc'
    '5b66e7ca7072f9b46f89758f51324cc9110b21a84c322f7d433f87c51a37bae4'
    '340a20f86dd99607863da47d1806ed567fefc4ec9c14a6b0b1ea487d3e48727e'
    'cb153c4051ec739a11a7c52af037927e90c5fa68d455adbb08a9fe9035814f27'
    '7bf3c75299d377e803e7eea171075c4a11a880be4eafb8214c5dec0890b9c031'
    'f22ce6e1e217ba34851d92fa698e918ab1f7717deab5fb9038374603cd1cdf10'
    '2b4db5daad104a3660fffa4753f7c0234cc50248ef6cc07dc4218af3e48e45ae'
    '56a31e7fadce2f9cc54bbfed90f03f3f60bc2cec9e579936330e15fbf95be0ef'
    '0398c5c7e17dbb365d50f6466bd56e1f8ef5545f984f371577d56de3886088f4'
    '6201be4d1bc0a595bf2f48c6f346861e4f0562621015a4fd951af7ae4891710b'
    '7117ba97e278efa455944e090331b9099a7458e3423a9c006c394f75ed0d6641'
    '5133f9896c46044d3fb1e4c30c76c98ae9d20aa6d6160dbf74279fbbe17891d4'
    '17a1380755ade3738eede81c8da127b088020375d1e68c3c3a7c70a937452ac2'
    'fd449818b49527ad85de4a41a34df55f0359a0f04f957ff1fcbc0adc56aa0976'
    'cde6190a4ee1bcca385c1d3126b07e8cdc1d81f8492c80fe1cce3c4ffce2b8ce'
    '87d32404132a1787038bfc399cb1155fbcd75fffe0a699e108bafb0134164f0d'
    '1159d171427bddd00eba8051eb30b693e0844923eaccaa676d8e6709ce19ca45'
    '5c37e618d16f2ceb562fbef1b3e41bf9af50dbd16c1c2a0eebb6180c2b9967eb'
    '0467faa687aacaedc6e800db9dc1dca638c27f6b493f663be144a6be7224f725'
    '74cc240018952a2dd304f9db49f70c46346f551885a49dfc369a40700f683812'
    '1a6cd8425410d5d179a31f03a1fd209486716447a1a21988d060a68f72181258'
    '3fd58e9db4e43b05c7e75749d6dfb9ae078833ca98d76adb43185e515f20f601'
    '2678fde6a0037858b5ba01a2cbd7888ec4881023b029fa38b77e6f1ab7efe894'
    'e983650c2b9d6a0913459d55c4a177bf84ab63d9b07395df8a869169a50a751f'
    '60297c09b0c2609813def4f00d162b6721a69ee3909ccfeb48eb7ccfe07d0321'
    '9afa0422266767587e4e6a9421127f1d44886a6743ee1c0a3f748e3235c49934'
    '144988254d8a496085b16bf8dc5eae60627af42afe005b425f77cd62da2c9718'
    '558d232969b7491c93fb2f78db7f96d72f18c0f869aad24aef68d786ad04419f'
    '85c68e210d4260bd45010a12bdbce86e4675968994e0922d979701869844c3f4'
    'add00dff7f7887c5a80918e393b8294d5fdaabf9df36a3647cdfb4a9ac9ea9e1'
    '885c4ceec7f5aa559cea651b361c95c0ae07edfd594863e927b0a53fbdded156'
    '1f7b6f5f4e1cbf07ef71c2125a3bc2558ed6932f21ed0c8f787bb49b9037f90c'
    '337be078d2f9f49c93f91f506cf3777a06d894dba0d17034f16edfc53757aab5'
    'd3ff694a8bc06c41907806fb0132e55fc71ffaa9e13203fc2f8c79d62071894a'
    '61de557e9de0b20706d3022b30cf5ac71daa6385d9b71c75612173dea28be063'
    '51f29d3ec5e26761c824123ebbbaadf40e01d7885c3f082c4ffa316bd4ac03b3'
    'f97802cbe9aac0c7a49b625828e8121be9ef44d6df7a4433b8edf0150121023e'
    '9c6e2592c033e7a192e0e5a2dde671c9532130ed04593535478a38158a1bbc78'
    '0b07432be1176e882000d3f8475ad20883901619b85893d8771eba7de129b728'
    'f7cc6ba4c55b20d448078b7a46ca000a673bb075c99f8e1c077dd422c95d6886'
    '0ea98d4305b09c162f917ddf3b2e1a987c2cd713d31b7954977bb665d918434d'
    '85ac3bc177b69e033b77bb84ad4823b9312f1954b5e018739bf8a2fe6e2bcdcb'
    'fab7f96ef0efcd03f444ca2fa5614826436b736803daa1f4d6b158ad2eafeeb4'
    'c439ec858eca6753250003806373112ff5972f93c5320ac86343af4bb4e61412'
    '581c6e1ea323aa130bcdc871b42838726b09acbcda04f2a05b4cb041a6a059e1'
    'd492a082117a31318d381afd147cb0c8afe7ac4d4234378dd015a4773c9a8cd1'
    '2ac41cd198c8a0d832b0616d40ad357f273f508f738d960e194594d830b0cee3'
    'd4922a6aaffdf5d9c70764165556c2faef21afec641a3004d4b6a171cafad90b'
    'f3e03c03e5c5c6782344a823e3660cd728cec60fe9fe594b4fb60c34ccbd071a'
    '8e174750ffbba7ac728e67202618d1a519691476ad95301f82256ced4fa14aa2'
    '82d38d6f5bd8aba4eb04c78958eb6c01769a4cc9b2b0bdd0abcd19c27e1c3b98'
    '5afabf070ace193e172fafbd3eb130605b5194e9d972ae4aa6b548928e14dc8c'
    'a18bf295829282dacb5b72b6964ac45f84f0e8307dee0b3b6c523a1cacd0fda3'
    '6bd04f9db9515cf13f1aa5a7d729ad43d9750f3d8acbde69a7f913d540b8816d'
    '8188e945d8c28d91e5716e',
  );
  final treeUpdate = 'Test message for XMSSMT-SHA2_20/2_192'.codeUnits;
  check('XMSSMT().verify', xmssmt.verify(treeKey, treeUpdate, treeSignature),
      true);
  check('XMSSMT().verify(changed message)',
      xmssmt.verify(treeKey, treeUpdate.sublist(1), treeSignature), false);
  for (final at in [2, 3, 1300, treeSignature.length - 1]) {
    final changed = Uint8List.fromList(treeSignature)..[at] ^= 1;
    check('XMSSMT().verify(signature changed at $at)',
        xmssmt.verify(treeKey, treeUpdate, changed), false);
  }
  check('XMSSMT().verify(the signature of XMSS)',
      xmssmt.verify(treeKey, treeUpdate, signature), false);
  checkThrows<ArgumentError>('XMSS().verify(a key of XMSS^MT)',
      () => xmss.verify(treeKey, treeUpdate, treeSignature));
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

/// ECVRF of RFC 9381 in its four suites: names and sizes, the key pairs of
/// ECDSA on P-256 and of Ed25519, a proof and its output, and the refusal
/// of another input, key or suite, a cut proof, a public key that is no key
/// of the curve and a private key of another length.
void ecvrfApi() {
  section('ECVRF');
  const suites = {
    'ECVRF.p256Tai()': (ECVRF.p256Tai(), 'ECVRF-P256-SHA256-TAI'),
    'ECVRF.p256Sswu()': (ECVRF.p256Sswu(), 'ECVRF-P256-SHA256-SSWU'),
    'ECVRF.edwards25519Tai()': (
      ECVRF.edwards25519Tai(),
      'ECVRF-EDWARDS25519-SHA512-TAI'
    ),
    'ECVRF.edwards25519Ell2()': (
      ECVRF.edwards25519Ell2(),
      'ECVRF-EDWARDS25519-SHA512-ELL2'
    ),
  };
  suites.forEach((label, suite) {
    final (vrf, name) = suite;
    final p256 = label.contains('p256');
    final SignatureBase scheme = p256 ? const ECDSA.p256() : const Ed25519();
    check('$label.name', vrf.name, name);
    check('$label.privateKeySize', vrf.privateKeySize, 32);
    check('$label.publicKeySize', vrf.publicKeySize, p256 ? 65 : 32);
    check('$label.proofSize', vrf.proofSize, p256 ? 81 : 80);
    check('$label.outputSize', vrf.outputSize, p256 ? 32 : 64);
    check('$label.seedSize', vrf.seedSize, p256 ? 40 : 32);
    final keys = run('$label.keygen', () => vrf.keygen());
    final seed = bytes(vrf.seedSize, 11);
    final seeded = run('$label.keygen(seed:)', () => vrf.keygen(seed: seed));
    if (keys == null || seeded == null) return;
    check('$label.keygen, a private key of privateKeySize',
        keys.privateKey.length, vrf.privateKeySize);
    check('$label.keygen, a public key of publicKeySize', keys.publicKey.length,
        vrf.publicKeySize);
    check('$label.keygen(seed:), the key pair of ${scheme.name}',
        _same(seeded.publicKey, scheme.keygen(seed: seed).publicKey), true);
    check('$label.publicKey',
        _same(vrf.publicKey(keys.privateKey), keys.publicKey), true);

    final proof = run('$label.prove', () => vrf.prove(keys.privateKey, data));
    if (proof == null) return;
    check('$label.prove, a proof of proofSize', proof.length, vrf.proofSize);
    check('$label.prove twice, the same proof',
        _same(vrf.prove(keys.privateKey, data), proof), true);
    final output = run('$label.proofToHash', () => vrf.proofToHash(proof));
    if (output == null) return;
    check('$label.proofToHash, an output of outputSize', output.length,
        vrf.outputSize);
    check('$label.verify', vrf.verify(keys.publicKey, data, proof), output);
    check('$label.verify(changed input)',
        vrf.verify(keys.publicKey, [...data, 0], proof), null);
    check('$label.verify(another key)',
        vrf.verify(seeded.publicKey, data, proof), null);
    check('$label.verify(cut proof)',
        vrf.verify(keys.publicKey, data, proof.sublist(1)), null);
    check('$label.verify(changed proof)',
        vrf.verify(keys.publicKey, data, [...proof]..[40] ^= 1), null);
    // the other suite of the curve reads the same keys
    final other = suites.entries
        .firstWhere((e) => e.key != label && e.key.contains('p256') == p256)
        .value
        .$1;
    check(
        '$label.verify(a proof of ${other.name})',
        vrf.verify(keys.publicKey, data, other.prove(keys.privateKey, data)),
        null);

    checkThrows<ArgumentError>('$label.proofToHash(cut proof)',
        () => vrf.proofToHash(proof.sublist(1)));
    checkThrows<ArgumentError>('$label.verify(a short public key)',
        () => vrf.verify(keys.publicKey.sublist(1), data, proof));
    checkThrows<ArgumentError>('$label.prove(a short private key)',
        () => vrf.prove(keys.privateKey.sublist(1), data));
    checkThrows<ArgumentError>('$label.publicKey(a short private key)',
        () => vrf.publicKey(keys.privateKey.sublist(1)));
    checkThrows<ArgumentError>('$label.keygen(short seed)',
        () => vrf.keygen(seed: bytes(vrf.seedSize - 1)));
    if (p256) {
      // a compressed point is the same key
      final compressed = [
        2 | (keys.publicKey[64] & 1),
        ...keys.publicKey.sublist(1, 33)
      ];
      check('$label.verify(compressed public key)',
          vrf.verify(compressed, data, proof), output);
      checkThrows<ArgumentError>(
          '$label.verify(off the curve)',
          () => vrf.verify(
              Uint8List.fromList(keys.publicKey)..[64] ^= 1, data, proof));
      checkThrows<ArgumentError>(
          '$label.prove(zero key)', () => vrf.prove(Uint8List(32), data));
    } else {
      // the 64-byte private key of other libraries: the seed, then the
      // public key
      final both = [...keys.privateKey, ...keys.publicKey];
      check('$label.prove(64-byte private key)',
          _same(vrf.prove(both, data), proof), true);
      // the neutral point, which is of small order
      checkThrows<ArgumentError>('$label.verify(a point of small order)',
          () => vrf.verify(Uint8List(32)..[0] = 1, data, proof));
    }
  });
}
