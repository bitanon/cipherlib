import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/hashlib.dart'
    show
        Shake128,
        md5,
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

/// ECDSA on P-256, P-384 and P-521 in every form, through the
/// `SignatureBase` interface: sizes, key pairs (random and from a seed),
/// signing and verifying, and the refusal of a changed message, another
/// key, a key off the curve and a private key out of range. Then ML-DSA the
/// same way, HashML-DSA, SLH-DSA and Ed25519.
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
  };
  // the name, the bytes of a private key and of the longest DER signature
  const curves = {
    'p256': ('ECDSA/P-256/SHA-256', 32, 72),
    'p384': ('ECDSA/P-384/SHA-384', 48, 104),
    'p521': ('ECDSA/P-521/SHA-512', 66, 139),
  };
  forms.forEach((label, ECDSA e) {
    final SignatureBase s = e;
    final (name, size, der) = curves[label.substring(6, 10)]!;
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
  });
  _mldsa();
  _slhdsa();
  _ed25519();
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
}

bool _same(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (int i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}
