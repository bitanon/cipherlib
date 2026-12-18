import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';

import 'harness.dart';

/// ECDSA on P-384 in every form, through the `SignatureBase` interface:
/// sizes, key pairs (random and from a seed), signing and verifying, and
/// the refusal of a changed message, another key, a key off the curve and a
/// private key out of range. Then ML-DSA the same way.
void signaturesApi() {
  section('Signatures');
  const forms = {
    'ECDSA.p384()': ECDSA.p384(),
    'ECDSA.p384(der: true)': ECDSA.p384(der: true),
    'ECDSA.p384(deterministic: true)': ECDSA.p384(deterministic: true),
    'ECDSA.p384(der, deterministic)':
        ECDSA.p384(der: true, deterministic: true),
  };
  forms.forEach((label, ECDSA e) {
    final SignatureBase s = e;
    check('$label.name', s.name, 'ECDSA/P-384/SHA-384');
    final keys = run('$label.keygen', () => s.keygen());
    final seeded =
        run('$label.keygen(seed:)', () => s.keygen(seed: bytes(s.seedSize, 7)));
    if (keys == null || seeded == null) return;
    check('$label.privateKeySize', keys.privateKey.length, s.privateKeySize);
    check('$label.publicKeySize', keys.publicKey.length, s.publicKeySize);
    check('$label.seedSize', s.seedSize, 56);
    check('$label.publicKey',
        _same(s.publicKey(keys.privateKey), keys.publicKey), true);
    final sig = run('$label.sign', () => s.sign(keys.privateKey, data));
    if (sig == null) return;
    check('$label.signatureSize', sig.length <= s.signatureSize, true);
    check(
        '$label.signatureSize, raw or DER', s.signatureSize, e.der ? 104 : 96);
    check('$label.verify', s.verify(keys.publicKey, data, sig), true);
    check('$label.verify(changed message)',
        s.verify(keys.publicKey, [...data, 0], sig), false);
    check('$label.verify(another key)', s.verify(seeded.publicKey, data, sig),
        false);
    final again = s.sign(keys.privateKey, data);
    check('$label.sign twice, the same only when deterministic',
        _same(again, sig), e.deterministic);
  });

  const e = ECDSA.p384();
  check('ECDSA.der', e.der, false);
  check('ECDSA.deterministic', e.deterministic, false);
  final keys = e.keygen();
  final sig = e.sign(keys.privateKey, data);
  // 02 or 03 by the parity of y, then x
  final pk = keys.publicKey;
  final compressed = [2 + (pk[96] & 1), ...pk.sublist(1, 49)];
  check('ECDSA.verify(compressed key)', e.verify(compressed, data, sig), true);
  check('ECDSA.verify(cut signature)', e.verify(pk, data, sig.sublist(0, 95)),
      false);
  check('ECDSA.verify(the DER form)',
      const ECDSA.p384(der: true).verify(pk, data, sig), false);
  final offCurve = Uint8List.fromList(pk)..[96] ^= 1;
  checkThrows<ArgumentError>(
      'ECDSA.verify(off the curve)', () => e.verify(offCurve, data, sig));
  checkThrows<ArgumentError>(
      'ECDSA.sign(zero key)', () => e.sign(Uint8List(48), data));
  checkThrows<ArgumentError>(
      'ECDSA.publicKey(zero key)', () => e.publicKey(Uint8List(48)));
  checkThrows<ArgumentError>(
      'ECDSA.keygen(short seed)', () => e.keygen(seed: bytes(32)));

  _mldsa();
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
}

bool _same(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (int i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}
