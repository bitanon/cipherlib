import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';

import 'harness.dart';

/// ECDSA on P-384 in every form, through the `SignatureBase` interface:
/// sizes, key pairs (random and from a seed), signing and verifying, and
/// the refusal of a changed message, another key, a key off the curve and a
/// private key out of range.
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
}

bool _same(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (int i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}
