// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../hybrid.dart';

/// MLKEM1024-P384 is a hybrid key encapsulation mechanism: ML-KEM-1024 and
/// ECDH on P-384, whose two shared secrets are hashed into one with
/// SHA3-256. The result stays secret while either part holds: ML-KEM-1024
/// against an attacker with a quantum computer, and P-384 should a flaw be
/// found in ML-KEM. It is built as X-Wing is, with both parts at a higher
/// security level: ML-KEM-1024 for ML-KEM-768, and P-384 for X25519.
///
/// The decapsulation key is a 32-byte seed. Each [decaps] derives the
/// ML-KEM-1024 and P-384 keys from it again, and zeroes them when done, so
/// no expanded key outlives a call.
///
/// This implementation follows section 4.3 of revision 4 of the CFRG's
/// [concrete hybrid KEM draft][concrete], which uses the CG construction of
/// revision 12 of its [hybrid KEM framework][framework]. Both are
/// Internet-Drafts that may still change: its output is tied to those
/// revisions. TLS's SecP384r1MLKEM1024 is a different KEM, which does not
/// interoperate with it.
///
/// **Note:** No branch or memory index depends on a secret, but Dart
/// runtimes (JIT, AOT, dart2js) cannot guarantee constant-time execution.
/// Consider the deployment environment before relying on it in
/// side-channel-sensitive settings.
///
/// [concrete]: https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-concrete-hybrid-kems-04
/// [framework]: https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-hybrid-kems-12
///
/// {@category Key encapsulation}
final class MLKEM1024P384 extends KEMBase {
  /// Creates MLKEM1024-P384. It holds no key: each call takes its own.
  const MLKEM1024P384();

  @override
  String get name => 'MLKEM1024-P384';

  @override
  int get encapsulationKeySize => 1665;

  @override
  int get decapsulationKeySize => 32;

  @override
  int get cipherTextSize => 1665;

  @override
  int get sharedSecretSize => 32;

  @override
  int get seedSize => 32;

  /// Generates a [KEMKeyPair].
  ///
  /// If [seed] is `null`, the decapsulation key is 32 bytes from a secure
  /// random generator. A [seed] of [seedSize] bytes is the decapsulation
  /// key itself: the key pair holds a copy of it.
  ///
  /// Throws [ArgumentError] if a provided [seed] is not [seedSize] bytes. As
  /// the draft says, it also throws, with a chance below 2^-192 for a random
  /// seed, when the seed gives no P-384 private key.
  @override
  KEMKeyPair keygen({List<int>? seed}) {
    final sk =
        seed == null ? randomBytes(32) : validateLength('seed', seed, 32);
    // DeriveKeyPair(seed), section 5.5 of the framework: ek = ek_PQ || ek_T,
    // P-384 first, so that its RandomScalar throws before the rest
    final x = _expand(sk);
    bool done = false;
    try {
      final (pkT, _) = $p384Group(Uint8List.sublistView(x, 64), 'seed');
      final m = MLKEM.kem1024().keygen(seed: Uint8List.sublistView(x, 0, 64));
      wipe(m.decapsulationKey);
      final pk = Uint8List(1665)
        ..setRange(0, 1568, m.encapsulationKey)
        ..setRange(1568, 1665, pkT);
      done = true;
      return KEMKeyPair(pk, sk);
    } finally {
      wipe(x);
      // Only when RandomScalar failed: below 2^-192, more than a test can
      // reach, as the seed goes through SHAKE256 first.
      // coverage:ignore-start
      if (!done) wipe(sk);
      // coverage:ignore-end
    }
  }

  /// Generates a shared secret and encapsulates it with the
  /// [encapsulationKey] of the other party.
  ///
  /// Its ML-KEM-1024 half must pass the modulus check of FIPS 203, section
  /// 7.2, and its P-384 half must be an uncompressed point on the curve, as
  /// the draft requires.
  ///
  /// Throws [ArgumentError] if the [encapsulationKey] does not have
  /// [encapsulationKeySize] bytes, or fails either check. As the draft says,
  /// it also throws, with a chance below 2^-192, when its random bytes give
  /// no P-384 private key.
  @override
  KEMSecret encaps(List<int> encapsulationKey) {
    final randomness = randomBytes(80);
    try {
      return _encaps(encapsulationKey, randomness);
    } finally {
      wipe(randomness);
    }
  }

  /// `EncapsDerand(ek, randomness)` of the framework, appendix A, with
  /// randomness = m || seed_E: 32 bytes for Encaps_internal of ML-KEM-1024,
  /// then 48 for RandomScalar of P-384. Zeroes its copy of [randomness] and
  /// both halves' secrets.
  @pragma('vm:prefer-inline')
  KEMSecret _encaps(List<int> encapsulationKey, List<int> randomness) {
    final pk = validateLength('encapsulationKey', encapsulationKey, 1665);
    final r = validateLength('randomness', randomness, 80);
    Uint8List? ssM;
    try {
      // ML-KEM-1024 first, so that its modulus check throws before the rest
      final m = $encapsInternal(MLKEM.kem1024(),
          Uint8List.sublistView(pk, 0, 1568), Uint8List.sublistView(r, 0, 32));
      ssM = m.sharedSecret.bytes;
      final pkT = Uint8List.sublistView(pk, 1568);
      final (ctT, ssT) = $p384Group(
          Uint8List.sublistView(r, 32), 'randomness', pkT, 'encapsulationKey');
      final ct = Uint8List(1665)
        ..setRange(0, 1568, m.cipherText)
        ..setRange(1568, 1665, ctT);
      return KEMSecret(ct, _combine(ssM, ssT!, ctT, pkT));
    } finally {
      wipe(r);
      // when the P-384 half failed
      if (ssM != null) wipe(ssM);
    }
  }

  /// Recovers the shared secret from the [cipherText] using the
  /// [decapsulationKey].
  ///
  /// A [cipherText] whose ML-KEM-1024 half was not made for this key does
  /// not throw: ML-KEM-1024 rejects it implicitly, which yields a
  /// pseudo-random secret that does not match the sender's. Its P-384 half
  /// must be an uncompressed point on the curve, as the draft requires; the
  /// check reads only the public cipher text.
  ///
  /// Throws [ArgumentError] if the [decapsulationKey] or [cipherText]
  /// lengths are wrong, or the P-384 half is not a point on the curve. As
  /// the draft says, it also throws, with a chance below 2^-192 for a random
  /// key, when the [decapsulationKey] gives no P-384 private key.
  @override
  HashDigest decaps(List<int> decapsulationKey, List<int> cipherText) {
    // Both lengths are checked before the key is copied, so that a refused
    // call leaves no copy of it
    if (decapsulationKey.length != 32) {
      lengthError('decapsulationKey', decapsulationKey.length, const {32});
    }
    final ct = validateLength('cipherText', cipherText, 1665);
    final sk = toUint8List(decapsulationKey);
    // Decaps(dk, ct), section 5.5 of the framework
    final x = _expand(sk);
    wipe(sk);
    Uint8List? dkM;
    try {
      // P-384 first, so that a point off the curve throws before ML-KEM-1024
      // expands its key
      final ctT = Uint8List.sublistView(ct, 1568);
      final (pkT, ssT) = $p384Group(
          Uint8List.sublistView(x, 64), 'decapsulationKey', ctT, 'cipherText');
      final kem = MLKEM.kem1024();
      dkM = kem.keygen(seed: Uint8List.sublistView(x, 0, 64)).decapsulationKey;
      final ssM = kem.decaps(dkM, Uint8List.sublistView(ct, 0, 1568));
      return _combine(ssM.bytes, ssT!, ctT, pkT);
    } finally {
      if (dkM != null) wipe(dkM);
      wipe(x);
    }
  }
}

/// `EncapsDerand(ek, randomness)` of the hybrid KEM framework, appendix A,
/// for MLKEM1024-P384, with the 80 bytes of [randomness] given: a hook for
/// known-answer tests. Applications call [MLKEM1024P384.encaps], which draws
/// them from a secure random generator as the draft requires.
KEMSecret $mlkem1024p384EncapsDerand(
        List<int> encapsulationKey, List<int> randomness) =>
    const MLKEM1024P384()._encaps(encapsulationKey, randomness);

/// `expandDecapsKeyG`, section 5.1.1 of the framework, with SHAKE256 as the
/// PRG: [sk] to 112 bytes, the ML-KEM-1024 seed d || z, then the P-384 seed.
@pragma('vm:prefer-inline')
Uint8List _expand(Uint8List sk) {
  final h = const Shake256(112).createSink()..add(sk);
  final x = h.digest().bytes;
  h.dispose();
  return x;
}

/// `C2PRICombiner`, section 5.1.3 of the framework, with SHA3-256 as the
/// KDF: SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label). Zeroes [ssM],
/// [ssT] and the hash's state.
@pragma('vm:prefer-inline')
HashDigest _combine(
    Uint8List ssM, Uint8List ssT, Uint8List ctT, Uint8List pkT) {
  final h = sha3_256.createSink()
    ..add(ssM)
    ..add(ssT)
    ..add(ctT)
    ..add(pkT)
    ..add(_label);
  final ss = h.digest();
  h.dispose();
  wipe(ssM);
  wipe(ssT);
  return ss;
}

/// The label of section 4.3 of the concrete draft: `MLKEM1024-P384`, 4d4c4b
/// 454d313032342d50333834.
const _label = [
  0x4d, 0x4c, 0x4b, 0x45, 0x4d, 0x31, 0x30, //
  0x32, 0x34, 0x2d, 0x50, 0x33, 0x38, 0x34,
];
