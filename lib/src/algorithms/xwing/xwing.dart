// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../xwing.dart';

/// X-Wing is a hybrid key encapsulation mechanism: ML-KEM-768 and X25519,
/// whose two shared secrets are hashed into one with SHA3-256. The result
/// stays secret while either part holds: ML-KEM-768 against an attacker
/// with a quantum computer, and X25519 should a flaw be found in ML-KEM.
///
/// The decapsulation key is a 32-byte seed. Each [decaps] derives the
/// ML-KEM-768 and X25519 keys from it again, and zeroes them when done, so
/// no expanded key outlives a call.
///
/// This implementation follows revision 11 of the [X-Wing draft][xwing], an
/// Internet-Draft that may still change: its output is tied to that
/// revision. The CFRG's [hybrid KEM draft][cfrg] defines the same KEM as
/// MLKEM768-X25519, and both drafts' test vectors pass. TLS's
/// X25519MLKEM768 is a different KEM, which does not interoperate with it.
///
/// **Note:** This follows the constant-time structure of the reference
/// implementations, but Dart runtimes (JIT, AOT, dart2js) cannot guarantee
/// constant-time execution. Consider the deployment environment before
/// relying on it in side-channel-sensitive settings.
///
/// [xwing]: https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11
/// [cfrg]: https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-concrete-hybrid-kems-04
///
/// {@category Key encapsulation}
final class XWing extends KEMBase {
  /// Creates X-Wing. It holds no key: each call takes its own.
  const XWing();

  @override
  String get name => 'X-Wing';

  @override
  int get encapsulationKeySize => 1216;

  @override
  int get decapsulationKeySize => 32;

  @override
  int get cipherTextSize => 1120;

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
  /// Throws [ArgumentError] if a provided [seed] is not [seedSize] bytes.
  @override
  KEMKeyPair keygen({List<int>? seed}) {
    final sk = seed == null
        ? randomBytes(32)
        : validateLength('seed', seed, const {32});
    // GenerateKeyPairDerand(sk), section 5.2: pk = pk_M || pk_X
    final x = _expand(sk);
    try {
      final m = MLKEM.kem768().keygen(seed: Uint8List.sublistView(x, 0, 64));
      wipe(m.decapsulationKey);
      final pk = Uint8List(1216)
        ..setRange(0, 1184, m.encapsulationKey)
        ..setRange(
          1184,
          1216,
          const X25519().publicKey(Uint8List.sublistView(x, 64)),
        );
      return KEMKeyPair(pk, sk);
    } finally {
      wipe(x);
    }
  }

  /// Generates a shared secret and encapsulates it with the
  /// [encapsulationKey] of the other party.
  ///
  /// Its ML-KEM-768 half must pass the modulus check of FIPS 203, section
  /// 7.2, as the draft requires. Its X25519 half is not checked, as the
  /// draft says: a point of small order there gives an all-zero X25519
  /// secret, which is hashed with the ML-KEM-768 one.
  ///
  /// Throws [ArgumentError] if the [encapsulationKey] does not have
  /// [encapsulationKeySize] bytes, or fails the modulus check.
  @override
  KEMSecret encaps(List<int> encapsulationKey) {
    final eseed = randomBytes(64);
    try {
      return _encaps(encapsulationKey, eseed);
    } finally {
      wipe(eseed);
    }
  }

  /// `EncapsulateDerand(pk, eseed)`, section 5.4.1, with eseed = m || ek_X.
  /// Zeroes its copy of [eseed] and both halves' secrets.
  @pragma('vm:prefer-inline')
  KEMSecret _encaps(List<int> encapsulationKey, List<int> eseed) {
    final pk =
        validateLength('encapsulationKey', encapsulationKey, const {1216});
    final e = validateLength('eseed', eseed, const {64});
    try {
      // ML-KEM-768 first, so that its modulus check throws before the rest
      final m = $encapsInternal(MLKEM.kem768(),
          Uint8List.sublistView(pk, 0, 1184), Uint8List.sublistView(e, 0, 32));
      final pkX = Uint8List.sublistView(pk, 1184);
      final ekX = Uint8List.sublistView(e, 32);
      final ctX = const X25519().publicKey(ekX);
      final ssX = $x25519(ekX, pkX);
      final ct = Uint8List(1120)
        ..setRange(0, 1088, m.cipherText)
        ..setRange(1088, 1120, ctX);
      return KEMSecret(ct, _combine(m.sharedSecret.bytes, ssX, ctX, pkX));
    } finally {
      wipe(e);
    }
  }

  /// Recovers the shared secret from the [cipherText] using the
  /// [decapsulationKey].
  ///
  /// A [cipherText] of the right length that was not made for this key
  /// never throws: ML-KEM-768 rejects it implicitly, which yields a
  /// pseudo-random secret that does not match the sender's, and its X25519
  /// half is not checked, as the draft says.
  ///
  /// Throws [ArgumentError] if the [decapsulationKey] or [cipherText]
  /// lengths are wrong.
  @override
  HashDigest decaps(List<int> decapsulationKey, List<int> cipherText) {
    // Both lengths are checked before the key is copied, so that a refused
    // call leaves no copy of it
    if (decapsulationKey.length != 32) {
      lengthError('decapsulationKey', decapsulationKey.length, const {32});
    }
    final ct = validateLength('cipherText', cipherText, const {1120});
    final sk = toUint8List(decapsulationKey);
    // Decapsulate(ct, sk), section 5.5
    final x = _expand(sk);
    wipe(sk);
    final kem = MLKEM.kem768();
    final m = kem.keygen(seed: Uint8List.sublistView(x, 0, 64));
    try {
      final ssM =
          kem.decaps(m.decapsulationKey, Uint8List.sublistView(ct, 0, 1088));
      final skX = Uint8List.sublistView(x, 64);
      final ctX = Uint8List.sublistView(ct, 1088);
      final pkX = const X25519().publicKey(skX);
      return _combine(ssM.bytes, $x25519(skX, ctX), ctX, pkX);
    } finally {
      wipe(m.decapsulationKey);
      wipe(x);
    }
  }
}

/// `EncapsulateDerand(pk, eseed)` of the X-Wing draft, section 5.4.1, with
/// the 64 bytes of [eseed] given: a hook for known-answer tests.
/// Applications call [XWing.encaps], which draws them from a secure random
/// generator as the draft requires.
KEMSecret $xwingEncapsDerand(List<int> encapsulationKey, List<int> eseed) =>
    const XWing()._encaps(encapsulationKey, eseed);

/// `expandDecapsulationKey`, section 5.2: SHAKE256 of [sk] to 96 bytes, the
/// ML-KEM-768 seed d || z, then the X25519 private key.
@pragma('vm:prefer-inline')
Uint8List _expand(Uint8List sk) {
  final h = const Shake256(96).createSink()..add(sk);
  final x = h.digest().bytes;
  h.dispose();
  return x;
}

/// The combiner, section 5.3: SHA3-256(ss_M || ss_X || ct_X || pk_X ||
/// label). Zeroes [ssM], [ssX] and the hash's state.
@pragma('vm:prefer-inline')
HashDigest _combine(
    Uint8List ssM, Uint8List ssX, Uint8List ctX, Uint8List pkX) {
  final h = sha3_256.createSink()
    ..add(ssM)
    ..add(ssX)
    ..add(ctX)
    ..add(pkX)
    ..add(_label);
  final ss = h.digest();
  h.dispose();
  wipe(ssM);
  wipe(ssX);
  return ss;
}

/// XWingLabel of the draft, section 5.3: `\./` then `/^\`, 5c2e2f2f5e5c.
const _label = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];
