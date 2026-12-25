// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../frodokem.dart';

/// FrodoKEM is a key encapsulation mechanism built on the plain Learning
/// With Errors problem, with no ring or module structure to lean on. It is
/// the conservative choice among the lattice schemes: its keys and cipher
/// texts are tens of kilobytes and each operation takes milliseconds, where
/// `MLKEM` takes kilobytes and microseconds.
///
/// A key pair of this class can be kept and used for many exchanges. For a
/// key pair used once, [EFrodoKEM] gives slightly smaller cipher texts.
///
/// Each parameter set makes its public matrix with AES-128 or with
/// SHAKE128. Both are as strong; the two do not work together, so both
/// sides must use the same one.
///
/// This implementation is based on [draft-longa-cfrg-frodokem][draft] and
/// its [reference implementation][ref]. ISO/IEC 18033-2:2006/Amd 2
/// standardizes FrodoKEM.
///
/// **Note:** This follows the constant-time structure of the reference
/// implementation, but Dart runtimes (JIT, AOT, dart2js) cannot guarantee
/// constant-time execution. Consider the deployment environment before
/// relying on it in side-channel-sensitive settings.
///
/// [draft]: https://datatracker.ietf.org/doc/draft-longa-cfrg-frodokem/
/// [ref]: https://github.com/microsoft/PQCrypto-LWEKE
///
/// {@category Key encapsulation}
final class FrodoKEM extends KEMBase {
  const FrodoKEM._(this._set);

  /// FrodoKEM-640 with AES-128 (security category 1)
  factory FrodoKEM.aes640() =>
      const FrodoKEM._(_Frodo(640, 15, 2, 16, true, true));

  /// FrodoKEM-640 with SHAKE128 (security category 1)
  factory FrodoKEM.shake640() =>
      const FrodoKEM._(_Frodo(640, 15, 2, 16, false, true));

  /// FrodoKEM-976 with AES-128 (security category 3)
  factory FrodoKEM.aes976() =>
      const FrodoKEM._(_Frodo(976, 16, 3, 24, true, true));

  /// FrodoKEM-976 with SHAKE128 (security category 3)
  factory FrodoKEM.shake976() =>
      const FrodoKEM._(_Frodo(976, 16, 3, 24, false, true));

  /// FrodoKEM-1344 with AES-128 (security category 5)
  factory FrodoKEM.aes1344() =>
      const FrodoKEM._(_Frodo(1344, 16, 4, 32, true, true));

  /// FrodoKEM-1344 with SHAKE128 (security category 5)
  factory FrodoKEM.shake1344() =>
      const FrodoKEM._(_Frodo(1344, 16, 4, 32, false, true));

  /// The parameter set
  final _Frodo _set;

  @override
  String get name => _set.name;

  @override
  int get encapsulationKeySize => _set.ekSize;

  @override
  int get decapsulationKeySize => _set.dkSize;

  @override
  int get cipherTextSize => _set.ctSize;

  @override
  int get sharedSecretSize => _set.sec;

  @override
  int get seedSize => _set.seedSize;

  /// Generates a [KEMKeyPair].
  ///
  /// If [seed] is `null`, a random one is drawn from a secure random
  /// generator. A [seed] of [seedSize] bytes is the concatenation
  /// `s || seedSE || z` of the draft's key generation, which fully
  /// determines the key pair.
  ///
  /// Throws [ArgumentError] if a provided [seed] is not [seedSize] bytes.
  @override
  KEMKeyPair keygen({List<int>? seed}) => _set.keygen(seed == null
      ? randomBytes(seedSize)
      : validateLength('seed', seed, seedSize));

  /// Generates a shared secret and encapsulates it with the
  /// [encapsulationKey] of the other party.
  ///
  /// Throws [ArgumentError] if the [encapsulationKey] does not have
  /// [encapsulationKeySize] bytes.
  @override
  KEMSecret encaps(List<int> encapsulationKey) =>
      _set.encaps(encapsulationKey, randomBytes(_set.sec + _set.saltSize));

  /// Recovers the shared secret from the [cipherText] using the
  /// [decapsulationKey].
  ///
  /// A [cipherText] of valid length that was not produced for this key never
  /// throws: it yields a pseudo-random secret that does not match the
  /// sender's.
  ///
  /// Throws [ArgumentError] if the [decapsulationKey] or [cipherText]
  /// lengths are wrong.
  @override
  HashDigest decaps(List<int> decapsulationKey, List<int> cipherText) {
    final dk = validateLength(
        'decapsulationKey', decapsulationKey, decapsulationKeySize);
    try {
      return _set.decaps(dk, cipherText);
    } finally {
      wipe(dk);
    }
  }
}

/// eFrodoKEM is the ephemeral form of [FrodoKEM]: the same scheme without
/// the salt and with a shorter seed, which makes a cipher text 32 to 64
/// bytes smaller.
///
/// **Warning:** Use a key pair of this class for one exchange only, then
/// drop it. With many cipher texts made for one key, an attacker gains an
/// edge that the salt and the longer seed of [FrodoKEM] are there to take
/// away. When a key pair is kept, stored or published, use [FrodoKEM].
///
/// Each parameter set makes its public matrix with AES-128 or with
/// SHAKE128. Both are as strong; the two do not work together, so both
/// sides must use the same one.
///
/// This implementation is based on [draft-longa-cfrg-frodokem][draft] and
/// its [reference implementation][ref]. ISO/IEC 18033-2:2006/Amd 2
/// standardizes FrodoKEM.
///
/// **Note:** This follows the constant-time structure of the reference
/// implementation, but Dart runtimes (JIT, AOT, dart2js) cannot guarantee
/// constant-time execution. Consider the deployment environment before
/// relying on it in side-channel-sensitive settings.
///
/// [draft]: https://datatracker.ietf.org/doc/draft-longa-cfrg-frodokem/
/// [ref]: https://github.com/microsoft/PQCrypto-LWEKE
///
/// {@category Key encapsulation}
final class EFrodoKEM extends KEMBase {
  const EFrodoKEM._(this._set);

  /// eFrodoKEM-640 with AES-128 (security category 1)
  factory EFrodoKEM.aes640() =>
      const EFrodoKEM._(_Frodo(640, 15, 2, 16, true, false));

  /// eFrodoKEM-640 with SHAKE128 (security category 1)
  factory EFrodoKEM.shake640() =>
      const EFrodoKEM._(_Frodo(640, 15, 2, 16, false, false));

  /// eFrodoKEM-976 with AES-128 (security category 3)
  factory EFrodoKEM.aes976() =>
      const EFrodoKEM._(_Frodo(976, 16, 3, 24, true, false));

  /// eFrodoKEM-976 with SHAKE128 (security category 3)
  factory EFrodoKEM.shake976() =>
      const EFrodoKEM._(_Frodo(976, 16, 3, 24, false, false));

  /// eFrodoKEM-1344 with AES-128 (security category 5)
  factory EFrodoKEM.aes1344() =>
      const EFrodoKEM._(_Frodo(1344, 16, 4, 32, true, false));

  /// eFrodoKEM-1344 with SHAKE128 (security category 5)
  factory EFrodoKEM.shake1344() =>
      const EFrodoKEM._(_Frodo(1344, 16, 4, 32, false, false));

  /// The parameter set
  final _Frodo _set;

  @override
  String get name => _set.name;

  @override
  int get encapsulationKeySize => _set.ekSize;

  @override
  int get decapsulationKeySize => _set.dkSize;

  @override
  int get cipherTextSize => _set.ctSize;

  @override
  int get sharedSecretSize => _set.sec;

  @override
  int get seedSize => _set.seedSize;

  /// Generates a [KEMKeyPair], to use for one exchange only.
  ///
  /// If [seed] is `null`, a random one is drawn from a secure random
  /// generator. A [seed] of [seedSize] bytes is the concatenation
  /// `s || seedSE || z` of the draft's key generation, which fully
  /// determines the key pair.
  ///
  /// Throws [ArgumentError] if a provided [seed] is not [seedSize] bytes.
  @override
  KEMKeyPair keygen({List<int>? seed}) => _set.keygen(seed == null
      ? randomBytes(seedSize)
      : validateLength('seed', seed, seedSize));

  /// Generates a shared secret and encapsulates it with the
  /// [encapsulationKey] of the other party, which should receive no other
  /// cipher text.
  ///
  /// Throws [ArgumentError] if the [encapsulationKey] does not have
  /// [encapsulationKeySize] bytes.
  @override
  KEMSecret encaps(List<int> encapsulationKey) =>
      _set.encaps(encapsulationKey, randomBytes(_set.sec));

  /// Recovers the shared secret from the [cipherText] using the
  /// [decapsulationKey].
  ///
  /// A [cipherText] of valid length that was not produced for this key never
  /// throws: it yields a pseudo-random secret that does not match the
  /// sender's.
  ///
  /// Throws [ArgumentError] if the [decapsulationKey] or [cipherText]
  /// lengths are wrong.
  @override
  HashDigest decaps(List<int> decapsulationKey, List<int> cipherText) {
    final dk = validateLength(
        'decapsulationKey', decapsulationKey, decapsulationKeySize);
    try {
      return _set.decaps(dk, cipherText);
    } finally {
      wipe(dk);
    }
  }
}

/// `Encaps` of the draft with its random bytes given, `mu || salt` for
/// [FrodoKEM] and `mu` for [EFrodoKEM]: a hook for known-answer tests.
/// Applications call `encaps`, which draws them from a secure random
/// generator as the draft requires.
///
/// Throws [ArgumentError] if [kem] is neither class, or [random] has
/// another length.
KEMSecret $frodoEncaps(
    KEMBase kem, List<int> encapsulationKey, List<int> random) {
  final _Frodo set;
  if (kem is FrodoKEM) {
    set = kem._set;
  } else if (kem is EFrodoKEM) {
    set = kem._set;
  } else {
    throw ArgumentError.value(kem.name, 'kem', 'not a FrodoKEM');
  }
  return set.encaps(encapsulationKey,
      validateLength('random', random, set.sec + set.saltSize));
}
