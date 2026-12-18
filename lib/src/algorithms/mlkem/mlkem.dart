// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../mlkem.dart';

/// ML-KEM is a Module-Lattice-Based Key Encapsulation Mechanism, the primary
/// post-quantum key-establishment scheme standardized by NIST. Two parties
/// use it to agree on a 32-byte shared secret that is safe against attackers
/// with access to a quantum computer.
///
/// This implementation is based on the [FIPS 203: Module-Lattice-Based
/// Key-Encapsulation Mechanism Standard][fips] and its reference
/// implementation from the [pq-crystals/kyber][ref] project.
///
/// **Note:** This follows the constant-time structure of the reference
/// implementation, but Dart runtimes (JIT, AOT, dart2js) cannot guarantee
/// constant-time execution. Consider the deployment environment before
/// relying on it in side-channel-sensitive settings.
///
/// [fips]: https://doi.org/10.6028/NIST.FIPS.203
/// [ref]: https://github.com/pq-crystals/kyber
///
/// {@category Key encapsulation}
final class MLKEM extends KEMBase {
  /// The lattice dimension parameter `k`
  final int k;

  /// The eta1 noise parameter for key generation
  final int eta1;

  /// The `d_u` ciphertext compression parameter
  final int du;

  /// The `d_v` ciphertext compression parameter
  final int dv;

  const MLKEM._(this.k, this.eta1, this.du, this.dv);

  /// ML-KEM-512 (FIPS 203, security category 1)
  factory MLKEM.kem512() => const MLKEM._(2, 3, 10, 4);

  /// ML-KEM-768 (FIPS 203, security category 3)
  factory MLKEM.kem768() => const MLKEM._(3, 2, 10, 4);

  /// ML-KEM-1024 (FIPS 203, security category 5)
  factory MLKEM.kem1024() => const MLKEM._(4, 2, 11, 5);

  @override
  String get name => 'ML-KEM-${k << 8}';

  @override
  int get encapsulationKeySize => 384 * k + 32;

  @override
  int get decapsulationKeySize => 768 * k + 96;

  @override
  int get cipherTextSize => 32 * (du * k + dv);

  @override
  int get sharedSecretSize => 32;

  @override
  int get seedSize => 64;

  /// Generates a [KEMKeyPair].
  ///
  /// If [seed] is `null`, a random one is drawn from a secure random
  /// generator. A [seed] of [seedSize] bytes is the concatenation `d || z`
  /// of FIPS 203 Section 3.3, which fully determines the key pair. The
  /// seed form is the standard way to store or transmit an ML-KEM key.
  ///
  /// Throws [ArgumentError] if a provided [seed] is not [seedSize] bytes.
  @override
  KEMKeyPair keygen({List<int>? seed}) {
    final dz = seed == null
        ? randomBytes(seedSize)
        : validateLength('seed', seed, seedSize);
    // ML-KEM.KeyGen_internal(d, z), FIPS 203 Algorithm 16:
    // dk = dk_PKE || ek || H(ek) || z
    final ek = Uint8List(encapsulationKeySize);
    final dk = Uint8List(decapsulationKeySize);
    _pkeKeygen(dz, ek, dk);
    dk.setRange(384 * k, 768 * k + 32, ek);
    dk.setRange(768 * k + 32, 768 * k + 64, sha3_256.convert(ek).bytes);
    dk.setRange(768 * k + 64, 768 * k + 96, dz, 32);
    wipe(dz);
    return KEMKeyPair(ek, dk);
  }

  /// Generates a shared secret and encapsulates it with the
  /// [encapsulationKey] of the other party.
  ///
  /// Throws [ArgumentError] if the [encapsulationKey] does not have
  /// [encapsulationKeySize] bytes, or if it fails the modulus check of
  /// FIPS 203 Section 7.2.
  @override
  KEMSecret encaps(List<int> encapsulationKey) {
    final m = randomBytes(32);
    try {
      return _encaps(encapsulationKey, m);
    } finally {
      wipe(m);
    }
  }

  /// `ML-KEM.Encaps_internal(ek, m)`, FIPS 203 Algorithm 17. Zeroes what it
  /// holds of `m`, `K` and `r`.
  KEMSecret _encaps(List<int> encapsulationKey, List<int> m) {
    final ek = validateLength(
        'encapsulationKey', encapsulationKey, encapsulationKeySize);
    final m8 = validateLength('m', m, 32);
    final mh = Uint8List(64)..setRange(0, 32, m8);
    wipe(m8);
    try {
      _checkModulus(ek);
      // (K, r) = G(m || H(ek))
      mh.setRange(32, 64, sha3_256.convert(ek).bytes);
      final kr = _g(mh, 64);
      final ct = Uint8List(cipherTextSize);
      _pkeEncrypt(ek, 0, mh, kr, ct);
      final secret = KEMSecret(ct, HashDigest(kr.sublist(0, 32)));
      wipe(kr);
      return secret;
    } finally {
      wipe(mh);
    }
  }

  /// Recovers the shared secret from the [cipherText] using the
  /// [decapsulationKey].
  ///
  /// A [cipherText] of valid length that was not produced for this key never
  /// throws; per FIPS 203 implicit rejection it yields a pseudo-random
  /// secret that does not match the sender's.
  ///
  /// Throws [ArgumentError] if the [decapsulationKey] or [cipherText]
  /// lengths are wrong, or if the [decapsulationKey] fails the hash check of
  /// FIPS 203 Section 7.3: the hash of its encapsulation key that it stores
  /// must match that key, so a change to either one fails. The check does
  /// not cover the rest of the key.
  @override
  HashDigest decaps(List<int> decapsulationKey, List<int> cipherText) {
    final dk = validateLength(
        'decapsulationKey', decapsulationKey, decapsulationKeySize);
    try {
      return _decaps(dk, cipherText);
    } finally {
      wipe(dk);
    }
  }

  /// `ML-KEM.Decaps_internal(dk, c)`, FIPS 203 Algorithm 18, with a copy of
  /// the decapsulation key [dk] = dk_PKE || ek || h || z. Zeroes what it
  /// holds of `m'`, `K'`, `r'` and the re-encryption.
  HashDigest _decaps(Uint8List dk, List<int> cipherText) {
    final ct = validateLength('cipherText', cipherText, cipherTextSize);
    final ek = 384 * k, h = 768 * k + 32, z = h + 32;
    if (!(sha3_256.createSink()..add(dk, ek, h))
        .digest()
        .isEqual(Uint8List.sublistView(dk, h, z))) {
      throw ArgumentError('hash check failed', 'decapsulationKey');
    }

    // (K', r') = G(m' || h)
    final mh = Uint8List(64);
    _pkeDecrypt(dk, ct, mh);
    mh.setRange(32, 64, dk, h);
    final kr = _g(mh, 64);

    // re-encrypt and compare in constant time
    final c = Uint8List(cipherTextSize);
    _pkeEncrypt(dk, ek, mh, kr, c);
    final fail = _verify(ct, c);

    // rejection key K-bar = J(z || c), computed unconditionally; the real
    // key overwrites it via a branch-free conditional move on success
    final j = const Shake256(32).createSink()
      ..add(dk, z)
      ..add(ct);
    final ss = j.digest().bytes;
    j.dispose();
    _cmov(ss, kr, 1 - fail);
    wipe(mh);
    wipe(kr);
    wipe(c);
    return HashDigest(ss);
  }

  /// The modulus check of FIPS 203 Section 7.2: every 12-bit coefficient of
  /// the encapsulation key must be less than 3329. This is equivalent to the
  /// `ek == ByteEncode12(ByteDecode12(ek))` round-trip of the standard,
  /// because a 12-bit value re-encodes to itself exactly when it is already
  /// reduced mod q.
  ///
  /// It ANDs `x - 3329` over every coefficient `x`, so bit 31 of the result
  /// stays set only if every one is below 3329, and tests it once: on the
  /// web a bitwise result is unsigned, so a sign test would not do.
  ///
  /// No bounds checks: [ek] holds `384 * k + 32` bytes, the copy
  /// `validateLength` made and checked.
  @pragma('vm:unsafe:no-bounds-checks')
  void _checkModulus(Uint8List ek) {
    int i, b, ok = -1;
    final n = 384 * k;
    for (i = 0; i < n; i += 3) {
      b = ek[i + 1];
      ok &= (((ek[i] | (b << 8)) & 0xFFF) - 3329) &
          (((b >> 4) | (ek[i + 2] << 4)) - 3329);
    }
    if (ok & 0x80000000 == 0) {
      throw ArgumentError('modulus check failed', 'encapsulationKey');
    }
  }
}

/// `ML-KEM.Encaps_internal(ek, m)` of FIPS 203 (Algorithm 17), with the
/// message [m] given: a hook for known-answer tests. Applications call
/// [MLKEM.encaps], which draws [m] from a secure random generator as the
/// standard requires.
KEMSecret $encapsInternal(MLKEM kem, List<int> encapsulationKey, List<int> m) =>
    kem._encaps(encapsulationKey, m);

/// Returns 0 if the equal-length [a] and [b] are equal, 1 otherwise, in
/// constant time. Ported from `verify` (verify.c): the loop never exits
/// early, and `r | -r` sets the sign bit, read as bit 31 on every platform,
/// whenever `r` in `[0, 255]` is not zero.
int _verify(Uint8List a, Uint8List b) {
  int i, r = 0;
  for (i = 0; i < a.length; i++) {
    r |= a[i] ^ b[i];
  }
  return ((r | -r) >> 31) & 1;
}

/// Copies the 32 bytes of [x] into [r] if [b] is 1 and keeps [r] if it is 0,
/// without branching on [b]. Ported from `cmov` (verify.c).
void _cmov(Uint8List r, Uint8List x, int b) {
  b = -b;
  for (int i = 0; i < 32; i++) {
    r[i] ^= b & (r[i] ^ x[i]);
  }
}
