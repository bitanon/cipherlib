// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../ec.dart';

/// Elliptic-curve Diffie-Hellman (ECDH) on a NIST curve. Two parties, each
/// with a key pair, agree on a shared secret by exchanging only their
/// public keys.
///
/// The shared secret is the x-coordinate of the shared point, as SP 800-56A
/// computes it. It is not a uniformly random key: derive keys from it with
/// a key derivation function, such as HKDF, that also takes both public
/// keys.
///
/// Each side must get the other's public key intact and from the right
/// party, such as signed by a key it already trusts, or pinned. An attacker
/// who swaps the public keys in transit agrees on one secret with each side
/// and reads every message.
///
/// A public key is a SEC 1 point: uncompressed (04, x, y) or compressed
/// (02 or 03, x). [sharedSecret] checks that it is on the curve, as SP
/// 800-56A requires of a key from another party. A private key is a scalar
/// from 1 to n - 1, big-endian.
///
/// This implementation is based on [NIST SP 800-56A Rev. 3][sp], [FIPS
/// 186-5][fips] and [SEC 1 v2][sec1], with the complete addition formulas
/// of [Renes, Costello and Batina][rcb].
///
/// **Note:** No branch or memory index depends on a secret, but Dart
/// runtimes (JIT, AOT, dart2js) cannot guarantee constant-time execution.
/// Consider the deployment environment before relying on it in
/// side-channel-sensitive settings.
///
/// [sp]: https://doi.org/10.6028/NIST.SP.800-56Ar3
/// [fips]: https://doi.org/10.6028/NIST.FIPS.186-5
/// [sec1]: https://www.secg.org/sec1-v2.pdf
/// [rcb]: https://eprint.iacr.org/2015/1060
///
/// {@category Key encapsulation}
final class ECDH {
  /// ECDH on P-256 (secp256r1): 32-byte private keys and shared secrets,
  /// and 65-byte public keys.
  const ECDH.p256() : _c = _p256;

  /// ECDH on P-384 (secp384r1): 48-byte private keys and shared secrets,
  /// and 97-byte public keys.
  const ECDH.p384() : _c = _p384;

  /// ECDH on P-521 (secp521r1): 66-byte private keys and shared secrets,
  /// and 133-byte public keys.
  const ECDH.p521() : _c = _p521;

  final _Curve _c;

  /// The name of the algorithm: ECDH/P-256, ECDH/P-384 or ECDH/P-521
  String get name => 'ECDH/${_c.name}';

  /// Byte length of a private key
  int get privateKeySize => _c.size;

  /// Byte length of a public key made by [keygen] and [publicKey]: an
  /// uncompressed point
  int get publicKeySize => 1 + 2 * _c.size;

  /// Byte length of the shared secret
  int get sharedSecretSize => _c.size;

  /// Byte length of the seed accepted by [keygen]: 8 more than a private
  /// key
  int get seedSize => _c.size + 8;

  /// Generates a [KeyPair]: a random one, or the one of a [seed] of
  /// [seedSize] bytes.
  ///
  /// The private key is (c mod (n - 1)) + 1 for the seed as a big-endian
  /// number c: the method of SP 800-56A, section 5.6.1.2.1, and FIPS 186-5,
  /// appendix A.2.1, which is uniform up to 2^-64. Without a seed, c is
  /// [seedSize] bytes from a secure random generator.
  ///
  /// Throws [ArgumentError] if a provided [seed] is not [seedSize] bytes.
  KeyPair keygen({List<int>? seed}) => _c.keygen(seed);

  /// Returns the public key of the [privateKey]: the uncompressed point of
  /// the private key times the generator.
  ///
  /// Throws [ArgumentError] if [privateKey] is not [privateKeySize] bytes,
  /// or not from 1 to n - 1.
  Uint8List publicKey(List<int> privateKey) => _c.publicKey(privateKey);

  /// Returns the secret that the owner of the [privateKey] shares with the
  /// owner of the [publicKey].
  ///
  /// Throws [ArgumentError] if [publicKey] is not a SEC 1 point on the
  /// curve, or if [privateKey] is not [privateKeySize] bytes from 1 to
  /// n - 1.
  HashDigest sharedSecret(List<int> privateKey, List<int> publicKey) =>
      HashDigest(_c.shared(privateKey, publicKey));
}
