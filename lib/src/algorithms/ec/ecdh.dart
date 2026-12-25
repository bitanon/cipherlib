// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../ec.dart';

/// Elliptic-curve Diffie-Hellman (ECDH) on a NIST curve, on secp256k1, the
/// curve of Bitcoin and Ethereum, or on a Brainpool curve. Two parties,
/// each with a key pair, agree on a shared secret by exchanging only their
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
/// 186-5][fips], [SEC 1 v2][sec1], for secp256k1 [SEC 2 v2][sec2] and for
/// the Brainpool curves [RFC 5639][rfc5639], with the complete addition
/// formulas of [Renes, Costello and Batina][rcb].
///
/// **Note:** No branch or memory index depends on a secret, but Dart
/// runtimes (JIT, AOT, dart2js) cannot guarantee constant-time execution.
/// Consider the deployment environment before relying on it in
/// side-channel-sensitive settings.
///
/// [sp]: https://doi.org/10.6028/NIST.SP.800-56Ar3
/// [fips]: https://doi.org/10.6028/NIST.FIPS.186-5
/// [sec1]: https://www.secg.org/sec1-v2.pdf
/// [sec2]: https://www.secg.org/sec2-v2.pdf
/// [rfc5639]: https://www.rfc-editor.org/rfc/rfc5639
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

  /// ECDH on secp256k1: 32-byte private keys and shared secrets, and
  /// 65-byte public keys.
  const ECDH.secp256k1() : _c = _k256;

  /// ECDH on brainpoolP256r1 (RFC 5639): 32-byte private keys and shared
  /// secrets, and 65-byte public keys.
  const ECDH.brainpoolP256r1() : _c = _bp256;

  /// ECDH on brainpoolP384r1 (RFC 5639): 48-byte private keys and shared
  /// secrets, and 97-byte public keys.
  const ECDH.brainpoolP384r1() : _c = _bp384;

  /// ECDH on brainpoolP512r1 (RFC 5639): 64-byte private keys and shared
  /// secrets, and 129-byte public keys.
  const ECDH.brainpoolP512r1() : _c = _bp512;

  final _Curve _c;

  /// The name of the algorithm: ECDH/P-256, ECDH/P-384, ECDH/P-521,
  /// ECDH/secp256k1, or ECDH/brainpoolP256r1 and the like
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

  /// Reads a public key from DER: a SubjectPublicKeyInfo (RFC 5480) that
  /// names this curve, with the point compressed or not. Returns the
  /// uncompressed point, as [publicKey] makes it.
  ///
  /// Throws [ArgumentError] if [der] is not such an encoding, has bytes
  /// left over, is a key of another algorithm or curve, gives the curve by
  /// its parameters, or holds a point that is not on the curve.
  Uint8List publicKeyFromDer(List<int> der) =>
      _c.publicFromDer(toUint8List(der), 'der');

  /// Reads a public key from the PEM text of RFC 7468: a `PUBLIC KEY`
  /// block, which holds what [publicKeyFromDer] reads.
  ///
  /// Throws [ArgumentError] if [pem] is not one such block, or holds what
  /// [publicKeyFromDer] refuses.
  Uint8List publicKeyFromPem(String pem) => _c.publicFromPem(pem);

  /// Returns the [publicKey], a SEC 1 point, compressed or not, as the DER
  /// of a SubjectPublicKeyInfo (RFC 5480), with the point uncompressed: the
  /// form of a `PUBLIC KEY` block and of an X.509 certificate.
  ///
  /// Throws [ArgumentError] if [publicKey] is not a SEC 1 point on the
  /// curve.
  Uint8List publicKeyToDer(List<int> publicKey) => _c.publicToDer(publicKey);

  /// Returns the [publicKey] as PEM text: a `PUBLIC KEY` block of
  /// [publicKeyToDer].
  ///
  /// Throws [ArgumentError] if [publicKey] is not a SEC 1 point on the
  /// curve.
  String publicKeyToPem(List<int> publicKey) =>
      pemEncode(pemPublicKey, _c.publicToDer(publicKey));

  /// Reads a private key from DER: a PrivateKeyInfo of PKCS #8 (RFC 5958)
  /// that is not encrypted and names this curve, or the ECPrivateKey of
  /// SEC 1 (RFC 5915) on its own. Returns the scalar, [privateKeySize]
  /// bytes.
  ///
  /// Throws [ArgumentError] if [der] is neither, has bytes left over, is a
  /// key of another algorithm or curve, holds a scalar that is not
  /// [privateKeySize] bytes from 1 to n - 1, or holds a public key that is
  /// not the one of the scalar.
  Uint8List privateKeyFromDer(List<int> der) {
    final copy = toUint8List(der);
    try {
      return _c.privateFromDer(copy, 'der', null);
    } finally {
      wipe(copy);
    }
  }

  /// Reads a private key from the PEM text of RFC 7468: a `PRIVATE KEY`
  /// block, which holds a PrivateKeyInfo of PKCS #8, or an `EC PRIVATE KEY`
  /// block, which holds the ECPrivateKey of SEC 1.
  ///
  /// Throws [ArgumentError] if [pem] is not one block of either kind, such
  /// as an `ENCRYPTED PRIVATE KEY`, or holds what [privateKeyFromDer]
  /// refuses.
  Uint8List privateKeyFromPem(String pem) => _c.privateFromPem(pem);

  /// Returns the [privateKey] as the DER of a PrivateKeyInfo of PKCS #8
  /// (RFC 5958), not encrypted, or with [sec1] as the ECPrivateKey of SEC 1
  /// (RFC 5915) with the name of the curve. Each holds the public key too,
  /// as OpenSSL writes it.
  ///
  /// The bytes are the key itself: keep them as carefully as the key.
  ///
  /// Throws [ArgumentError] if [privateKey] is not [privateKeySize] bytes,
  /// or not from 1 to n - 1.
  Uint8List privateKeyToDer(List<int> privateKey, {bool sec1 = false}) =>
      _c.privateToDer(privateKey, sec1);

  /// Returns the [privateKey] as PEM text: a `PRIVATE KEY` block of
  /// [privateKeyToDer], or with [sec1] an `EC PRIVATE KEY` block.
  ///
  /// The text is the key itself: keep it as carefully as the key.
  ///
  /// Throws [ArgumentError] if [privateKey] is not [privateKeySize] bytes,
  /// or not from 1 to n - 1.
  String privateKeyToPem(List<int> privateKey, {bool sec1 = false}) =>
      _c.privateToPem(privateKey, sec1);
}

/// The group of HPKE's DHKEM (RFC 9180, section 7.1) on P-256, as
/// [_Curve.nominal]: returns the uncompressed point [sk] G, and with a
/// [point], x of [sk] times it, for a [sk] of 32 bytes.
///
/// Throws [ArgumentError] naming [pointName] if [point] is not a point on
/// the curve, checked first, and naming [skName] if [sk] is not from 1 to
/// n - 1.
(Uint8List, Uint8List?) $p256Dhkem(List<int> sk, String skName,
        [List<int>? point, String pointName = 'point']) =>
    _p256.nominal(sk, skName, point, pointName);

/// [$p256Dhkem] on P-384, for a [sk] of 48 bytes.
(Uint8List, Uint8List?) $p384Dhkem(List<int> sk, String skName,
        [List<int>? point, String pointName = 'point']) =>
    _p384.nominal(sk, skName, point, pointName);

/// [$p256Dhkem] on P-521, for a [sk] of 66 bytes.
(Uint8List, Uint8List?) $p521Dhkem(List<int> sk, String skName,
        [List<int>? point, String pointName = 'point']) =>
    _p521.nominal(sk, skName, point, pointName);

/// Returns whether the 32 bytes of [sk] are a private key of P-256: a
/// number from 1 to n - 1.
bool $p256Scalar(List<int> sk) => _p256.isScalar(sk);

/// [$p256Scalar] on P-384, for 48 bytes.
bool $p384Scalar(List<int> sk) => _p384.isScalar(sk);

/// [$p256Scalar] on P-521, for 66 bytes.
bool $p521Scalar(List<int> sk) => _p521.isScalar(sk);
