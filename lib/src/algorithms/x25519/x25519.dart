// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../x25519.dart';

/// X25519 is the Diffie-Hellman function on Curve25519. Two parties, each
/// with a key pair, agree on a 32-byte shared secret by exchanging only
/// their public keys.
///
/// The shared secret is not a uniformly random key: derive keys from it
/// with a key derivation function, such as HKDF, that also takes both
/// public keys, as RFC 7748 advises.
///
/// Each side must get the other's public key intact and from the right
/// party, such as signed by a key it already trusts, or pinned. An attacker
/// who swaps the public keys in transit agrees on one secret with each side
/// and reads every message.
///
/// This implementation is based on the [RFC-7748: Elliptic Curves for
/// Security][rfc] and the ref10 code of [SUPERCOP][ref].
///
/// **Note:** This follows the constant-time structure of the reference
/// implementation, but Dart runtimes (JIT, AOT, dart2js) cannot guarantee
/// constant-time execution. Consider the deployment environment before
/// relying on it in side-channel-sensitive settings.
///
/// [rfc]: https://www.rfc-editor.org/rfc/rfc7748
/// [ref]: https://bench.cr.yp.to/supercop.html
///
/// {@category Key encapsulation}
final class X25519 {
  /// Creates the X25519 function. It holds no key: each call takes its own.
  const X25519();

  /// The name of the algorithm
  String get name => 'X25519';

  /// Byte length of a private key
  int get privateKeySize => 32;

  /// Byte length of a public key
  int get publicKeySize => 32;

  /// Byte length of the shared secret
  int get sharedSecretSize => 32;

  /// Generates a [KeyPair] of two 32-byte keys.
  ///
  /// If [seed] is `null`, the private key is 32 bytes from a secure random
  /// generator. A [seed] of 32 bytes is the private key itself: the key
  /// pair holds a copy of it.
  ///
  /// Throws [ArgumentError] if a provided [seed] is not 32 bytes.
  KeyPair keygen({List<int>? seed}) {
    final sk =
        seed == null ? randomBytes(32) : validateLength('seed', seed, 32);
    final pk = Uint8List(32);
    _scalarMult(pk, Uint8List(32)..setRange(0, 32, sk), null);
    return KeyPair(sk, pk);
  }

  /// Returns the public key of the [privateKey]: X25519 of the key and the
  /// base point, whose u-coordinate is 9.
  ///
  /// Throws [ArgumentError] if [privateKey] is not 32 bytes.
  Uint8List publicKey(List<int> privateKey) {
    final pk = Uint8List(32);
    _scalarMult(pk, validateLength('privateKey', privateKey, 32), null);
    return pk;
  }

  /// Returns the secret that the owner of the [privateKey] shares with the
  /// owner of the [publicKey].
  ///
  /// Any 32 bytes are a [publicKey]: as RFC 7748 says, bit 255 is ignored,
  /// and a value of p or more is reduced modulo p = 2^255 - 19. So two
  /// different lists can be the same public key, with the same secret: do
  /// not tell parties apart by these bytes alone.
  ///
  /// Throws [ArgumentError] if either key is not 32 bytes, or if the shared
  /// secret is all zero. The [publicKey] is then a point of small order,
  /// which an attacker can send to make the secret known; RFC 7748, section
  /// 6.1, allows this check.
  HashDigest sharedSecret(List<int> privateKey, List<int> publicKey) {
    final u = validateLength('publicKey', publicKey, 32);
    final k = validateLength('privateKey', privateKey, 32);
    final out = Uint8List(32);
    if (_scalarMult(out, k, u) == 0) {
      throw ArgumentError(
          'low-order point: the shared secret is all zero', 'publicKey');
    }
    return HashDigest(out);
  }

  /// Reads a public key from DER: a SubjectPublicKeyInfo of X25519 (RFC
  /// 8410). Returns its 32 bytes.
  ///
  /// Throws [ArgumentError] if [der] is not such an encoding, has bytes
  /// left over, or is a key of another algorithm.
  Uint8List publicKeyFromDer(List<int> der) =>
      publicFromSpki32(toUint8List(der), 'der', 'X25519', oidX25519);

  /// Reads a public key from the PEM text of RFC 7468: a `PUBLIC KEY`
  /// block, which holds what [publicKeyFromDer] reads.
  ///
  /// Throws [ArgumentError] if [pem] is not one such block, or holds what
  /// [publicKeyFromDer] refuses.
  Uint8List publicKeyFromPem(String pem) {
    final (der, _) = pemKey(pem, 'a public key', pemPublicKey);
    return publicFromSpki32(der, 'pem', 'X25519', oidX25519);
  }

  /// Returns the [publicKey] as the DER of a SubjectPublicKeyInfo (RFC
  /// 8410): the form of a `PUBLIC KEY` block.
  ///
  /// Throws [ArgumentError] if [publicKey] is not 32 bytes.
  Uint8List publicKeyToDer(List<int> publicKey) =>
      spkiEncode(oidX25519, null, validateLength('publicKey', publicKey, 32));

  /// Returns the [publicKey] as PEM text: a `PUBLIC KEY` block of
  /// [publicKeyToDer].
  ///
  /// Throws [ArgumentError] if [publicKey] is not 32 bytes.
  String publicKeyToPem(List<int> publicKey) =>
      pemEncode(pemPublicKey, publicKeyToDer(publicKey));

  /// Reads a private key from DER: a PrivateKeyInfo of PKCS #8 (RFC 5958)
  /// of X25519 (RFC 8410) that is not encrypted, of version 1 or 2.
  /// Returns its 32 bytes.
  ///
  /// Throws [ArgumentError] if [der] is not such an encoding, has bytes
  /// left over, is a key of another algorithm, or holds a public key that
  /// is not the one of the private key.
  Uint8List privateKeyFromDer(List<int> der) {
    final copy = toUint8List(der);
    try {
      return _privateFromDer(copy, 'der');
    } finally {
      wipe(copy);
    }
  }

  /// Reads a private key from the PEM text of RFC 7468: a `PRIVATE KEY`
  /// block, which holds what [privateKeyFromDer] reads.
  ///
  /// Throws [ArgumentError] if [pem] is not one such block, such as an
  /// `ENCRYPTED PRIVATE KEY`, or holds what [privateKeyFromDer] refuses.
  Uint8List privateKeyFromPem(String pem) {
    final (der, _) = pemKey(pem, 'a private key', pemPrivateKey);
    try {
      return _privateFromDer(der, 'pem');
    } finally {
      wipe(der);
    }
  }

  /// Returns the [privateKey] as the DER of a PrivateKeyInfo of PKCS #8
  /// (RFC 5958) of version 1, not encrypted, as RFC 8410 and OpenSSL write
  /// it: the 32-byte key alone.
  ///
  /// The bytes are the key itself: keep them as carefully as the key.
  ///
  /// Throws [ArgumentError] if [privateKey] is not 32 bytes.
  Uint8List privateKeyToDer(List<int> privateKey) {
    final sk = validateLength('privateKey', privateKey, 32);
    final out = privateToPkcs832(oidX25519, sk);
    wipe(sk);
    return out;
  }

  /// Returns the [privateKey] as PEM text: a `PRIVATE KEY` block of
  /// [privateKeyToDer].
  ///
  /// The text is the key itself: keep it as carefully as the key.
  ///
  /// Throws [ArgumentError] if [privateKey] is not 32 bytes.
  String privateKeyToPem(List<int> privateKey) {
    final der = privateKeyToDer(privateKey);
    final text = pemEncode(pemPrivateKey, der);
    wipe(der);
    return text;
  }
}

/// Reads the PrivateKeyInfo [der] and returns its private key, 32 bytes.
///
/// Throws [ArgumentError], naming [name], if it is not one of X25519, or
/// holds a public key that is not the one of the private key.
Uint8List _privateFromDer(Uint8List der, String name) {
  final (sk, public) = privateFromPkcs832(der, name, 'X25519', oidX25519);
  if (public != null) {
    final pk = Uint8List(32);
    _scalarMult(pk, Uint8List(32)..setRange(0, 32, sk), null);
    int diff = 0;
    for (int i = 0; i < 32; i++) {
      diff |= pk[i] ^ public[i];
    }
    if (diff != 0) {
      wipe(sk);
      notOnePair(name, der.length);
    }
  }
  return sk;
}

/// X25519(k, u) of RFC 7748, section 5, unchecked: an all-zero result is
/// returned as it is. A hook for X-Wing, whose draft skips the check, and
/// for known-answer tests; applications call [X25519.sharedSecret].
Uint8List $x25519(List<int> k, List<int> u) {
  final u8 = validateLength('u', u, 32);
  final out = Uint8List(32);
  _scalarMult(out, validateLength('k', k, 32), u8);
  return out;
}

/// Writes X25519([k], [u]) to [out], or of the base point if [u] is null,
/// and returns 0 exactly when [out] is all zero. [k] is a copy that this
/// owns: it clamps [k] as RFC 7748's decodeScalar25519 does, and zeroes it
/// when done.
int _scalarMult(Uint8List out, Uint8List k, Uint8List? u) {
  k[0] &= 248;
  k[31] = (k[31] & 127) | 64;
  final int z = $scalarMult(out, k, u);
  wipe(k);
  return z;
}
