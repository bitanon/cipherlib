// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../x25519.dart';

/// A key pair for [X25519]: a private key and the public key made from it,
/// 32 bytes each.
///
/// {@category Key encapsulation}
final class X25519KeyPair {
  /// The private key, which stays with its owner
  final Uint8List privateKey;

  /// The public key, which goes to the other party
  final Uint8List publicKey;

  const X25519KeyPair(this.privateKey, this.publicKey);
}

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

  /// Generates an [X25519KeyPair].
  ///
  /// If [seed] is `null`, the private key is 32 bytes from a secure random
  /// generator. A [seed] of 32 bytes is the private key itself: the key
  /// pair holds a copy of it.
  ///
  /// Throws [ArgumentError] if a provided [seed] is not 32 bytes.
  X25519KeyPair keygen({List<int>? seed}) {
    final sk = seed == null ? randomBytes(32) : _bytes32('seed', seed);
    final pk = Uint8List(32);
    _scalarMult(pk, Uint8List(32)..setRange(0, 32, sk), null);
    return X25519KeyPair(sk, pk);
  }

  /// Returns the public key of the [privateKey]: X25519 of the key and the
  /// base point, whose u-coordinate is 9.
  ///
  /// Throws [ArgumentError] if [privateKey] is not 32 bytes.
  Uint8List publicKey(List<int> privateKey) {
    final pk = Uint8List(32);
    _scalarMult(pk, _bytes32('privateKey', privateKey), null);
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
    final u = _bytes32('publicKey', publicKey);
    final out = Uint8List(32);
    if (_scalarMult(out, _bytes32('privateKey', privateKey), u) == 0) {
      throw ArgumentError(
          'low-order point: the shared secret is all zero', 'publicKey');
    }
    return HashDigest(out);
  }
}

/// X25519(k, u) of RFC 7748, section 5, unchecked: an all-zero result is
/// returned as it is. A hook for X-Wing, whose draft skips the check, and
/// for known-answer tests; applications call [X25519.sharedSecret].
Uint8List $x25519(List<int> k, List<int> u) {
  final u8 = _bytes32('u', u);
  final out = Uint8List(32);
  _scalarMult(out, _bytes32('k', k), u8);
  return out;
}

/// A copy of [data], each element as its low 8 bits, after checking that it
/// is 32 long. `validateLength` with one size, without its set lookup: 14 ns
/// against 48 for a `{32}` built per call and 24 for `const {32}`.
@pragma('vm:prefer-inline')
Uint8List _bytes32(String name, List<int> data) {
  if (data.length != 32) lengthError(name, data.length, const {32});
  return toUint8List(data);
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
