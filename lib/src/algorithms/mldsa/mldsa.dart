// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../mldsa.dart';

/// ML-DSA is the Module-Lattice-Based Digital Signature Algorithm, the
/// post-quantum signature scheme standardized by NIST: the owner of a
/// private key signs a message, and anyone with the public key verifies it,
/// safe against attackers with access to a quantum computer.
///
/// Each signature mixes 32 fresh random bytes into its mask, the hedged form
/// FIPS 204 makes the default: signing the same message twice gives two
/// different signatures, both valid. With [deterministic], those bytes are
/// zeros, so the same key and message always give the same signature.
///
/// A context string of up to 255 bytes, empty by default, binds a signature
/// to one use: [verify] accepts it only with the context it was made with.
///
/// A private key is the expanded form of FIPS 204, which signing reads as it
/// is. The 32-byte seed [keygen] takes always gives the same key pair, so
/// keeping the seed is the compact way to store a key.
///
/// This implementation is based on [FIPS 204: Module-Lattice-Based Digital
/// Signature Standard][fips] and its reference implementation from the
/// [pq-crystals/dilithium][ref] project.
///
/// **Note:** This follows the constant-time structure of the reference
/// implementation, but Dart runtimes (JIT, AOT, dart2js) cannot guarantee
/// constant-time execution. Consider the deployment environment before
/// relying on it in side-channel-sensitive settings.
///
/// [fips]: https://doi.org/10.6028/NIST.FIPS.204
/// [ref]: https://github.com/pq-crystals/dilithium
///
/// {@category Signatures}
final class MLDSA extends SignatureBase {
  /// ML-DSA-44 (FIPS 204, security category 2): 1312-byte public keys,
  /// 2560-byte private keys and 2420-byte signatures.
  const MLDSA.dsa44({this.deterministic = false}) : _p = _mldsa44;

  /// ML-DSA-65 (FIPS 204, security category 3): 1952-byte public keys,
  /// 4032-byte private keys and 3309-byte signatures.
  const MLDSA.dsa65({this.deterministic = false}) : _p = _mldsa65;

  /// ML-DSA-87 (FIPS 204, security category 5): 2592-byte public keys,
  /// 4896-byte private keys and 4627-byte signatures.
  const MLDSA.dsa87({this.deterministic = false}) : _p = _mldsa87;

  final _Params _p;

  /// Whether a signature takes no random bytes, so that the same key and
  /// message always give the same signature
  final bool deterministic;

  @override
  String get name => 'ML-DSA-${_p.level}';

  @override
  int get privateKeySize => _p.skSize;

  @override
  int get publicKeySize => _p.pkSize;

  @override
  int get signatureSize => _p.sigSize;

  @override
  int get seedSize => 32;

  /// Generates a [KeyPair]: a random one, or the one of a [seed] of
  /// [seedSize] bytes (FIPS 204, Algorithm 6).
  ///
  /// Throws [ArgumentError] if a provided [seed] is not [seedSize] bytes.
  @override
  KeyPair keygen({List<int>? seed}) {
    final xi =
        seed == null ? randomBytes(32) : validateLength('seed', seed, 32);
    try {
      return _keygen(_p, xi);
    } finally {
      wipe(xi);
    }
  }

  /// Returns the public key of the [privateKey], as [keygen] makes it.
  ///
  /// Throws [ArgumentError] if [privateKey] is not [privateKeySize] bytes.
  @override
  Uint8List publicKey(List<int> privateKey) {
    final sk = validateLength('privateKey', privateKey, _p.skSize);
    try {
      return _publicKey(_p, sk);
    } finally {
      wipe(sk);
    }
  }

  /// Signs the [message] with the [privateKey], within the [context] (FIPS
  /// 204, Algorithm 2).
  ///
  /// Throws [ArgumentError] if [privateKey] is not [privateKeySize] bytes,
  /// or [context] is longer than 255 bytes.
  @override
  Uint8List sign(
    List<int> privateKey,
    List<int> message, {
    List<int> context = const [],
  }) {
    final prefix = _prefix(context);
    final sk = validateLength('privateKey', privateKey, _p.skSize);
    final rnd = deterministic ? Uint8List(32) : randomBytes(32);
    try {
      return _sign(_p, sk, prefix, message, rnd);
    } finally {
      wipe(sk);
      wipe(rnd);
    }
  }

  /// Returns whether the [signature] of the [message] within the [context]
  /// verifies under the [publicKey] (FIPS 204, Algorithm 3). A signature of
  /// another length is not valid.
  ///
  /// Throws [ArgumentError] if [publicKey] is not [publicKeySize] bytes, or
  /// [context] is longer than 255 bytes.
  @override
  bool verify(
    List<int> publicKey,
    List<int> message,
    List<int> signature, {
    List<int> context = const [],
  }) {
    final prefix = _prefix(context);
    final pk = validateLength('publicKey', publicKey, _p.pkSize);
    final sig = toUint8List(signature);
    if (sig.length != _p.sigSize) return false;
    return _verify(_p, pk, prefix, message, sig);
  }
}

/// The bytes FIPS 204 puts before a message: 0, the length of the
/// [context], then the context (Algorithms 2 and 3).
///
/// Throws [ArgumentError] if [context] is longer than 255 bytes.
Uint8List _prefix(List<int> context) {
  final n = context.length;
  if (n > 255) {
    throw ArgumentError.value(n, 'context', 'length must be at most 255 bytes');
  }
  final r = Uint8List(n + 2);
  r[1] = n;
  for (int i = 0; i < n; i++) {
    r[i + 2] = context[i];
  }
  return r;
}

/// Signs with [rnd] for the randomness: M' is the [message] itself
/// (ML-DSA.Sign_internal, FIPS 204, Algorithm 7) without a [context], or the
/// message within it (Algorithm 2). A hook for known-answer tests.
Uint8List $mldsaSign(
  MLDSA dsa,
  List<int> privateKey,
  List<int> message,
  List<int> rnd, {
  List<int>? context,
}) {
  final prefix = context == null ? Uint8List(0) : _prefix(context);
  final sk = validateLength('privateKey', privateKey, dsa._p.skSize);
  return _sign(dsa._p, sk, prefix, message, validateLength('rnd', rnd, 32));
}

/// ML-DSA.Verify_internal (FIPS 204, Algorithm 8), where M' is the
/// [message] itself: a hook for known-answer tests.
bool $mldsaVerify(
  MLDSA dsa,
  List<int> publicKey,
  List<int> message,
  List<int> signature,
) {
  final pk = validateLength('publicKey', publicKey, dsa._p.pkSize);
  final sig = toUint8List(signature);
  if (sig.length != dsa._p.sigSize) return false;
  return _verify(dsa._p, pk, Uint8List(0), message, sig);
}
