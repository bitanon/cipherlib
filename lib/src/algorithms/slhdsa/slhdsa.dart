// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../slhdsa.dart';

/// SLH-DSA is the Stateless Hash-Based Digital Signature Algorithm, the
/// post-quantum signature scheme NIST standardized from SPHINCS+: the owner
/// of a private key signs a message, and anyone with the public key verifies
/// it. Its security rests on its hash function alone, which makes it the
/// conservative choice beside ML-DSA; in return its signatures are larger
/// and signing is much slower.
///
/// There are twelve parameter sets: a hash family (SHA-2 or SHAKE), a
/// security level (128, 192 or 256 bits) and a trade: the `s` sets give
/// small signatures and sign slowly, the `f` sets sign fast and give larger
/// signatures. Both sides must use the same set.
///
/// Each signature mixes fresh random bytes into its randomizer, the hedged
/// form FIPS 205 makes the default: signing the same message twice gives two
/// different signatures, both valid. With [deterministic], the public seed
/// takes their place, so the same key and message always give the same
/// signature.
///
/// A context string of up to 255 bytes, empty by default, binds a signature
/// to one use: [verify] accepts it only with the context it was made with.
///
/// This implementation is based on [FIPS 205: Stateless Hash-Based Digital
/// Signature Standard][fips].
///
/// **Note:** Signing reads the private key in the same steps whatever its
/// value, but Dart runtimes (JIT, AOT, dart2js) cannot guarantee
/// constant-time execution. Consider the deployment environment before
/// relying on it in side-channel-sensitive settings.
///
/// [fips]: https://doi.org/10.6028/NIST.FIPS.205
///
/// {@category Signatures}
final class SLHDSA extends SignatureBase {
  /// SLH-DSA-SHA2-128s (FIPS 205, security category 1): 32-byte public keys,
  /// 64-byte private keys and 7856-byte signatures.
  const SLHDSA.sha2_128s({this.deterministic = false}) : _p = _sha2s128;

  /// SLH-DSA-SHA2-128f (FIPS 205, security category 1): 32-byte public keys,
  /// 64-byte private keys and 17088-byte signatures.
  const SLHDSA.sha2_128f({this.deterministic = false}) : _p = _sha2f128;

  /// SLH-DSA-SHA2-192s (FIPS 205, security category 3): 48-byte public keys,
  /// 96-byte private keys and 16224-byte signatures.
  const SLHDSA.sha2_192s({this.deterministic = false}) : _p = _sha2s192;

  /// SLH-DSA-SHA2-192f (FIPS 205, security category 3): 48-byte public keys,
  /// 96-byte private keys and 35664-byte signatures.
  const SLHDSA.sha2_192f({this.deterministic = false}) : _p = _sha2f192;

  /// SLH-DSA-SHA2-256s (FIPS 205, security category 5): 64-byte public keys,
  /// 128-byte private keys and 29792-byte signatures.
  const SLHDSA.sha2_256s({this.deterministic = false}) : _p = _sha2s256;

  /// SLH-DSA-SHA2-256f (FIPS 205, security category 5): 64-byte public keys,
  /// 128-byte private keys and 49856-byte signatures.
  const SLHDSA.sha2_256f({this.deterministic = false}) : _p = _sha2f256;

  /// SLH-DSA-SHAKE-128s (FIPS 205, security category 1): 32-byte public
  /// keys, 64-byte private keys and 7856-byte signatures.
  const SLHDSA.shake_128s({this.deterministic = false}) : _p = _shakes128;

  /// SLH-DSA-SHAKE-128f (FIPS 205, security category 1): 32-byte public
  /// keys, 64-byte private keys and 17088-byte signatures.
  const SLHDSA.shake_128f({this.deterministic = false}) : _p = _shakef128;

  /// SLH-DSA-SHAKE-192s (FIPS 205, security category 3): 48-byte public
  /// keys, 96-byte private keys and 16224-byte signatures.
  const SLHDSA.shake_192s({this.deterministic = false}) : _p = _shakes192;

  /// SLH-DSA-SHAKE-192f (FIPS 205, security category 3): 48-byte public
  /// keys, 96-byte private keys and 35664-byte signatures.
  const SLHDSA.shake_192f({this.deterministic = false}) : _p = _shakef192;

  /// SLH-DSA-SHAKE-256s (FIPS 205, security category 5): 64-byte public
  /// keys, 128-byte private keys and 29792-byte signatures.
  const SLHDSA.shake_256s({this.deterministic = false}) : _p = _shakes256;

  /// SLH-DSA-SHAKE-256f (FIPS 205, security category 5): 64-byte public
  /// keys, 128-byte private keys and 49856-byte signatures.
  const SLHDSA.shake_256f({this.deterministic = false}) : _p = _shakef256;

  final _Params _p;

  /// Whether a signature takes no random bytes, so that the same key and
  /// message always give the same signature
  final bool deterministic;

  /// The name FIPS 205 gives the set, such as `SLH-DSA-SHA2-128s`
  @override
  String get name => 'SLH-DSA-${_p.name}';

  @override
  int get privateKeySize => _p.skSize;

  @override
  int get publicKeySize => _p.pkSize;

  @override
  int get signatureSize => _p.sigSize;

  /// Byte length of the seed accepted by [keygen]: the secret seed, the
  /// secret PRF key and the public seed of FIPS 205, one after the other
  @override
  int get seedSize => 3 * _p.n;

  /// Generates a [KeyPair]: a random one, or the one of a [seed] of
  /// [seedSize] bytes, which are SK.seed, SK.prf and PK.seed in that order
  /// (FIPS 205, Algorithm 18).
  ///
  /// Throws [ArgumentError] if a provided [seed] is not [seedSize] bytes.
  @override
  KeyPair keygen({List<int>? seed}) {
    final int size = 3 * _p.n;
    final s =
        seed == null ? randomBytes(size) : validateLength('seed', seed, size);
    try {
      return _keygen(_p, s);
    } finally {
      wipe(s);
    }
  }

  /// Returns the public key of the [privateKey], which holds it as its
  /// second half.
  ///
  /// Throws [ArgumentError] if [privateKey] is not [privateKeySize] bytes.
  @override
  Uint8List publicKey(List<int> privateKey) {
    final sk = validateLength('privateKey', privateKey, _p.skSize);
    try {
      return sk.sublist(_p.pkSize);
    } finally {
      wipe(sk);
    }
  }

  /// Signs the [message] with the [privateKey], within the [context] (FIPS
  /// 205, Algorithm 22).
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
    final rnd = deterministic ? null : randomBytes(_p.n);
    try {
      return _sign(_p, sk, prefix, message, rnd);
    } finally {
      wipe(sk);
      if (rnd != null) wipe(rnd);
    }
  }

  /// Returns whether the [signature] of the [message] within the [context]
  /// verifies under the [publicKey] (FIPS 205, Algorithm 24). A signature of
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

/// The bytes FIPS 205 puts before a message: 0, the length of the [context],
/// then the context (Algorithms 22 and 24).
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

/// Signs with [rnd] for the randomness, or without any when it is null (the
/// deterministic variant): M is the [message] itself (slh_sign_internal,
/// FIPS 205, Algorithm 19) without a [context], or the message within it
/// (Algorithm 22). A hook for known-answer tests.
Uint8List $slhdsaSign(
  SLHDSA dsa,
  List<int> privateKey,
  List<int> message, {
  List<int>? rnd,
  List<int>? context,
}) {
  final p = dsa._p;
  final prefix = context == null ? Uint8List(0) : _prefix(context);
  final sk = validateLength('privateKey', privateKey, p.skSize);
  try {
    return _sign(
      p,
      sk,
      prefix,
      message,
      rnd == null ? null : validateLength('rnd', rnd, p.n),
    );
  } finally {
    wipe(sk);
  }
}

/// slh_verify_internal (FIPS 205, Algorithm 20), where M is the [message]
/// itself: a hook for known-answer tests.
bool $slhdsaVerify(
  SLHDSA dsa,
  List<int> publicKey,
  List<int> message,
  List<int> signature,
) {
  final p = dsa._p;
  final pk = validateLength('publicKey', publicKey, p.pkSize);
  final sig = toUint8List(signature);
  if (sig.length != p.sigSize) return false;
  return _verify(p, pk, Uint8List(0), message, sig);
}
