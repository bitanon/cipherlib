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

  /// The set [_p], for [HashMLDSA]
  const MLDSA._(this._p, this.deterministic);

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
  }) =>
      _signWith(_prefix(context), privateKey, message);

  /// Signs `M' = prefix || message` with the [privateKey]
  Uint8List _signWith(
    Uint8List prefix,
    List<int> privateKey,
    List<int> message,
  ) {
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
  }) =>
      _verifyWith(_prefix(context), publicKey, message, signature);

  /// Whether the [signature] of `M' = prefix || message` verifies under the
  /// [publicKey]
  bool _verifyWith(
    Uint8List prefix,
    List<int> publicKey,
    List<int> message,
    List<int> signature,
  ) {
    final pk = validateLength('publicKey', publicKey, _p.pkSize);
    final sig = toUint8List(signature);
    if (sig.length != _p.sigSize) return false;
    return _verify(_p, pk, prefix, message, sig);
  }
}

/// HashML-DSA is the pre-hash form of [MLDSA] (FIPS 204, section 5.4): a
/// message is hashed with [preHash], and the signature covers its digest
/// with the hash's OID. So a signature verifies only as HashML-DSA with the
/// same hash, never as ML-DSA, and the other way round. [signDigest] and
/// [verifyDigest] take a digest made elsewhere, such as of content hashed as
/// it streams.
///
/// FIPS 204 prefers pure [MLDSA] in general, and recommends that a key pair
/// sign in only one of the two forms. Keys are made as for ML-DSA, and the
/// signatures are the same size.
///
/// [preHash] is one of the twelve hashes NIST tests HashML-DSA with: [sha224],
/// [sha256], [sha384], [sha512], [sha512t224], [sha512t256], [sha3_224],
/// [sha3_256], [sha3_384], [sha3_512], [shake128_256] (SHAKE128 with 32 bytes
/// out) or [shake256_512] (SHAKE256 with 64 bytes out). It keeps the
/// strength of the set only with a digest of twice the set's security bits
/// (FIPS 204, section 5.4): 32 bytes for ML-DSA-44, 48 for ML-DSA-65, and 64
/// for ML-DSA-87.
///
/// {@category Signatures}
final class HashMLDSA extends MLDSA {
  // Plain parameters, not `super.deterministic`: Dart 3.0's dart2js gives a
  // tear-off of a constructor, such as `HashMLDSA.dsa44` passed as a
  // function, null for a super parameter, even one with a default.

  /// HashML-DSA on ML-DSA-44 (FIPS 204, security category 2), with the
  /// [preHash] of a message.
  const HashMLDSA.dsa44(
    this.preHash, {
    bool deterministic = false,
  }) : super._(_mldsa44, deterministic);

  /// HashML-DSA on ML-DSA-65 (FIPS 204, security category 3), with the
  /// [preHash] of a message.
  const HashMLDSA.dsa65(
    this.preHash, {
    bool deterministic = false,
  }) : super._(_mldsa65, deterministic);

  /// HashML-DSA on ML-DSA-87 (FIPS 204, security category 5), with the
  /// [preHash] of a message.
  const HashMLDSA.dsa87(
    this.preHash, {
    bool deterministic = false,
  }) : super._(_mldsa87, deterministic);

  /// The hash a message goes through before it is signed. With any but the
  /// twelve [HashMLDSA] lists, [name], signing and verifying throw
  /// [ArgumentError]; keys are made as for ML-DSA, without it.
  final BlockHashBase preHash;

  /// The name, with that of the hash, such as `HashML-DSA-65-with-SHA-512`
  /// or `HashML-DSA-44-with-SHAKE-128/256`.
  ///
  /// Throws [ArgumentError] if [preHash] is not one HashML-DSA takes.
  @override
  String get name {
    _preHashIndex(preHash);
    return 'HashML-DSA-${_p.level}-with-${preHash.name}';
  }

  /// Signs the [preHash] digest of the [message] with the [privateKey],
  /// within the [context] (FIPS 204, Algorithm 4).
  ///
  /// Throws [ArgumentError] if [preHash] is not one HashML-DSA takes,
  /// [privateKey] is not [privateKeySize] bytes, or [context] is longer than
  /// 255 bytes.
  @override
  Uint8List sign(
    List<int> privateKey,
    List<int> message, {
    List<int> context = const [],
  }) {
    final i = _preHashIndex(preHash);
    return _signWith(
      _prefix(context, i),
      privateKey,
      _preHashes[i].convert(message).bytes,
    );
  }

  /// Signs the [digest] of a message, made with [preHash] and as long as
  /// its output, with the [privateKey], within the [context]: [sign] for a
  /// message already hashed.
  ///
  /// Throws [ArgumentError] if [preHash] is not one HashML-DSA takes,
  /// [digest] is not as long as its output, [privateKey] is not
  /// [privateKeySize] bytes, or [context] is longer than 255 bytes.
  Uint8List signDigest(
    List<int> privateKey,
    List<int> digest, {
    List<int> context = const [],
  }) {
    final i = _preHashIndex(preHash);
    final prefix = _prefix(context, i);
    final ph = validateLength('digest', digest, _preHashSizes[i]);
    return _signWith(prefix, privateKey, ph);
  }

  /// Returns whether the [signature] of the [preHash] digest of the
  /// [message], within the [context], verifies under the [publicKey] (FIPS
  /// 204, Algorithm 5). A signature of another length is not valid.
  ///
  /// Throws [ArgumentError] if [preHash] is not one HashML-DSA takes,
  /// [publicKey] is not [publicKeySize] bytes, or [context] is longer than
  /// 255 bytes.
  @override
  bool verify(
    List<int> publicKey,
    List<int> message,
    List<int> signature, {
    List<int> context = const [],
  }) {
    final i = _preHashIndex(preHash);
    return _verifyWith(
      _prefix(context, i),
      publicKey,
      _preHashes[i].convert(message).bytes,
      signature,
    );
  }

  /// Returns whether the [signature] of a message, of which [digest] is the
  /// [preHash] digest, verifies under the [publicKey] within the [context]:
  /// [verify] for a message already hashed.
  ///
  /// Throws [ArgumentError] if [preHash] is not one HashML-DSA takes,
  /// [digest] is not as long as its output, [publicKey] is not
  /// [publicKeySize] bytes, or [context] is longer than 255 bytes.
  bool verifyDigest(
    List<int> publicKey,
    List<int> digest,
    List<int> signature, {
    List<int> context = const [],
  }) {
    final i = _preHashIndex(preHash);
    final prefix = _prefix(context, i);
    final ph = validateLength('digest', digest, _preHashSizes[i]);
    return _verifyWith(prefix, publicKey, ph, signature);
  }
}

/// The hashes HashML-DSA takes, in the order of the last arc of their OIDs,
/// 2.16.840.1.101.3.4.2.1 to 2.16.840.1.101.3.4.2.12 (NIST's Computer
/// Security Objects Register), found by name
const _preHashes = <BlockHashBase>[
  sha256,
  sha384,
  sha512,
  sha224,
  sha512t224,
  sha512t256,
  sha3_224,
  sha3_256,
  sha3_384,
  sha3_512,
  shake128_256,
  shake256_512,
];

/// The digest sizes of [_preHashes], in bytes. A hash tells its size only
/// through a sink, which would cost an allocation a call.
const _preHashSizes = [32, 48, 64, 28, 28, 32, 28, 32, 48, 64, 32, 64];

/// The index in [_preHashes] of the hash named as [hash] is.
///
/// Throws [ArgumentError] if there is none.
int _preHashIndex(BlockHashBase hash) {
  int i;
  // hashlib's constants first, by reference: no call to each one's name
  for (i = 0; i < _preHashes.length; i++) {
    if (identical(_preHashes[i], hash)) return i;
  }
  final name = hash.name;
  for (i = 0; i < _preHashes.length; i++) {
    if (_preHashes[i].name == name) return i;
  }
  throw ArgumentError.value(name, 'preHash', 'is not a hash HashML-DSA takes');
}

/// The bytes FIPS 204 puts before a message: 0, the length of the
/// [context], then the context (Algorithms 2 and 3). With the index of a
/// [hash] in [_preHashes], those of HashML-DSA: 1, the length of the
/// context, the context, then the DER encoding of the hash's OID, its tag
/// and length included (Algorithms 4 and 5).
///
/// Throws [ArgumentError] if [context] is longer than 255 bytes.
Uint8List _prefix(List<int> context, [int hash = -1]) {
  final n = context.length;
  if (n > 255) {
    throw ArgumentError.value(n, 'context', 'length must be at most 255 bytes');
  }
  final r = Uint8List(hash < 0 ? n + 2 : n + 13);
  r[1] = n;
  for (int i = 0; i < n; i++) {
    r[i + 2] = context[i];
  }
  if (hash >= 0) {
    // 06 09 60 86 48 01 65 03 04 02 xx: 2.16.840.1.101.3.4.2.xx
    r[0] = 1;
    r[n + 2] = 0x06;
    r[n + 3] = 0x09;
    r[n + 4] = 0x60;
    r[n + 5] = 0x86;
    r[n + 6] = 0x48;
    r[n + 7] = 0x01;
    r[n + 8] = 0x65;
    r[n + 9] = 0x03;
    r[n + 10] = 0x04;
    r[n + 11] = 0x02;
    r[n + 12] = hash + 1;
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

/// HashML-DSA.Sign (FIPS 204, Algorithm 4) with [rnd] for the randomness: a
/// hook for known-answer tests.
Uint8List $hashMldsaSign(
  HashMLDSA dsa,
  List<int> privateKey,
  List<int> message,
  List<int> rnd, {
  List<int> context = const [],
}) {
  final i = _preHashIndex(dsa.preHash);
  final prefix = _prefix(context, i);
  final sk = validateLength('privateKey', privateKey, dsa._p.skSize);
  final ph = _preHashes[i].convert(message).bytes;
  return _sign(dsa._p, sk, prefix, ph, validateLength('rnd', rnd, 32));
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
