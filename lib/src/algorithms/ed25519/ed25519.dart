// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../ed25519.dart';

/// Ed25519 is the Edwards-curve Digital Signature Algorithm (EdDSA) on
/// edwards25519, the curve of X25519 in another form: the owner of a
/// private key signs a message, and anyone with the public key verifies it.
/// Keys are 32 bytes and signatures 64.
///
/// Signing is deterministic by default, as RFC 8032 and FIPS 186-5 define
/// it: the nonce is a hash of the key and the message, so the same key and
/// message always give the same signature. With [deterministic] false, 32
/// fresh random bytes join that hash as the hedged EdDSA of
/// draft-irtf-cfrg-det-sigs-with-noise has them, which makes fault and
/// side-channel attacks on the nonce harder; the signatures verify as any
/// other. The default differs from that of `ECDSA` and `MLDSA`, which hedge
/// by default: each follows its standard.
///
/// A context of 1 to 255 bytes makes a signature Ed25519ctx of RFC 8032,
/// which verifies only with the same context. The empty context, the
/// default, is Ed25519 itself. FIPS 186-5 approves Ed25519 and [Ed25519ph],
/// not Ed25519ctx.
///
/// A private key is the 32-byte seed of RFC 8032, which [keygen] makes.
/// [sign] and [publicKey] also take the 64-byte private key of libsodium, Go
/// and OpenSSH: the seed, then its public key, which they check.
///
/// [verify] takes libsodium's rules. The public key and the R of a
/// signature must be the canonical encodings of points on the curve, not of
/// small order, and S must be below the group order L; then s * B - k * A -
/// R must be of small order, the cofactored check of RFC 8032, section
/// 5.1.7. A signature from a signer that follows RFC 8032 passes every rule
/// of verification in use; the rules differ only on keys and signatures
/// made to tell them apart.
///
/// This implementation is based on [RFC-8032: Edwards-Curve Digital
/// Signature Algorithm (EdDSA)][rfc], [FIPS 186-5][fips] and the ref10 code
/// of [SUPERCOP][ref], with the verification of [libsodium][sodium].
///
/// **Note:** Signing follows the constant-time structure of the reference
/// implementation, but Dart runtimes (JIT, AOT, dart2js) cannot guarantee
/// constant-time execution. Consider the deployment environment before
/// relying on it in side-channel-sensitive settings. Verification reads only
/// public values.
///
/// [rfc]: https://www.rfc-editor.org/rfc/rfc8032
/// [fips]: https://doi.org/10.6028/NIST.FIPS.186-5
/// [ref]: https://bench.cr.yp.to/supercop.html
/// [sodium]: https://github.com/jedisct1/libsodium
///
/// {@category Signatures}
final class Ed25519 extends SignatureBase {
  /// Ed25519, and Ed25519ctx with a context, of RFC 8032.
  const Ed25519({this.deterministic = true});

  /// For [Ed25519ph]
  const Ed25519._(this.deterministic);

  /// Whether a nonce comes from the key and the message alone, so that the
  /// same key and message always give the same signature
  final bool deterministic;

  /// Whether this is Ed25519ph
  bool get _ph => false;

  @override
  String get name => 'Ed25519';

  @override
  int get privateKeySize => 32;

  @override
  int get publicKeySize => 32;

  @override
  int get signatureSize => 64;

  @override
  int get seedSize => 32;

  /// Generates a [KeyPair]: from 32 bytes of a secure random generator, or
  /// from a [seed] of [seedSize] bytes. The private key is the seed itself:
  /// the key pair holds a copy of it.
  ///
  /// Throws [ArgumentError] if a provided [seed] is not [seedSize] bytes.
  @override
  KeyPair keygen({List<int>? seed}) {
    final sk =
        seed == null ? randomBytes(32) : validateLength('seed', seed, 32);
    final pk = Uint8List(32);
    wipe(_expand(sk, pk));
    return KeyPair(sk, pk);
  }

  /// Returns the public key of the [privateKey], as [keygen] makes it. A
  /// 64-byte [privateKey] is the seed, then that public key.
  ///
  /// Throws [ArgumentError] if [privateKey] is not 32 or 64 bytes, or if
  /// its last 32 bytes of 64 are not the public key of its seed.
  @override
  Uint8List publicKey(List<int> privateKey) {
    final sk = _privateKey(privateKey);
    final pk = Uint8List(32);
    try {
      wipe(_expand(sk, pk));
    } finally {
      wipe(sk);
    }
    return pk;
  }

  /// Signs the [message] with the [privateKey], within the [context]: as
  /// Ed25519 when it is empty, and as Ed25519ctx otherwise (RFC 8032,
  /// section 5.1.6). A 64-byte [privateKey] is the seed, then its public
  /// key.
  ///
  /// Throws [ArgumentError] if [context] is longer than 255 bytes, if
  /// [privateKey] is not 32 or 64 bytes, or if its last 32 bytes of 64 are
  /// not the public key of its seed.
  @override
  Uint8List sign(
    List<int> privateKey,
    List<int> message, {
    List<int> context = const [],
  }) =>
      _signWith(_dom(context, _ph), privateKey, message);

  /// Signs `dom || M`, where M is [m], the message or its digest
  Uint8List _signWith(Uint8List dom, List<int> privateKey, List<int> m) {
    final sk = _privateKey(privateKey);
    final z = deterministic ? null : randomBytes(32);
    try {
      return _sign(sk, dom, m, z);
    } finally {
      wipe(sk);
      if (z != null) wipe(z);
    }
  }

  /// Returns whether the [signature] of the [message] within the [context]
  /// verifies under the [publicKey] (RFC 8032, section 5.1.7), by the rules
  /// of libsodium. A signature of another length, an R that is not the
  /// canonical encoding of a point on the curve or is one of small order, or
  /// an S of L or more is not valid.
  ///
  /// Throws [ArgumentError] if [publicKey] is not the canonical 32-byte
  /// encoding of a point on the curve, or is one of small order, or if
  /// [context] is longer than 255 bytes.
  @override
  bool verify(
    List<int> publicKey,
    List<int> message,
    List<int> signature, {
    List<int> context = const [],
  }) =>
      _verify(_dom(context, _ph), publicKey, message, signature);

  /// Reads a public key from DER: a SubjectPublicKeyInfo of Ed25519 (RFC
  /// 8410). Returns its 32 bytes.
  ///
  /// Throws [ArgumentError] if [der] is not such an encoding, has bytes
  /// left over, is a key of another algorithm, or holds a key that [verify]
  /// refuses.
  Uint8List publicKeyFromDer(List<int> der) => _publicFromDer(
      publicFromSpki32(toUint8List(der), 'der', 'Ed25519', oidEd25519), 'der');

  /// Reads a public key from the PEM text of RFC 7468: a `PUBLIC KEY`
  /// block, which holds what [publicKeyFromDer] reads.
  ///
  /// Throws [ArgumentError] if [pem] is not one such block, or holds what
  /// [publicKeyFromDer] refuses.
  Uint8List publicKeyFromPem(String pem) {
    final (der, _) = pemKey(pem, 'a public key', pemPublicKey);
    return _publicFromDer(
        publicFromSpki32(der, 'pem', 'Ed25519', oidEd25519), 'pem');
  }

  /// Returns the [publicKey] as the DER of a SubjectPublicKeyInfo (RFC
  /// 8410): the form of a `PUBLIC KEY` block and of an X.509 certificate.
  ///
  /// Throws [ArgumentError] if [publicKey] is a key that [verify] refuses.
  Uint8List publicKeyToDer(List<int> publicKey) {
    final pk = validateLength('publicKey', publicKey, 32);
    _point(pk, 'publicKey');
    return spkiEncode(oidEd25519, null, pk);
  }

  /// Returns the [publicKey] as PEM text: a `PUBLIC KEY` block of
  /// [publicKeyToDer].
  ///
  /// Throws [ArgumentError] if [publicKey] is a key that [verify] refuses.
  String publicKeyToPem(List<int> publicKey) =>
      pemEncode(pemPublicKey, publicKeyToDer(publicKey));

  /// Reads a private key from DER: a PrivateKeyInfo of PKCS #8 (RFC 5958)
  /// of Ed25519 (RFC 8410) that is not encrypted, of version 1 or 2.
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
  /// it: the 32-byte key alone. A 64-byte [privateKey] is the seed, then
  /// its public key.
  ///
  /// The bytes are the key itself: keep them as carefully as the key.
  ///
  /// Throws [ArgumentError] if [privateKey] is not 32 or 64 bytes, or if
  /// its last 32 bytes of 64 are not the public key of its seed.
  Uint8List privateKeyToDer(List<int> privateKey) {
    final sk = _privateKey(privateKey);
    try {
      if (sk.length == 64) wipe(_expand(sk, Uint8List(32)));
      return privateToPkcs832(oidEd25519, Uint8List.sublistView(sk, 0, 32));
    } finally {
      wipe(sk);
    }
  }

  /// Returns the [privateKey] as PEM text: a `PRIVATE KEY` block of
  /// [privateKeyToDer].
  ///
  /// The text is the key itself: keep it as carefully as the key.
  ///
  /// Throws [ArgumentError] if [privateKey] is not 32 or 64 bytes, or if
  /// its last 32 bytes of 64 are not the public key of its seed.
  String privateKeyToPem(List<int> privateKey) {
    final der = privateKeyToDer(privateKey);
    final text = pemEncode(pemPrivateKey, der);
    wipe(der);
    return text;
  }
}

/// Ed25519ph is the pre-hash form of [Ed25519] (RFC 8032, section 5.1): a
/// message is hashed with SHA-512, and the signature covers its digest. So a
/// signature verifies only as Ed25519ph, never as Ed25519, and the other way
/// round. [signDigest] and [verifyDigest] take a digest made elsewhere, such
/// as of content hashed as it streams. Keys are those of Ed25519.
///
/// A context of up to 255 bytes, empty by default, binds a signature to one
/// use: [verify] accepts it only with the context it was made with.
///
/// RFC 8032 prefers pure [Ed25519], whose security does not rest on the
/// collision resistance of the hash.
///
/// {@category Signatures}
final class Ed25519ph extends Ed25519 {
  // A plain parameter, not `super.deterministic`: Dart 3.0's dart2js gives a
  // tear-off of a constructor, such as `Ed25519ph.new` passed as a function,
  // null for a super parameter, even one with a default.

  /// Ed25519ph of RFC 8032.
  const Ed25519ph({bool deterministic = true}) : super._(deterministic);

  @override
  bool get _ph => true;

  @override
  String get name => 'Ed25519ph';

  /// Signs the SHA-512 digest of the [message] with the [privateKey], within
  /// the [context] (RFC 8032, section 5.1.6). A 64-byte [privateKey] is the
  /// seed, then its public key.
  ///
  /// Throws [ArgumentError] if [context] is longer than 255 bytes, if
  /// [privateKey] is not 32 or 64 bytes, or if its last 32 bytes of 64 are
  /// not the public key of its seed.
  @override
  Uint8List sign(
    List<int> privateKey,
    List<int> message, {
    List<int> context = const [],
  }) =>
      _signWith(_dom(context, true), privateKey, sha512.convert(message).bytes);

  /// Signs the [digest] of a message, its 64-byte SHA-512 digest, with the
  /// [privateKey], within the [context]: [sign] for a message already
  /// hashed.
  ///
  /// Throws [ArgumentError] if [context] is longer than 255 bytes, if
  /// [digest] is not 64 bytes, if [privateKey] is not 32 or 64 bytes, or if
  /// its last 32 bytes of 64 are not the public key of its seed.
  Uint8List signDigest(
    List<int> privateKey,
    List<int> digest, {
    List<int> context = const [],
  }) {
    final dom = _dom(context, true);
    return _signWith(dom, privateKey, validateLength('digest', digest, 64));
  }

  /// Returns whether the [signature] of the SHA-512 digest of the [message],
  /// within the [context], verifies under the [publicKey] (RFC 8032, section
  /// 5.1.7), by the rules of [Ed25519.verify].
  ///
  /// Throws [ArgumentError] if [publicKey] is not the canonical 32-byte
  /// encoding of a point on the curve, or is one of small order, or if
  /// [context] is longer than 255 bytes.
  @override
  bool verify(
    List<int> publicKey,
    List<int> message,
    List<int> signature, {
    List<int> context = const [],
  }) =>
      _verify(_dom(context, true), publicKey, sha512.convert(message).bytes,
          signature);

  /// Returns whether the [signature] of a message, of which [digest] is the
  /// 64-byte SHA-512 digest, verifies under the [publicKey] within the
  /// [context]: [verify] for a message already hashed.
  ///
  /// Throws [ArgumentError] if [publicKey] is not the canonical 32-byte
  /// encoding of a point on the curve, or is one of small order, if
  /// [digest] is not 64 bytes, or if [context] is longer than 255 bytes.
  bool verifyDigest(
    List<int> publicKey,
    List<int> digest,
    List<int> signature, {
    List<int> context = const [],
  }) {
    final dom = _dom(context, true);
    final ph = validateLength('digest', digest, 64);
    return _verify(dom, publicKey, ph, signature);
  }
}

/// dom2(F, C) of RFC 8032, section 5.1: "SigEd25519 no Ed25519
/// collisions", then F, the length of C and C, the [context]; F is 1 for
/// Ed25519ph, with [ph], and 0 for Ed25519ctx, a nonempty context. Plain
/// Ed25519, with neither, has none.
///
/// Throws [ArgumentError] if [context] is longer than 255 bytes.
Uint8List _dom(List<int> context, bool ph) {
  final n = context.length;
  if (n > 255) {
    throw ArgumentError.value(n, 'context', 'length must be at most 255 bytes');
  }
  if (n == 0 && !ph) return Uint8List(0);
  const tag = 'SigEd25519 no Ed25519 collisions';
  final r = Uint8List(34 + n);
  int i;
  for (i = 0; i < 32; i++) {
    r[i] = tag.codeUnitAt(i);
  }
  r[32] = ph ? 1 : 0;
  r[33] = n;
  for (i = 0; i < n; i++) {
    r[34 + i] = context[i];
  }
  return r;
}

/// Returns a copy of the [privateKey]: the 32-byte seed, or the 64 bytes of
/// the seed and its public key.
///
/// Throws [ArgumentError] for another length.
Uint8List _privateKey(List<int> privateKey) {
  final n = privateKey.length;
  if (n != 32 && n != 64) {
    lengthError('privateKey', n, {32, 64});
  }
  return validateLength('privateKey', privateKey, n);
}

/// Writes the public key A of the private key [sk] to [pk], and returns
/// [_hash] of [sk], which the caller zeroes.
///
/// Throws [ArgumentError] if [sk] is 64 bytes, and its last 32 are not A.
Uint8List _expand(Uint8List sk, Uint8List pk) {
  final h = _hash(sk);
  $edBase(pk, h);
  _checkPair(sk, pk, h);
  return h;
}

/// Returns the 64 bytes of SHA-512 of the seed of [sk]: the first 32,
/// clamped, are the scalar s, with A = s * B, and the last 32 the prefix of
/// each nonce (RFC 8032, section 5.1.5).
Uint8List _hash(Uint8List sk) {
  final hs = sha512.createSink();
  hs.add(sk, 0, 32);
  final h = hs.digest().bytes;
  hs.dispose();
  h[0] &= 248;
  h[31] = (h[31] & 127) | 64;
  return h;
}

/// Zeroes [h] and throws [ArgumentError] if [sk] is 64 bytes, and its last
/// 32 are not [pk], the public key of its seed.
void _checkPair(Uint8List sk, Uint8List pk, Uint8List h) {
  if (sk.length == 64) {
    int diff = 0;
    for (int i = 0; i < 32; i++) {
      diff |= pk[i] ^ sk[32 + i];
    }
    if (diff != 0) {
      wipe(h);
      throw ArgumentError(
          'its last 32 bytes are not the public key of its seed', 'privateKey');
    }
  }
}

/// Signs `dom || M`, M being the message [m] or its digest, with the
/// private key [sk] (RFC 8032, section 5.1.6): R || S, where R = r * B and
/// S = r + k * s modulo L, with r and k hashes. With [z], 32 random bytes,
/// the nonce's prefix is the first half of SHA-512(prefix || z), as the
/// hedged EdDSA of draft-irtf-cfrg-det-sigs-with-noise has it.
Uint8List _sign(Uint8List sk, Uint8List dom, List<int> m, Uint8List? z) {
  final sig = Uint8List(64);
  final pk = Uint8List(32);
  final h = _hash(sk);
  final hs = sha512.createSink();
  Uint8List? p, r;
  try {
    // r = SHA-512(dom || prefix || M) modulo L; then A = s * B and R = r * B
    if (z != null) {
      hs.add(h, 32, 64);
      hs.add(z);
      p = hs.digest().bytes;
      hs.reset();
    }
    hs.add(dom);
    if (p == null) {
      hs.add(h, 32, 64);
    } else {
      hs.add(p, 0, 32);
    }
    hs.add(m);
    r = hs.digest().bytes;
    $scReduce(r, r);
    $edBase2(pk, h, sig, r);
    _checkPair(sk, pk, h);

    // k = SHA-512(dom || R || A || M) modulo L, and S = r + k * s into r
    hs.reset();
    hs.add(dom);
    hs.add(sig, 0, 32);
    hs.add(pk);
    hs.add(m);
    final k = hs.digest().bytes;
    $scReduce(k, k);
    $scMulAdd(r, k, h, r);
    for (int i = 0; i < 32; i++) {
      sig[32 + i] = r[i];
    }
    return sig;
  } finally {
    hs.dispose();
    wipe(h);
    if (p != null) wipe(p);
    if (r != null) wipe(r);
  }
}

/// Returns the public key [pk] of the encoding in the argument [name],
/// after the checks of [_point].
Uint8List _publicFromDer(Uint8List pk, String name) {
  _point(pk, name);
  return pk;
}

/// Reads the PrivateKeyInfo [der] and returns its private key, 32 bytes.
///
/// Throws [ArgumentError], naming [name], if it is not one of Ed25519, or
/// holds a public key that is not the one of the private key.
Uint8List _privateFromDer(Uint8List der, String name) {
  final (sk, public) = privateFromPkcs832(der, name, 'Ed25519', oidEd25519);
  if (public != null) {
    final pk = Uint8List(32);
    wipe(_expand(sk, pk));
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

/// Throws [ArgumentError], naming [name], if the public key [pk], 32 bytes,
/// is not the canonical encoding of a point on the curve, or is one of
/// small order.
void _point(Uint8List pk, String name) {
  _encoding(pk, name);
  if ($edDecode(pk) == null) _offCurve(name);
}

/// Throws [ArgumentError], naming [name], if [pk] is not the canonical
/// encoding of its y, or is that of a point of small order.
void _encoding(Uint8List pk, String name) {
  if (!_canonical(pk)) {
    throw ArgumentError('not the canonical encoding of a point', name);
  }
  if (_smallOrder(pk)) {
    throw ArgumentError('a point of small order', name);
  }
}

/// Throws the [ArgumentError] of a public key off the curve, naming [name].
Never _offCurve(String name) =>
    throw ArgumentError('not a point on the curve', name);

/// Whether the [signature] of `dom || M`, M being the message [m] or its/// digest, verifies under the [publicKey], by the rules of libsodium.
///
/// Throws [ArgumentError] if [publicKey] is not the canonical 32-byte
/// encoding of a point on the curve, or is one of small order.
bool _verify(
  Uint8List dom,
  List<int> publicKey,
  List<int> m,
  List<int> signature,
) {
  final pk = validateLength('publicKey', publicKey, 32);
  _encoding(pk, 'publicKey');
  final negA = $edDecode(pk);
  if (negA == null) _offCurve('publicKey');
  if (signature.length != 64) return false;

  final r = Uint8List(32);
  final s = Uint8List(32);
  int i;
  for (i = 0; i < 32; i++) {
    r[i] = signature[i];
    s[i] = signature[32 + i];
  }
  if (!_belowL(s) || !_canonical(r) || _smallOrder(r)) return false;

  // k = SHA-512(dom || R || A || M) modulo L
  final hs = sha512.createSink();
  hs.add(dom);
  hs.add(r);
  hs.add(pk);
  hs.add(m);
  final k = hs.digest().bytes;
  $scReduce(k, k);
  return $edVerify(negA, r, s, k);
}

/// Whether the 255 low bits of the 32 bytes [s] are below p = 2^255 - 19,
/// so that [s] is the one encoding of its y (RFC 8032, section 5.1.3): its
/// last byte, without the sign bit, is 0x7f, the 30 before it are 0xff, and
/// its first byte is 0xed or more, otherwise. libsodium's
/// ge25519_is_canonical.
bool _canonical(Uint8List s) {
  int c = (s[31] & 0x7f) ^ 0x7f;
  for (int i = 30; i > 0; i--) {
    c |= s[i] ^ 0xff;
  }
  return c != 0 || s[0] < 0xed;
}

/// The y of each point whose order divides 8, the cofactor, as 32
/// little-endian bytes: 0 (order 4), 1 (the neutral point), p - 1 (order
/// 2), and the two of order 8. With either x, the canonical encodings of
/// these points are those of [_smallOrder].
const _smallOrderYs = [
  <int>[
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, //
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  ],
  <int>[
    1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, //
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  ],
  <int>[
    0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, //
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
  ],
  <int>[
    0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, //
    0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
    0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39,
    0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05,
  ],
  <int>[
    0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, //
    0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
    0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6,
    0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a,
  ],
];

/// Whether the canonical encoding [s] is of a point of small order: whether
/// its 255 low bits are one of [_smallOrderYs].
bool _smallOrder(Uint8List s) {
  int i, j, c;
  for (i = 0; i < _smallOrderYs.length; i++) {
    final y = _smallOrderYs[i];
    c = (s[31] & 0x7f) ^ y[31];
    for (j = 0; j < 31; j++) {
      c |= s[j] ^ y[j];
    }
    if (c == 0) return true;
  }
  return false;
}

/// Whether the 32 bytes [s], little-endian, are below L, the group order:
/// libsodium's sc25519_is_canonical.
bool _belowL(Uint8List s) {
  // L, little-endian
  const l = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, //
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
  ];
  for (int i = 31; i >= 0; i--) {
    if (s[i] != l[i]) return s[i] < l[i];
  }
  return false;
}

/// Signs as [Ed25519.sign] or [Ed25519ph.sign] would, with [z], 32 bytes,
/// as the random bytes of hedged signing, or none if it is null: a hook for
/// known-answer tests.
Uint8List $ed25519Sign(
  Ed25519 scheme,
  List<int> privateKey,
  List<int> message,
  List<int>? z, {
  List<int> context = const [],
}) {
  final dom = _dom(context, scheme._ph);
  final m = scheme._ph ? sha512.convert(message).bytes : message;
  final r = z == null ? null : validateLength('z', z, 32);
  final sk = _privateKey(privateKey);
  try {
    return _sign(sk, dom, m, r);
  } finally {
    wipe(sk);
    if (r != null) wipe(r);
  }
}
