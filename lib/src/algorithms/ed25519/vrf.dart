// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../ed25519.dart';

// The edwards25519 suites of ECVRF (RFC 9381, section 5.5), for
// `ecvrf.dart`: ECVRF-EDWARDS25519-SHA512-TAI and
// ECVRF-EDWARDS25519-SHA512-ELL2, which differ in how they hash the input
// to a point H. A proof is Gamma = x H as an encoded point, then the
// challenge c, 16 bytes, and s = k + c x modulo L, 32 bytes, for the scalar
// x of an Ed25519 private key and a nonce k that is a hash of the key and
// H, as an Ed25519 signature makes its own.
//
// Every step on x or k takes `$edBase` or `$edVrfMul`, which read the same
// places for every scalar. Hashing to H reads only the public key and the
// input: try-and-increment takes a time that depends on them, and the map
// of Elligator 2 none that does.

/// The domain separation tag of hashing to the curve in the ELL2 suite (RFC
/// 9381, section 5.4.1.2): "ECVRF_", the name of the hash-to-curve suite,
/// then the byte of the VRF suite.
final List<int> _edVrfDst =
    'ECVRF_edwards25519_XMD:SHA-512_ELL2_NU_\x04'.codeUnits;

/// Makes an Ed25519 key pair, as [Ed25519.keygen] does.
KeyPair $edVrfKeygen(List<int>? seed) => const Ed25519().keygen(seed: seed);

/// Returns the public key of the Ed25519 private key [sk].
Uint8List $edVrfPublic(List<int> sk) => const Ed25519().publicKey(sk);

/// ECVRF_prove of RFC 9381, section 5.1, on edwards25519: the proof of the
/// input [alpha] under the [privateKey], 80 bytes, with H hashed by the map
/// of Elligator 2 if [ell2], and by try-and-increment if not.
///
/// Throws [ArgumentError] if [privateKey] is not 32 or 64 bytes, or if its
/// last 32 bytes of 64 are not the public key of its seed.
Uint8List $edVrfProve(bool ell2, List<int> privateKey, List<int> alpha) {
  final sk = _privateKey(privateKey);
  final pk = Uint8List(32);
  final hs = sha512.createSink();
  Uint8List? h, k;
  try {
    // x, the first 32 bytes of h, and Y = x B
    h = _expand(sk, pk);
    final xy = _edVrfH(ell2, pk, alpha, 256);
    final hp = _edVrfPoint(xy);
    final proof = Uint8List(80);
    final pts = Uint8List(96);
    final c = Uint8List(32);
    final s = Uint8List(32);

    // k = SHA-512(prefix || H) modulo L, then Gamma = x H, U = k B and
    // V = k H
    hs.add(h, 32, 64);
    hs.add(hp);
    k = hs.digest().bytes;
    $scReduce(k, k);
    $edVrfPoints(pts, h, k, xy);

    // s = k + c x modulo L, for the challenge c
    final ch = _edVrfChallenge(ell2, pk, hp, pts, pts, 32);
    int i;
    for (i = 0; i < 16; i++) {
      c[i] = ch[i];
      proof[32 + i] = ch[i];
    }
    $scMulAdd(s, c, h, k);
    for (i = 0; i < 32; i++) {
      proof[i] = pts[i];
      proof[48 + i] = s[i];
    }
    return proof;
  } finally {
    hs.dispose();
    wipe(sk);
    if (h != null) wipe(h);
    if (k != null) wipe(k);
  }
}

/// ECVRF_verify of RFC 9381, section 5.3, on edwards25519, with the key
/// validated: the output of the [proof] of the input [alpha] under the
/// [publicKey], 64 bytes, or `null` if the proof is not valid.
///
/// Throws [ArgumentError] if [publicKey] is not the canonical 32-byte
/// encoding of a point on the curve, or is one of small order.
Uint8List? $edVrfVerify(
  bool ell2,
  List<int> publicKey,
  List<int> alpha,
  List<int> proof,
) {
  final pk = validateLength('publicKey', publicKey, 32);
  // a point of small order is the one that validating a key refuses
  _encoding(pk, 'publicKey');
  final pi = Uint8List(80);
  final c = Uint8List(32);
  final s = Uint8List(32);
  if (proof.length != 80 || !_edVrfDecode(pi, c, s, proof)) {
    // the key is one to refuse whatever the proof is
    if ($edDecode(pk) == null) _offCurve('publicKey');
    return null;
  }
  final xy = _edVrfH(ell2, pk, alpha, 256);
  final hp = _edVrfPoint(xy);

  // U = s B - c Y, V = s H - c Gamma, and 8 Gamma, for the cofactor 8
  final pts = Uint8List(96);
  final r = $edVrfCheck(pts, s, c, pk, pi, xy);
  if (r == 1) _offCurve('publicKey');
  if (r != 0) return null;
  final ch = _edVrfChallenge(ell2, pk, hp, pi, pts, 0);
  int diff = 0;
  for (int i = 0; i < 16; i++) {
    diff |= ch[i] ^ c[i];
  }
  if (diff != 0) return null;
  return _edVrfBeta(ell2, pts, 64);
}

/// ECVRF_proof_to_hash of RFC 9381, section 5.2, on edwards25519: the
/// output of the [proof], 64 bytes, which is that of its input only if the
/// proof is one that [$edVrfProve] made or [$edVrfVerify] took.
///
/// Throws [ArgumentError] if [proof] is not 80 bytes, or not the encoding
/// of a point on the curve, then 16 bytes, then a number below L.
Uint8List $edVrfHash(bool ell2, List<int> proof) {
  if (proof.length != 80) {
    lengthError('proof', proof.length, {80});
  }
  final pi = Uint8List(80);
  final g8 = Uint8List(64);
  if (!_edVrfDecode(pi, Uint8List(32), Uint8List(32), proof) ||
      !$edVrfClear(g8, pi)) {
    throw ArgumentError(
        'not a point, a challenge and a number below L', 'proof');
  }
  return _edVrfBeta(ell2, _edVrfPoint(g8), 0);
}

/// ECVRF_encode_to_curve of RFC 9381, section 5.4.1, on edwards25519: the
/// encoding of H of the input [alpha] under the public key [pk]; with
/// try-and-increment, in at most [tries] hashes. A hook for the tests.
///
/// Throws [StateError] if no hash of the [tries] gives a point.
Uint8List $edVrfH(bool ell2, List<int> pk, List<int> alpha, int tries) =>
    _edVrfPoint(_edVrfH(ell2, validateLength('pk', pk, 32), alpha, tries));

/// encode_to_curve of the suite edwards25519_XMD:SHA-512_ELL2_NU_ of RFC
/// 9380, section 8.5: the encoding of the point of the message [msg] under
/// the tag [dst]. A hook for the tests.
Uint8List $edEll2(List<int> msg, List<int> dst) {
  final xy = Uint8List(64);
  $edVrfEll2(xy, _edVrfField(expandMessageXmd(sha512, 128, [msg], dst, 48)));
  return _edVrfPoint(xy);
}

/// The encoding of RFC 8032, section 5.1.2, of the point whose affine x and
/// y are the 64 bytes [xy], 32 little-endian bytes each, as the kernel
/// writes a point that it reads again: y, with the low bit of x as bit 255.
Uint8List _edVrfPoint(Uint8List xy) {
  final out = Uint8List(32);
  for (int i = 0; i < 32; i++) {
    out[i] = xy[32 + i];
  }
  out[31] |= (xy[0] & 1) << 7;
  return out;
}

/// The first steps of ECVRF_decode_proof of RFC 9381, section 5.4.4, for
/// the 80 bytes of [proof]: copies them to [pi], whose first 32 are Gamma,
/// c to the first 16 bytes of [c] and s to [s]. Returns whether Gamma is an
/// encoding that a point may have and s is below L; the kernel then tells
/// whether Gamma is a point.
bool _edVrfDecode(Uint8List pi, Uint8List c, Uint8List s, List<int> proof) {
  int i;
  for (i = 0; i < 80; i++) {
    pi[i] = proof[i];
  }
  for (i = 0; i < 16; i++) {
    c[i] = pi[32 + i];
  }
  for (i = 0; i < 32; i++) {
    s[i] = pi[48 + i];
  }
  return _belowL(s) && _edVrfEncoding(pi);
}

/// Whether the first 32 bytes of [s] are an encoding that RFC 8032, section
/// 5.1.3, decodes when its y is that of a point: a y below p, and not the
/// sign bit with an x of 0, which a y of 1 or of p - 1 has.
bool _edVrfEncoding(Uint8List s) {
  if (!_canonical(s)) return false;
  int one = s[0] ^ 1, minus = s[0] ^ 0xec;
  for (int i = 1; i < 31; i++) {
    one |= s[i];
    minus |= s[i] ^ 0xff;
  }
  one |= s[31] ^ 0x80;
  minus |= s[31] ^ 0xff;
  return one != 0 && minus != 0;
}

/// ECVRF_challenge_generation of RFC 9381, section 5.4.3: the hash of the
/// five encoded points Y, H, Gamma, U and V, of which the first 16 bytes
/// are the challenge. Gamma is the first 32 bytes of [gamma], and U then V
/// the 64 bytes of [uv] from [o].
Uint8List _edVrfChallenge(
  bool ell2,
  Uint8List pk,
  Uint8List hp,
  Uint8List gamma,
  Uint8List uv,
  int o,
) {
  final d = sha512.createSink();
  d.add([ell2 ? 4 : 3, 2]);
  d.add(pk);
  d.add(hp);
  d.add(gamma, 0, 32);
  d.add(uv, o, o + 64);
  d.add(const [0]);
  return d.digest().bytes;
}

/// The output of a proof: the hash of the 32 bytes of [g8] from [o], the
/// encoding of 8 times its Gamma (RFC 9381, section 5.2).
Uint8List _edVrfBeta(bool ell2, Uint8List g8, int o) {
  final d = sha512.createSink();
  d.add([ell2 ? 4 : 3, 3]);
  d.add(g8, o, o + 32);
  d.add(const [0]);
  return d.digest().bytes;
}

/// ECVRF_encode_to_curve of RFC 9381, section 5.4.1: H of the input
/// [alpha], salted with the public key [pk], as its affine x then y, 64
/// bytes, of which [_edVrfPoint] makes the encoding.
///
/// With [ell2], H is encode_to_curve of RFC 9380 for the key then the
/// input. Otherwise it is try-and-increment: 8 times the point of the first
/// hash of the suite, the key, the input and a counter whose first 32 bytes
/// encode a point that is not of small order; each hash is one with a
/// chance of a half, and the [tries] are 256, as the counter is one byte.
///
/// Throws [StateError] if no hash of the [tries] gives a point.
Uint8List _edVrfH(bool ell2, Uint8List pk, List<int> alpha, int tries) {
  final out = Uint8List(64);
  if (ell2) {
    final ub = expandMessageXmd(sha512, 128, [pk, alpha], _edVrfDst, 48);
    $edVrfEll2(out, _edVrfField(ub));
    return out;
  }
  final d = sha512.createSink();
  for (int ctr = 0; ctr < tries; ctr++) {
    d.reset();
    d.add(const [3, 1]);
    d.add(pk);
    d.add(alpha);
    d.add([ctr, 0]);
    final x = d.digest().bytes;
    // 8 P is the neutral point exactly when P is of small order, and the
    // encodings with the sign bit and an x of 0 are among those
    if (_canonical(x) && !_smallOrder(x) && $edVrfClear(out, x)) return out;
  }
  throw StateError('No point in $tries hashes');
}

/// hash_to_field of RFC 9380, section 5.2, for one element of the field of
/// edwards25519: the 48 bytes [ub], a big-endian number, modulo p, as 32
/// little-endian bytes below 2^255, which may be p or more by less than 19.
///
/// With lo the low 32 bytes and hi the high 16, the number is lo + 38 hi
/// modulo p, as 2^256 is 38; then twice, what is past bit 254 comes back
/// 19 times, as 2^255 is 19. No branch or index depends on the bytes.
Uint8List _edVrfField(Uint8List ub) {
  final r = Uint8List(32);
  int i, v, carry = 0;
  for (i = 0; i < 32; i++) {
    v = ub[47 - i] + carry;
    if (i < 16) v += 38 * ub[15 - i];
    r[i] = v;
    carry = v >> 8;
  }
  for (int pass = 0; pass < 2; pass++) {
    carry = 19 * ((r[31] >> 7) + 2 * carry);
    r[31] &= 0x7f;
    for (i = 0; i < 32; i++) {
      v = r[i] + carry;
      r[i] = v;
      carry = v >> 8;
    }
  }
  return r;
}
