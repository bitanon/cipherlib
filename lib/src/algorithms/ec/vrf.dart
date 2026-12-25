// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../ec.dart';

// The P-256 suites of ECVRF (RFC 9381, section 5.5), for `ecvrf.dart`:
// ECVRF-P256-SHA256-TAI and ECVRF-P256-SHA256-SSWU, which differ in how they
// hash the input to a point H. A proof is Gamma = x H as a compressed point,
// then the challenge c, 16 bytes, and s = k + c x modulo n, 32 bytes, for
// the private key x and a nonce k of RFC 6979.
//
// Every step on x or k takes [_Curve.mulBase] or [_Curve.mulSecret], which
// read the same places for every scalar. Hashing to H reads only the public
// key and the input: try-and-increment takes a time that depends on them,
// and the map of SSWU none that does.

// The slots of the work list of [_vrfWork], past those of [_Curve.work]
const int _vX = _slots; // the private key x, plain
const int _vK = _slots + 1; // the nonce k, plain
const int _vC = _slots + 2; // the challenge c, plain
const int _vS = _slots + 3; // s of a proof, plain
const int _vH = _slots + 4; // H: X, Y, Z
const int _vG = _slots + 7; // Gamma: x, y, 1
const int _vY = _slots + 10; // the public key Y: x, y, 1
const int _vT = _slots + 13; // 10 values of the SSWU map
const int _vSlots = _slots + 23;

/// HMAC of the nonces: SHA-256 is the hash of both suites
const _vrfMac = HMAC(sha256);

/// (p - 3) / 4, the exponent of sqrt_ratio, in 32-bit words
const _sswuC1 = [
  0xffffffff, 0xffffffff, 0x3fffffff, 0x00000000, 0x00000000, 0x40000000, //
  0xc0000000, 0x3fffffff
];

/// A square root of 10 modulo p, c2 of sqrt_ratio for Z = -10, as 32
/// big-endian bytes
const _sswuC2 = [
  0xda, 0x53, 0x8e, 0x3b, 0xe1, 0xd8, 0x9b, 0x99, 0xc9, 0x78, 0xfc, //
  0x67, 0x51, 0x80, 0xaa, 0xb2, 0x7b, 0x8d, 0x1f, 0xf8, 0x4c, 0x55,
  0xd5, 0xb6, 0x2c, 0xcd, 0x34, 0x27, 0xe4, 0x33, 0xc4, 0x7f,
];

/// The domain separation tag of hashing to the curve in the SSWU suite (RFC
/// 9381, section 5.4.1.2): "ECVRF_", the name of the hash-to-curve suite,
/// then the byte of the VRF suite.
final List<int> _vrfDst = 'ECVRF_P256_XMD:SHA-256_SSWU_NU_\x02'.codeUnits;

/// Makes a P-256 key pair, as [ECDSA.keygen] does.
KeyPair $p256VrfKeygen(List<int>? seed) => _p256.keygen(seed);

/// Returns the uncompressed public key of the P-256 private key [sk].
Uint8List $p256VrfPublic(List<int> sk) => _p256.publicKey(sk);

/// ECVRF_prove of RFC 9381, section 5.1, on P-256: the proof of the input
/// [alpha] under the [privateKey], 81 bytes, with H hashed by the map of
/// SSWU if [sswu], and by try-and-increment if not.
///
/// Throws [ArgumentError] if [privateKey] is not 32 bytes, or not from 1
/// to n - 1.
Uint8List $p256VrfProve(bool sswu, List<int> privateKey, List<int> alpha) {
  const c = _p256;
  final fn = c.fn;
  final l = fn.m.length;
  final s = _vrfWork();
  // Y, H, Gamma, U and V, each a compressed point
  final pts = Uint8List(165);
  final xb = Uint8List(32);
  final h1 = Uint8List(32);
  final kb = Uint8List(32);
  _Nonces? nonces;
  try {
    final k1 = c.at(_sK1), x = c.at(_vX), k = c.at(_vK), cs = c.at(_vC);
    final ax = c.at(_sE0) + 2 * l, ay = ax + l, az = ay + l;
    c.scalar(s, privateKey);
    s.setRange(x, x + l, s, k1);
    $toBytes(xb, 0, 32, s, x, l);
    // Y = x G
    final g = c.base();
    c.mulBase(s, g);
    c.affine(s, ax, ay, az);
    _vrfPoint(s, pts, 0, ax, ay);
    _vrfEncode(s, sswu, pts, alpha, 256);

    // k, of RFC 6979 for the message H: its hash as a number modulo n,
    // which a hash with no more bits than n is below 2 n of
    final d = sha256.createSink();
    d.add(pts, 33, 66);
    final h = d.digest().bytes;
    $fromBytes(s, cs, l, h, 0, 32);
    s.setRange(0, l, s, cs);
    $Mont.csub(s, cs, 0, fn.m);
    $toBytes(h1, 0, 32, s, cs, l);
    nonces = _Nonces(_vrfMac, 32, xb, h1, null);
    nonces.next(c, s, kb);
    s.setRange(k, k + l, s, k1);

    // U = k G, then V = k H and Gamma = x H from one table of H; then
    // Gamma, U and V as compressed points, with one inversion for all
    final acc = c.at(_sAcc), gp = c.at(_vT), l3 = 3 * l;
    c.mulBase(s, g);
    s.setRange(gp + l3, gp + 2 * l3, s, acc);
    _vrfEntry(s, c.at(_sTA), c.at(_vH), false);
    c.table(s, c.at(_sTA));
    c.mulSecret(s);
    s.setRange(gp + 2 * l3, gp + 3 * l3, s, acc);
    s.setRange(k1, k1 + l, s, x);
    c.mulSecret(s);
    s.setRange(gp, gp + l3, s, acc);
    _vrfPoints(s, pts, 66, gp, 3);

    // s = k + c x modulo n, for the challenge c
    final ch = _vrfChallenge(sswu, pts);
    final r2 = c.at(_sR2);
    $fromBytes(s, cs, l, ch, 0, 16);
    c.load(s, r2, fn.r2);
    fn.mul(s, cs, cs, r2);
    fn.mul(s, cs, cs, x);
    fn.add(s, cs, cs, k);
    final proof = Uint8List(81);
    proof.setRange(0, 33, pts, 66);
    proof.setRange(33, 49, ch);
    $toBytes(proof, 49, 32, s, cs, l);
    return proof;
  } finally {
    wipe(s);
    wipe(xb);
    wipe(h1);
    wipe(kb);
    nonces?.dispose();
  }
}

/// ECVRF_verify of RFC 9381, section 5.3, on P-256, with the key validated:
/// the output of the [proof] of the input [alpha] under the [publicKey], 32
/// bytes, or `null` if the proof is not valid.
///
/// Throws [ArgumentError] if [publicKey] is not a SEC 1 point on the curve.
Uint8List? $p256VrfVerify(
  bool sswu,
  List<int> publicKey,
  List<int> alpha,
  List<int> proof,
) {
  const c = _p256;
  final l = c.fn.m.length, l3 = 3 * l;
  final s = _vrfWork();
  final yp = c.at(_vY);
  // a point of SEC 1 is on the curve and not the point at infinity, which
  // is all that validating a key asks where the cofactor is 1
  c.decode(s, yp, publicKey, 'publicKey');
  if (proof.length != 81) return null;
  final pi = Uint8List(81);
  for (int i = 0; i < 81; ++i) {
    pi[i] = proof[i];
  }
  if (!_vrfDecode(s, pi)) return null;
  final pts = Uint8List(165);
  final ax = c.at(_sE0) + 2 * l, ay = ax + l;
  c.plain(s, ax, ay, yp);
  _vrfPoint(s, pts, 0, ax, ay);
  _vrfEncode(s, sswu, pts, alpha, 256);
  pts.setRange(66, 99, pi);

  // U = s G - c Y: s G from the table of G, which takes no doubling, then
  // the 128 bits of c over a table of -Y
  final k1 = c.at(_sK1), k2 = c.at(_sK2);
  final ta = c.at(_sTA), tb = c.at(_sTB);
  final acc = c.at(_sAcc), up = c.at(_vT), vp = up + l3;
  s.setRange(k1, k1 + l, s, c.at(_vS));
  s.setRange(k2, k2 + l, s, c.at(_vC));
  c.mulBase(s, c.base());
  s.setRange(up, vp, s, acc);
  _vrfEntry(s, tb, yp, true);
  _vrfShort(s, up);
  s.setRange(up, vp, s, acc);

  // V = s H - c Gamma
  _vrfEntry(s, ta, c.at(_vH), false);
  _vrfEntry(s, tb, c.at(_vG), true);
  c.mulPublic(s);
  s.setRange(vp, vp + l3, s, acc);
  // the point at infinity, whose Z is 0, has no compressed form of 33 bytes
  if ($Mont.any(s, up + 2 * l, l) == 0 || $Mont.any(s, vp + 2 * l, l) == 0) {
    return null;
  }
  // U and V as compressed points, with one inversion for both
  _vrfPoints(s, pts, 99, up, 2);

  final ch = _vrfChallenge(sswu, pts);
  int diff = 0;
  for (int i = 0; i < 16; ++i) {
    diff |= ch[i] ^ pi[33 + i];
  }
  if (diff != 0) return null;
  return _vrfBeta(sswu, pi);
}

/// ECVRF_proof_to_hash of RFC 9381, section 5.2, on P-256: the output of
/// the [proof], 32 bytes, which is that of its input only if the proof is
/// one that [$p256VrfProve] made or [$p256VrfVerify] took.
///
/// Throws [ArgumentError] if [proof] is not 81 bytes, or not a point on the
/// curve, then 16 bytes, then a number below n.
Uint8List $p256VrfHash(bool sswu, List<int> proof) {
  if (proof.length != 81) {
    lengthError('proof', proof.length, {81});
  }
  final pi = Uint8List(81);
  for (int i = 0; i < 81; ++i) {
    pi[i] = proof[i];
  }
  if (!_vrfDecode(_vrfWork(), pi)) _notProof();
  return _vrfBeta(sswu, pi);
}

/// ECVRF_encode_to_curve of RFC 9381, section 5.4.1, on P-256: H of the
/// input [alpha] under the public key [pk], a compressed point, as a
/// compressed point; with try-and-increment, in at most [tries] hashes. A
/// hook for the tests.
///
/// Throws [StateError] if no hash of the [tries] gives a point.
Uint8List $p256VrfH(bool sswu, List<int> pk, List<int> alpha, int tries) {
  final pts = Uint8List(165);
  for (int i = 0; i < 33; ++i) {
    pts[i] = pk[i];
  }
  _vrfEncode(_vrfWork(), sswu, pts, alpha, tries);
  return pts.sublist(33, 66);
}

/// encode_to_curve of the suite P256_XMD:SHA-256_SSWU_NU_ of RFC 9380,
/// section 8.2: the point of the message [msg] under the tag [dst], as an
/// uncompressed point. A hook for the tests.
Uint8List $p256Sswu(List<int> msg, List<int> dst) {
  const c = _p256;
  final l = c.fp.m.length, l3 = 3 * l;
  final s = _vrfWork();
  final x = c.at(_sE0) + 2 * l;
  _sswu(s, expandMessageXmd(sha256, 64, [msg], dst, 48));
  s.setRange(c.at(_sAcc), c.at(_sAcc) + l3, s, c.at(_vH));
  c.affine(s, x, x + l, x + 2 * l);
  return c.encode(s, x, x + l);
}

/// Returns a new work list of P-256, as [_Curve.work] makes it, with the
/// slots of the VRF after it.
Uint32List _vrfWork() {
  const c = _p256;
  final l = c.fp.m.length;
  final s = Uint32List(l + 2 + _vSlots * l);
  c.load(s, c.at(_sB), c.b);
  s[c.at(_sOne)] = 1;
  return s;
}

/// Writes the compressed SEC 1 point of the plain x at [x] and y at [y] to
/// the 33 bytes of [out] from [o]: 02 or 03 by the low bit of y, then x.
void _vrfPoint(Uint32List s, Uint8List out, int o, int x, int y) {
  out[o] = 2 | (s[y] & 1);
  $toBytes(out, o + 1, 32, s, x, _p256.fp.m.length);
}

/// Writes the [n] points (X, Y, Z) from [p], at most 4 and none the point
/// at infinity, to [pts] from [o] as compressed points of 33 bytes each,
/// with one inversion for all: of the product of their Z, from which the
/// inverse of each comes back by the products before it, from the last
/// point down. It writes over the slots of [_sE0].
void _vrfPoints(Uint32List s, Uint8List pts, int o, int p, int n) {
  const c = _p256;
  final f = c.fp;
  final l = f.m.length, l3 = 3 * l;
  final one = c.at(_sOne);
  final inv = c.at(_sE0), u = inv + l, x = u + l, y = x + l, m = y + l;
  int i, q;
  // m[i] = Z0 ... Zi
  s.setRange(m, m + l, s, p + 2 * l);
  for (i = 1; i < n; ++i) {
    f.mul(s, m + i * l, m + (i - 1) * l, p + i * l3 + 2 * l);
  }
  // inv = 1 / (Z0 ... Zi), and u = 1 / Zi
  c.load(s, inv, c.one);
  f.pow(s, inv, m + (n - 1) * l, c.pInv, c.at(_sPow));
  for (i = n - 1; i >= 0; --i) {
    q = p + i * l3;
    if (i > 0) {
      f.mul(s, u, inv, m + (i - 1) * l);
      f.mul(s, inv, inv, q + 2 * l);
    } else {
      s.setRange(u, u + l, s, inv);
    }
    f.mul(s, x, q, u);
    f.mul(s, y, q + l, u);
    f.mul(s, x, x, one);
    f.mul(s, y, y, one);
    _vrfPoint(s, pts, o + 33 * i, x, y);
  }
}

/// Writes the point at [p], or its negation if [negate], (X, -Y, Z), to
/// entry 1 of the table at [t], and zeros to its entry 0, whose X and Z
/// [_Curve.table] needs at zero.
void _vrfEntry(Uint32List s, int t, int p, bool negate) {
  const c = _p256;
  final l = c.fp.m.length, l3 = 3 * l;
  for (int j = 0; j < l3; ++j) {
    s[t + j] = 0;
  }
  s.setRange(t + l3, t + 2 * l3, s, p);
  // 0 - Y, with X of entry 0 as the 0
  if (negate) c.fp.sub(s, t + l3 + l, t, t + l3 + l);
}

/// Sets [_sAcc] to c Q plus the point at [p], for the challenge c at
/// [_sK2], of 128 bits, and Q at entry 1 of the table at [_sTB]: a doubling
/// for each bit of c, from the top, and an addition for each digit of
/// [_Curve.slide] other than 0, about one in six, over the table of
/// [_Curve.odd]. That is half the work of a scalar of 256 bits. c is
/// public: a digit indexes the table.
void _vrfShort(Uint32List s, int p) {
  const c = _p256;
  final l = c.fp.m.length, l3 = 3 * l;
  final a = c.at(_sAcc), t = c.at(_sTB);
  final r = Int8List(c.bits + 1);
  c.odd(s, t);
  c.slide(r, 0, s, c.at(_sK2), 4);
  // the point at infinity, (0, 1, 0), until the first digit
  for (int j = 0; j < l3; ++j) {
    s[a + j] = 0;
  }
  c.load(s, a + l, c.one);
  bool live = false;
  // c is below 2^128, so no digit is above the one of 2^128
  for (int i = 128; i >= 0; --i) {
    if (live) c.dbl(s, a, a);
    final d = r[i];
    if (d == 0) continue;
    final e = t + (d > 0 ? d : -d - 1) * l3;
    if (live) {
      c.add(s, a, a, e);
    } else {
      s.setRange(a, a + l3, s, e);
      live = true;
    }
  }
  c.add(s, a, a, p);
}

/// ECVRF_decode_proof of RFC 9381, section 5.4.4, for the 81 bytes [pi]:
/// sets [_vG] to Gamma, [_vC] to c and [_vS] to s, and returns whether
/// Gamma is a compressed point on the curve and s is below n.
bool _vrfDecode(Uint32List s, Uint8List pi) {
  const c = _p256;
  final l = c.fp.m.length;
  final gp = c.at(_vG), sv = c.at(_vS);
  final tag = pi[0];
  if ((tag | 1) != 3) return false;
  $fromBytes(s, gp, l, pi, 1, 32);
  if ($Mont.less(s, gp, c.fp.m) == 0 || !c.lift(s, gp, tag)) return false;
  $fromBytes(s, c.at(_vC), l, pi, 33, 16);
  $fromBytes(s, sv, l, pi, 49, 32);
  return $Mont.less(s, sv, c.fn.m) == 1;
}

/// Throws the [ArgumentError] of bytes that are not a proof.
Never _notProof() => throw ArgumentError(
    'not a point, a challenge and a number below n', 'proof');

/// ECVRF_challenge_generation of RFC 9381, section 5.4.3: the hash of the
/// five compressed points of [pts], Y, H, Gamma, U and V, of which the
/// first 16 bytes are the challenge.
Uint8List _vrfChallenge(bool sswu, Uint8List pts) {
  final d = sha256.createSink();
  d.add([sswu ? 2 : 1, 2]);
  d.add(pts);
  d.add(const [0]);
  return d.digest().bytes;
}

/// The output of the proof [pi]: the hash of its Gamma (RFC 9381, section
/// 5.2). The cofactor is 1.
Uint8List _vrfBeta(bool sswu, Uint8List pi) {
  final d = sha256.createSink();
  d.add([sswu ? 2 : 1, 3]);
  d.add(pi, 0, 33);
  d.add(const [0]);
  return d.digest().bytes;
}

/// ECVRF_encode_to_curve of RFC 9381, section 5.4.1: sets [_vH] to H of
/// the input [alpha], salted with the public key, the compressed point at
/// the start of [pts], and writes H after it as a compressed point.
///
/// With [sswu], H is encode_to_curve of RFC 9380 for the key then the
/// input. Otherwise it is try-and-increment: the first hash of the suite,
/// the key, the input and a counter that is the x of a point, with the even
/// y; each hash is one with a chance of a half, and the [tries] are 256, as
/// the counter is one byte.
///
/// Throws [StateError] if no hash of the [tries] gives a point.
void _vrfEncode(
  Uint32List s,
  bool sswu,
  Uint8List pts,
  List<int> alpha,
  int tries,
) {
  const c = _p256;
  final f = c.fp;
  final l = f.m.length;
  final h = c.at(_vH);
  final pk = Uint8List.sublistView(pts, 0, 33);
  if (sswu) {
    final a = c.at(_sAcc), x = c.at(_sE0) + 2 * l;
    _sswu(s, expandMessageXmd(sha256, 64, [pk, alpha], _vrfDst, 48));
    s.setRange(a, a + 3 * l, s, h);
    c.affine(s, x, x + l, x + 2 * l);
    _vrfPoint(s, pts, 33, x, x + l);
    return;
  }
  final d = sha256.createSink();
  for (int ctr = 0; ctr < tries; ++ctr) {
    d.reset();
    d.add(const [1, 1]);
    d.add(pk);
    d.add(alpha);
    d.add([ctr, 0]);
    final x = d.digest().bytes;
    $fromBytes(s, h, l, x, 0, 32);
    // string_to_point of 02 then the hash: an x below p, of a point
    if ($Mont.less(s, h, f.m) == 1 && c.lift(s, h, 2)) {
      pts[33] = 2;
      pts.setRange(34, 66, x);
      return;
    }
  }
  throw StateError('No point in $tries hashes');
}

/// All ones if [v], a value of [$Mont.any], is not 0, and 0 if it is, with
/// no branch on it.
@pragma('vm:prefer-inline')
int _vrfAny(int v) {
  v = (v | (v >>> 16)) & 0xFFFF;
  return -((((v - 1) >> 16) & 1) ^ 1) & $lm;
}

/// s[o] = s[a] where [m] is all ones, and stays where it is 0.
void _vrfMove(Uint32List s, int o, int a, int m) {
  final l = _p256.fp.m.length;
  for (int j = 0; j < l; ++j) {
    final v = s[o + j];
    s[o + j] = v ^ ((s[a + j] ^ v) & m);
  }
}

/// Sets [_vH] to the point of the 48 bytes [ub] of expand_message_xmd, as
/// (X, Y, Z): hash_to_field for one element u, their number modulo p, then
/// the simplified SWU map of RFC 9380, section 6.6.2, by the steps of its
/// appendix F.2, with A = -3, B = b and Z = -10. The map is the whole of
/// the suite: P-256 has no isogeny, and its cofactor is 1.
///
/// No branch or index depends on u: each choice of the map is a move under
/// a mask.
void _sswu(Uint32List s, Uint8List ub) {
  const c = _p256;
  final f = c.fp;
  final l = f.m.length;
  final r2 = c.at(_sR2), one = c.at(_sOne), b = c.at(_sB), h = c.at(_vH);
  final zm = c.at(_sE0), om = zm + l, y1 = om + l, a1 = y1 + l;
  final a2 = a1 + l, a3 = a2 + l, c2 = a3 + l, pl = c2 + l;
  final u = c.at(_vT), t1 = u + l, t2 = t1 + l, t3 = t2 + l, t4 = t3 + l;
  final t5 = t4 + l, t6 = t5 + l, x = t6 + l, y = x + l, z0 = y + l;
  c.load(s, r2, f.r2);

  // u = the 48 bytes modulo p, in Montgomery form: the low 32, below 2 p,
  // plus the high 16 times 2^256, which is R
  $fromBytes(s, a1, l, ub, 16, 32);
  s.setRange(0, l, s, a1);
  $Mont.csub(s, a1, 0, f.m);
  f.mul(s, a1, a1, r2);
  $fromBytes(s, u, l, ub, 0, 16);
  f.mul(s, u, u, r2);
  f.mul(s, u, u, r2);
  f.add(s, u, u, a1);
  f.mul(s, pl, u, one);
  final su = s[pl] & 1;

  // 0, Z = -10, 1 and c2 = sqrt(-Z), in Montgomery form
  for (int j = 0; j < l; ++j) {
    s[z0 + j] = 0;
    s[zm + j] = 0;
  }
  s[zm] = 10;
  f.mul(s, zm, zm, r2);
  f.sub(s, zm, z0, zm);
  c.load(s, om, c.one);
  $fromBytes(s, c2, l, _sswuC2, 0, 32);
  f.mul(s, c2, c2, r2);

  // steps 1 to 17; A times a value is 0 minus three of it
  f.mul(s, t1, u, u);
  f.mul(s, t1, t1, zm);
  f.mul(s, t2, t1, t1);
  f.add(s, t2, t2, t1);
  f.add(s, t3, t2, om);
  f.mul(s, t3, t3, b);
  f.sub(s, t4, z0, t2);
  _vrfMove(s, t4, zm, ~_vrfAny($Mont.any(s, t2, l)) & $lm);
  f.add(s, t5, t4, t4);
  f.add(s, t5, t5, t4);
  f.sub(s, t4, z0, t5);
  f.mul(s, t2, t3, t3);
  f.mul(s, t6, t4, t4);
  f.add(s, t5, t6, t6);
  f.add(s, t5, t5, t6);
  f.sub(s, t5, z0, t5);
  f.add(s, t2, t2, t5);
  f.mul(s, t2, t2, t3);
  f.mul(s, t6, t6, t4);
  f.mul(s, t5, t6, b);
  f.add(s, t2, t2, t5);
  f.mul(s, x, t1, t3);

  // step 18, sqrt_ratio(tv2, tv6) for p = 3 mod 4 (appendix F.2.1.2): y1 is
  // a root of tv2 / tv6 if it has one, and of Z tv2 / tv6 otherwise
  f.mul(s, a1, t6, t6);
  f.mul(s, a2, t2, t6);
  f.mul(s, a1, a1, a2);
  c.load(s, y1, c.one);
  f.pow(s, y1, a1, _sswuC1, c.at(_sPow));
  f.mul(s, y1, y1, a2);
  f.mul(s, a3, y1, y1);
  f.mul(s, a3, a3, t6);
  f.sub(s, a3, a3, t2);
  final square = ~_vrfAny($Mont.any(s, a3, l)) & $lm;
  f.mul(s, a1, y1, c2);
  _vrfMove(s, y1, a1, ~square & $lm);

  // steps 19 to 24: x and y of the first candidate if it is on the curve,
  // and of the second otherwise, with the sign of u on y
  f.mul(s, y, t1, u);
  f.mul(s, y, y, y1);
  _vrfMove(s, x, t3, square);
  _vrfMove(s, y, y1, square);
  f.mul(s, pl, y, one);
  f.sub(s, a1, z0, y);
  _vrfMove(s, y, a1, -(su ^ (s[pl] & 1)) & $lm);

  // step 25, x / tv4, as the projective (x, y tv4, tv4)
  s.setRange(h, h + l, s, x);
  f.mul(s, h + l, y, t4);
  s.setRange(h + 2 * l, h + 3 * l, s, t4);
}
