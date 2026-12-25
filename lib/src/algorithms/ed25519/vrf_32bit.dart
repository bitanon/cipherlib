// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../x25519/arith_32bit.dart';

// JS-safe mirror of `vrf_64bit.dart` beside it: the curve arithmetic of
// ECVRF on edwards25519 (RFC 9381) on the sixteen 16-bit limbs of the
// X25519 web twin, of which this is a part. Any change to the math here
// needs the same change there. It keeps the way of the Ed25519 web twin:
// the one addition of [_edAdd], a ladder of 255 steps with swaps under a
// mask for a secret scalar, and a double multiply one bit at a time for
// public ones. The VM twin's windows, its comb and its one inversion for
// the points of a call are unmeasured here.
//
// Each operand of [_mul] is a sum or difference of up to 3 carried
// elements, or 2 * u^2 + 1, whose columns stay below 2^45.

/// 2^((p + 3) / 8), c2 of the Elligator 2 map of curve25519 (RFC 9380,
/// appendix G.2.1), in limbs
const _ell2C2 = [
  0xa0b1, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43, //
  0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83,
];

/// The square root of -486664 that is even, c1 of the map to edwards25519
/// (RFC 9380, appendix G.2.2), in limbs
const _ell2C1 = [
  0x7e06, 0xff45, 0x04aa, 0xcc6e, 0x1a82, 0x4b7d, 0xd3d1, 0xc5a1, //
  0x4f7e, 0x03fc, 0x08dc, 0xd27b, 0x06bb, 0x60a0, 0xedf4, 0x0f26,
];

/// Writes 8 * P to the 64 bytes of [out], as its affine x then y, 32 bytes
/// each, for the point P that the first 32 bytes of [s] encode, and returns
/// true; or returns false if no x has the y of [s]. 8 is the cofactor of
/// the curve: the result is in the group of the base point, and is the
/// neutral point exactly when P is of small order. [out] is not [s].
bool $edVrfClear(Uint8List out, Uint8List s) {
  final p = _point();
  final t = _scratch();
  final d2 = Int32List.fromList(_d2);
  final buf = Uint8List(32);
  // [_decode] gives -P: P has the other x
  if (!_decode(p[0], p[1], s, t, buf)) return false;
  _negate(p[0], p[0]);
  p[2][0] = 1;
  _mul(p[3], p[0], p[1]);
  _edAdd(p, p, t, d2);
  _edAdd(p, p, t, d2);
  _edAdd(p, p, t, d2);
  _edAffine(out, p, t, buf);
  return true;
}

/// Writes the encodings of Gamma = [x] * H, U = [k] * B and V = [k] * H,
/// the three points of a proof, to the 96 bytes of [out], 32 bytes each:
/// for scalars [x] and [k] of 32 bytes below 2^255, and the point H whose
/// affine x and y are the 64 bytes [h], as [$edVrfClear] writes them.
///
/// Each multiple of H is the ladder of [$edBase] from H: 255 steps for
/// every scalar, with swaps under a mask, so no branch or index depends on
/// [x] or [k]. It zeroes every buffer it makes.
void $edVrfPoints(Uint8List out, Uint8List x, Uint8List k, Uint8List h) {
  final a = _point();
  final q = _point();
  final hp = _point();
  final s = _scratch();
  final d2 = Int32List.fromList(_d2);
  final buf = Uint8List(32);
  int i;
  _edRead(hp, h, buf);
  _ladder(a, q, hp, x, s, d2);
  _edEncode(out, 0, a, s, buf);
  $edBase(buf, k);
  for (i = 0; i < 32; i++) {
    out[32 + i] = buf[i];
  }
  _ladder(a, q, hp, k, s, d2);
  _edEncode(out, 64, a, s, buf);
  for (i = 0; i < 4; i++) {
    _zero(a[i]);
    _zero(q[i]);
  }
  for (i = 0; i < 9; i++) {
    _zero(s[i]);
  }
}

/// Sets [a] to [k] * P, for the first 32 bytes of [k] as a number below
/// 2^255 and the point [p], with [q] and the 9 elements of [s] as scratch:
/// the ladder of [$edBase] from P.
void _ladder(List<Int32List> a, List<Int32List> q, List<Int32List> p,
    Uint8List k, List<Int32List> s, Int32List d2) {
  int i, b;
  for (i = 0; i < 4; i++) {
    _zero(a[i]);
    _set(q[i], p[i]);
  }
  a[1][0] = 1;
  a[2][0] = 1;
  for (i = 254; i >= 0; i--) {
    b = (k[i >> 3] >> (i & 7)) & 1;
    _cswapPoint(a, q, b);
    _edAdd(q, a, s, d2);
    _edAdd(a, a, s, d2);
    _cswapPoint(a, q, b);
  }
}

/// Writes the encodings of U = [s] * B - [c] * Y, V = [s] * H - [c] * Gamma
/// and 8 * Gamma, the three points that a verification hashes, to the 96
/// bytes of [out], 32 bytes each, and returns 0; or returns 1 if no x has
/// the y of [pk], the 32 bytes of Y, and 2 if none has that of the first 32
/// bytes of [gamma]. [s] is a scalar of 32 bytes below 2^253, [c] one below
/// 2^128, and H the point whose affine x and y are the 64 bytes [h], as
/// [$edVrfClear] writes them.
///
/// U and V are each the double multiply of [$edVerify], which reads only
/// public values, a bit at a time from bit 252.
int $edVrfCheck(Uint8List out, Uint8List s, Uint8List c, Uint8List pk,
    Uint8List gamma, Uint8List h) {
  final r = _point();
  final a = _point();
  final an = _point();
  final ny = _point();
  final ng = _point();
  final t = _scratch();
  final d2 = Int32List.fromList(_d2);
  final buf = Uint8List(32);

  // -Y and -Gamma, which [_decode] gives, each with z = 1
  if (!_decode(ny[0], ny[1], pk, t, buf)) return 1;
  if (!_decode(ng[0], ng[1], gamma, t, buf)) return 2;
  ny[2][0] = 1;
  _mul(ny[3], ny[0], ny[1]);
  ng[2][0] = 1;
  _mul(ng[3], ng[0], ng[1]);

  // U from B and -Y, then V from H and -Gamma
  _set(a[0], _bx);
  _set(a[1], _by);
  a[2][0] = 1;
  _mul(a[3], a[0], a[1]);
  _double(r, s, a, c, ny, an, t, d2);
  _edEncode(out, 0, r, t, buf);
  _edRead(a, h, buf);
  _double(r, s, a, c, ng, an, t, d2);
  _edEncode(out, 32, r, t, buf);

  // 8 * Gamma, from -Gamma
  _negate(ng[0], ng[0]);
  _mul(ng[3], ng[0], ng[1]);
  _edAdd(ng, ng, t, d2);
  _edAdd(ng, ng, t, d2);
  _edAdd(ng, ng, t, d2);
  _edEncode(out, 64, ng, t, buf);
  return 0;
}

/// Sets [r] to [s] * A - [c] * Q, for scalars of 32 bytes below 2^253, the
/// point A in [a] and -Q in [nq], with [an] and the 9 elements of [t] as
/// scratch: a bit at a time from bit 252, a doubling, then the addition of
/// A, -Q or A - Q, as the bits of [s] and [c] pick.
void _double(List<Int32List> r, Uint8List s, List<Int32List> a, Uint8List c,
    List<Int32List> nq, List<Int32List> an, List<Int32List> t, Int32List d2) {
  int i, bs, bc;
  for (i = 0; i < 4; i++) {
    _set(an[i], a[i]);
    _zero(r[i]);
  }
  _edAdd(an, nq, t, d2);

  // From the neutral point (0, 1, 1, 0)
  r[1][0] = 1;
  r[2][0] = 1;
  for (i = 252; i >= 0; i--) {
    _edAdd(r, r, t, d2);
    bs = (s[i >> 3] >> (i & 7)) & 1;
    bc = (c[i >> 3] >> (i & 7)) & 1;
    if (bs != 0) {
      _edAdd(r, bc != 0 ? an : a, t, d2);
    } else if (bc != 0) {
      _edAdd(r, nq, t, d2);
    }
  }
}

/// Writes 8 * Q to the 64 bytes of [out], as its affine x then y, 32 bytes
/// each, for the point Q of the Elligator 2 map of the field element u, the
/// 255 low bits of the 32 bytes [r]: map_to_curve and clear_cofactor of the
/// suite edwards25519_XMD:SHA-512_ELL2_NU_ (RFC 9380, section 8.5), by the
/// steps of its appendices G.2.1 and G.2.2.
///
/// No branch or index depends on u: each choice of the map is a move under
/// a mask.
void $edVrfEll2(Uint8List out, Uint8List r) {
  final p = _point();
  final s = _scratch();
  final u = Int32List(16);
  final tv1 = Int32List(16);
  final tv2 = Int32List(16);
  final tv3 = Int32List(16);
  final xd = Int32List(16);
  final x1n = Int32List(16);
  final gxd = Int32List(16);
  final gx1 = Int32List(16);
  final y11 = Int32List(16);
  final y12 = Int32List(16);
  final x2n = Int32List(16);
  final y21 = Int32List(16);
  final y22 = Int32List(16);
  final gx2 = Int32List(16);
  final k = Int32List(16);
  final i1 = Int32List.fromList(_sqrtM1);
  final d2 = Int32List.fromList(_d2);
  final buf = Uint8List(32);
  int e1, e2, e3, e4, e;

  // steps 1 to 10: x1 = x1n / xd = -J / (1 + 2 * u^2), and gx1 / gxd the
  // curve's x^3 + J * x^2 + x of it, with J = 486662 = 7 * 2^16 + 0x6d06
  _fromBytes(u, r);
  _sq(tv1, u);
  _add(tv1, tv1, tv1);
  _set(xd, tv1);
  xd[0] += 1;
  k[0] = 0x6d06;
  k[1] = 7;
  _negate(x1n, k);
  _sq(tv2, xd);
  _mul(gxd, tv2, xd);
  _mul(gx1, tv1, k);
  _mul(gx1, gx1, x1n);
  _add(gx1, gx1, tv2);
  _mul(gx1, gx1, x1n);

  // steps 11 to 22: y1, a root of gx1 / gxd if it is a square
  _sq(tv3, gxd);
  _sq(tv2, tv3);
  _mul(tv3, tv3, gxd);
  _mul(tv3, tv3, gx1);
  _mul(tv2, tv2, tv3);
  _pow250(s[1], s[0], tv2, s[2], s[3]);
  _sq(s[1], s[1]);
  _sq(s[1], s[1]);
  _mul(y11, s[1], tv2); // tv2^((p - 5) / 8)
  _mul(y11, y11, tv3);
  _mul(y12, y11, i1);
  _sq(tv2, y11);
  _mul(tv2, tv2, gxd);
  e1 = _equal(tv2, gx1, s, buf);
  _cmove(y12, y11, e1);

  // steps 23 to 31: x2 = x2n / xd = 2 * u^2 * x1, and y2, a root of gx2 /
  // gxd, which is a square if gx1 / gxd is not
  _mul(x2n, x1n, tv1);
  _mul(y21, y11, u);
  _mul(y21, y21, Int32List.fromList(_ell2C2));
  _mul(y22, y21, i1);
  _mul(gx2, gx1, tv1);
  _sq(tv2, y21);
  _mul(tv2, tv2, gxd);
  e2 = _equal(tv2, gx2, s, buf);
  _cmove(y22, y21, e2);

  // steps 32 to 38: the point of x1 if its y1 is a root, else that of x2,
  // with the y whose sign is 1 for x1 and 0 for x2
  _sq(tv2, y12);
  _mul(tv2, tv2, gxd);
  e3 = _equal(tv2, gx1, s, buf);
  _cmove(x2n, x1n, e3);
  _cmove(y22, y12, e3);
  _toBytes(buf, y22, s[0], s[1]);
  e4 = buf[0] & 1;
  _negate(s[2], y22);
  _cmove(y22, s[2], e3 ^ e4);

  // The point (x2n / xd, y22) of curve25519 as (xn / xd, yn / yd) on
  // edwards25519 (appendix G.2.2): xn / xd = c1 * x / y, and yn / yd =
  // (x - 1) / (x + 1); the neutral point where a denominator is 0
  _mul(tv1, x2n, Int32List.fromList(_ell2C1));
  _mul(tv2, xd, y22);
  _sub(y11, x2n, xd);
  _add(y12, x2n, xd);
  _mul(tv3, tv2, y12);
  e = ((_toBytes(buf, tv3, s[0], s[1]) - 1) >> 16) & 1;
  _zero(k);
  _cmove(tv1, k, e);
  k[0] = 1;
  _cmove(tv2, k, e);
  _cmove(y11, k, e);
  _cmove(y12, k, e);

  // (X, Y, Z, T) = (xn * yd, yn * xd, xd * yd, xn * yn), then 8 times it
  _mul(p[0], tv1, y12);
  _mul(p[1], y11, tv2);
  _mul(p[2], tv2, y12);
  _mul(p[3], tv1, y11);
  _edAdd(p, p, s, d2);
  _edAdd(p, p, s, d2);
  _edAdd(p, p, s, d2);
  _edAffine(out, p, s, buf);
}

/// Sets [p] to the point whose affine x and y are the 64 bytes [h], with
/// z = 1. [buf] is 32 bytes of scratch.
void _edRead(List<Int32List> p, Uint8List h, Uint8List buf) {
  _fromBytes(p[0], h);
  for (int i = 0; i < 32; i++) {
    buf[i] = h[32 + i];
  }
  _fromBytes(p[1], buf);
  _zero(p[2]);
  p[2][0] = 1;
  _mul(p[3], p[0], p[1]);
}

/// Writes the affine x = X / Z then y = Y / Z of the point [p] to the 64
/// bytes of [out], 32 bytes each. [s] holds 9 scratch elements, and [buf]
/// 32 bytes.
void _edAffine(
    Uint8List out, List<Int32List> p, List<Int32List> s, Uint8List buf) {
  _invert(s[0], p[2], s[1], s[2], s[3], s[4]);
  _mul(s[5], p[0], s[0]);
  _mul(s[6], p[1], s[0]);
  _toBytes(out, s[5], s[7], s[8]);
  _toBytes(buf, s[6], s[7], s[8]);
  for (int i = 0; i < 32; i++) {
    out[32 + i] = buf[i];
  }
}

/// Writes the encoding of the point [p] to the 32 bytes of [out] from [o]:
/// y = Y / Z, with the low bit of x = X / Z as bit 255. [s] holds 9 scratch
/// elements, and [buf] 32 bytes.
void _edEncode(
    Uint8List out, int o, List<Int32List> p, List<Int32List> s, Uint8List buf) {
  _invert(s[0], p[2], s[1], s[2], s[3], s[4]);
  _mul(s[5], p[0], s[0]);
  _mul(s[6], p[1], s[0]);
  _toBytes(buf, s[5], s[7], s[8]);
  final int b = buf[0] & 1;
  _toBytes(buf, s[6], s[7], s[8]);
  buf[31] |= b << 7;
  for (int i = 0; i < 32; i++) {
    out[o + i] = buf[i];
  }
}

/// o = -a, limb by limb. [o] may be [a].
void _negate(Int32List o, Int32List a) {
  for (int i = 0; i < 16; i++) {
    o[i] = -a[i];
  }
}

/// 1 if [f] and [g] are the same element of the field, and 0 if not, with
/// no branch on them. [s] holds scratch elements, and [buf] 32 bytes.
int _equal(Int32List f, Int32List g, List<Int32List> s, Uint8List buf) {
  _sub(s[0], f, g);
  // the OR of the limbs is below 2^16, and 0 only for 0
  return ((_toBytes(buf, s[0], s[1], s[2]) - 1) >> 16) & 1;
}

/// f = g if [b] is 1, and stays if it is 0, without a branch on [b].
void _cmove(Int32List f, Int32List g, int b) {
  final int m = -b;
  for (int i = 0; i < 16; i++) {
    f[i] ^= m & (f[i] ^ g[i]);
  }
}
