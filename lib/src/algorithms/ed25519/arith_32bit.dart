// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../x25519/arith_32bit.dart';

// JS-safe mirror of `arith_64bit.dart` beside it: Ed25519's curve arithmetic
// on the sixteen 16-bit limbs of the X25519 web twin, of which this is a
// part. Any change to the math here needs the same change there. It keeps
// TweetNaCl's way: one addition, which also doubles; a ladder of 255 steps
// with swaps under a mask for k * B; and for verification, a double
// multiply one bit at a time. The VM twin's comb and windows are unmeasured
// here. Each operand of [_mul] is a sum or difference of up to 3 carried
// elements, as in TweetNaCl, whose columns stay below 2^45.

/// d = -121665 / 121666 of the curve, 2 * d, and a square root of -1, in
/// limbs
const _d = [
  0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070, //
  0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203,
];
const _d2 = [
  0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0, //
  0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406,
];
const _sqrtM1 = [
  0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43, //
  0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83,
];

/// The base point B of RFC 8032, section 5.1, as its affine x and y
const _bx = [
  0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c, //
  0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169,
];
const _by = [
  0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, //
  0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
];

/// Writes the encodings of [k1] * B to [out1] and of [k2] * B to [out2], as
/// [$edBase] writes each: the VM twin shares one inversion between them.
void $edBase2(Uint8List out1, Uint8List k1, Uint8List out2, Uint8List k2) {
  $edBase(out1, k1);
  $edBase(out2, k2);
}

/// Writes the encoding of [k] * B, B the base point of RFC 8032, to the 32
/// bytes of [out], for a scalar [k] of 32 bytes below 2^255. The ladder
/// runs 255 steps for every scalar and swaps with a mask, so no branch or
/// index depends on [k]. It zeroes every buffer it makes.
void $edBase(Uint8List out, Uint8List k) {
  final p = _point();
  final q = _point();
  final s = _scratch();
  final d2 = Int32List.fromList(_d2);
  int i, b;
  _set(q[0], _bx);
  _set(q[1], _by);
  q[2][0] = 1;
  _mul(q[3], q[0], q[1]);
  p[1][0] = 1;
  p[2][0] = 1;
  for (i = 254; i >= 0; i--) {
    b = (k[i >> 3] >> (i & 7)) & 1;
    _cswapPoint(p, q, b);
    _edAdd(q, p, s, d2);
    _edAdd(p, p, s, d2);
    _cswapPoint(p, q, b);
  }
  // y = Y / Z, with the low bit of x = X / Z as bit 255
  _invert(s[0], p[2], s[1], s[2], s[3], s[4]);
  _mul(s[5], p[0], s[0]);
  _mul(s[6], p[1], s[0]);
  _toBytes(out, s[5], s[7], s[8]);
  b = out[0] & 1;
  _toBytes(out, s[6], s[7], s[8]);
  out[31] |= b << 7;
  for (i = 0; i < 4; i++) {
    _zero(p[i]);
    _zero(q[i]);
  }
  for (i = 0; i < 9; i++) {
    _zero(s[i]);
  }
}

/// Returns -P, the negation of the point P that the 32 bytes [s] encode, as
/// 32 limbs: those of x, then those of y, with z = 1. Returns null if no x
/// has the y of [s]. The caller has checked that y is below p, and that P
/// is not of small order, so x is not 0.
Int32List? $edDecode(Uint8List s) {
  final p = Int32List(32);
  final x = Int32List(16);
  final y = Int32List(16);
  if (!_decode(x, y, s, _scratch(), Uint8List(32))) return null;
  for (int i = 0; i < 16; i++) {
    p[i] = x[i];
    p[16 + i] = y[i];
  }
  return p;
}

/// Returns whether [s] * B - [k] * A - R is of small order, which is the
/// check of libsodium's verification: [negA] is -A as [$edDecode] gives it,
/// [r] the 32 bytes of R, and [s] and [k] scalars of 32 bytes below L.
/// Returns false if R does not decode. The caller has checked that R's y is
/// below p and that R is not of small order.
///
/// It is one double multiply, a bit at a time from bit 252: a doubling,
/// then the addition of B, -A or B - A, as the bits of [s] and [k] pick.
bool $edVerify(Int32List negA, Uint8List r, Uint8List s, Uint8List k) {
  final p = _point();
  final b = _point();
  final a = _point();
  final ba = _point();
  final nr = _point();
  final t = _scratch();
  final d2 = Int32List.fromList(_d2);
  final buf = Uint8List(32);
  int i, bs, bk;

  // -R, with z = 1
  if (!_decode(nr[0], nr[1], r, t, buf)) return false;
  nr[2][0] = 1;
  _mul(nr[3], nr[0], nr[1]);

  // -A, B and B - A
  for (i = 0; i < 16; i++) {
    a[0][i] = negA[i];
    a[1][i] = negA[16 + i];
  }
  a[2][0] = 1;
  _mul(a[3], a[0], a[1]);
  _set(b[0], _bx);
  _set(b[1], _by);
  b[2][0] = 1;
  _mul(b[3], b[0], b[1]);
  for (i = 0; i < 4; i++) {
    _set(ba[i], b[i]);
  }
  _edAdd(ba, a, t, d2);

  // From the neutral point (0, 1, 1, 0)
  p[1][0] = 1;
  p[2][0] = 1;
  for (i = 252; i >= 0; i--) {
    _edAdd(p, p, t, d2);
    bs = (s[i >> 3] >> (i & 7)) & 1;
    bk = (k[i >> 3] >> (i & 7)) & 1;
    if (bs != 0) {
      _edAdd(p, bk != 0 ? ba : b, t, d2);
    } else if (bk != 0) {
      _edAdd(p, a, t, d2);
    }
  }

  // Q = s * B - k * A - R, then 4 * Q, whose x is 0 exactly when Q is of
  // small order, as the VM twin shows
  _edAdd(p, nr, t, d2);
  _edAdd(p, p, t, d2);
  _edAdd(p, p, t, d2);
  return _toBytes(buf, p[0], t[0], t[1]) == 0;
}

/// Writes -P to [x] and [y], P the point whose encoding is [s], and returns
/// true; or returns false if no x has the y of [s]. [t] holds 9 scratch
/// elements and [buf] 32 bytes, as the VM twin's `_decode` does.
bool _decode(
    Int32List x, Int32List y, Uint8List s, List<Int32List> t, Uint8List buf) {
  final u = t[0], v = t[1], v3 = t[2], w = t[3];
  int i;
  _fromBytes(y, s);
  _sq(u, y);
  _mul(v, u, Int32List.fromList(_d));
  u[0] -= 1; // y^2 - 1
  v[0] += 1; // d * y^2 + 1
  _sq(v3, v);
  _mul(v3, v3, v); // v^3
  _sq(x, v3);
  _mul(x, x, v);
  _mul(x, x, u); // u * v^7
  _pow250(t[5], t[4], x, t[6], t[7]);
  _sq(t[5], t[5]);
  _sq(t[5], t[5]);
  _mul(x, t[5], x); // (u * v^7)^((p - 5) / 8)
  _mul(x, x, v3);
  _mul(x, x, u);
  _sq(w, x);
  _mul(w, w, v);

  // x is a root if v * x^2 = u, and sqrt(-1) * x is one if v * x^2 = -u;
  // otherwise u / v has none
  _sub(t[4], w, u);
  if (_toBytes(buf, t[4], t[5], t[6]) != 0) {
    _add(t[4], w, u);
    if (_toBytes(buf, t[4], t[5], t[6]) != 0) return false;
    _mul(x, x, Int32List.fromList(_sqrtM1));
  }

  // P's x has the parity of the sign bit, and -P's the other one
  _toBytes(buf, x, t[5], t[6]);
  if ((buf[0] & 1) == (s[31] >> 7)) {
    for (i = 0; i < 16; i++) {
      x[i] = -x[i];
    }
  }
  return true;
}

/// p += q, both (X, Y, Z, T): the addition of RFC 8032, section 5.1.4,
/// which also doubles when [q] is [p], as TweetNaCl's add. [s] holds 9
/// scratch elements, and [d2] is 2 * d.
void _edAdd(
    List<Int32List> p, List<Int32List> q, List<Int32List> s, Int32List d2) {
  final a = s[0], b = s[1], c = s[2], d = s[3], e = s[4];
  final f = s[5], g = s[6], h = s[7], t = s[8];
  _sub(a, p[1], p[0]);
  _sub(t, q[1], q[0]);
  _mul(a, a, t); // (y1 - x1) * (y2 - x2)
  _add(b, p[0], p[1]);
  _add(t, q[0], q[1]);
  _mul(b, b, t); // (y1 + x1) * (y2 + x2)
  _mul(c, p[3], q[3]);
  _mul(c, c, d2); // 2 * d * t1 * t2
  _mul(d, p[2], q[2]);
  _add(d, d, d); // 2 * z1 * z2
  _sub(e, b, a);
  _sub(f, d, c);
  _add(g, d, c);
  _add(h, b, a);
  _mul(p[0], e, f);
  _mul(p[1], h, g);
  _mul(p[2], g, f);
  _mul(p[3], e, h);
}

/// Swaps the points [p] and [q] if [b] is 1 and keeps them if it is 0,
/// without a branch on [b].
void _cswapPoint(List<Int32List> p, List<Int32List> q, int b) {
  _cswap(p[0], q[0], b);
  _cswap(p[1], q[1], b);
  _cswap(p[2], q[2], b);
  _cswap(p[3], q[3], b);
}

/// A point (X, Y, Z, T), all zero
List<Int32List> _point() =>
    [Int32List(16), Int32List(16), Int32List(16), Int32List(16)];

/// The 9 scratch elements of [_edAdd] and [_decode]
List<Int32List> _scratch() => List.generate(9, (_) => Int32List(16));

/// Copies the 16 limbs of [a] to [o].
void _set(Int32List o, List<int> a) {
  for (int i = 0; i < 16; i++) {
    o[i] = a[i];
  }
}
