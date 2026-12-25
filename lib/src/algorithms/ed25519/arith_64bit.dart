// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../x25519/arith_64bit.dart';

// Ed25519's curve arithmetic for the VM, on the field of the X25519 VM twin,
// of which this is a part. [$edBase] is that twin's comb, ending in the
// encoding of RFC 8032; [$edDecode] and [$edVerify] decode points and check
// a signature. `arith_32bit.dart` beside this is the web twin, on the X25519
// web twin's field: any change to the math here needs the same change there.
//
// A point is (X, Y, Z, T) with x = X / Z, y = Y / Z and x * y = T / Z, on
// -x^2 + y^2 = 1 + d * x^2 * y^2, and its formulas are ref10's, as in the
// comb: [_dbl] and [_maddP1] leave a sum as four elements (a, b, c, d) that
// give X = a * d, Y = b * c, Z = c * d and T = a * b, of which the next step
// multiplies out only those it reads. Verification reads only public values,
// so it may branch and index on them.

/// d = -121665 / 121666 of the curve, in limbs
const _d = [
  56195235, 13857412, 51736253, 6949390, 114729, //
  24766616, 60832955, 30306712, 48412415, 21499315,
];

/// A square root of -1 modulo p, 2^((p - 1) / 4), in limbs
const _sqrtM1 = [
  34513072, 25610706, 9377949, 3500415, 12389472, //
  33281959, 41962654, 31548777, 326685, 11406482,
];

/// Writes the encoding of [k] * B, B the base point of RFC 8032, to the 32
/// bytes of [out], for a scalar [k] of 32 bytes below 2^255. As in X25519's
/// key generation, no branch or index depends on [k], and every buffer made
/// is zeroed.
void $edBase(Uint8List out, Uint8List k) {
  _scalarMultBase(out, k, true);
}

/// Writes the encodings of [k1] * B to [out1] and of [k2] * B to [out2], as
/// [$edBase] writes each, with one inversion for both: 1 / (z1 * z2), times
/// z2 for 1 / z1 and z1 for 1 / z2. Signing takes it for A and R.
void $edBase2(Uint8List out1, Uint8List k1, Uint8List out2, Uint8List k2) {
  final e = Int8List(64);
  final x1 = Int64List(10);
  final y1 = Int64List(10);
  final z1 = Int64List(10);
  final x2 = Int64List(10);
  final y2 = Int64List(10);
  final z2 = Int64List(10);
  final t = Int64List(10);
  final tp = Int64List(10);
  final tm = Int64List(10);
  final td = Int64List(10);
  final a = Int64List(10);
  final b = Int64List(10);
  final c = Int64List(10);
  final d = Int64List(10);
  _comb(k1, e, x1, y1, z1, t, tp, tm, td, a, b, c, d);
  _comb(k2, e, x2, y2, z2, t, tp, tm, td, a, b, c, d);
  _mul(t, z1, z2);
  _invert(a, t, b, c, d, tp);
  _mul(b, a, z2);
  _encode(out1, x1, y1, b);
  _mul(b, a, z1);
  _encode(out2, x2, y2, b);
  _zero(x1);
  _zero(y1);
  _zero(z1);
  _zero(x2);
  _zero(y2);
  _zero(z2);
  _zero(t);
  _zero(tp);
  _zero(tm);
  _zero(td);
  _zero(a);
  _zero(b);
  _zero(c);
  _zero(d);
}

/// Writes the encoding of the point (x, y, z) to the 32 bytes of [out], from
/// [zi] = 1 / z: y = Y / Z, with the low bit of x = X / Z as bit 255 (RFC
/// 8032, section 5.1.2). It leaves x and y in [x] and [y].
@pragma('vm:prefer-inline')
@pragma('vm:unsafe:no-bounds-checks')
void _encode(Uint8List out, Int64List x, Int64List y, Int64List zi) {
  // In range: out is 32 bytes, read and written at out[0] and out[31], and
  // the rest are field elements.
  _mul(x, x, zi);
  _mul(y, y, zi);
  _toBytes(out, x);
  final v = out[0] & 1;
  _toBytes(out, y);
  out[31] |= v << 7;
}

/// Returns -P, the negation of the point P that the 32 bytes [s] encode, as
/// 20 limbs: those of x, then those of y, with z = 1. Returns null if no x
/// has the y of [s]. The caller has checked that y is below p, and that P
/// is not of small order, so x is not 0.
Int64List? $edDecode(Uint8List s) {
  final x = Int64List(10);
  final y = Int64List(10);
  if (!_decode(
      x,
      y,
      s,
      Int64List(10),
      Int64List(10),
      Int64List(10),
      Int64List(10),
      Int64List(10),
      Int64List(10),
      Int64List(10),
      Int64List(10),
      Uint8List(32))) {
    return null;
  }
  final p = Int64List(20);
  _copy(p, 0, x, 0);
  _copy(p, 10, y, 0);
  return p;
}

/// Returns whether [s] * B - [k] * A - R is of small order, which is the
/// check of libsodium's verification: [negA] is -A as [$edDecode] gives it,
/// [r] the 32 bytes of R, and [s] and [k] scalars of 32 bytes below L.
/// Returns false if R does not decode. The caller has checked that R's y is
/// below p and that R is not of small order.
///
/// It is one double multiply, ref10's: [s] and [k] as sliding windows of odd
/// digits, which pick odd multiples of B from [_bOdd] and of -A from a table
/// made here, after the same doubling.
@pragma('vm:unsafe:no-bounds-checks')
bool $edVerify(Int64List negA, Uint8List r, Uint8List s, Uint8List k) {
  final bt = _bOdd;
  final x = Int64List(10);
  final y = Int64List(10);
  final z = Int64List(10);
  final t = Int64List(10);
  final a = Int64List(10);
  final b = Int64List(10);
  final c = Int64List(10);
  final d = Int64List(10);
  final ep = Int64List(10);
  final em = Int64List(10);
  final et = Int64List(10);
  final ez = Int64List(10);
  final rp = Int64List(10);
  final rm = Int64List(10);
  final rd = Int64List(10);
  final d2 = Int64List.fromList(_d2);
  final ai = Int64List(320);
  final ks = Int8List(256);
  final ss = Int8List(256);
  final buf = Uint8List(32);

  // In range: negA is the 20 limbs of [$edDecode], ai the 8 entries of 40
  // limbs made here, and ks and ss 256 digits, read below 256. The digits
  // of k are odd and at most 15 in size, those of s at most [_bBound]: an
  // entry |v| >> 1 is below 8 in ai and below (_bBound + 1) / 2 in bt.
  int i, v;

  // -R as y + x, y - x and 2 * d * x * y, with z = 1
  if (!_decode(x, y, r, a, b, c, d, ep, em, et, ez, buf)) return false;
  _addSub(rp, rm, y, x);
  _mul(rd, x, y);
  _mul(rd, rd, d2);

  // -A, -3A, ..., -15A as cached points in ai, each y + x, y - x, 2 * d * t
  // and z: -A, then 2 * -A added 7 times, as a cached point in ep, em, et
  // and ez
  for (i = 0; i < 10; i++) {
    x[i] = negA[i];
    y[i] = negA[i + 10];
    z[i] = 0;
  }
  z[0] = 1;
  _mul(t, x, y);
  _cache(ai, 0, x, y, z, t, d2, a);
  _dbl(x, y, z, a, b, c, d);
  _mul(et, a, b);
  _mul(et, et, d2);
  _mul(ez, c, d);
  _mul(ep, a, d);
  _mul(em, b, c);
  _addSub(ep, em, em, ep);
  for (i = 40; i < 320; i += 40) {
    _mul(z, z, ez);
    _maddP1(x, y, z, t, ep, em, et, a, b, c, d);
    _mul(x, a, d);
    _mul(y, b, c);
    _mul(z, c, d);
    _mul(t, a, b);
    _cache(ai, i, x, y, z, t, d2, a);
  }

  // From the highest digit of either scalar, a doubling, then the points
  // its digits pick, from the neutral point (0, 1, 1)
  _slide(ks, k, 15);
  _slide(ss, s, _bBound);
  for (i = 255; i >= 0 && ks[i] == 0 && ss[i] == 0; i--) {}
  _zero(x);
  _zero(y);
  _zero(z);
  y[0] = 1;
  z[0] = 1;
  for (; i >= 0; i--) {
    _dbl(x, y, z, a, b, c, d);
    v = ks[i];
    if (v != 0) {
      _mul(x, a, d);
      _mul(y, b, c);
      _mul(z, c, d);
      _mul(t, a, b);
      final o = ((v < 0 ? -v : v) >> 1) * 40;
      _pick(ep, em, et, ai, o, v < 0);
      _copy(ez, 0, ai, o + 30);
      _mul(z, z, ez);
      _maddP1(x, y, z, t, ep, em, et, a, b, c, d);
    }
    v = ss[i];
    if (v != 0) {
      _mul(x, a, d);
      _mul(y, b, c);
      _mul(z, c, d);
      _mul(t, a, b);
      _pick(ep, em, et, bt, ((v < 0 ? -v : v) >> 1) * 30, v < 0);
      _maddP1(x, y, z, t, ep, em, et, a, b, c, d);
    }
    _mul(x, a, d);
    _mul(y, b, c);
    _mul(z, c, d);
  }

  // Q = s * B - k * A - R, then 4 * Q by 2 doublings. Q is of small order,
  // 8 * Q the neutral point (0, 1), exactly when 4 * Q is (0, 1) or (0, -1),
  // the point of order 2: the two points whose x is 0
  _mul(t, a, b);
  _maddP1(x, y, z, t, rp, rm, rd, a, b, c, d);
  for (i = 0; i < 2; i++) {
    _mul(x, a, d);
    _mul(y, b, c);
    _mul(z, c, d);
    _dbl(x, y, z, a, b, c, d);
  }
  _mul(x, a, d);
  return _toBytes(buf, x) == 0;
}

/// Writes -P to [x] and [y], P the point whose encoding is [s], and returns
/// true; or returns false if no x has the y of [s]. The others are scratch.
///
/// This is ref10's ge_frombytes_negate_vartime: with u = y^2 - 1 and
/// v = d * y^2 + 1, x^2 = u / v, and u * v^3 * (u * v^7)^((p - 5) / 8) is a
/// square root of it, or of -u / v, when there is one (RFC 8032, section
/// 5.1.3). The sign bit then picks x or -x.
@pragma('vm:unsafe:no-bounds-checks')
bool _decode(
    Int64List x,
    Int64List y,
    Uint8List s,
    Int64List u,
    Int64List v,
    Int64List v3,
    Int64List w,
    Int64List t0,
    Int64List t1,
    Int64List t2,
    Int64List t3,
    Uint8List buf) {
  // In range: s and buf are 32 bytes, read at s[31] and buf[0], and the rest
  // field elements, 10 limbs each.
  int i;
  _fromBytes(y, s);
  _sq(u, y);
  _mul(v, u, Int64List.fromList(_d));
  u[0] -= 1; // y^2 - 1
  v[0] += 1; // d * y^2 + 1
  _sq(v3, v);
  _mul(v3, v3, v); // v^3
  _sq(x, v3);
  _mul(x, x, v);
  _mul(x, x, u); // u * v^7
  _pow22523(x, x, t0, t1, t2, t3);
  _mul(x, x, v3);
  _mul(x, x, u);
  _sq(w, x);
  _mul(w, w, v);

  // x is a root if v * x^2 = u, and sqrt(-1) * x is one if v * x^2 = -u;
  // otherwise u / v has none
  for (i = 0; i < 10; i++) {
    t0[i] = w[i] - u[i];
  }
  if (_toBytes(buf, t0) != 0) {
    for (i = 0; i < 10; i++) {
      t0[i] = w[i] + u[i];
    }
    if (_toBytes(buf, t0) != 0) return false;
    _mul(x, x, Int64List.fromList(_sqrtM1));
  }

  // P's x has the parity of the sign bit, and -P's the other one
  _toBytes(buf, x);
  if ((buf[0] & 1) == (s[31] >> 7)) {
    for (i = 0; i < 10; i++) {
      x[i] = -x[i];
    }
  }
  return true;
}

/// Reads the 255 low bits of the 32 bytes [s] into [h], each limb within
/// its width, as [$scalarMult] reads u.
@pragma('vm:prefer-inline')
@pragma('vm:unsafe:no-bounds-checks')
void _fromBytes(Int64List h, Uint8List s) {
  // In range: s is 32 bytes, read at s[0] to s[31], and h a field element.
  h[0] = (s[0] | s[1] << 8 | s[2] << 16 | s[3] << 24) & 0x3ffffff;
  h[1] = ((s[3] | s[4] << 8 | s[5] << 16 | s[6] << 24) >> 2) & 0x1ffffff;
  h[2] = ((s[6] | s[7] << 8 | s[8] << 16 | s[9] << 24) >> 3) & 0x3ffffff;
  h[3] = ((s[9] | s[10] << 8 | s[11] << 16 | s[12] << 24) >> 5) & 0x1ffffff;
  h[4] = ((s[12] | s[13] << 8 | s[14] << 16 | s[15] << 24) >> 6) & 0x3ffffff;
  h[5] = (s[16] | s[17] << 8 | s[18] << 16 | s[19] << 24) & 0x1ffffff;
  h[6] = ((s[19] | s[20] << 8 | s[21] << 16 | s[22] << 24) >> 1) & 0x3ffffff;
  h[7] = ((s[22] | s[23] << 8 | s[24] << 16 | s[25] << 24) >> 3) & 0x1ffffff;
  h[8] = ((s[25] | s[26] << 8 | s[27] << 16 | s[28] << 24) >> 4) & 0x3ffffff;
  h[9] = ((s[28] | s[29] << 8 | s[30] << 16 | s[31] << 24) >> 6) & 0x1ffffff;
}

/// out = z^((p - 5) / 8) = z^(2^252 - 3): [_pow250], then 2 squares and a
/// multiply. [out] may be [z]; the scratch [t0] to [t3] may not.
void _pow22523(Int64List out, Int64List z, Int64List t0, Int64List t1,
    Int64List t2, Int64List t3) {
  _pow250(t1, t0, z, t2, t3);
  _sq(t1, t1);
  _sq(t1, t1);
  _mul(out, t1, z);
}

/// Writes [a], a scalar of 32 bytes below 2^253, to [r] as 256 digits, a =
/// the sum of `r[i] * 2^i`, each 0 or odd and at most [bound] in size, with
/// the nonzero ones spread out: ref10's slide, for a [bound] of 2^w - 1
/// with w from 1 to 7.
@pragma('vm:unsafe:no-bounds-checks')
void _slide(Int8List r, Uint8List a, int bound) {
  // In range: r is 256 digits, read and written below 256, and a 32 bytes,
  // read at i >> 3 for i below 256.
  int i, b, j, ri, rb;
  for (i = 0; i < 256; i++) {
    r[i] = (a[i >> 3] >> (i & 7)) & 1;
  }
  // Each nonzero digit takes in the ones up to 7 places above it while the
  // sum stays within the bound, adding or subtracting them; a subtraction
  // carries 1 into the place above, as 2^b = 2^(b + 1) - 2^b. Above a
  // scalar below 2^253, the carry ends by bit 254.
  for (i = 0; i < 256; i++) {
    ri = r[i];
    if (ri == 0) continue;
    for (b = 1; b <= 7 && i + b < 256; b++) {
      if (r[i + b] == 0) continue;
      rb = 1 << b;
      if (ri + rb <= bound) {
        ri += rb;
        r[i + b] = 0;
      } else if (ri - rb >= -bound) {
        ri -= rb;
        for (j = i + b; j < 256; j++) {
          if (r[j] == 0) {
            r[j] = 1;
            break;
          }
          r[j] = 0;
        }
      } else {
        break;
      }
    }
    r[i] = ri;
  }
}

/// Copies the point at [o] of [table], y + x, y - x and 2 * d * x * y (or
/// 2 * d * t of a cached point), to [p], [m] and [t2d]; its negation if
/// [neg]: -(x, y) = (-x, y), whose y + x and y - x swap places and whose
/// product changes sign.
@pragma('vm:prefer-inline')
@pragma('vm:unsafe:no-bounds-checks')
void _pick(
    Int64List p, Int64List m, Int64List t2d, Int64List table, int o, bool neg) {
  // In range: o is where an entry of 30 limbs or more starts in table, as
  // [$edVerify] shows, and p, m and t2d are field elements.
  int i, j;
  if (neg) {
    for (i = 0; i < 10; i++) {
      j = o + i;
      m[i] = table[j];
      p[i] = table[j + 10];
      t2d[i] = -table[j + 20];
    }
  } else {
    for (i = 0; i < 10; i++) {
      j = o + i;
      p[i] = table[j];
      m[i] = table[j + 10];
      t2d[i] = table[j + 20];
    }
  }
}

/// Writes (x, y, z, t) to [table] from [o] as a cached point: y + x, y - x,
/// 2 * d * t, as [d2] is 2 * d, and z, with [s] as scratch.
@pragma('vm:unsafe:no-bounds-checks')
void _cache(Int64List table, int o, Int64List x, Int64List y, Int64List z,
    Int64List t, Int64List d2, Int64List s) {
  // In range: [$edVerify] writes its 320 limbs at o below 320 - 40, and the
  // rest are field elements.
  int i, j;
  _mul(s, t, d2);
  for (i = 0; i < 10; i++) {
    j = o + i;
    table[j] = y[i] + x[i];
    table[j + 10] = y[i] - x[i];
    table[j + 20] = s[i];
    table[j + 30] = z[i];
  }
}

/// The largest digit of s that [$edVerify] takes: [_bOdd] holds the odd
/// multiples of B up to it.
const int _bBound = 127;

/// The odd multiples B, 3B, ..., [_bBound] * B of the base point, for
/// [$edVerify], made on first use as y + x, y - x and 2 * d * x * y of each,
/// as [_base] holds its points.
final Int64List _bOdd = _bOddTable(0);

/// Makes [_bOdd], or with a [shift] the same table of P = 2^shift * B: P,
/// then 2P added again and again, projective, and one inversion in
/// [_affine] for all.
Int64List _bOddTable(int shift) {
  const n = (_bBound + 1) >> 1;
  final table = Int64List(30 * n);
  final x = Int64List.fromList(_bx);
  final y = Int64List.fromList(_by);
  final z = Int64List(10);
  final t = Int64List(10);
  final ep = Int64List(10);
  final em = Int64List(10);
  final et = Int64List(10);
  final ez = Int64List(10);
  final a = Int64List(10);
  final b = Int64List(10);
  final c = Int64List(10);
  final d = Int64List(10);
  final d2 = Int64List.fromList(_d2);
  z[0] = 1;
  _mul(t, x, y);
  for (int i = 0; i < shift; i++) {
    _dbl(x, y, z, a, b, c, d);
    _mul(x, a, d);
    _mul(y, b, c);
    _mul(z, c, d);
    _mul(t, a, b);
  }
  // 2P as a cached point
  _dbl(x, y, z, a, b, c, d);
  _mul(et, a, b);
  _mul(et, et, d2);
  _mul(ez, c, d);
  _mul(ep, a, d);
  _mul(em, b, c);
  _addSub(ep, em, em, ep);
  for (int i = 0; i < 30 * n; i += 30) {
    _copy(table, i, x, 0);
    _copy(table, i + 10, y, 0);
    _copy(table, i + 20, z, 0);
    _mul(z, z, ez);
    _maddP1(x, y, z, t, ep, em, et, a, b, c, d);
    _mul(x, a, d);
    _mul(y, b, c);
    _mul(z, c, d);
    _mul(t, a, b);
  }
  _affine(table, n);
  return table;
}
