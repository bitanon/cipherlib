// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../x25519/arith_64bit.dart';

// The curve arithmetic of ECVRF on edwards25519 (RFC 9381) for the VM, on
// the field and the point formulas of the X25519 VM twin, of which this is
// a part: the three points of a proof, the three that a verification
// hashes, the cofactor, and the Elligator 2 map of RFC 9380.
// `vrf_32bit.dart` beside this is the web twin: any change to the math here
// needs the same change there.
//
// A power in the field, which decoding a point or dividing by its z takes,
// costs as much as 20 doublings. So H goes from the hash to the multiples
// as its affine x and y, 64 bytes, which take none to read; each encoded
// point is decoded once; and the points of one call share one inversion,
// that of the product of their z.

/// 2^((p + 3) / 8), c2 of the Elligator 2 map of curve25519 (RFC 9380,
/// appendix G.2.1), in limbs
const _ell2C2 = [
  34513073, 25610706, 9377949, 3500415, 12389472, //
  33281959, 41962654, 31548777, 326685, 11406482,
];

/// The square root of -486664 that is even, c1 of the map to edwards25519
/// (RFC 9380, appendix G.2.2), in limbs
const _ell2C1 = [
  54885894, 25242303, 55597453, 9067496, 51808079, //
  33312638, 25456129, 14121551, 54921728, 3972023,
];

/// Writes 8 * P to the 64 bytes of [out], as its affine x then y, 32 bytes
/// each, for the point P that the first 32 bytes of [s] encode, and returns
/// true; or returns false if no x has the y of [s]. 8 is the cofactor of
/// the curve: the result is in the group of the base point, and is the
/// neutral point exactly when P is of small order. [out] is not [s].
@pragma('vm:unsafe:no-bounds-checks')
bool $edVrfClear(Uint8List out, Uint8List s) {
  final x = Int64List(10);
  final y = Int64List(10);
  final z = Int64List(10);
  final a = Int64List(10);
  final b = Int64List(10);
  final c = Int64List(10);
  final d = Int64List(10);
  final t0 = Int64List(10);
  final t1 = Int64List(10);
  final t2 = Int64List(10);
  final t3 = Int64List(10);
  final buf = Uint8List(32);
  // In range: out is the 64 bytes that the callers in `vrf.dart` make,
  // written below 64, and buf 32 bytes.
  // [_decode] gives -P: P has the other x
  if (!_decode(x, y, s, a, b, c, d, t0, t1, t2, t3, buf)) return false;
  _neg(x);
  z[0] = 1;
  for (int i = 0; i < 3; i++) {
    _dbl(x, y, z, a, b, c, d);
    _mul(x, a, d);
    _mul(y, b, c);
    _mul(z, c, d);
  }
  _invert(a, z, b, c, d, t0);
  _mul(x, x, a);
  _mul(y, y, a);
  _toBytes(out, x);
  _toBytes(buf, y);
  for (int i = 0; i < 32; i++) {
    out[32 + i] = buf[i];
  }
  return true;
}

/// Writes the encodings of Gamma = [x] * H, U = [k] * B and V = [k] * H,
/// the three points of a proof, to the 96 bytes of [out], 32 bytes each:
/// for scalars [x] and [k] of 32 bytes below 2^255, and the point H whose
/// affine x and y are the 64 bytes [h], as [$edVrfClear] writes them.
///
/// Both multiples of H take one table of H to 8 H, U takes [_comb], and the
/// three share one inversion. No branch or index depends on [x] or [k], and
/// it zeroes every buffer it makes.
@pragma('vm:unsafe:no-bounds-checks')
void $edVrfPoints(Uint8List out, Uint8List x, Uint8List k, Uint8List h) {
  final e = Int8List(64);
  final table = Int64List(320);
  final gx = Int64List(10);
  final gy = Int64List(10);
  final gz = Int64List(10);
  final ux = Int64List(10);
  final uy = Int64List(10);
  final uz = Int64List(10);
  final vx = Int64List(10);
  final vy = Int64List(10);
  final vz = Int64List(10);
  final t = Int64List(10);
  final tp = Int64List(10);
  final tm = Int64List(10);
  final td = Int64List(10);
  final tz = Int64List(10);
  final a = Int64List(10);
  final b = Int64List(10);
  final c = Int64List(10);
  final d = Int64List(10);
  final d2 = Int64List.fromList(_d2);
  final buf = Uint8List(32);

  // In range: out is the 96 bytes and h the 64 that the callers in
  // `vrf.dart` make, written below 96 and read below 64; buf is 32 bytes,
  // table the 8 entries of 40 limbs that [_cache] writes at 40 * i for i
  // below 8, and the rest are field elements.
  int i;

  // H, 2 H, ..., 8 H as cached points: H, then H added 7 times
  _fromBytes(vx, h);
  for (i = 0; i < 32; i++) {
    buf[i] = h[32 + i];
  }
  _fromBytes(vy, buf);
  vz[0] = 1;
  _mul(t, vx, vy);
  _addSub(tp, tm, vy, vx);
  _mul(td, t, d2);
  _cache(table, 0, vx, vy, vz, t, d2, a);
  for (i = 40; i < 320; i += 40) {
    _madd(vx, vy, vz, t, tp, tm, td, a, b, c, d);
    _cache(table, i, vx, vy, vz, t, d2, a);
  }
  _window(gx, gy, gz, t, x, e, table, tp, tm, td, tz, a, b, c, d);
  _window(vx, vy, vz, t, k, e, table, tp, tm, td, tz, a, b, c, d);
  _comb(k, e, ux, uy, uz, t, tp, tm, td, a, b, c, d);

  // 1 / gz in b, 1 / uz in c and 1 / vz in a, from 1 / (gz * uz * vz)
  _mul(a, gz, uz);
  _mul(b, a, vz);
  _invert(c, b, d, t, tp, tm);
  _mul(a, a, c);
  _mul(c, c, vz);
  _mul(b, c, uz);
  _mul(c, c, gz);
  _encode(buf, gx, gy, b);
  for (i = 0; i < 32; i++) {
    out[i] = buf[i];
  }
  _encode(buf, ux, uy, c);
  for (i = 0; i < 32; i++) {
    out[32 + i] = buf[i];
  }
  _encode(buf, vx, vy, a);
  for (i = 0; i < 32; i++) {
    out[64 + i] = buf[i];
  }

  for (i = 0; i < 320; i++) {
    table[i] = 0;
  }
  _zero(gx);
  _zero(gy);
  _zero(gz);
  _zero(ux);
  _zero(uy);
  _zero(uz);
  _zero(vx);
  _zero(vy);
  _zero(vz);
  _zero(t);
  _zero(tp);
  _zero(tm);
  _zero(td);
  _zero(tz);
  _zero(a);
  _zero(b);
  _zero(c);
  _zero(d);
}

/// Sets ([x], [y], [z]) to [k] * P, projective, for the first 32 bytes of
/// [k] as a number below 2^255 and the [table] of P to 8 P as cached
/// points, and zeroes its 64 digits [e]; the others are scratch, which the
/// caller zeroes.
///
/// With k as 64 signed digits of 4 bits, as in [_comb], it takes 4
/// doublings and one addition a digit, from the top one, of a point picked
/// from the table with masks: no branch or index depends on [k].
@pragma('vm:unsafe:no-bounds-checks')
void _window(
    Int64List x,
    Int64List y,
    Int64List z,
    Int64List t,
    Uint8List k,
    Int8List e,
    Int64List table,
    Int64List tp,
    Int64List tm,
    Int64List td,
    Int64List tz,
    Int64List a,
    Int64List b,
    Int64List c,
    Int64List d) {
  // In range: k has at least 32 bytes, read at k[0] to k[31], e is 64
  // digits, read below 64, and the rest are field elements.
  int i, v, carry = 0;

  // the digits of k, as [_comb] makes them: e[0] to e[62] in [-8, 8), and
  // e[63] at most 8
  for (i = 0; i < 32; i++) {
    v = k[i];
    e[2 * i] = v & 15;
    e[2 * i + 1] = v >> 4;
  }
  for (i = 0; i < 63; i++) {
    v = e[i] + carry;
    carry = (v + 8) >> 4;
    e[i] = v - (carry << 4);
  }
  e[63] += carry;

  // from the neutral point (0, 1, 1, 0): 16 times the sum, then the digit's
  // multiple of P
  _zero(x);
  _zero(y);
  _zero(z);
  _zero(t);
  y[0] = 1;
  z[0] = 1;
  for (i = 63; i >= 0; i--) {
    if (i != 63) {
      _dbl(x, y, z, a, b, c, d);
      _mul(x, a, d);
      _mul(y, b, c);
      _mul(z, c, d);
      _dbl(x, y, z, a, b, c, d);
      _mul(x, a, d);
      _mul(y, b, c);
      _mul(z, c, d);
      _dbl(x, y, z, a, b, c, d);
      _mul(x, a, d);
      _mul(y, b, c);
      _mul(z, c, d);
      _dbl(x, y, z, a, b, c, d);
      _mul(x, a, d);
      _mul(y, b, c);
      _mul(z, c, d);
      _mul(t, a, b);
    }
    _selectCached(tp, tm, td, tz, table, e[i]);
    _mul(z, z, tz);
    _maddP1(x, y, z, t, tp, tm, td, a, b, c, d);
    _mul(x, a, d);
    _mul(y, b, c);
    _mul(z, c, d);
  }
  for (i = 0; i < 64; i++) {
    e[i] = 0;
  }
}

/// Writes e * P to [tp], [tm], [td] and [tz], as a cached point, from the
/// [table] of P to 8 P: entry |e| - 1, negated if e is negative, or the
/// neutral point (1, 1, 0, 1) if e is 0. Each limb is the OR of all 8
/// entries' limbs under masks, so no branch or index depends on [e], which
/// is in [-8, 8].
@pragma('vm:unsafe:no-bounds-checks')
void _selectCached(Int64List tp, Int64List tm, Int64List td, Int64List tz,
    Int64List table, int e) {
  // In range: table is the 320 limbs of [$edVrfPoints], read from 0 to 319.
  final int neg = e >> 63;
  final int a = (e ^ neg) - neg;
  final int m0 = (a - 1) >> 63;
  final int m1 = ((a ^ 1) - 1) >> 63;
  final int m2 = ((a ^ 2) - 1) >> 63;
  final int m3 = ((a ^ 3) - 1) >> 63;
  final int m4 = ((a ^ 4) - 1) >> 63;
  final int m5 = ((a ^ 5) - 1) >> 63;
  final int m6 = ((a ^ 6) - 1) >> 63;
  final int m7 = ((a ^ 7) - 1) >> 63;
  final int m8 = ((a ^ 8) - 1) >> 63;
  int i, j, p, q, x;
  for (i = 0; i < 10; i++) {
    j = i;
    tp[i] = m1 & table[j] |
        m2 & table[j + 40] |
        m3 & table[j + 80] |
        m4 & table[j + 120] |
        m5 & table[j + 160] |
        m6 & table[j + 200] |
        m7 & table[j + 240] |
        m8 & table[j + 280];
    j += 10;
    tm[i] = m1 & table[j] |
        m2 & table[j + 40] |
        m3 & table[j + 80] |
        m4 & table[j + 120] |
        m5 & table[j + 160] |
        m6 & table[j + 200] |
        m7 & table[j + 240] |
        m8 & table[j + 280];
    j += 10;
    td[i] = m1 & table[j] |
        m2 & table[j + 40] |
        m3 & table[j + 80] |
        m4 & table[j + 120] |
        m5 & table[j + 160] |
        m6 & table[j + 200] |
        m7 & table[j + 240] |
        m8 & table[j + 280];
    j += 10;
    tz[i] = m1 & table[j] |
        m2 & table[j + 40] |
        m3 & table[j + 80] |
        m4 & table[j + 120] |
        m5 & table[j + 160] |
        m6 & table[j + 200] |
        m7 & table[j + 240] |
        m8 & table[j + 280];
  }
  tp[0] |= m0 & 1;
  tm[0] |= m0 & 1;
  tz[0] |= m0 & 1;
  // -(x, y) = (-x, y): swap y + x with y - x, and negate 2 * d * t
  for (i = 0; i < 10; i++) {
    p = tp[i];
    q = tm[i];
    x = neg & (p ^ q);
    tp[i] = p ^ x;
    tm[i] = q ^ x;
    p = td[i];
    td[i] = p ^ (neg & (p ^ -p));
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
/// It reads only public values, as [$edVerify] does, with the scalars as
/// sliding windows of odd digits. U takes half the doublings of s: s is cut
/// at bit 127, and its halves pick odd multiples of B from [_bOdd] and of
/// 2^127 * B from [_bHigh], as c picks those of -Y, after the same
/// doubling. V takes the doublings of s, with the odd multiples of H and of
/// -Gamma. The three share one inversion.
@pragma('vm:unsafe:no-bounds-checks')
int $edVrfCheck(Uint8List out, Uint8List s, Uint8List c, Uint8List pk,
    Uint8List gamma, Uint8List h) {
  final ux = Int64List(10);
  final uy = Int64List(10);
  final uz = Int64List(10);
  final vx = Int64List(10);
  final vy = Int64List(10);
  final vz = Int64List(10);
  final gx = Int64List(10);
  final gy = Int64List(10);
  final gz = Int64List(10);
  final t = Int64List(10);
  final a = Int64List(10);
  final b = Int64List(10);
  final cc = Int64List(10);
  final d = Int64List(10);
  final ep = Int64List(10);
  final em = Int64List(10);
  final et = Int64List(10);
  final ez = Int64List(10);
  final d2 = Int64List.fromList(_d2);
  final qi = Int64List(320);
  final hi = Int64List(320);
  final cs = Int8List(256);
  final ss = Int8List(256);
  final sh = Int8List(256);
  final lo = Uint8List(32);
  final up = Uint8List(32);
  final buf = Uint8List(32);
  final bt = _bOdd;
  final bh = _bHigh;

  // In range: out is the 96 bytes and h the 64 that the callers in
  // `vrf.dart` make, written below 96 and read below 64; s is 32 bytes,
  // and lo, up and buf are too. qi and hi are the 8 entries of 40 limbs
  // that [_oddTable] makes, and cs, ss and sh 256 digits, read below 256,
  // odd and at most 15 in size over qi and hi: an entry |v| >> 1 is below
  // 8. Over [_bOdd] and [_bHigh] they are at most [_bBound], and an entry
  // below (_bBound + 1) / 2. The rest are field elements.
  int i, v, o;

  // -Y and -Gamma, which [_decode] gives
  if (!_decode(vx, vy, pk, a, b, cc, d, ep, em, et, ez, buf)) return 1;
  if (!_decode(gx, gy, gamma, a, b, cc, d, ep, em, et, ez, buf)) return 2;

  // U = s0 * B + s1 * (2^127 * B) + c * -Y, for s = s0 + 2^127 * s1: three
  // scalars below 2^128, which take half the doublings of s. From the
  // highest digit of any, a doubling, then the points its digits pick,
  // from the neutral point (0, 1, 1)
  _oddTable(qi, vx, vy, vz, t, ep, em, et, ez, a, b, cc, d, d2);
  _slide(cs, c, 15);
  for (i = 0; i < 16; i++) {
    lo[i] = s[i];
    lo[i + 16] = 0;
    up[i] = ((s[15 + i] >> 7) | (s[16 + i] << 1)) & 0xff;
    up[i + 16] = 0;
  }
  lo[15] &= 0x7f;
  _slide(ss, lo, _bBound);
  _slide(sh, up, _bBound);
  for (i = 255; i >= 0 && cs[i] == 0 && ss[i] == 0 && sh[i] == 0; i--) {}
  uy[0] = 1;
  uz[0] = 1;
  for (; i >= 0; i--) {
    _dbl(ux, uy, uz, a, b, cc, d);
    v = cs[i];
    if (v != 0) {
      _mul(ux, a, d);
      _mul(uy, b, cc);
      _mul(uz, cc, d);
      _mul(t, a, b);
      o = ((v < 0 ? -v : v) >> 1) * 40;
      _pick(ep, em, et, qi, o, v < 0);
      _copy(ez, 0, qi, o + 30);
      _mul(uz, uz, ez);
      _maddP1(ux, uy, uz, t, ep, em, et, a, b, cc, d);
    }
    v = ss[i];
    if (v != 0) {
      _mul(ux, a, d);
      _mul(uy, b, cc);
      _mul(uz, cc, d);
      _mul(t, a, b);
      _pick(ep, em, et, bt, ((v < 0 ? -v : v) >> 1) * 30, v < 0);
      _maddP1(ux, uy, uz, t, ep, em, et, a, b, cc, d);
    }
    v = sh[i];
    if (v != 0) {
      _mul(ux, a, d);
      _mul(uy, b, cc);
      _mul(uz, cc, d);
      _mul(t, a, b);
      _pick(ep, em, et, bh, ((v < 0 ? -v : v) >> 1) * 30, v < 0);
      _maddP1(ux, uy, uz, t, ep, em, et, a, b, cc, d);
    }
    _mul(ux, a, d);
    _mul(uy, b, cc);
    _mul(uz, cc, d);
  }
  // V: the odd multiples of -Gamma and of H, then from the highest digit
  // of either scalar, a doubling and the points its digits pick
  _copy(vx, 0, gx, 0);
  _copy(vy, 0, gy, 0);
  _oddTable(qi, vx, vy, vz, t, ep, em, et, ez, a, b, cc, d, d2);
  _fromBytes(vx, h);
  for (i = 0; i < 32; i++) {
    buf[i] = h[32 + i];
  }
  _fromBytes(vy, buf);
  _oddTable(hi, vx, vy, vz, t, ep, em, et, ez, a, b, cc, d, d2);
  _slide(ss, s, 15);
  for (i = 255; i >= 0 && cs[i] == 0 && ss[i] == 0; i--) {}
  _zero(vx);
  _zero(vy);
  _zero(vz);
  vy[0] = 1;
  vz[0] = 1;
  for (; i >= 0; i--) {
    _dbl(vx, vy, vz, a, b, cc, d);
    v = cs[i];
    if (v != 0) {
      _mul(vx, a, d);
      _mul(vy, b, cc);
      _mul(vz, cc, d);
      _mul(t, a, b);
      o = ((v < 0 ? -v : v) >> 1) * 40;
      _pick(ep, em, et, qi, o, v < 0);
      _copy(ez, 0, qi, o + 30);
      _mul(vz, vz, ez);
      _maddP1(vx, vy, vz, t, ep, em, et, a, b, cc, d);
    }
    v = ss[i];
    if (v != 0) {
      _mul(vx, a, d);
      _mul(vy, b, cc);
      _mul(vz, cc, d);
      _mul(t, a, b);
      o = ((v < 0 ? -v : v) >> 1) * 40;
      _pick(ep, em, et, hi, o, v < 0);
      _copy(ez, 0, hi, o + 30);
      _mul(vz, vz, ez);
      _maddP1(vx, vy, vz, t, ep, em, et, a, b, cc, d);
    }
    _mul(vx, a, d);
    _mul(vy, b, cc);
    _mul(vz, cc, d);
  }

  // 8 * Gamma, from -Gamma
  _neg(gx);
  gz[0] = 1;
  for (i = 0; i < 3; i++) {
    _dbl(gx, gy, gz, a, b, cc, d);
    _mul(gx, a, d);
    _mul(gy, b, cc);
    _mul(gz, cc, d);
  }

  // 1 / uz in b, 1 / vz in cc and 1 / gz in a, from 1 / (uz * vz * gz)
  _mul(a, uz, vz);
  _mul(b, a, gz);
  _invert(cc, b, d, t, ep, em);
  _mul(a, a, cc);
  _mul(cc, cc, gz);
  _mul(b, cc, vz);
  _mul(cc, cc, uz);
  _encode(buf, ux, uy, b);
  for (i = 0; i < 32; i++) {
    out[i] = buf[i];
  }
  _encode(buf, vx, vy, cc);
  for (i = 0; i < 32; i++) {
    out[32 + i] = buf[i];
  }
  _encode(buf, gx, gy, a);
  for (i = 0; i < 32; i++) {
    out[64 + i] = buf[i];
  }
  return 0;
}

/// The odd multiples of 2^127 * B up to [_bBound] times it, for
/// [$edVrfCheck], made on first use as [_bOdd] is: the high half of a
/// scalar picks from it after the doublings of the low half.
final Int64List _bHigh = _bOddTable(127);

/// Writes P, 3 P, ..., 15 P to the 320 limbs of [table] as cached points,
/// each y + x, y - x, 2 * d * t and z, for the affine point P in [x] and
/// [y]: P, then 2 P added 7 times, as a cached point in [ep], [em], [et]
/// and [ez]. The others are scratch, and [d2] is 2 * d.
void _oddTable(
    Int64List table,
    Int64List x,
    Int64List y,
    Int64List z,
    Int64List t,
    Int64List ep,
    Int64List em,
    Int64List et,
    Int64List ez,
    Int64List a,
    Int64List b,
    Int64List c,
    Int64List d,
    Int64List d2) {
  _zero(z);
  z[0] = 1;
  _mul(t, x, y);
  _cache(table, 0, x, y, z, t, d2, a);
  _dbl(x, y, z, a, b, c, d);
  _mul(et, a, b);
  _mul(et, et, d2);
  _mul(ez, c, d);
  _mul(ep, a, d);
  _mul(em, b, c);
  _addSub(ep, em, em, ep);
  for (int i = 40; i < 320; i += 40) {
    _mul(z, z, ez);
    _maddP1(x, y, z, t, ep, em, et, a, b, c, d);
    _mul(x, a, d);
    _mul(y, b, c);
    _mul(z, c, d);
    _mul(t, a, b);
    _cache(table, i, x, y, z, t, d2, a);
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
  final u = Int64List(10);
  final tv1 = Int64List(10);
  final tv2 = Int64List(10);
  final tv3 = Int64List(10);
  final xd = Int64List(10);
  final x1n = Int64List(10);
  final gxd = Int64List(10);
  final gx1 = Int64List(10);
  final y11 = Int64List(10);
  final y12 = Int64List(10);
  final x2n = Int64List(10);
  final y21 = Int64List(10);
  final y22 = Int64List(10);
  final gx2 = Int64List(10);
  final k = Int64List(10);
  final t0 = Int64List(10);
  final t1 = Int64List(10);
  final t2 = Int64List(10);
  final t3 = Int64List(10);
  final i1 = Int64List.fromList(_sqrtM1);
  final buf = Uint8List(32);
  int e1, e2, e3, e4, e, i;

  // steps 1 to 10: x1 = x1n / xd = -J / (1 + 2 * u^2), and gx1 / gxd the
  // curve's x^3 + J * x^2 + x of it, with J = 486662
  _fromBytes(u, r);
  _sq(tv1, u);
  k[0] = 2;
  _mul(tv1, tv1, k);
  _copy(xd, 0, tv1, 0);
  xd[0] += 1;
  x1n[0] = -486662;
  _sq(tv2, xd);
  _mul(gxd, tv2, xd);
  k[0] = 486662;
  _mul(gx1, tv1, k);
  _mul(gx1, gx1, x1n);
  for (i = 0; i < 10; i++) {
    gx1[i] += tv2[i];
  }
  _mul(gx1, gx1, x1n);

  // steps 11 to 22: y1, a root of gx1 / gxd if it is a square
  _sq(tv3, gxd);
  _sq(tv2, tv3);
  _mul(tv3, tv3, gxd);
  _mul(tv3, tv3, gx1);
  _mul(tv2, tv2, tv3);
  _pow22523(y11, tv2, t0, t1, t2, t3);
  _mul(y11, y11, tv3);
  _mul(y12, y11, i1);
  _sq(tv2, y11);
  _mul(tv2, tv2, gxd);
  e1 = _same(tv2, gx1, t0, buf);
  _move(y12, y11, e1);

  // steps 23 to 31: x2 = x2n / xd = 2 * u^2 * x1, and y2, a root of gx2 /
  // gxd, which is a square if gx1 / gxd is not
  _mul(x2n, x1n, tv1);
  _mul(y21, y11, u);
  _mul(y21, y21, Int64List.fromList(_ell2C2));
  _mul(y22, y21, i1);
  _mul(gx2, gx1, tv1);
  _sq(tv2, y21);
  _mul(tv2, tv2, gxd);
  e2 = _same(tv2, gx2, t0, buf);
  _move(y22, y21, e2);

  // steps 32 to 38: the point of x1 if its y1 is a root, else that of x2,
  // with the y whose sign is 1 for x1 and 0 for x2
  _sq(tv2, y12);
  _mul(tv2, tv2, gxd);
  e3 = _same(tv2, gx1, t0, buf);
  _move(x2n, x1n, e3);
  _move(y22, y12, e3);
  _toBytes(buf, y22);
  e4 = -(buf[0] & 1);
  _copy(t0, 0, y22, 0);
  _neg(t0);
  _move(y22, t0, e3 ^ e4);

  // The point (x2n / xd, y22) of curve25519 as (xn / xd, yn / yd) on
  // edwards25519 (appendix G.2.2): xn / xd = c1 * x / y, and yn / yd =
  // (x - 1) / (x + 1); the neutral point where a denominator is 0
  _mul(tv1, x2n, Int64List.fromList(_ell2C1));
  _mul(tv2, xd, y22);
  _addSub(t1, t0, x2n, xd);
  _mul(tv3, tv2, t1);
  _zero(k);
  e = ~_nonzero(_toBytes(buf, tv3));
  _move(tv1, k, e);
  k[0] = 1;
  _move(tv2, k, e);
  _move(t0, k, e);
  _move(t1, k, e);

  // (X, Y, Z) = (xn * yd, yn * xd, xd * yd), then 8 times it
  _mul(u, tv1, t1);
  _mul(y11, t0, tv2);
  _mul(y12, tv2, t1);
  for (i = 0; i < 3; i++) {
    _dbl(u, y11, y12, tv1, tv2, tv3, gxd);
    _mul(u, tv1, gxd);
    _mul(y11, tv2, tv3);
    _mul(y12, tv3, gxd);
  }
  _invert(tv1, y12, tv2, tv3, gxd, gx1);
  _mul(u, u, tv1);
  _mul(y11, y11, tv1);
  _toBytes(out, u);
  _toBytes(buf, y11);
  for (i = 0; i < 32; i++) {
    out[32 + i] = buf[i];
  }
}

/// Negates the 10 limbs of [f].
void _neg(Int64List f) {
  for (int i = 0; i < 10; i++) {
    f[i] = -f[i];
  }
}

/// All ones if [v] is not 0, and 0 if it is, with no branch on it.
@pragma('vm:prefer-inline')
int _nonzero(int v) => (v | -v) >> 63;

/// All ones if [f] and [g] are the same element of the field, and 0 if
/// not, with [t] and [buf] as scratch.
int _same(Int64List f, Int64List g, Int64List t, Uint8List buf) {
  for (int i = 0; i < 10; i++) {
    t[i] = f[i] - g[i];
  }
  return ~_nonzero(_toBytes(buf, t));
}

/// f = g where [m] is all ones, and stays where it is 0.
void _move(Int64List f, Int64List g, int m) {
  for (int i = 0; i < 10; i++) {
    final v = f[i];
    f[i] = v ^ ((g[i] ^ v) & m);
  }
}
