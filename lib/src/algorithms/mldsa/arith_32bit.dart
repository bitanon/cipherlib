// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The ML-DSA kernels for the web, where `int` is an IEEE-754 double (exact up
// to 2^53) and all bitwise shifts are 32-bit operations: the NTT, the
// products in the NTT domain with their inverse NTT, the samplers and the
// packing of z. The VM twin is `arith_64bit.dart`; both return the same
// centered residues from [$matVec] and [$polyMul], the only NTT values the
// core reads, and the same values from the samplers and the packing.
//
// Every value stays in the normal domain. A product of two values below
// 2^26 and 2^22 is exact, and [_red] takes it to (-q, q) with a division:
// for |x| < 2^51 the quotient x / q is off by less than 2^-25, far less than
// the 1 / q that separates it from the next integer, so truncating it gives
// the exact quotient.
//
// The samplers read SHAKE's output a byte at a time from the sink's buffer,
// which holds the first block after `$finalize()` and the next after each
// `$update()`.

import 'dart:typed_data';

import 'package:hashlib/hashlib.dart' show Shake128, Shake256;

import '../../utils/wipe.dart';

/// The modulus q = 2^23 - 2^13 + 1
const int _q = 8380417;

/// `(q - 1) / 2`, the largest centered residue
const int _hq = 4190208;

/// The powers of the root of unity 1753 in bit-reversed order,
/// `1753^BitRev8(i) mod q`, centered (FIPS 204, Appendix B). Entry 0 is
/// never read.
const List<int> _zetas = <int>[
  1, -3572223, 3765607, 3761513, -3201494, -2883726, -3145678, -3201430, //
  -601683, 3542485, 2682288, 2129892, 3764867, -1005239, 557458, -1221177,
  -3370349, -4063053, 2663378, -1674615, -3524442, -434125, 676590, -1335936,
  -3227876, 1714295, 2453983, 1460718, -642628, -3585098, 2815639, 2283733,
  3602218, 3182878, 2740543, -3586446, -3110818, 2101410, 3704823, 1159875,
  394148, 928749, 1095468, -3506380, 2071829, -4018989, 3241972, 2156050,
  3415069, 1759347, -817536, -3574466, 3756790, -1935799, -1716988, -3950053,
  -2897314, 3192354, 556856, 3870317, 2917338, 1853806, 3345963, 1858416,
  3073009, 1277625, -2635473, 3852015, 4183372, -3222807, -3121440, -274060,
  2508980, 2028118, 1937570, -3815725, 2811291, -2983781, -1109516, 4158088,
  1528066, 482649, 1148858, -2962264, -565603, 169688, 2462444, -3334383,
  -4166425, -3488383, 1987814, -3197248, 1736313, 235407, -3250154, 3258457,
  -2579253, 1787943, -2391089, -2254727, 3482206, -4182915, -1300016, -2362063,
  -1317678, 2461387, 3035980, 621164, 3901472, -1226661, 2925816, 3374250,
  1356448, -2775755, 2683270, -2778788, -3467665, 2312838, -653275, -459163,
  348812, -327848, 1011223, -2354215, -3818627, -1922253, -2236726, 1744507,
  1753, -1935420, -2659525, -1455890, 2660408, -1780227, -59148, 2772600,
  1182243, 87208, 636927, -3965306, -3956745, -2296397, -3284915, -3716946,
  -27812, 822541, 1009365, -2454145, -1979497, 1596822, -3956944, -3759465,
  -1685153, -3410568, 2678278, -3768948, -3551006, 635956, -250446, -2455377,
  -4146264, -1772588, 2192938, -1727088, 2387513, -3611750, -268456, -3180456,
  3747250, 2296099, 1239911, -3838479, 3195676, 2642980, 1254190, -12417,
  2998219, 141835, -89301, 2513018, -1354892, 613238, -1310261, -2218467,
  -458740, -1921994, 4040196, -3472069, 2039144, -1879878, -818761, -2178965,
  -1623354, 2105286, -2374402, -2033807, 586241, -1179613, 527981, -2743411,
  -1476985, 1994046, 2491325, -1393159, 507927, -1187885, -724804, -1834526,
  -3033742, -338420, 2647994, 3009748, -2612853, 4148469, 749577, -4022750,
  3980599, 2569011, -1615530, 1723229, 1665318, 2028038, 1163598, -3369273,
  3994671, -11879, -1370517, 3020393, 3363542, 214880, 545376, -770441,
  3105558, -1103344, 508145, -553718, 860144, 3430436, 140244, -1514152,
  -2185084, 3123762, 2358373, -2193087, -3014420, -1716814, 2926054, -392707,
  -303005, 3531229, -3974485, -3773731, 1900052, -781875, 1054478, -731434,
];

/// A value congruent to [x] in (-q, q), for |x| < 2^51
@pragma('dart2js:prefer-inline')
int _red(int x) => x - (x ~/ _q) * _q;

/// In-place forward NTT of every polynomial in [r] (FIPS 204, Algorithm
/// 41); input in standard order with |x| <= q, output in bit-reversed
/// order in (-q, q). Each layer adds less than q to a coefficient, so they
/// stay below 9q, and a product by a zeta below 2^49.
void $ntt(Int32List r) {
  int off, len, start, j, m, z, t, x;
  for (off = 0; off < r.length; off += 256) {
    m = 0;
    for (len = 128; len >= 1; len >>= 1) {
      for (start = off; start < off + 256; start += len << 1) {
        z = _zetas[++m];
        for (j = start; j < start + len; j++) {
          x = r[j];
          t = _red(z * r[j + len]);
          r[j + len] = x - t;
          r[j] = x + t;
        }
      }
    }
    for (j = off; j < off + 256; j++) {
      r[j] = _red(r[j]);
    }
  }
}

/// In-place inverse NTT of the polynomial at [off] in [r] (FIPS 204,
/// Algorithm 42); input in bit-reversed order in (-q, q), output in standard
/// order, the centered residue. Every sum is reduced, so a difference stays
/// below 2q and its product by a zeta below 2^46.
void _invntt(Int32List r, int off) {
  int len, start, j, m = 256, z, t, u;
  for (len = 1; len < 256; len <<= 1) {
    for (start = off; start < off + 256; start += len << 1) {
      z = _zetas[--m];
      for (j = start; j < start + len; j++) {
        t = r[j];
        u = r[j + len];
        r[j] = _red(t + u);
        r[j + len] = _red(z * (u - t));
      }
    }
  }
  // 8347681 = 256^-1 mod q
  for (j = off; j < off + 256; j++) {
    t = _red(r[j] * 8347681);
    t -= ((_hq - t) >> 31) & _q;
    t += ((t + _hq) >> 31) & _q;
    r[j] = t;
  }
}

/// The product of the `m x n` matrix [a] and the vector [b] of `n`
/// polynomials, both in the NTT domain, back in the normal domain: writes
/// `NTT^-1(sum over j of a[i][j] * b[j])`, the centered residue, as the
/// polynomial `i` of [r], for `m` the polynomials of [r]. Row `i` of [a] is
/// its polynomials `i * n` to `i * n + n - 1`.
///
/// [a] holds values from 0 to q - 1 (ExpandA's), [b] values in (-q, q) (an
/// NTT's output), so each sum of `n <= 7` products stays below 2^49.
void $matVec(Int32List r, Int32List a, Int32List b) {
  int ro, ao = 0, i, v, x;
  final n = b.length;
  for (ro = 0; ro < r.length; ro += 256, ao += n) {
    for (i = 0; i < 256; i++) {
      x = 0;
      for (v = i; v < n; v += 256) {
        x += a[ao + v] * b[v];
      }
      r[ro + i] = _red(x);
    }
    _invntt(r, ro);
  }
}

/// The product of the polynomial [c] and the polynomial at [ro] in [b], both
/// in the NTT domain, back in the normal domain: writes `NTT^-1(c * b)`, the
/// centered residue, at [ro] in [r], which may be [b]. Both hold values in
/// (-q, q), so each product stays below 2^46.
void $polyMul(Int32List r, Int32List c, Int32List b, int ro) {
  for (int i = 0; i < 256; i++) {
    r[ro + i] = _red(c[i] * b[ro + i]);
  }
  _invntt(r, ro);
}

/// ExpandA (FIPS 204, Algorithm 32): the `k x l` matrix A in the NTT domain,
/// entry `(i, j)` as RejNTTPoly(rho || j || i) (Algorithm 30) in its
/// polynomial `i * l + j`, rho being bytes 0..31 of [rho]: 3 bytes of
/// SHAKE128 per candidate, whose low 23 bits are kept when below q.
Int32List $expandA(Uint8List rho, int k, int l) {
  int i, j, off, ctr, pos, v;
  final a = Int32List((k * l) << 8);
  final g = const Shake128(0).createSink();
  final buf = g.buffer;
  final seed = Uint8List(34);
  seed.setRange(0, 32, rho);
  for (i = 0; i < k; i++) {
    for (j = 0; j < l; j++) {
      seed[32] = j;
      seed[33] = i;
      g.reset();
      g.add(seed);
      g.$finalize();
      off = (i * l + j) << 8;
      pos = 0;
      for (ctr = 0; ctr < 256; pos += 3) {
        if (pos == 168) {
          g.$update();
          pos = 0;
        }
        v = buf[pos] | (buf[pos + 1] << 8) | ((buf[pos + 2] & 0x7F) << 16);
        if (v < _q) a[off + ctr++] = v;
      }
    }
  }
  return a;
}

/// ExpandS (FIPS 204, Algorithm 33): every polynomial of [s] with
/// coefficients in [-eta, eta], the `i`-th as RejBoundedPoly(rho' || n)
/// (Algorithm 31) for the 2-byte `n = nonce + i`, rho' being bytes 0..63 of
/// [seed], which holds 66: each half-byte of SHAKE256 below 15 gives
/// `2 - (z mod 5)` for eta 2, and below 9 gives `4 - z` for eta 4. Ported
/// from `rej_eta` (poly.c). The sink is zeroed at the end.
void $expandS(Int32List s, Uint8List seed, int nonce, int eta) {
  int off, ctr, pos, b, z;
  final h = const Shake256(0).createSink();
  final buf = h.buffer;
  for (off = 0; off < s.length; off += 256, nonce++) {
    seed[64] = nonce;
    seed[65] = nonce >>> 8;
    h.reset();
    h.add(seed);
    h.$finalize();
    pos = 0;
    for (ctr = 0; ctr < 256; pos++) {
      if (pos == 136) {
        h.$update();
        pos = 0;
      }
      b = buf[pos];
      z = b & 15;
      if (eta == 2) {
        if (z < 15) s[off + ctr++] = 2 - (z - ((205 * z) >>> 10) * 5);
        z = b >>> 4;
        if (z < 15 && ctr < 256) {
          s[off + ctr++] = 2 - (z - ((205 * z) >>> 10) * 5);
        }
      } else {
        if (z < 9) s[off + ctr++] = 4 - z;
        z = b >>> 4;
        if (z < 9 && ctr < 256) s[off + ctr++] = 4 - z;
      }
    }
  }
  h.dispose();
}

/// ExpandMask (FIPS 204, Algorithm 34): every polynomial of [y] with
/// coefficients in (-gamma1, gamma1], the `i`-th as BitUnpack of the first
/// `32 * bits` bytes of H(rho'' || n) for the 2-byte `n = kappa + i`, rho''
/// being bytes 0..63 of [seed], which holds 66, and gamma1 `2^(bits - 1)`.
/// Five blocks of output, 680 bytes, cover the 576 or 640 that a polynomial
/// takes. The sink and the output are zeroed at the end.
void $expandMask(Int32List y, Uint8List seed, int kappa, int bits) {
  int off, j;
  final h = const Shake256(0).createSink();
  final buf = h.buffer;
  final out = Uint8List(680);
  for (off = 0; off < y.length; off += 256, kappa++) {
    seed[64] = kappa;
    seed[65] = kappa >>> 8;
    h.reset();
    h.add(seed);
    h.$finalize();
    out.setRange(0, 136, buf);
    for (j = 136; j < 680; j += 136) {
      h.$update();
      out.setRange(j, j + 136, buf);
    }
    _unpackZ(y, off, out, 0, bits);
  }
  h.dispose();
  wipe(out);
}

/// BitUnpack(v, gamma1 - 1, gamma1) (FIPS 204, Algorithm 19) of every
/// polynomial of [z], each from `32 * bits` bytes of [a] on from [p], the
/// next after the last: `gamma1 - x` for each [bits]-bit x, gamma1 being
/// `2^(bits - 1)`.
void $unpackZ(Int32List z, Uint8List a, int p, int bits) {
  for (int i = 0; i < z.length; i += 256, p += bits << 5) {
    _unpackZ(z, i, a, p, bits);
  }
}

/// [$unpackZ] of the polynomial at [ro] in [r] from the `32 * bits` bytes at
/// [p] in [a]: four values from 9 bytes at 18 bits, two from 5 at 20.
void _unpackZ(Int32List r, int ro, Uint8List a, int p, int bits) {
  int i;
  final g = 1 << (bits - 1);
  if (bits == 18) {
    for (i = ro; i < ro + 256; i += 4, p += 9) {
      r[i] = g - (a[p] | (a[p + 1] << 8) | ((a[p + 2] & 3) << 16));
      r[i + 1] =
          g - ((a[p + 2] >>> 2) | (a[p + 3] << 6) | ((a[p + 4] & 15) << 14));
      r[i + 2] =
          g - ((a[p + 4] >>> 4) | (a[p + 5] << 4) | ((a[p + 6] & 63) << 12));
      r[i + 3] = g - ((a[p + 6] >>> 6) | (a[p + 7] << 2) | (a[p + 8] << 10));
    }
  } else {
    for (i = ro; i < ro + 256; i += 2, p += 5) {
      r[i] = g - (a[p] | (a[p + 1] << 8) | ((a[p + 2] & 15) << 16));
      r[i + 1] = g - ((a[p + 2] >>> 4) | (a[p + 3] << 4) | (a[p + 4] << 12));
    }
  }
}

/// BitPack(z, gamma1 - 1, gamma1) (FIPS 204, Algorithm 17) of every
/// polynomial of [z] into `32 * bits` bytes each of [out] on from [p]:
/// `gamma1 - x` in [bits] bits for each x, gamma1 being `2^(bits - 1)`;
/// callers pass values in (-gamma1, gamma1]. Four values go in 9 bytes at
/// 18 bits, two in 5 at 20.
void $packZ(Uint8List out, int p, Int32List z, int bits) {
  int i, c0, c1, c2, c3;
  final g = 1 << (bits - 1);
  if (bits == 18) {
    for (i = 0; i < z.length; i += 4, p += 9) {
      c0 = g - z[i];
      c1 = g - z[i + 1];
      c2 = g - z[i + 2];
      c3 = g - z[i + 3];
      out[p] = c0 & 0xFF;
      out[p + 1] = (c0 >>> 8) & 0xFF;
      out[p + 2] = ((c0 >>> 16) | (c1 << 2)) & 0xFF;
      out[p + 3] = (c1 >>> 6) & 0xFF;
      out[p + 4] = ((c1 >>> 14) | (c2 << 4)) & 0xFF;
      out[p + 5] = (c2 >>> 4) & 0xFF;
      out[p + 6] = ((c2 >>> 12) | (c3 << 6)) & 0xFF;
      out[p + 7] = (c3 >>> 2) & 0xFF;
      out[p + 8] = c3 >>> 10;
    }
  } else {
    for (i = 0; i < z.length; i += 2, p += 5) {
      c0 = g - z[i];
      c1 = g - z[i + 1];
      out[p] = c0 & 0xFF;
      out[p + 1] = (c0 >>> 8) & 0xFF;
      out[p + 2] = ((c0 >>> 16) | (c1 << 4)) & 0xFF;
      out[p + 3] = (c1 >>> 4) & 0xFF;
      out[p + 4] = c1 >>> 12;
    }
  }
}
