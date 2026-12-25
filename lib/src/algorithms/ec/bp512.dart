// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../ec.dart';

/// brainpoolP512r1 of RFC 5639: y^2 = x^3 + a x + b over GF(p), a curve with
/// a random a and b. It is held as its twist y^2 = x^3 - 3x + b' of the same RFC,
/// where (x, y) is (x u^2, y u^3) for the u with a u^4 = -3, so that the
/// formulas for a = -3 serve it: a point changes curve as it is read and as
/// it is written, in the product that it needs for Montgomery form anyway.
/// Its limbs come from the twin of the platform.
const _bp512 = _Curve(
  'brainpoolP512r1',
  512,
  64,
  $Mont($bp512p, $bp512p0, $bp512pR2),
  $Mont($bp512n, $bp512n0, $bp512nR2),
  b: $bp512b,
  gx: $bp512gx,
  gy: $bp512gy,
  one: $bp512pOne,
  pInv: _bp512pInv,
  nInv: _bp512nInv,
  pSqrt: _bp512pSqrt,
  base: _bp512Base,
  odds: _bp512Odds,
  // brainpoolP512r1, 1.3.36.3.3.2.8.1.1.13
  oid: [0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0D],
  in2: $bp512in2,
  in3: $bp512in3,
  out2: $bp512out2,
  out3: $bp512out3,
);

/// The table of [_Curve.mulBase] for G
Uint32List _bp512Base() => _bp512BaseTable;

/// Made on first use, as no constant holds it: 129 rows of 8 points, 129 KiB
/// with the limbs of 32 bits of the VM, and twice that on the web.
final Uint32List _bp512BaseTable = _bp512.baseTable();

/// The table of [_Curve.mulPublic] for G
Uint32List _bp512Odds() => _bp512OddTable;

/// Made on first use: the 32 odd multiples of G to 63 G, as x then y
final Uint32List _bp512OddTable = _bp512.oddTable();

// The exponents of the inverses and the square root, the same on every
// platform; generated with the limbs.

/// p - 2: a^(p-2) = a^-1 mod p, in 32-bit words
const _bp512pInv = [
  0x583a48f1, 0x28aa6056, 0x2d82c685, 0x2881ff2f, 0xe6a380e6, 0xaecda12a, //
  0x9bc66842, 0x7d4d9b00, 0x70330871, 0xd6639cca, 0xb3c9d20e, 0xcb308db3,
  0x33c9fc07, 0x3fd4e6ae, 0xdbe9c48b, 0xaadd9db8
];

/// n - 2: a^(n-2) = a^-1 mod n, in 32-bit words
const _bp512nInv = [
  0x9ca90067, 0xb5879682, 0x085ddadd, 0x1db1d381, 0x7fac1047, 0x41866119, //
  0x4ca92619, 0x553e5c41, 0x70330870, 0xd6639cca, 0xb3c9d20e, 0xcb308db3,
  0x33c9fc07, 0x3fd4e6ae, 0xdbe9c48b, 0xaadd9db8
];

/// (p + 1) / 4: a square root mod p, as p = 3 mod 4, in 32-bit words
const _bp512pSqrt = [
  0x960e923d, 0x4a2a9815, 0xcb60b1a1, 0x8a207fcb, 0xb9a8e039, 0xabb3684a, //
  0x26f19a10, 0x5f5366c0, 0x9c0cc21c, 0xb598e732, 0xecf27483, 0xf2cc236c,
  0x8cf27f01, 0xcff539ab, 0x36fa7122, 0x2ab7676e
];
