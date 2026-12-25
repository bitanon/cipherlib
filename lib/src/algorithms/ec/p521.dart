// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../ec.dart';

/// P-521 (secp521r1) of FIPS 186-5 and SEC 2: y^2 = x^3 - 3x + b over GF(p).
/// Its limbs come from the twin of the platform.
const _p521 = _Curve(
  'P-521',
  521,
  66,
  $Mont($p521p, $p521p0, $p521pR2),
  $Mont($p521n, $p521n0, $p521nR2),
  b: $p521b,
  gx: $p521gx,
  gy: $p521gy,
  one: $p521pOne,
  pInv: _p521pInv,
  nInv: _p521nInv,
  pSqrt: _p521pSqrt,
  base: _p521Base,
  odds: _p521Odds,
  // secp521r1, 1.3.132.0.35
  oid: [0x2B, 0x81, 0x04, 0x00, 0x23],
);

/// The table of [_Curve.mulBase] for G
Uint32List _p521Base() => _p521BaseTable;

/// Made on first use, as no constant holds it: 132 rows of 8 points, 140 KiB
/// with the limbs of 32 bits of the VM, and twice that on the web.
final Uint32List _p521BaseTable = _p521.baseTable();

/// The table of [_Curve.mulPublic] for G
Uint32List _p521Odds() => _p521OddTable;

/// Made on first use: the 32 odd multiples of G to 63 G, as x then y
final Uint32List _p521OddTable = _p521.oddTable();
// The exponents of the inverses and the square root, the same on every
// platform; generated with the limbs.

/// p - 2: a^(p-2) = a^-1 mod p, in 32-bit words
const _p521pInv = [
  0xfffffffd, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, //
  0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
  0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0x000001ff
];

/// n - 2: a^(n-2) = a^-1 mod n, in 32-bit words
const _p521nInv = [
  0x91386407, 0xbb6fb71e, 0x899c47ae, 0x3bb5c9b8, 0xf709a5d0, 0x7fcc0148, //
  0xbf2f966b, 0x51868783, 0xfffffffa, 0xffffffff, 0xffffffff, 0xffffffff,
  0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0x000001ff
];

/// (p + 1) / 4: a square root mod p, as p = 3 mod 4, in 32-bit words
const _p521pSqrt = [
  0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, //
  0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
  0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000080
];
