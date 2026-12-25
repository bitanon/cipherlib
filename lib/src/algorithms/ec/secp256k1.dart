// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../ec.dart';

/// secp256k1 of SEC 2, the curve of Bitcoin and Ethereum: y^2 = x^3 + 7 over
/// GF(p), whose a is 0. Its limbs come from the twin of the platform.
const _k256 = _Curve(
  'secp256k1',
  256,
  32,
  $Mont($k256p, $k256p0, $k256pR2),
  $Mont($k256n, $k256n0, $k256nR2),
  b: $k256b,
  b3: $k256b3,
  gx: $k256gx,
  gy: $k256gy,
  one: $k256pOne,
  pInv: _k256pInv,
  nInv: _k256nInv,
  pSqrt: _k256pSqrt,
  base: _k256Base,
  odds: _k256Odds,
  // secp256k1, 1.3.132.0.10
  oid: [0x2B, 0x81, 0x04, 0x00, 0x0A],
);

/// The table of [_Curve.mulBase] for G
Uint32List _k256Base() => _k256BaseTable;

/// Made on first use, as no constant holds it: 65 rows of 8 points, 32.5 KiB
/// with the limbs of 32 bits of the VM, and twice that on the web.
final Uint32List _k256BaseTable = _k256.baseTable();

/// The table of [_Curve.mulPublic] for G
Uint32List _k256Odds() => _k256OddTable;

/// Made on first use: the 32 odd multiples of G to 63 G, as x then y
final Uint32List _k256OddTable = _k256.oddTable();

// The exponents of the inverses and the square root, the same on every
// platform; generated with the limbs.

/// p - 2: a^(p-2) = a^-1 mod p, in 32-bit words
const _k256pInv = [
  0xfffffc2d, 0xfffffffe, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, //
  0xffffffff, 0xffffffff
];

/// n - 2: a^(n-2) = a^-1 mod n, in 32-bit words
const _k256nInv = [
  0xd036413f, 0xbfd25e8c, 0xaf48a03b, 0xbaaedce6, 0xfffffffe, 0xffffffff, //
  0xffffffff, 0xffffffff
];

/// (p + 1) / 4: a square root mod p, as p = 3 mod 4, in 32-bit words
const _k256pSqrt = [
  0xbfffff0c, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, //
  0xffffffff, 0x3fffffff
];
