// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../ec.dart';

/// P-256 (secp256r1) of FIPS 186-5 and SEC 2: y^2 = x^3 - 3x + b over GF(p).
/// Its limbs come from the twin of the platform.
const _p256 = _Curve(
  'P-256',
  256,
  32,
  $Mont($p256p, $p256p0, $p256pR2),
  $Mont($p256n, $p256n0, $p256nR2),
  b: $p256b,
  gx: $p256gx,
  gy: $p256gy,
  one: $p256pOne,
  pInv: _p256pInv,
  nInv: _p256nInv,
  pSqrt: _p256pSqrt,
  base: _p256Base,
  odds: _p256Odds,
  // prime256v1, 1.2.840.10045.3.1.7
  oid: [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07],
);

/// The table of [_Curve.mulBase] for G
Uint32List _p256Base() => _p256BaseTable;

/// Made on first use, as no constant holds it: 65 rows of 8 points, 32.5 KiB
/// with the limbs of 32 bits of the VM, and twice that on the web.
final Uint32List _p256BaseTable = _p256.baseTable();

/// The table of [_Curve.mulPublic] for G
Uint32List _p256Odds() => _p256OddTable;

/// Made on first use: the 32 odd multiples of G to 63 G, as x then y
final Uint32List _p256OddTable = _p256.oddTable();
// The exponents of the inverses and the square root, the same on every
// platform; generated with the limbs.

/// p - 2: a^(p-2) = a^-1 mod p, in 32-bit words
const _p256pInv = [
  0xfffffffd, 0xffffffff, 0xffffffff, 0x00000000, 0x00000000, 0x00000000, //
  0x00000001, 0xffffffff
];

/// n - 2: a^(n-2) = a^-1 mod n, in 32-bit words
const _p256nInv = [
  0xfc63254f, 0xf3b9cac2, 0xa7179e84, 0xbce6faad, 0xffffffff, 0xffffffff, //
  0x00000000, 0xffffffff
];

/// (p + 1) / 4: a square root mod p, as p = 3 mod 4, in 32-bit words
const _p256pSqrt = [
  0x00000000, 0x00000000, 0x40000000, 0x00000000, 0x00000000, 0x40000000, //
  0xc0000000, 0x3fffffff
];
