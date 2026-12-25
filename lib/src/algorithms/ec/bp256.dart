// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../ec.dart';

/// brainpoolP256r1 of RFC 5639: y^2 = x^3 + a x + b over GF(p), a curve with
/// a random a and b. It is held as its twist y^2 = x^3 - 3x + b' of the same RFC,
/// where (x, y) is (x u^2, y u^3) for the u with a u^4 = -3, so that the
/// formulas for a = -3 serve it: a point changes curve as it is read and as
/// it is written, in the product that it needs for Montgomery form anyway.
/// Its limbs come from the twin of the platform.
const _bp256 = _Curve(
  'brainpoolP256r1',
  256,
  32,
  $Mont($bp256p, $bp256p0, $bp256pR2),
  $Mont($bp256n, $bp256n0, $bp256nR2),
  b: $bp256b,
  gx: $bp256gx,
  gy: $bp256gy,
  one: $bp256pOne,
  pInv: _bp256pInv,
  nInv: _bp256nInv,
  pSqrt: _bp256pSqrt,
  base: _bp256Base,
  odds: _bp256Odds,
  // brainpoolP256r1, 1.3.36.3.3.2.8.1.1.7
  oid: [0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07],
  in2: $bp256in2,
  in3: $bp256in3,
  out2: $bp256out2,
  out3: $bp256out3,
);

/// The table of [_Curve.mulBase] for G
Uint32List _bp256Base() => _bp256BaseTable;

/// Made on first use, as no constant holds it: 65 rows of 8 points, 32.5 KiB
/// with the limbs of 32 bits of the VM, and twice that on the web.
final Uint32List _bp256BaseTable = _bp256.baseTable();

/// The table of [_Curve.mulPublic] for G
Uint32List _bp256Odds() => _bp256OddTable;

/// Made on first use: the 32 odd multiples of G to 63 G, as x then y
final Uint32List _bp256OddTable = _bp256.oddTable();

// The exponents of the inverses and the square root, the same on every
// platform; generated with the limbs.

/// p - 2: a^(p-2) = a^-1 mod p, in 32-bit words
const _bp256pInv = [
  0x1f6e5375, 0x2013481d, 0xd5262028, 0x6e3bf623, 0x9d838d72, 0x3e660a90, //
  0xa1eea9bc, 0xa9fb57db
];

/// n - 2: a^(n-2) = a^-1 mod n, in 32-bit words
const _bp256nInv = [
  0x974856a5, 0x901e0e82, 0xb561a6f7, 0x8c397aa3, 0x9d838d71, 0x3e660a90, //
  0xa1eea9bc, 0xa9fb57db
];

/// (p + 1) / 4: a square root mod p, as p = 3 mod 4, in 32-bit words
const _bp256pSqrt = [
  0x47db94de, 0x0804d207, 0xf549880a, 0x9b8efd88, 0x2760e35c, 0x0f9982a4, //
  0xe87baa6f, 0x2a7ed5f6
];
