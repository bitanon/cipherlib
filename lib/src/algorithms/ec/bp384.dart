// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../ec.dart';

/// brainpoolP384r1 of RFC 5639: y^2 = x^3 + a x + b over GF(p), a curve with
/// a random a and b. It is held as its twist y^2 = x^3 - 3x + b' of the same RFC,
/// where (x, y) is (x u^2, y u^3) for the u with a u^4 = -3, so that the
/// formulas for a = -3 serve it: a point changes curve as it is read and as
/// it is written, in the product that it needs for Montgomery form anyway.
/// Its limbs come from the twin of the platform.
const _bp384 = _Curve(
  'brainpoolP384r1',
  384,
  48,
  $Mont($bp384p, $bp384p0, $bp384pR2),
  $Mont($bp384n, $bp384n0, $bp384nR2),
  b: $bp384b,
  gx: $bp384gx,
  gy: $bp384gy,
  one: $bp384pOne,
  pInv: _bp384pInv,
  nInv: _bp384nInv,
  pSqrt: _bp384pSqrt,
  base: _bp384Base,
  odds: _bp384Odds,
  // brainpoolP384r1, 1.3.36.3.3.2.8.1.1.11
  oid: [0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0B],
  in2: $bp384in2,
  in3: $bp384in3,
  out2: $bp384out2,
  out3: $bp384out3,
);

/// The table of [_Curve.mulBase] for G
Uint32List _bp384Base() => _bp384BaseTable;

/// Made on first use, as no constant holds it: 97 rows of 8 points, 72.75 KiB
/// with the limbs of 32 bits of the VM, and twice that on the web.
final Uint32List _bp384BaseTable = _bp384.baseTable();

/// The table of [_Curve.mulPublic] for G
Uint32List _bp384Odds() => _bp384OddTable;

/// Made on first use: the 32 odd multiples of G to 63 G, as x then y
final Uint32List _bp384OddTable = _bp384.oddTable();

// The exponents of the inverses and the square root, the same on every
// platform; generated with the limbs.

/// p - 2: a^(p-2) = a^-1 mod p, in 32-bit words
const _bp384pInv = [
  0x3107ec51, 0x87470013, 0x901d1a71, 0xacd3a729, 0x7fb71123, 0x12b1da19, //
  0xed5456b4, 0x152f7109, 0x50e641df, 0x0f5d6f7e, 0xa3386d28, 0x8cb91e82
];

/// n - 2: a^(n-2) = a^-1 mod n, in 32-bit words
const _bp384nInv = [
  0xe9046563, 0x3b883202, 0x6b7fc310, 0xcf3ab6af, 0xac0425a7, 0x1f166e6c, //
  0xed5456b3, 0x152f7109, 0x50e641df, 0x0f5d6f7e, 0xa3386d28, 0x8cb91e82
];

/// (p + 1) / 4: a square root mod p, as p = 3 mod 4, in 32-bit words
const _bp384pSqrt = [
  0xcc41fb15, 0x61d1c004, 0x6407469c, 0xeb34e9ca, 0x5fedc448, 0x04ac7686, //
  0x7b5515ad, 0xc54bdc42, 0x94399077, 0x03d75bdf, 0xa8ce1b4a, 0x232e47a0
];
