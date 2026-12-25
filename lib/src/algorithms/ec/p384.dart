// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../ec.dart';

/// P-384 (secp384r1) of FIPS 186-5 and SEC 2: y^2 = x^3 - 3x + b over GF(p).
/// Its limbs come from the twin of the platform.
const _p384 = _Curve(
  'P-384',
  384,
  48,
  $Mont($p384p, $p384p0, $p384pR2),
  $Mont($p384n, $p384n0, $p384nR2),
  b: $p384b,
  gx: $p384gx,
  gy: $p384gy,
  one: $p384pOne,
  pInv: _p384pInv,
  nInv: _p384nInv,
  pSqrt: _p384pSqrt,
  base: _p384Base,
  odds: _p384Odds,
  // secp384r1, 1.3.132.0.34
  oid: [0x2B, 0x81, 0x04, 0x00, 0x22],
);

/// The table of [_Curve.mulBase] for G
Uint32List _p384Base() => _p384BaseTable;

/// The P-384 nominal group of draft-irtf-cfrg-concrete-hybrid-kems, section
/// 3.1.1, for MLKEM1024-P384: [_Curve.nominal] on P-384, with a [seed] of 48
/// bytes and a [point] of 97.
(Uint8List, Uint8List?) $p384Group(List<int> seed, String seedName,
        [List<int>? point, String pointName = 'point']) =>
    _p384.nominal(seed, seedName, point, pointName);

/// Made on first use, as no constant holds it: 97 rows of 8 points, 74.5 KiB
/// with the limbs of 32 bits of the VM, and twice that on the web.
final Uint32List _p384BaseTable = _p384.baseTable();

/// The table of [_Curve.mulPublic] for G
Uint32List _p384Odds() => _p384OddTable;

/// Made on first use: the 32 odd multiples of G to 63 G, as x then y
final Uint32List _p384OddTable = _p384.oddTable();

// The exponents of the inverses and the square root, the same on every
// platform; generated with the limbs.

/// p - 2: a^(p-2) = a^-1 mod p, in 32-bit words
const _p384pInv = [
  0xfffffffd, 0x00000000, 0x00000000, 0xffffffff, 0xfffffffe, 0xffffffff, //
  0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff
];

/// n - 2: a^(n-2) = a^-1 mod n, in 32-bit words
const _p384nInv = [
  0xccc52971, 0xecec196a, 0x48b0a77a, 0x581a0db2, 0xf4372ddf, 0xc7634d81, //
  0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff
];

/// (p + 1) / 4: a square root mod p, as p = 3 mod 4, in 32-bit words
const _p384pSqrt = [
  0x40000000, 0x00000000, 0xc0000000, 0xbfffffff, 0xffffffff, 0xffffffff, //
  0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0x3fffffff
];
