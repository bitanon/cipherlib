// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../ec.dart';

// Slots of the work list, one value of L limbs each. The list starts with
// the L + 2 words of scratch of [$Mont]; slot k sits after it, at L + 2 +
// k L.
const int _sT0 = 0; // T0 to T4: the temporaries of [_Curve.add]
const int _sX3 = 5; // X3, Y3, Z3: its result, before it is copied out
const int _sB = 8; // b, or 3 b where a is 0, in Montgomery form
const int _sAcc = 9; // a point of three slots: X, Y, Z
const int _sSel = 12; // the point picked from a table
const int _sK1 = 15; // a scalar, plain
const int _sK2 = 16; // a second scalar, plain
const int _sOne = 17; // 1, plain: a product with it leaves Montgomery form
const int _sR2 = 18; // R^2 mod p or n, to enter Montgomery form
const int _sE0 = 19; // E0 to E7: values of the callers
const int _sTA = 27; // a table of 16 points, 0 P to 15 P, 48 slots
const int _sTB = 75; // a second table
const int _sPow = 123; // 8 values: the odd powers of [$Mont.pow]
const int _slots = 131;

/// A curve y^2 = x^3 - 3x + b over GF(p) with a prime number n of points,
/// and its generator G; or, with [b3], a curve y^2 = x^3 + b, whose a is 0.
///
/// With [in2], it stands for another curve y^2 = x^3 + a x + b', of which
/// it is the twist: the point (x, y) of that one is (x u^2, y u^3) here,
/// for a u with a u^4 = -3. The map keeps sums, so every step runs here,
/// and a point is of that curve only as bytes: [lift] and [decode] bring
/// it here, and [affine] and [plain] take it back.
///
/// Points are (X, Y, Z) in projective coordinates, x = X / Z and y = Y / Z,
/// with the point at infinity (0, 1, 0), in Montgomery form mod p. Every
/// operation on a secret scalar takes the same steps and reads the same
/// places for every value of it.
final class _Curve {
  const _Curve(
    this.name,
    this.bits,
    this.size,
    this.fp,
    this.fn, {
    required this.b,
    required this.gx,
    required this.gy,
    required this.one,
    required this.pInv,
    required this.nInv,
    required this.pSqrt,
    required this.base,
    required this.odds,
    required this.oid,
    this.b3,
    this.in2,
    this.in3,
    this.out2,
    this.out3,
  });

  /// The name of the curve, such as P-384
  final String name;

  /// The bits of p and of n
  final int bits;

  /// The bytes of a field element or a scalar
  final int size;

  /// Arithmetic mod p
  final $Mont fp;

  /// Arithmetic mod n
  final $Mont fn;

  /// b, x of G and y of G, in Montgomery form
  final List<int> b, gx, gy;

  /// 1 in Montgomery form: R mod p
  final List<int> one;

  /// p - 2, n - 2 and (p + 1) / 4, as exponents for [$Mont.pow]
  final List<int> pInv, nInv, pSqrt;

  /// The table of [mulBase] for G, made by [baseTable] on first use
  final Uint32List Function() base;

  /// The table of [mulPublic] for G, made by [oddTable] on first use
  final Uint32List Function() odds;

  /// The content of the OBJECT IDENTIFIER of the curve (RFC 5480)
  final List<int> oid;

  /// 3 b in Montgomery form, on a curve whose a is 0, and `null` on one
  /// whose a is -3: it picks the formulas of the curve
  final List<int>? b3;

  /// u^2 R^2 and u^3 R^2 mod p, on a curve that is the twist of another,
  /// and `null` otherwise: the product of a plain x or y of that curve with
  /// one is the coordinate here, in Montgomery form
  final List<int>? in2, in3;

  /// u^-2 and u^-3 mod p, plain, on such a curve: the product of an x or y
  /// here, in Montgomery form, with one is the plain coordinate of that
  /// curve
  final List<int>? out2, out3;

  /// Returns a new work list, with b, or 3 b where a is 0, and the plain 1
  /// in their slots.
  Uint32List work() {
    final l = fp.m.length;
    final s = Uint32List(l + 2 + _slots * l);
    load(s, at(_sB), b3 ?? b);
    s[at(_sOne)] = 1;
    return s;
  }

  /// The index of a slot in the work list
  int at(int slot) {
    final l = fp.m.length;
    return l + 2 + slot * l;
  }

  /// Copies the value [v] of L limbs to [o].
  void load(Uint32List s, int o, List<int> v) {
    for (int j = 0; j < v.length; ++j) {
      s[o + j] = v[j];
    }
  }

  /// Returns whether the plain value at [a] is from 1 to n - 1.
  bool inRange(Uint32List s, int a) =>
      $Mont.less(s, a, fn.m) == 1 && $Mont.any(s, a, fn.m.length) != 0;

  /// Returns whether the [size] bytes of [sk], a big-endian number, are
  /// from 1 to n - 1: a private key.
  bool isScalar(List<int> sk) {
    final l = fn.m.length;
    final s = Uint32List(l);
    $fromBytes(s, 0, l, sk, 0, size);
    final ok = inRange(s, 0);
    wipe(s);
    return ok;
  }

  /// Reads the private key [sk] to [_sK1].
  ///
  /// Throws [ArgumentError] if it is not [size] bytes, or not from 1 to
  /// n - 1.
  void scalar(Uint32List s, List<int> sk) {
    if (sk.length != size) {
      lengthError('privateKey', sk.length, {size});
    }
    final k = at(_sK1);
    $fromBytes(s, k, fp.m.length, sk, 0, size);
    if (!inRange(s, k)) {
      throw ArgumentError('must be in [1, n - 1]', 'privateKey');
    }
  }

  /// Sets [_sK1] to (c mod (n - 1)) + 1 for the [seed] c, as FIPS 186-5,
  /// appendix A.2.1, makes a private key from N + 64 random bits.
  ///
  /// It takes the first [size] - 1 bytes whole, a value below n - 1, then
  /// reduces one bit at a time: shift the bit in, then subtract n - 1 under
  /// a mask, so no branch depends on the seed.
  void reduce(Uint32List s, List<int> seed) {
    final l = fn.m.length;
    final k = at(_sK1), m1 = at(_sE0);
    // n - 1: n is odd, so only its lowest limb changes
    load(s, m1, fn.m);
    s[m1] -= 1;
    // below 2^(8 size - 8), which is below n - 1 on every curve
    $fromBytes(s, k, l, seed, 0, size - 1);
    for (int i = size - 1; i < seed.length; ++i) {
      final byte = seed[i] & 0xFF;
      for (int b = 7; b >= 0; --b) {
        // k = 2k + the bit, with c the bit shifted out at the top
        int c = (byte >>> b) & 1;
        for (int j = 0; j < l; ++j) {
          final v = s[k + j];
          s[k + j] = ((v << 1) | c) & $lm;
          c = v >>> ($w - 1);
        }
        // below 2 (n - 1), as k was below n - 1: subtract it once, unless
        // that borrows with no bit at the top
        int borrow = 0;
        for (int j = 0; j < l; ++j) {
          final x = s[k + j] - s[m1 + j] - borrow;
          s[j] = x & $lm;
          borrow = (x >> $w) & 1;
        }
        final take = -((borrow & (c ^ 1)) ^ 1) & $lm;
        for (int j = 0; j < l; ++j) {
          final v = s[k + j];
          s[k + j] = v ^ ((s[j] ^ v) & take);
        }
      }
    }
    // plus 1, with no carry out of a value below n - 1
    int c = 1;
    for (int j = 0; j < l; ++j) {
      final x = s[k + j] + c;
      s[k + j] = x & $lm;
      c = x >>> $w;
    }
  }

  /// Makes a key pair from a [seed] of [size] + 8 bytes, or from as many
  /// random bytes when it is `null`.
  ///
  /// Throws [ArgumentError] if [seed] is not [size] + 8 bytes.
  KeyPair keygen(List<int>? seed) {
    final n = size + 8;
    if (seed != null && seed.length != n) {
      lengthError('seed', seed.length, {n});
    }
    final own = seed == null ? randomBytes(n) : null;
    final s = work();
    try {
      reduce(s, seed ?? own!);
      final sk = Uint8List(size);
      $toBytes(sk, 0, size, s, at(_sK1), fp.m.length);
      return KeyPair(sk, _public(s));
    } finally {
      wipe(s);
      if (own != null) wipe(own);
    }
  }

  /// Returns the public key of the private key [sk].
  Uint8List publicKey(List<int> sk) {
    final s = work();
    try {
      scalar(s, sk);
      return _public(s);
    } finally {
      wipe(s);
    }
  }

  /// Returns x of [sk] times the point [pk], [size] bytes: the shared
  /// secret of SP 800-56A, section 5.7.1.2.
  ///
  /// It cannot be the point at infinity: n is prime, the point is on the
  /// curve and not at infinity, and the scalar is from 1 to n - 1.
  Uint8List shared(List<int> sk, List<int> pk) {
    final s = work();
    try {
      decode(s, at(_sTA) + 3 * fp.m.length, pk, 'publicKey');
      scalar(s, sk);
      return _times(s);
    } finally {
      wipe(s);
    }
  }

  /// The nominal group of the hybrid KEM drafts, section 3.1.1 of
  /// draft-irtf-cfrg-concrete-hybrid-kems: returns Exp(g, k), the
  /// uncompressed point k G, for k = RandomScalar([seed]), and with a
  /// [point], ElementToSharedSecret(Exp(P, k)): x of k P, [size] bytes, for
  /// the uncompressed point P of [point], 1 + 2 [size] bytes.
  ///
  /// RandomScalar reads the [size] bytes of [seed] as a big-endian number k,
  /// and fails unless it is from 1 to n - 1: the seed holds one scalar, so
  /// one rejection fails.
  ///
  /// Throws [ArgumentError] naming [pointName] if [point] is not an
  /// uncompressed point on the curve, checked first, and naming [seedName]
  /// if RandomScalar fails.
  (Uint8List, Uint8List?) nominal(
      List<int> seed, String seedName, List<int>? point, String pointName) {
    final s = work();
    try {
      final l = fp.m.length;
      // the point waits in the place of the second table, which [mulBase]
      // leaves alone
      final q = at(_sTB) + 3 * l;
      if (point != null) decode(s, q, point, pointName);
      final k = at(_sK1);
      $fromBytes(s, k, l, seed, 0, size);
      if (!inRange(s, k)) _noScalar(seedName);
      final kg = _public(s);
      if (point == null) return (kg, null);
      // the point to entry 1 of the table; [mulBase] wrote over entry 0,
      // whose X and Z [table] needs at zero
      final t = at(_sTA);
      for (int j = 0; j < 3 * l; ++j) {
        s[t + j] = 0;
      }
      s.setRange(t + 3 * l, t + 6 * l, s, q);
      return (kg, _times(s));
    } finally {
      wipe(s);
    }
  }

  /// Returns x of k P, [size] bytes, for the scalar k at [_sK1] and the
  /// point P at entry 1 of the table at [_sTA], whose entry 0 is all zeros.
  Uint8List _times(Uint32List s) {
    final l = fp.m.length;
    table(s, at(_sTA));
    mulSecret(s);
    final x = at(_sE0);
    affine(s, x, x + l, x + 2 * l);
    final out = Uint8List(size);
    $toBytes(out, 0, size, s, x, l);
    return out;
  }

  /// The SEC 1 public key, d G, for d at [_sK1].
  Uint8List _public(Uint32List s) {
    final l = fp.m.length;
    mulBase(s, base());
    final x = at(_sE0);
    affine(s, x, x + l, x + 2 * l);
    return encode(s, x, x + l);
  }

  /// Writes G to [p], as (x, y, 1).
  void loadG(Uint32List s, int p) {
    final l = fp.m.length;
    load(s, p, gx);
    load(s, p + l, gy);
    load(s, p + 2 * l, one);
  }

  /// Reads the SEC 1 point [pk] to [p], as (x, y, 1): 1 + 2 [size] bytes,
  /// 04 then x and y, or 1 + [size] bytes, 02 or 03 then x, with the low bit
  /// of y in the first byte. Each element is read as its low 8 bits.
  ///
  /// Throws [ArgumentError], naming [name], for any other length or first
  /// byte, a coordinate of p or more, or a point that is not on the curve.
  void decode(Uint32List s, int p, List<int> pk, String name) {
    final f = fp;
    final l = f.m.length;
    final n = pk.length;
    final full = 1 + 2 * size;
    if (n != full && n != 1 + size) {
      lengthError(name, n, {1 + size, full});
    }
    final tag = pk[0] & 0xFF;
    if (n == full ? tag != 4 : (tag | 1) != 3) {
      throw ArgumentError(
          'not an uncompressed or compressed SEC 1 point', name);
    }
    final x = p, y = p + l;
    $fromBytes(s, x, l, pk, 1, size);
    if ($Mont.less(s, x, f.m) == 0) _notOnCurve(name);
    if (n == full) {
      $fromBytes(s, y, l, pk, 1 + size, size);
      if ($Mont.less(s, y, f.m) == 0) _notOnCurve(name);
    }
    if (!lift(s, p, tag)) _notOnCurve(name);
  }

  /// Makes the point (x, y, 1) at [p] of the plain x there, below p, of the
  /// curve that this one is the twist of, where it is one: with
  /// a [tag] of 4, of the plain y after it, below p too, and with 2 or 3,
  /// of the y with the low bit of the tag. Returns whether the point is on
  /// the curve, which for 2 or 3 is whether x is that of a point.
  ///
  /// It writes over [_sR2] and the first two slots of [_sE0].
  bool lift(Uint32List s, int p, int tag) {
    final f = fp;
    final l = f.m.length;
    final x = p, y = p + l;
    final r2 = at(_sR2), e0 = at(_sE0), e1 = e0 + l;
    // into Montgomery form, and onto the twist in the same product
    load(s, r2, in2 ?? f.r2);
    f.mul(s, x, x, r2);
    // e0 = x^3 - 3x + b, or x^3 + b
    f.mul(s, e0, x, x);
    f.mul(s, e0, e0, x);
    if (b3 == null) {
      f.sub(s, e0, e0, x);
      f.sub(s, e0, e0, x);
      f.sub(s, e0, e0, x);
      f.add(s, e0, e0, at(_sB));
    } else {
      load(s, e1, b);
      f.add(s, e0, e0, e1);
    }
    final in3 = this.in3, out3 = this.out3;
    if (tag == 4) {
      if (in3 != null) load(s, r2, in3);
      f.mul(s, y, y, r2);
    } else {
      // e0^((p + 1) / 4) is a square root of e0 if e0 has one, as p = 3 mod
      // 4; the check below fails if it has none. Then the root with the
      // parity asked for: y or p - y. The parity is that of the plain y, of
      // the other curve where this one is a twist.
      load(s, y, one);
      f.pow(s, y, e0, pSqrt, at(_sPow));
      if (out3 == null) {
        f.mul(s, e1, y, at(_sOne));
      } else {
        load(s, e1, out3);
        f.mul(s, e1, y, e1);
      }
      if (((s[e1] ^ tag) & 1) != 0) {
        for (int j = 0; j < l; ++j) {
          s[e1 + j] = 0;
        }
        f.sub(s, y, e1, y);
      }
    }
    f.mul(s, e1, y, y);
    f.sub(s, e1, e1, e0);
    load(s, y + l, one);
    return $Mont.any(s, e1, l) == 0;
  }

  /// Returns 1 if the plain value at [a], below n, is above n / 2, and 0
  /// if not: whether twice the value, with the bit it carries out, is n or
  /// more. It writes over the scratch.
  int high(Uint32List s, int a) {
    final l = fn.m.length;
    int c = 0;
    for (int j = 0; j < l; ++j) {
      final x = (s[a + j] << 1) | c;
      s[j] = x & $lm;
      c = x >>> $w;
    }
    return c | ($Mont.less(s, 0, fn.m) ^ 1);
  }

  /// The uncompressed SEC 1 point of the plain [x] and [y]: 04, x, y.
  Uint8List encode(Uint32List s, int x, int y) {
    final l = fp.m.length;
    final out = Uint8List(1 + 2 * size);
    out[0] = 4;
    $toBytes(out, 1, size, s, x, l);
    $toBytes(out, 1 + size, size, s, y, l);
    return out;
  }

  /// Writes x and y of the point at [_sAcc] to [x] and [y], plain, and of
  /// the curve that this one is the twist of, where it is one, with [z] as
  /// scratch. Returns 0 for the point at infinity, and not 0 otherwise.
  int affine(Uint32List s, int x, int y, int z) {
    final f = fp;
    final l = f.m.length;
    final a = at(_sAcc), one = at(_sOne);
    load(s, z, this.one);
    f.pow(s, z, a + 2 * l, pInv, at(_sPow));
    f.mul(s, x, a, z);
    f.mul(s, y, a + l, z);
    final out2 = this.out2, out3 = this.out3;
    if (out2 == null || out3 == null) {
      f.mul(s, x, x, one);
      f.mul(s, y, y, one);
    } else {
      load(s, z, out2);
      f.mul(s, x, x, z);
      load(s, z, out3);
      f.mul(s, y, y, z);
    }
    return $Mont.any(s, a + 2 * l, l);
  }

  /// Writes the plain x and y of the point (x, y, 1) at [p] to [x] and [y],
  /// of the curve that this one is the twist of, where it is one. Neither
  /// is at [p].
  void plain(Uint32List s, int x, int y, int p) {
    final f = fp;
    final l = f.m.length;
    final out2 = this.out2, out3 = this.out3;
    if (out2 == null || out3 == null) {
      final one = at(_sOne);
      f.mul(s, x, p, one);
      f.mul(s, y, p + l, one);
    } else {
      load(s, x, out2);
      f.mul(s, x, p, x);
      load(s, y, out3);
      f.mul(s, y, p + l, y);
    }
  }

  /// Writes the table of the point P at [t] + 3 L, its entry 1: 16 points,
  /// 0 P to 15 P, each even one by doubling. The list is new, so X and Z of
  /// entry 0 are already 0.
  void table(Uint32List s, int t) {
    final l = fp.m.length;
    final l3 = 3 * l;
    load(s, t + l, one);
    for (int i = 2; i < 16; i += 2) {
      dbl(s, t + i * l3, t + (i >>> 1) * l3);
      add(s, t + (i + 1) * l3, t + i * l3, t + l3);
    }
  }

  /// Sets [_sAcc] to k P, for the scalar k at [_sK1] and the table of P at
  /// [_sTA]: four doublings and one addition for each 4 bits of k, from the
  /// top. Every window reads the whole table.
  void mulSecret(Uint32List s) {
    final a = at(_sAcc), sel = at(_sSel), k = at(_sK1), t = at(_sTA);
    // the top window of 4 bits that a scalar reaches
    int bit = ((bits + 3) & -4) - 4;
    select(s, a, t, (s[k + (bit >>> $wb)] >>> (bit & ($w - 1))) & 15);
    for (bit -= 4; bit >= 0; bit -= 4) {
      dbl(s, a, a);
      dbl(s, a, a);
      dbl(s, a, a);
      dbl(s, a, a);
      select(s, sel, t, (s[k + (bit >>> $wb)] >>> (bit & ($w - 1))) & 15);
      add(s, a, a, sel);
    }
  }

  /// Returns the table of [mulBase]: for each row i from 0 to B / 4, for B
  /// the bits of a scalar rounded up to 4, j 16^i G for j from 1 to 8, as
  /// affine x then y in Montgomery form. No entry is the point at infinity:
  /// n is prime.
  ///
  /// It makes the points projective, then takes them all to affine with one
  /// inversion: the products of their Z, then back from the last.
  Uint32List baseTable() {
    final l = fp.m.length, l3 = 3 * l;
    final count = 8 * (((bits + 3) >>> 2) + 1);
    // a work list, then the points, then the products of their Z
    final s = Uint32List(l + 2 + (_slots + 4 * count) * l);
    load(s, at(_sB), b3 ?? b);
    final pts = at(_slots), z = pts + count * l3;
    loadG(s, pts);
    for (int e = pts; e < z; e += 8 * l3) {
      // 16^i G is twice entry 8 of the row before
      if (e > pts) dbl(s, e, e - l3);
      dbl(s, e + l3, e);
      add(s, e + 2 * l3, e + l3, e);
      dbl(s, e + 3 * l3, e + l3);
      add(s, e + 4 * l3, e + 3 * l3, e);
      dbl(s, e + 5 * l3, e + 2 * l3);
      add(s, e + 6 * l3, e + 5 * l3, e);
      dbl(s, e + 7 * l3, e + 3 * l3);
    }
    return _affineAll(s, pts, count);
  }

  /// Returns the table of [mulPublic] for G: its 32 odd multiples, G to
  /// 63 G, as affine x then y in Montgomery form. No entry is the point at
  /// infinity: n is prime. One doubling and 31 additions, then one
  /// inversion for all, as in [baseTable].
  Uint32List oddTable() {
    final l = fp.m.length, l3 = 3 * l;
    const count = 32;
    // a work list, then the points, then the products of their Z
    final s = Uint32List(l + 2 + (_slots + 4 * count) * l);
    load(s, at(_sB), b3 ?? b);
    final pts = at(_slots), g2 = at(_sAcc);
    loadG(s, pts);
    dbl(s, g2, pts);
    for (int e = pts + l3; e < pts + count * l3; e += l3) {
      add(s, e, e - l3, g2);
    }
    return _affineAll(s, pts, count);
  }

  /// Returns the [count] points (X, Y, Z) from [pts], none the point at
  /// infinity, as affine x then y in Montgomery form, with one inversion:
  /// the products of their Z, written after the points, then back from the
  /// last.
  Uint32List _affineAll(Uint32List s, int pts, int count) {
    final f = fp;
    final l = f.m.length, l3 = 3 * l;
    final z = pts + count * l3;
    s.setRange(z, z + l, s, pts + 2 * l);
    for (int i = 1; i < count; ++i) {
      f.mul(s, z + i * l, z + (i - 1) * l, pts + i * l3 + 2 * l);
    }
    // inv = 1 / (Z0 ... Zi), and u = 1 / Zi, from the last point down
    final inv = at(_sE0), u = inv + l;
    load(s, inv, one);
    f.pow(s, inv, z + (count - 1) * l, pInv, at(_sPow));
    final out = Uint32List(count * 2 * l);
    for (int i = count - 1; i >= 0; --i) {
      final p = pts + i * l3;
      if (i > 0) {
        f.mul(s, u, inv, z + (i - 1) * l);
        f.mul(s, inv, inv, p + 2 * l);
      } else {
        s.setRange(u, u + l, s, inv);
      }
      f.mul(s, p, p, u);
      f.mul(s, p + l, p + l, u);
      out.setRange(2 * i * l, 2 * (i + 1) * l, s, p);
    }
    return out;
  }

  /// Sets [_sAcc] to k G, for the scalar k at [_sK1] and the table [t] of
  /// [baseTable]: one addition of a table entry for each digit of k in base
  /// 16, written from -8 to 7, plus one for the last carry.
  ///
  /// Every digit reads its whole row, negates y under a mask, and adds,
  /// keeping the sum by a mask for a digit other than 0: no branch or
  /// index depends on k. It uses the slots of [_sTA].
  @pragma('vm:unsafe:no-bounds-checks')
  void mulBase(Uint32List s, Uint32List t) {
    final f = fp;
    final l = f.m.length, l2 = 2 * l;
    final rows = ((bits + 3) >>> 2) + 1;
    final a = at(_sAcc), k = at(_sK1);
    final q = at(_sTA), ny = q + l2, zero = ny + l;
    // In range: every caller passes a list of [work], so each index into s,
    // a slot plus less than 4 L, is inside; and t is the table of
    // [baseTable], 8 points of 2 L limbs for each of the rows.
    // the point at infinity, (0, 1, 0)
    for (int j = 0; j < 3 * l; ++j) {
      s[a + j] = 0;
    }
    load(s, a + l, one);
    for (int j = 0; j < l; ++j) {
      s[zero + j] = 0;
    }
    int carry = 0;
    for (int i = 0; i < rows; ++i) {
      // the window of 4 bits, none past the top, plus the carry: 0 to 16
      int v = carry;
      if (i < rows - 1) {
        final bit = 4 * i;
        v += (s[k + (bit >>> $wb)] >>> (bit & ($w - 1))) & 15;
      }
      carry = (v + 8) >>> 4;
      final d = v - (carry << 4);
      // its sign, and |d| from 0 to 8
      final neg = (d >> 8) & 1;
      final m = (d ^ -neg) + neg;
      for (int j = 0; j < l2; ++j) {
        s[q + j] = 0;
      }
      final row = 8 * i * l2;
      for (int e = 1; e <= 8; ++e) {
        // all ones when e == m, else 0
        final mask = -((((e ^ m) - 1) >> 8) & 1) & $lm;
        final from = row + (e - 1) * l2;
        for (int j = 0; j < l2; ++j) {
          s[q + j] |= t[from + j] & mask;
        }
      }
      f.sub(s, ny, zero, q + l);
      final nm = -neg & $lm;
      for (int j = 0; j < l; ++j) {
        final y = s[q + l + j];
        s[q + l + j] = y ^ ((s[ny + j] ^ y) & nm);
      }
      addAffine(s, a, a, q, -((((m - 1) >> 8) & 1) ^ 1) & $lm);
    }
  }

  /// Makes the table at [t] of the point P at [t] + 3 L, its entry 1, for
  /// the digits of [slide]: entry i holds i P for each odd i up to 15, and
  /// entry i - 1 holds -i P, as (X, -Y, Z). One doubling and seven
  /// additions. It writes over the first slot of [_sSel].
  void odd(Uint32List s, int t) {
    final f = fp;
    final l = f.m.length, l3 = 3 * l;
    final zero = at(_sSel);
    // 2 P waits in entry 0
    dbl(s, t, t + l3);
    for (int e = t + 3 * l3; e < t + 16 * l3; e += 2 * l3) {
      add(s, e, e - 2 * l3, t);
    }
    for (int j = 0; j < l; ++j) {
      s[zero + j] = 0;
    }
    for (int e = t; e < t + 16 * l3; e += 2 * l3) {
      s.setRange(e, e + l, s, e + l3);
      f.sub(s, e + l, zero, e + l3 + l);
      s.setRange(e + 2 * l, e + l3, s, e + l3 + 2 * l);
    }
  }

  /// Writes the scalar at [k] to [r] from [o] as [bits] + 1 signed digits,
  /// the lowest first, whose sum of digit i times 2^i is the scalar: each
  /// is 0 or odd, from -m to m for m = 2^[w] - 1, and at least [w] that
  /// follow a digit other than 0 are 0. [w] is 4, for digits to 15, or 6,
  /// for digits to 63. The scalar is public: the steps depend on it.
  ///
  /// It starts from the bits. A bit that is set takes in the set bits above
  /// it while the sum stays at m or less; the first one that does not fit
  /// is subtracted in its place, which leaves a carry to the bits over it.
  void slide(Int8List r, int o, Uint32List s, int k, int w) {
    final n = bits + 1;
    final m = (1 << w) - 1;
    int i, b, j, d, v;
    for (i = 0; i < bits; ++i) {
      r[o + i] = (s[k + (i >>> $wb)] >>> (i & ($w - 1))) & 1;
    }
    r[o + bits] = 0;
    for (i = 0; i < n; ++i) {
      d = r[o + i];
      if (d == 0) continue;
      for (b = 1; b <= w && i + b < n; ++b) {
        if (r[o + i + b] == 0) continue;
        v = 1 << b;
        if (d + v <= m) {
          d += v;
          r[o + i + b] = 0;
        } else {
          // d is from 1 to m and v is m + 1: the digit turns negative, and
          // the carry ends at the first bit that is not set
          d -= v;
          for (j = i + b; r[o + j] != 0; ++j) {
            r[o + j] = 0;
          }
          r[o + j] = 1;
          break;
        }
      }
      r[o + i] = d;
    }
  }

  /// Sets [_sAcc] to u1 P + u2 Q, for u1 at [_sK1], u2 at [_sK2], P at
  /// entry 1 of the table at [_sTA] and Q at entry 1 of the one at [_sTB],
  /// sharing the doublings. Both scalars are public: it makes the tables of
  /// [odd], and a digit of [slide] indexes its table, about one in six for
  /// each scalar, where a digit of 0 adds nothing.
  ///
  /// With [g], the table of [odds], P is G and [_sTA] is not read: a digit
  /// of u1, about one in eight, adds an affine point of the table, with y
  /// negated for a digit below 0.
  void mulPublic(Uint32List s, [Uint32List? g]) {
    final f = fp;
    final l = f.m.length;
    final l2 = 2 * l, l3 = 3 * l;
    final a = at(_sAcc), ta = at(_sTA), tb = at(_sTB);
    // odd leaves a 0 in the first slot of the three, and x and y follow
    final zero = at(_sSel), q = zero + l;
    final n = bits + 1;
    final r = Int8List(2 * n);
    if (g == null) odd(s, ta);
    odd(s, tb);
    slide(r, 0, s, at(_sK1), g == null ? 4 : 6);
    slide(r, n, s, at(_sK2), 4);
    // the point at infinity, (0, 1, 0), until the first digit
    for (int j = 0; j < l3; ++j) {
      s[a + j] = 0;
    }
    load(s, a + l, one);
    bool live = false;
    for (int i = n - 1; i >= 0; --i) {
      if (live) dbl(s, a, a);
      int d = r[i];
      if (d != 0 && g != null) {
        // entry (|d| - 1) / 2 of the table, as (x, y) or (x, -y)
        s.setRange(q, q + l2, g, ((d > 0 ? d : -d) >> 1) * l2);
        if (d < 0) f.sub(s, q + l, zero, q + l);
        if (live) {
          addAffine(s, a, a, q, $lm);
        } else {
          s.setRange(a, a + l2, s, q);
          load(s, a + l2, one);
          live = true;
        }
      } else if (d != 0) {
        final e = ta + (d > 0 ? d : -d - 1) * l3;
        if (live) {
          add(s, a, a, e);
        } else {
          s.setRange(a, a + l3, s, e);
          live = true;
        }
      }
      d = r[n + i];
      if (d != 0) {
        final e = tb + (d > 0 ? d : -d - 1) * l3;
        if (live) {
          add(s, a, a, e);
        } else {
          s.setRange(a, a + l3, s, e);
          live = true;
        }
      }
    }
  }

  /// Copies entry [w] of the table at [t] to [d]. It reads every entry and
  /// keeps one by a mask, so no branch or index depends on [w].
  @pragma('vm:unsafe:no-bounds-checks')
  void select(Uint32List s, int d, int t, int w) {
    final l3 = 3 * fp.m.length;
    // In range: [mulSecret] is the only caller, with a list of [work], the
    // point at d in [_sAcc] or [_sSel], and the 16 points at t in [_sTA].
    for (int j = 0; j < l3; ++j) {
      s[d + j] = 0;
    }
    for (int i = 0; i < 16; ++i) {
      // all ones when i == w, else 0
      final mask = -((((i ^ w) - 1) >> 8) & 1) & $lm;
      final e = t + i * l3;
      for (int j = 0; j < l3; ++j) {
        s[d + j] |= s[e + j] & mask;
      }
    }
  }

  /// Writes twice the point at [p] to [r]: Algorithm 6 of Renes, Costello
  /// and Batina, for a = -3, with no exception: it takes the point at
  /// infinity too. [r] may be [p]. Where a is 0, it is [_CurveA0.dbl0].
  void dbl(Uint32List s, int r, int p) {
    if (b3 != null) {
      dbl0(s, r, p);
      return;
    }
    final f = fp;
    final l = f.m.length;
    final t0 = l + 2 + _sT0 * l, t1 = t0 + l, t2 = t1 + l, t3 = t2 + l;
    final x3 = l + 2 + _sX3 * l, y3 = x3 + l, z3 = y3 + l;
    final b = l + 2 + _sB * l;
    final x = p, y = p + l, z = y + l;
    f.mul(s, t0, x, x);
    f.mul(s, t1, y, y);
    f.mul(s, t2, z, z);
    f.mul(s, t3, x, y);
    f.add(s, t3, t3, t3);
    f.mul(s, z3, x, z);
    f.add(s, z3, z3, z3);
    f.mul(s, y3, b, t2);
    f.sub(s, y3, y3, z3);
    f.add(s, x3, y3, y3);
    f.add(s, y3, x3, y3);
    f.sub(s, x3, t1, y3);
    f.add(s, y3, t1, y3);
    f.mul(s, y3, x3, y3);
    f.mul(s, x3, x3, t3);
    f.add(s, t3, t2, t2);
    f.add(s, t2, t2, t3);
    f.mul(s, z3, b, z3);
    f.sub(s, z3, z3, t2);
    f.sub(s, z3, z3, t0);
    f.add(s, t3, z3, z3);
    f.add(s, z3, z3, t3);
    f.add(s, t3, t0, t0);
    f.add(s, t0, t3, t0);
    f.sub(s, t0, t0, t2);
    f.mul(s, t0, t0, z3);
    f.add(s, y3, y3, t0);
    f.mul(s, t0, y, z);
    f.add(s, t0, t0, t0);
    f.mul(s, z3, t0, z3);
    f.sub(s, x3, x3, z3);
    f.mul(s, z3, t0, t1);
    f.add(s, z3, z3, z3);
    f.add(s, z3, z3, z3);
    s.setRange(r, r + 3 * l, s, x3);
  }

  /// Adds the affine point (x, y) at [q] to the point at [p], and writes the
  /// sum to [r] where [keep] is all ones, or leaves [r] as it is where it is
  /// 0: Algorithm 5 of Renes, Costello and Batina, for a = -3. It takes the
  /// point at infinity as [p], and both steps run whatever [keep] is. [r]
  /// may be [p]. Where a is 0, it is [_CurveA0.addAffine0].
  void addAffine(Uint32List s, int r, int p, int q, int keep) {
    if (b3 != null) {
      addAffine0(s, r, p, q, keep);
      return;
    }
    final f = fp;
    final l = f.m.length;
    final t0 = l + 2 + _sT0 * l, t1 = t0 + l, t2 = t1 + l, t3 = t2 + l;
    final t4 = t3 + l, x3 = l + 2 + _sX3 * l, y3 = x3 + l, z3 = y3 + l;
    final b = l + 2 + _sB * l;
    final x1 = p, y1 = p + l, z1 = y1 + l;
    final x2 = q, y2 = q + l;
    f.mul(s, t0, x1, x2);
    f.mul(s, t1, y1, y2);
    f.add(s, t3, x2, y2);
    f.add(s, t4, x1, y1);
    f.mul(s, t3, t3, t4);
    f.add(s, t4, t0, t1);
    f.sub(s, t3, t3, t4);
    f.mul(s, t4, y2, z1);
    f.add(s, t4, t4, y1);
    f.mul(s, y3, x2, z1);
    f.add(s, y3, y3, x1);
    f.mul(s, z3, b, z1);
    f.sub(s, x3, y3, z3);
    f.add(s, z3, x3, x3);
    f.add(s, x3, x3, z3);
    f.sub(s, z3, t1, x3);
    f.add(s, x3, t1, x3);
    f.mul(s, y3, b, y3);
    f.add(s, t1, z1, z1);
    f.add(s, t2, t1, z1);
    f.sub(s, y3, y3, t2);
    f.sub(s, y3, y3, t0);
    f.add(s, t1, y3, y3);
    f.add(s, y3, t1, y3);
    f.add(s, t1, t0, t0);
    f.add(s, t0, t1, t0);
    f.sub(s, t0, t0, t2);
    f.mul(s, t1, t4, y3);
    f.mul(s, t2, t0, y3);
    f.mul(s, y3, x3, z3);
    f.add(s, y3, y3, t2);
    f.mul(s, x3, t3, x3);
    f.sub(s, x3, x3, t1);
    f.mul(s, z3, t4, z3);
    f.mul(s, t1, t3, t0);
    f.add(s, z3, z3, t1);
    for (int j = 0; j < 3 * l; ++j) {
      final v = s[r + j];
      s[r + j] = v ^ ((s[x3 + j] ^ v) & keep);
    }
  }

  /// Writes the sum of the points at [p] and [q] to [r]: Algorithm 4 of
  /// Renes, Costello and Batina, "Complete addition formulas for prime order
  /// elliptic curves" (2016), for a = -3. It is complete: it also doubles
  /// (p == q) and takes the point at infinity. [r] may be [p] or [q]. Where
  /// a is 0, it is [_CurveA0.add0].
  void add(Uint32List s, int r, int p, int q) {
    if (b3 != null) {
      add0(s, r, p, q);
      return;
    }
    final f = fp;
    final l = f.m.length;
    final t0 = l + 2 + _sT0 * l, t1 = t0 + l, t2 = t1 + l, t3 = t2 + l;
    final t4 = t3 + l, x3 = l + 2 + _sX3 * l, y3 = x3 + l, z3 = y3 + l;
    final b = l + 2 + _sB * l;
    final x1 = p, y1 = p + l, z1 = y1 + l;
    final x2 = q, y2 = q + l, z2 = y2 + l;
    f.mul(s, t0, x1, x2);
    f.mul(s, t1, y1, y2);
    f.mul(s, t2, z1, z2);
    f.add(s, t3, x1, y1);
    f.add(s, t4, x2, y2);
    f.mul(s, t3, t3, t4);
    f.add(s, t4, t0, t1);
    f.sub(s, t3, t3, t4);
    f.add(s, t4, y1, z1);
    f.add(s, x3, y2, z2);
    f.mul(s, t4, t4, x3);
    f.add(s, x3, t1, t2);
    f.sub(s, t4, t4, x3);
    f.add(s, x3, x1, z1);
    f.add(s, y3, x2, z2);
    f.mul(s, x3, x3, y3);
    f.add(s, y3, t0, t2);
    f.sub(s, y3, x3, y3);
    f.mul(s, z3, b, t2);
    f.sub(s, x3, y3, z3);
    f.add(s, z3, x3, x3);
    f.add(s, x3, x3, z3);
    f.sub(s, z3, t1, x3);
    f.add(s, x3, t1, x3);
    f.mul(s, y3, b, y3);
    f.add(s, t1, t2, t2);
    f.add(s, t2, t1, t2);
    f.sub(s, y3, y3, t2);
    f.sub(s, y3, y3, t0);
    f.add(s, t1, y3, y3);
    f.add(s, y3, t1, y3);
    f.add(s, t1, t0, t0);
    f.add(s, t0, t1, t0);
    f.sub(s, t0, t0, t2);
    f.mul(s, t1, t4, y3);
    f.mul(s, t2, t0, y3);
    f.mul(s, y3, x3, z3);
    f.add(s, y3, y3, t2);
    f.mul(s, x3, t3, x3);
    f.sub(s, x3, x3, t1);
    f.mul(s, z3, t4, z3);
    f.mul(s, t1, t3, t0);
    f.add(s, z3, z3, t1);
    s.setRange(r, r + 3 * l, s, x3);
  }
}

/// Throws the [ArgumentError] of a point off the curve, naming [name].
@pragma('vm:never-inline')
Never _notOnCurve(String name) =>
    throw ArgumentError('not a point on the curve', name);

/// Throws the [ArgumentError] of a seed that gives no scalar, naming [name].
@pragma('vm:never-inline')
Never _noScalar(String name) =>
    throw ArgumentError('gives no scalar from 1 to n - 1', name);
