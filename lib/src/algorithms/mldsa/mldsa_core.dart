// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../mldsa.dart';

// The algorithms of ML-DSA (FIPS 204), shared by both platforms: key
// generation, signing and verification (Algorithms 6 to 8), SampleInBall,
// the encodings and the rounding, after the reference implementation
// (https://github.com/pq-crystals/dilithium). The NTT, the products in the
// NTT domain, ExpandA, ExpandS, ExpandMask and the packing of z are in the
// platform twins, `arith_64bit.dart` and `arith_32bit.dart`.
//
// A polynomial is 256 coefficients in an [Int32List], and a vector of them
// is one flat [Int32List]. H of FIPS 204 is SHAKE256; each output read here
// is at most one block, 136 bytes, which the sink's buffer holds after
// `$finalize()`, or comes from more blocks through `$update()`.
//
// Shifts here may meet negative values only before a mask: there, the
// unsigned result of dart2js and the signed one of the VM have the same
// bits.

/// The modulus q = 2^23 - 2^13 + 1
const int _q = 8380417;

/// A parameter set of FIPS 204, Table 1
final class _Params {
  const _Params(this.level, this.k, this.l, this.eta, this.tau, this.gamma1Bits,
      this.gamma2, this.omega, this.ctBytes);

  /// The number in its name: 44, 65 or 87
  final int level;

  /// The rows of the matrix A
  final int k;

  /// The columns of the matrix A
  final int l;

  /// The bound of the secret coefficients
  final int eta;

  /// The number of nonzero coefficients of the challenge
  final int tau;

  /// log2 of gamma1, the bound of the mask
  final int gamma1Bits;

  /// The low-order rounding range
  final int gamma2;

  /// The most ones a hint may have
  final int omega;

  /// The length of the commitment hash c~: lambda / 4
  final int ctBytes;

  /// The bits of a secret coefficient
  int get etaBits => eta == 2 ? 3 : 4;

  /// The bits of a coefficient of z
  int get zBits => gamma1Bits + 1;

  /// The bits of a coefficient of w1
  int get w1Bits => gamma2 == 95232 ? 6 : 4;

  /// Byte length of a public key: rho, then t1 at 10 bits
  int get pkSize => 32 + 320 * k;

  /// Byte length of a private key: rho, K, tr, s1, s2, then t0 at 13 bits
  int get skSize => 128 + 32 * etaBits * (k + l) + 416 * k;

  /// Byte length of a signature: c~, z, then the hint
  int get sigSize => ctBytes + 32 * zBits * l + omega + k;
}

const _mldsa44 = _Params(44, 4, 4, 2, 39, 17, 95232, 80, 32);
const _mldsa65 = _Params(65, 6, 5, 4, 49, 19, 261888, 55, 48);
const _mldsa87 = _Params(87, 8, 7, 2, 60, 19, 261888, 75, 64);

/// Writes [t1] in 10 bits a value, four in 5 bytes, to [out] from [p]:
/// SimpleBitPack (FIPS 204, Algorithm 16) of each polynomial, for pkEncode.
///
/// No bounds checks: its one caller, [_pkEncode], passes a public key of `32
/// + 320k` bytes, [p] 32 and [t1] of `256k` values.
@pragma('vm:unsafe:no-bounds-checks')
void _packT1(Uint8List out, int p, Int32List t1) {
  int i, a, b, c, d;
  for (i = 0; i < t1.length; i += 4, p += 5) {
    a = t1[i];
    b = t1[i + 1];
    c = t1[i + 2];
    d = t1[i + 3];
    out[p] = a & 0xFF;
    out[p + 1] = ((a >>> 8) | (b << 2)) & 0xFF;
    out[p + 2] = ((b >>> 6) | (c << 4)) & 0xFF;
    out[p + 3] = ((c >>> 4) | (d << 6)) & 0xFF;
    out[p + 4] = d >>> 2;
  }
}

/// Reads [t] from 10-bit values of [a] from [p], as [_packT1] writes them,
/// each times 2^13: `t1 * 2^d` of pkDecode (FIPS 204, Algorithm 23), which
/// verification uses.
///
/// No bounds checks: its one caller, [_verify], passes a public key of the
/// set's length, `32 + 320k` bytes, [p] 32 and [t] of `256k` values.
@pragma('vm:unsafe:no-bounds-checks')
void _unpackT1(Int32List t, Uint8List a, int p) {
  for (int i = 0; i < t.length; i += 4, p += 5) {
    t[i] = (a[p] | ((a[p + 1] & 3) << 8)) << 13;
    t[i + 1] = ((a[p + 1] >>> 2) | ((a[p + 2] & 15) << 6)) << 13;
    t[i + 2] = ((a[p + 2] >>> 4) | ((a[p + 3] & 63) << 4)) << 13;
    t[i + 3] = ((a[p + 3] >>> 6) | (a[p + 4] << 2)) << 13;
  }
}

/// Writes [s] to [out] from [p] as BitPack(s, eta, eta) (FIPS 204,
/// Algorithm 17): `eta - x` for each x, in 3 bits for [eta] 2, eight values
/// in 3 bytes, or in 4 bits for eta 4, two a byte.
///
/// No bounds checks: its one caller, [_keygen], passes a private key of the
/// set's length, [p] at s1 or s2 in it, and [s] of that vector's length.
@pragma('vm:unsafe:no-bounds-checks')
void _packEta(Uint8List out, int p, Int32List s, int eta) {
  int i, v;
  if (eta == 2) {
    for (i = 0; i < s.length; i += 8, p += 3) {
      v = (2 - s[i]) |
          ((2 - s[i + 1]) << 3) |
          ((2 - s[i + 2]) << 6) |
          ((2 - s[i + 3]) << 9) |
          ((2 - s[i + 4]) << 12) |
          ((2 - s[i + 5]) << 15) |
          ((2 - s[i + 6]) << 18) |
          ((2 - s[i + 7]) << 21);
      out[p] = v & 0xFF;
      out[p + 1] = (v >>> 8) & 0xFF;
      out[p + 2] = v >>> 16;
    }
  } else {
    for (i = 0; i < s.length; i += 2) {
      out[p++] = (4 - s[i]) | ((4 - s[i + 1]) << 4);
    }
  }
}

/// Reads [s] from [a] from [p], as [_packEta] writes it: BitUnpack(v, eta,
/// eta) (FIPS 204, Algorithm 19). A value may come out below -eta.
///
/// No bounds checks: its one caller, [_skDecode], passes a private key of the
/// set's length, which `validateLength` checked on its copy, [p] at s1 or s2
/// in it, and [s] of that vector's length.
@pragma('vm:unsafe:no-bounds-checks')
void _unpackEta(Int32List s, Uint8List a, int p, int eta) {
  int i, v;
  if (eta == 2) {
    for (i = 0; i < s.length; i += 8, p += 3) {
      v = a[p] | (a[p + 1] << 8) | (a[p + 2] << 16);
      s[i] = 2 - (v & 7);
      s[i + 1] = 2 - ((v >>> 3) & 7);
      s[i + 2] = 2 - ((v >>> 6) & 7);
      s[i + 3] = 2 - ((v >>> 9) & 7);
      s[i + 4] = 2 - ((v >>> 12) & 7);
      s[i + 5] = 2 - ((v >>> 15) & 7);
      s[i + 6] = 2 - ((v >>> 18) & 7);
      s[i + 7] = 2 - (v >>> 21);
    }
  } else {
    for (i = 0; i < s.length; i += 2, p++) {
      s[i] = 4 - (a[p] & 15);
      s[i + 1] = 4 - (a[p] >>> 4);
    }
  }
}

/// Writes [t0] to [out] from [p] as BitPack(t0, 2^12 - 1, 2^12) (FIPS 204,
/// Algorithm 17): `2^12 - x` for each x in 13 bits, eight values in 13
/// bytes. Ported from `polyt0_pack` (poly.c).
///
/// No bounds checks: its one caller, [_keygen], passes a private key of the
/// set's length, [p] at t0 in it, and [t0] of `256k` values.
@pragma('vm:unsafe:no-bounds-checks')
void _packT0(Uint8List out, int p, Int32List t0) {
  int i, a0, a1, a2, a3, a4, a5, a6, a7;
  for (i = 0; i < t0.length; i += 8, p += 13) {
    a0 = 4096 - t0[i];
    a1 = 4096 - t0[i + 1];
    a2 = 4096 - t0[i + 2];
    a3 = 4096 - t0[i + 3];
    a4 = 4096 - t0[i + 4];
    a5 = 4096 - t0[i + 5];
    a6 = 4096 - t0[i + 6];
    a7 = 4096 - t0[i + 7];
    out[p] = a0 & 0xFF;
    out[p + 1] = ((a0 >>> 8) | (a1 << 5)) & 0xFF;
    out[p + 2] = (a1 >>> 3) & 0xFF;
    out[p + 3] = ((a1 >>> 11) | (a2 << 2)) & 0xFF;
    out[p + 4] = ((a2 >>> 6) | (a3 << 7)) & 0xFF;
    out[p + 5] = (a3 >>> 1) & 0xFF;
    out[p + 6] = ((a3 >>> 9) | (a4 << 4)) & 0xFF;
    out[p + 7] = (a4 >>> 4) & 0xFF;
    out[p + 8] = ((a4 >>> 12) | (a5 << 1)) & 0xFF;
    out[p + 9] = ((a5 >>> 7) | (a6 << 6)) & 0xFF;
    out[p + 10] = (a6 >>> 2) & 0xFF;
    out[p + 11] = ((a6 >>> 10) | (a7 << 3)) & 0xFF;
    out[p + 12] = a7 >>> 5;
  }
}

/// Reads [t0] from [a] from [p], as [_packT0] writes it. Ported from
/// `polyt0_unpack` (poly.c).
///
/// No bounds checks, as for [_unpackEta]: [p] is at t0, and [t0] has `256k`
/// values.
@pragma('vm:unsafe:no-bounds-checks')
void _unpackT0(Int32List t0, Uint8List a, int p) {
  for (int i = 0; i < t0.length; i += 8, p += 13) {
    t0[i] = 4096 - ((a[p] | (a[p + 1] << 8)) & 0x1FFF);
    t0[i + 1] = 4096 -
        (((a[p + 1] >>> 5) | (a[p + 2] << 3) | (a[p + 3] << 11)) & 0x1FFF);
    t0[i + 2] = 4096 - (((a[p + 3] >>> 2) | (a[p + 4] << 6)) & 0x1FFF);
    t0[i + 3] = 4096 -
        (((a[p + 4] >>> 7) | (a[p + 5] << 1) | (a[p + 6] << 9)) & 0x1FFF);
    t0[i + 4] = 4096 -
        (((a[p + 6] >>> 4) | (a[p + 7] << 4) | (a[p + 8] << 12)) & 0x1FFF);
    t0[i + 5] = 4096 - (((a[p + 8] >>> 1) | (a[p + 9] << 7)) & 0x1FFF);
    t0[i + 6] = 4096 -
        (((a[p + 9] >>> 6) | (a[p + 10] << 2) | (a[p + 11] << 10)) & 0x1FFF);
    t0[i + 7] = 4096 - ((a[p + 11] >>> 3) | (a[p + 12] << 5));
  }
}

/// Whether a coefficient of [v] is [bound] or more from zero: the norm
/// check of FIPS 204. Which coefficient fails may show, as in the
/// reference implementation, but not its sign: `(x + s) ^ s` is |x| for `s
/// = x >> 31`, 0 or all ones: -1 on the VM, 2^32 - 1 on dart2js, which the
/// XOR, done last, reads the same.
bool _exceeds(Int32List v, int bound) {
  int i, x, s;
  for (i = 0; i < v.length; i++) {
    x = v[i];
    s = x >> 31;
    if (((x + s) ^ s) >= bound) return true;
  }
  return false;
}

/// w1Encode (FIPS 204, Algorithm 28) of [w1] into [out]: SimpleBitPack of
/// each polynomial, two values a byte at 4 [bits], four in 3 bytes at 6.
///
/// No bounds checks: callers, [_sign] and [_verify], pass [out] of `32 *
/// bits` bytes for each polynomial of [w1].
@pragma('vm:unsafe:no-bounds-checks')
void _packW1(Uint8List out, Int32List w1, int bits) {
  int i, o = 0;
  if (bits == 4) {
    for (i = 0; i < w1.length; i += 2) {
      out[o++] = w1[i] | (w1[i + 1] << 4);
    }
  } else {
    for (i = 0; i < w1.length; i += 4, o += 3) {
      out[o] = (w1[i] | (w1[i + 1] << 6)) & 0xFF;
      out[o + 1] = ((w1[i + 1] >>> 2) | (w1[i + 2] << 4)) & 0xFF;
      out[o + 2] = (w1[i + 2] >>> 4) | (w1[i + 3] << 2);
    }
  }
}

/// SampleInBall (FIPS 204, Algorithm 29): sets [c] to the polynomial with
/// [tau] coefficients of 1 or -1 and the rest 0, from H(c~), c~ being the
/// first [n] bytes of [ct]: 8 bytes of signs, then a byte per position,
/// skipping bytes past it. Ported from `poly_challenge` (poly.c).
///
/// No bounds checks: callers pass [c] of 256 values; a position is a byte,
/// below 256, and the buffer of the VM's SHAKE256 sink holds the 200 bytes
/// of the state, read below 136.
@pragma('vm:unsafe:no-bounds-checks')
void _sampleInBall(Int32List c, Uint8List ct, int n, int tau, BlockHashSink h) {
  int i, j, k, pos = 8;
  final buf = h.buffer;
  for (i = 0; i < 256; i += 8) {
    c[i] = 0;
    c[i + 1] = 0;
    c[i + 2] = 0;
    c[i + 3] = 0;
    c[i + 4] = 0;
    c[i + 5] = 0;
    c[i + 6] = 0;
    c[i + 7] = 0;
  }
  h.reset();
  h.add(ct, 0, n);
  h.$finalize();
  final lo = buf[0] | (buf[1] << 8) | (buf[2] << 16) | (buf[3] << 24);
  final hi = buf[4] | (buf[5] << 8) | (buf[6] << 16) | (buf[7] << 24);
  k = 0;
  for (i = 256 - tau; i < 256; i++, k++) {
    do {
      if (pos == 136) {
        // The next block of output: Keccak's update permutes the state in
        // the buffer. Only past 128 position bytes: below 2^-87 for tau 60,
        // more than a test can reach, as c~ goes through SHAKE256 first.
        // coverage:ignore-start
        h.$update(buf);
        pos = 0;
        // coverage:ignore-end
      }
      j = buf[pos++];
    } while (j > i);
    c[i] = c[j];
    c[j] = 1 - (((k < 32 ? lo >>> k : hi >>> (k - 32)) & 1) << 1);
  }
}

/// t1 and t0 of a key (FIPS 204, Algorithm 6, lines 5 and 6): `t = NTT^-1(A
/// * NTT(s1)) + s2`, then Power2Round, `t1 = (t + 2^12 - 1) >> 13` and
/// `t0 = t - t1 * 2^13`. rho is the 32 bytes at 0 in [rho]; [s1] and [s2]
/// are in the normal domain and stay unchanged.
///
/// No bounds checks: callers pass [s2], [t1] and [t0] of `256k` values.
@pragma('vm:unsafe:no-bounds-checks')
void _power2Round(_Params p, Uint8List rho, Int32List s1, Int32List s2,
    Int32List t1, Int32List t0) {
  int i, x;
  final a = $expandA(rho, p.k, p.l);
  final s = Int32List(s1.length);
  s.setAll(0, s1);
  $ntt(s);
  $matVec(t1, a, s);
  for (i = 0; i < t1.length; i++) {
    x = t1[i] + s2[i];
    x += (x >> 31) & _q;
    t1[i] = (x + 4095) >> 13;
    t0[i] = x - (t1[i] << 13);
  }
  wipe(s);
}

/// Writes pkEncode(rho, t1) (FIPS 204, Algorithm 22) to [pk]: rho, the 32
/// bytes at 0 in [rho], then 10 bits per coefficient of [t1].
void _pkEncode(Uint8List pk, Uint8List rho, Int32List t1) {
  pk.setRange(0, 32, rho);
  _packT1(pk, 32, t1);
}

/// Decodes s1, s2 and t0 from [sk] (FIPS 204, Algorithm 25), after rho, K
/// and tr.
///
/// Throws [ArgumentError] if a coefficient of s1 or s2 is below -eta: their
/// encoding can hold values down to -5 for eta 2 and -11 for eta 4, which
/// no key generation makes. The decoded vectors are zeroed first.
void _skDecode(_Params p, Uint8List sk, Int32List s1, Int32List s2,
    [Int32List? t0]) {
  int i, bad = 0;
  final b = p.etaBits, e = p.eta;
  final o = 128 + ((b * s1.length) >> 3);
  _unpackEta(s1, sk, 128, e);
  _unpackEta(s2, sk, o, e);
  for (i = 0; i < s1.length; i++) {
    bad |= ((s1[i] + e) >> 31) & 1;
  }
  for (i = 0; i < s2.length; i++) {
    bad |= ((s2[i] + e) >> 31) & 1;
  }
  if (bad != 0) {
    wipe(s1);
    wipe(s2);
    throw ArgumentError('s1 and s2 must be in [-eta, eta]', 'privateKey');
  }
  if (t0 != null) _unpackT0(t0, sk, o + ((b * s2.length) >> 3));
}

/// ML-DSA.KeyGen_internal (FIPS 204, Algorithm 6) of the 32-byte seed
/// [xi]. Every secret it makes on the way is zeroed.
KeyPair _keygen(_Params p, Uint8List xi) {
  final k = p.k, l = p.l, b = p.etaBits;
  final h = const Shake256(0).createSink();
  h.add(xi);
  h.add(<int>[k, l]);
  h.$finalize();
  // rho, rho' and K
  final seed = Uint8List(128);
  seed.setRange(0, 128, h.buffer);
  final rp = Uint8List(66);
  rp.setRange(0, 64, seed, 32);
  final s1 = Int32List(l << 8);
  final s2 = Int32List(k << 8);
  $expandS(s1, rp, 0, p.eta);
  $expandS(s2, rp, l, p.eta);
  final t1 = Int32List(k << 8);
  final t0 = Int32List(k << 8);
  _power2Round(p, seed, s1, s2, t1, t0);
  final pk = Uint8List(p.pkSize);
  _pkEncode(pk, seed, t1);
  final sk = Uint8List(p.skSize);
  sk.setRange(0, 32, seed);
  sk.setRange(32, 64, seed, 96);
  h.reset();
  h.add(pk);
  h.$finalize();
  sk.setRange(64, 128, h.buffer);
  final o = 128 + ((b * s1.length) >> 3);
  _packEta(sk, 128, s1, p.eta);
  _packEta(sk, o, s2, p.eta);
  _packT0(sk, o + ((b * s2.length) >> 3), t0);
  h.dispose();
  wipe(seed);
  wipe(rp);
  wipe(s1);
  wipe(s2);
  wipe(t0);
  return KeyPair(sk, pk);
}

/// The public key of the private key [sk]: pkEncode(rho, t1) for the t1
/// that s1 and s2 give, as key generation makes it.
Uint8List _publicKey(_Params p, Uint8List sk) {
  final s1 = Int32List(p.l << 8);
  final s2 = Int32List(p.k << 8);
  final t1 = Int32List(p.k << 8);
  final t0 = Int32List(p.k << 8);
  _skDecode(p, sk, s1, s2);
  _power2Round(p, sk, s1, s2, t1, t0);
  final pk = Uint8List(p.pkSize);
  _pkEncode(pk, sk, t1);
  wipe(s1);
  wipe(s2);
  wipe(t0);
  return pk;
}

/// ML-DSA.Sign_internal (FIPS 204, Algorithm 7) of `M' = prefix ||
/// message` with the private key [sk] and the 32 bytes [rnd]. Ported from
/// `crypto_sign_signature_internal` (sign.c). Every secret it makes on the
/// way is zeroed.
///
/// No bounds checks: it allocates every list it indexes, each vector with
/// `256k` or `256l` values and the signature with the set's length; a hint
/// writes at `hp + n` only for `n < omega`, and at `hp + omega + i` for `i <
/// k`, the last byte.
@pragma('vm:unsafe:no-bounds-checks')
Uint8List _sign(_Params p, Uint8List sk, Uint8List prefix, List<int> message,
    Uint8List rnd) {
  int i, j, x, s, a1, a0, n, kappa = 0;
  final k = p.k, l = p.l, ct = p.ctBytes, g2 = p.gamma2, om = p.omega;
  final beta = p.tau * p.eta, g1 = 1 << p.gamma1Bits;
  final zb = p.zBits, wb = p.w1Bits, hp = ct + ((zb * l) << 5);
  final s1 = Int32List(l << 8);
  final s2 = Int32List(k << 8);
  final t0 = Int32List(k << 8);
  _skDecode(p, sk, s1, s2, t0);
  $ntt(s1);
  $ntt(s2);
  $ntt(t0);
  final h = const Shake256(0).createSink();
  final buf = h.buffer;
  // mu = H(tr || M', 64)
  final mu = Uint8List(64);
  h.add(sk, 64, 128);
  h.add(prefix);
  h.add(message);
  h.$finalize();
  mu.setRange(0, 64, buf);
  // rho'' = H(K || rnd || mu, 64), the seed of ExpandMask
  final seed = Uint8List(66);
  h.reset();
  h.add(sk, 32, 64);
  h.add(rnd);
  h.add(mu);
  h.$finalize();
  seed.setRange(0, 64, buf);
  final a = $expandA(sk, k, l);
  final y = Int32List(l << 8);
  final z = Int32List(l << 8);
  final w0 = Int32List(k << 8);
  final w1 = Int32List(k << 8);
  final v = Int32List(k << 8);
  final c = Int32List(256);
  final w1b = Uint8List((wb * k) << 5);
  final sig = Uint8List(p.sigSize);
  attempt:
  while (true) {
    $expandMask(y, seed, kappa, zb);
    kappa += l;
    z.setAll(0, y);
    $ntt(z);
    $matVec(w1, a, z);
    // w1 = HighBits(w), w0 = LowBits(w): Decompose (FIPS 204, Algorithm
    // 36) of each x in [0, q), ported from `decompose` (rounding.c), written
    // out for each gamma2: w1 with `x = w1 * 2 * gamma2 + w0`, w0 centered,
    // and w1 0 where `x - w0` would be `q - 1`.
    if (g2 == 261888) {
      for (i = 0; i < w1.length; i++) {
        x = w1[i];
        x += (x >> 31) & _q;
        a1 = ((((x + 127) >> 7) * 1025 + (1 << 21)) >> 22) & 15;
        a0 = x - a1 * 523776;
        w0[i] = a0 - (((4190208 - a0) >> 31) & _q);
        w1[i] = a1;
      }
    } else {
      for (i = 0; i < w1.length; i++) {
        x = w1[i];
        x += (x >> 31) & _q;
        a1 = (((x + 127) >> 7) * 11275 + (1 << 23)) >> 24;
        a1 ^= ((43 - a1) >> 31) & a1;
        a0 = x - a1 * 190464;
        w0[i] = a0 - (((4190208 - a0) >> 31) & _q);
        w1[i] = a1;
      }
    }
    _packW1(w1b, w1, wb);
    // c~ = H(mu || w1Encode(w1), lambda / 4)
    h.reset();
    h.add(mu);
    h.add(w1b);
    h.$finalize();
    sig.setRange(0, ct, buf);
    _sampleInBall(c, sig, ct, p.tau, h);
    $ntt(c);
    // r0 = w0 - c s2, z = y + c s1 and c t0, each checked a polynomial at a
    // time as it comes, with |x| as in _exceeds. r0 goes first: it fails
    // most often (FIPS 204, Table 1 counts the tries of both).
    for (i = 0; i < w0.length; i += 256) {
      $polyMul(v, c, s2, i);
      for (j = i; j < i + 256; j++) {
        x = w0[j] - v[j];
        w0[j] = x;
        s = x >> 31;
        if (((x + s) ^ s) >= g2 - beta) continue attempt;
      }
    }
    for (i = 0; i < z.length; i += 256) {
      $polyMul(z, c, s1, i);
      for (j = i; j < i + 256; j++) {
        x = z[j] + y[j];
        z[j] = x;
        s = x >> 31;
        if (((x + s) ^ s) >= g1 - beta) continue attempt;
      }
    }
    for (i = 0; i < v.length; i += 256) {
      $polyMul(v, c, t0, i);
      for (j = i; j < i + 256; j++) {
        x = v[j];
        s = x >> 31;
        if (((x + s) ^ s) >= g2) continue attempt;
      }
    }
    // h = MakeHint(-c t0, w - c s2 + c t0), into HintBitPack
    for (i = hp; i < sig.length; i++) {
      sig[i] = 0;
    }
    n = 0;
    for (i = 0; i < k; i++) {
      for (j = i << 8; j < (i + 1) << 8; j++) {
        a0 = w0[j] + v[j];
        if (a0 > g2 || a0 < -g2 || (a0 == -g2 && w1[j] != 0)) {
          if (n < om) sig[hp + n] = j & 255;
          n++;
        }
      }
      if (n <= om) sig[hp + om + i] = n;
    }
    if (n > om) continue;
    $packZ(sig, ct, z, zb);
    break;
  }
  h.dispose();
  wipe(s1);
  wipe(s2);
  wipe(t0);
  wipe(seed);
  wipe(y);
  wipe(z);
  wipe(w0);
  wipe(w1);
  wipe(v);
  wipe(w1b);
  return sig;
}

/// ML-DSA.Verify_internal (FIPS 204, Algorithm 8) of `M' = prefix ||
/// message`, the signature [sig] of the set's length and the public key
/// [pk]. Ported from `crypto_sign_verify_internal` (sign.c), with
/// HintBitUnpack (Algorithm 21) refusing every malformed hint.
///
/// No bounds checks: both callers pass [sig] of the set's length, which they
/// check; the hint reads its counts at `hp + omega + i` for `i < k`, and its
/// indices at `hp + idx` only for `idx` below a count at most omega, each a
/// byte, so `(i << 8) | index` is below `256k`. It allocates every other
/// list it indexes, each vector with `256k` or `256l` values, and reads c~
/// from the sink's buffer below 64.
@pragma('vm:unsafe:no-bounds-checks')
bool _verify(_Params p, Uint8List pk, Uint8List prefix, List<int> message,
    Uint8List sig) {
  int i, j, x, a1, a0, first, end, idx = 0;
  final k = p.k, l = p.l, ct = p.ctBytes, g2 = p.gamma2, om = p.omega;
  final zb = p.zBits, wb = p.w1Bits, hp = ct + ((zb * l) << 5);
  final hint = Uint8List(k << 8);
  for (i = 0; i < k; i++) {
    end = sig[hp + om + i];
    if (end < idx || end > om) return false;
    for (first = idx; idx < end; idx++) {
      if (idx > first && sig[hp + idx - 1] >= sig[hp + idx]) return false;
      hint[(i << 8) | sig[hp + idx]] = 1;
    }
  }
  for (; idx < om; idx++) {
    if (sig[hp + idx] != 0) return false;
  }
  final z = Int32List(l << 8);
  $unpackZ(z, sig, ct, zb);
  if (_exceeds(z, (1 << p.gamma1Bits) - p.tau * p.eta)) return false;
  final h = const Shake256(0).createSink();
  final buf = h.buffer;
  // tr = H(pk, 64), mu = H(tr || M', 64)
  final mu = Uint8List(64);
  h.add(pk);
  h.$finalize();
  mu.setRange(0, 64, buf);
  h.reset();
  h.add(mu);
  h.add(prefix);
  h.add(message);
  h.$finalize();
  mu.setRange(0, 64, buf);
  final c = Int32List(256);
  _sampleInBall(c, sig, ct, p.tau, h);
  $ntt(c);
  final a = $expandA(pk, k, l);
  $ntt(z);
  final w = Int32List(k << 8);
  $matVec(w, a, z);
  // c t1 2^d
  final t = Int32List(k << 8);
  _unpackT1(t, pk, 32);
  $ntt(t);
  for (i = 0; i < t.length; i += 256) {
    $polyMul(t, c, t, i);
  }
  // w1' = UseHint(h, w - c t1 2^d) (Algorithm 40): Decompose as in _sign,
  // then w1 one step toward the sign of w0 where the hint is set, written
  // out for each gamma2.
  if (g2 == 261888) {
    for (i = 0; i < w.length; i++) {
      x = w[i] - t[i];
      x += (x >> 31) & _q;
      a1 = ((((x + 127) >> 7) * 1025 + (1 << 21)) >> 22) & 15;
      if (hint[i] != 0) {
        a0 = x - a1 * 523776;
        a0 -= ((4190208 - a0) >> 31) & _q;
        a1 = (a0 > 0 ? a1 + 1 : a1 - 1) & 15;
      }
      w[i] = a1;
    }
  } else {
    for (i = 0; i < w.length; i++) {
      x = w[i] - t[i];
      x += (x >> 31) & _q;
      a1 = (((x + 127) >> 7) * 11275 + (1 << 23)) >> 24;
      a1 ^= ((43 - a1) >> 31) & a1;
      if (hint[i] != 0) {
        a0 = x - a1 * 190464;
        a0 -= ((4190208 - a0) >> 31) & _q;
        if (a0 > 0) {
          a1 = a1 == 43 ? 0 : a1 + 1;
        } else {
          a1 = a1 == 0 ? 43 : a1 - 1;
        }
      }
      w[i] = a1;
    }
  }
  final w1b = Uint8List((wb * k) << 5);
  _packW1(w1b, w, wb);
  h.reset();
  h.add(mu);
  h.add(w1b);
  h.$finalize();
  for (j = 0; j < ct; j++) {
    if (buf[j] != sig[j]) return false;
  }
  return true;
}
