// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../frodokem.dart';

/// One parameter set of FrodoKEM or eFrodoKEM, and the three algorithms on
/// it (draft-longa-cfrg-frodokem-04, sections 7 and 8). [FrodoKEM] and
/// [EFrodoKEM] each hold one.
final class _Frodo {
  const _Frodo(this.n, this.d, this.b, this.sec, this.aes, this.salted);

  /// The side of the matrix A: 640, 976 or 1344
  final int n;

  /// The bits of the modulus q = 2^D: 15, 16 or 16
  final int d;

  /// The bits a matrix entry carries of the secret: 2, 3 or 4
  final int b;

  /// The bytes of the shared secret, and of `s`, `pkh`, `mu` and `k`: 16, 24
  /// or 32
  final int sec;

  /// Whether A comes from AES-128, else from SHAKE128
  final bool aes;

  /// Whether this is FrodoKEM, with a salt and a seedSE of twice [sec]
  /// bytes, else eFrodoKEM
  final bool salted;

  String get name => '${salted ? '' : 'e'}FrodoKEM-$n-${aes ? 'AES' : 'SHAKE'}';

  /// The bytes of seedSE
  int get seSize => salted ? sec << 1 : sec;

  /// The bytes of the salt in a cipher text
  int get saltSize => salted ? sec << 1 : 0;

  /// seedA, then the n by 8 matrix B, packed
  int get ekSize => 16 + d * n;

  /// s, the encapsulation key, the 8 by n matrix S^T as two bytes a number,
  /// then pkh
  int get dkSize => sec + ekSize + (n << 4) + sec;

  /// The 8 by n matrix B' and the 8 by 8 matrix C, packed, then the salt
  int get ctSize => d * n + (d << 3) + saltSize;

  /// s, seedSE, then z
  int get seedSize => sec + seSize + 16;

  /// The table of the error distribution
  List<int> get _cdf => n == 640
      ? _cdf640
      : n == 976
          ? _cdf976
          : _cdf1344;

  /// The first [size] bytes of SHAKE over [a] and then [b]: SHAKE128 on the
  /// 640 sets, SHAKE256 on the others.
  Uint8List _shake(int size, Uint8List a, [Uint8List? b]) {
    final h =
        n == 640 ? Shake128(size).createSink() : Shake256(size).createSink();
    h.add(a);
    if (b != null) h.add(b);
    final out = h.digest().bytes;
    h.dispose();
    return out;
  }

  /// The [size] bytes of SHAKE([tag] || the [seSize] bytes of [seed] from
  /// [start]), which the samples are read from.
  Uint8List _expand(int tag, Uint8List seed, int start, int size) {
    final input = Uint8List(1 + seSize);
    input[0] = tag;
    input.setRange(1, 1 + seSize, seed, start);
    final out = _shake(size, input);
    wipe(input);
    return out;
  }

  /// `KeyGen` (draft, section 7.1) from the random bytes [seed] =
  /// s || seedSE || z, which it zeroes.
  KEMKeyPair keygen(Uint8List seed) {
    int i, o, v;
    final n = this.n, n8 = n << 3, sec = this.sec;
    final ek = Uint8List(ekSize);
    final dk = Uint8List(dkSize);

    // seedA = SHAKE(z, 16)
    final z = seed.sublist(sec + seSize);
    final seedA = _shake(16, z);
    ek.setRange(0, 16, seedA);
    wipe(z);

    // S^T and E from SHAKE(0x5F || seedSE)
    final r = _expand(0x5F, seed, sec, n << 5);
    final s = Int16List(n8);
    final e = Int16List(n8);
    _sample(s, n8, r, 0, _cdf);
    _sample(e, n8, r, n << 4, _cdf);
    wipe(r);

    // B = A S + E
    final bm = Uint16List(n8);
    $frodoMulAS(bm, s, e, n, aes, seedA, 0);
    wipe(e);
    _pack(ek, 16, bm, n8, d);
    wipe(bm);

    // dk = s || seedA || b || S^T || pkh
    final pkh = _shake(sec, ek);
    o = sec + ek.length;
    dk.setRange(0, sec, seed);
    dk.setRange(sec, o, ek);
    for (i = 0; i < n8; ++i, o += 2) {
      v = s[i] & 0xFFFF;
      dk[o] = v;
      dk[o + 1] = v >>> 8;
    }
    dk.setRange(o, o + sec, pkh);
    wipe(s);
    wipe(seed);
    return KEMKeyPair(ek, dk);
  }

  /// The two matrices of a cipher text: [bp] = S' A + E', not yet mod q,
  /// and [c] = S' B + E'' + Encode(mu) mod q, with S', E' and E'' from
  /// SHAKE(0x96 || seedSE), seedSE at the start of [seedSE], mu at the
  /// start of [mu], and the encapsulation key in [pk] from [o].
  void _encrypt(Uint8List pk, int o, Uint8List mu, Uint8List seedSE,
      Uint16List bp, Uint16List c) {
    final n = this.n, n8 = n << 3;
    final r = _expand(0x96, seedSE, 0, (n << 5) + 128);
    final s = Int16List(n8);
    final e = Int16List(n8);
    final e2 = Int16List(64);
    _sample(s, n8, r, 0, _cdf);
    _sample(e, n8, r, n << 4, _cdf);
    _sample(e2, 64, r, n << 5, _cdf);
    wipe(r);

    $frodoMulSA(bp, s, e, n, aes, pk, o);
    wipe(e);

    final bm = Uint16List(n8);
    _unpack(bm, n8, pk, o + 16, d);
    _mulSB(c, s, bm, e2, n);
    _addEncoded(c, mu, b, d);
    wipe(s);
    wipe(e2);
  }

  /// `Encaps` (draft, section 7.2) with the random bytes [random] =
  /// mu || salt, which it zeroes.
  KEMSecret encaps(List<int> encapsulationKey, Uint8List random) {
    final n = this.n, n8 = n << 3, sec = this.sec, se = seSize;
    final c1 = d * n, c2 = d << 3;
    Uint8List? sk;
    Uint16List? c;
    try {
      final pk = validateLength('encapsulationKey', encapsulationKey, ekSize);

      // seedSE || k = SHAKE(pkh || mu || salt)
      final pkh = _shake(sec, pk);
      sk = _shake(se + sec, pkh, random);

      final bp = Uint16List(n8);
      c = Uint16List(64);
      _encrypt(pk, 0, random, sk, bp, c);

      // ct = c1 || c2 || salt, and ss = SHAKE(ct || k)
      final ct = Uint8List(ctSize);
      _pack(ct, 0, bp, n8, d);
      _pack(ct, c1, c, 64, d);
      ct.setRange(c1 + c2, ct.length, random, sec);
      final k = sk.sublist(se);
      final ss = _shake(sec, ct, k);
      wipe(k);
      return KEMSecret(ct, HashDigest(ss));
    } finally {
      wipe(random);
      if (sk != null) wipe(sk);
      if (c != null) wipe(c);
    }
  }

  /// `Decaps` (draft, section 7.3) with a copy of the decapsulation
  /// key in [dk] = s || seedA || b || S^T || pkh, which the caller zeroes.
  HashDigest decaps(Uint8List dk, List<int> cipherText) {
    int i, o, r;
    final n = this.n, n8 = n << 3, sec = this.sec, se = seSize;
    final c1 = d * n, c2 = d << 3, mask = (1 << d) - 1;
    final ct = validateLength('cipherText', cipherText, ctSize);

    // B' and C
    final bp = Uint16List(n8);
    final c = Uint16List(64);
    _unpack(bp, n8, ct, 0, d);
    _unpack(c, 64, ct, c1, d);

    // M = C - B' S, and mu' = Decode(M)
    final s = Int16List(n8);
    o = sec + ekSize;
    for (i = 0; i < n8; ++i, o += 2) {
      s[i] = dk[o] | (dk[o + 1] << 8);
    }
    final m = Uint16List(64);
    _subBS(m, c, bp, s, n);
    wipe(s);
    final mu = Uint8List(sec + saltSize);
    _decode(mu, m, b, d);
    wipe(m);
    mu.setRange(sec, mu.length, ct, c1 + c2);

    // seedSE' || k' = SHAKE(pkh || mu' || salt)
    final pkh = dk.sublist(o);
    final sk = _shake(se + sec, pkh, mu);

    // B'' and C' of mu', compared with what came, every number of both
    final bpp = Uint16List(n8);
    final cc = Uint16List(64);
    _encrypt(dk, sec, mu, sk, bpp, cc);
    wipe(mu);
    r = 0;
    for (i = 0; i < n8; ++i) {
      r |= (bp[i] ^ bpp[i]) & mask;
    }
    for (i = 0; i < 64; ++i) {
      r |= c[i] ^ cc[i];
    }
    wipe(bpp);
    wipe(cc);
    wipe(c);

    // k' if they are the same, else s: 0 or 0xFF, with no branch on it. r
    // is below 2^16, so r | -r has bit 31 set unless r is zero.
    r = -(((r | -r) >>> 31) & 1) & 0xFF;
    final k = Uint8List(sec);
    for (i = 0; i < sec; ++i) {
      o = sk[se + i];
      k[i] = o ^ (r & (o ^ dk[i]));
    }
    wipe(sk);

    // ss = SHAKE(c1 || c2 || salt || k)
    final ss = _shake(sec, ct, k);
    wipe(k);
    return HashDigest(ss);
  }
}
