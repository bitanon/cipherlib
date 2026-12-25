// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The SHA-256 family of LMS for the VM: SHA-256 (RFC 8554), and SHA-256/192,
// its first 24 bytes (RFC 9858, section 2.1).
//
// The compression function of SHA-256 (FIPS 180-4, section 6.2.2) is written
// out here: its 16 schedule words and 8 working variables are locals and its
// constants are in the code, which the VM compiles to 32-bit arithmetic in
// registers. A round adds T1 to the variable that holds d and writes
// T1 + T2 into the one that holds h, so the roles rotate by one a round and
// are back in place after eight. Ch(e, f, g) is g ^ (e & (f ^ g)), and
// Maj(a, b, c) is (a & b) | (c & (a | b)).
//
// A step of a Winternitz chain hashes I, q, the number of the element, the
// step and a value: 55 bytes, or 47 with a value of 24, which the padding
// fills to one block. Three things make a step shorter than a block:
//
// - Words 0 to 4 of that block are I and q, the same in every step of a
//   signature, so `start` runs their rounds once and a step starts at
//   round 5.
// - A chain keeps its value as words in locals from step to step. The value
//   starts at the last byte of word 5, so each of its words is split over
//   two of the block; bytes are touched only at the two ends of a chain.
// - Word 14 is zero and word 15 the bit length, so the schedule words 16 to
//   21, 29 and 30 have parts that are zero or the same in every step.

import 'dart:typed_data';

import 'hash.dart';

const int _mask32 = 0xFFFFFFFF;

/// SHA-256 when [n] is 32, and SHA-256/192 when it is 24.
final class $LmsSha256 extends $LmsHash {
  $LmsSha256(super.n);

  /// I, the identifier of the key
  final _id = Uint8List(16);

  /// A block that is put together from parts
  final _b = Uint8List(64);

  /// The chaining state of the hash in progress
  int _h0 = 0, _h1 = 0, _h2 = 0, _h3 = 0, _h4 = 0, _h5 = 0, _h6 = 0, _h7 = 0;

  /// The working variables of a chain step after its rounds 0 to 4
  int _ra = 0, _rb = 0, _rc = 0, _rd = 0, _re = 0, _rf = 0, _rg = 0, _rh = 0;

  /// q, word 4 of a chain step
  int _q = 0;

  /// The parts of the schedule words 16 to 19 of a chain step that I, q and
  /// the bit length give: σ0(w1) + w0, σ1(w15) + σ0(w2) + w1, σ0(w3) + w2
  /// and σ0(w4) + w3
  int _c16 = 0, _c17 = 0, _c18 = 0, _c19 = 0;

  @override
  void start(Uint8List key, int o, int q) {
    const int m = _mask32;
    final id = _id;
    int t;
    for (t = 0; t < 16; t++) {
      id[t] = key[o + t];
    }
    final int w0 = (id[0] << 24) | (id[1] << 16) | (id[2] << 8) | id[3];
    final int w1 = (id[4] << 24) | (id[5] << 16) | (id[6] << 8) | id[7];
    final int w2 = (id[8] << 24) | (id[9] << 16) | (id[10] << 8) | id[11];
    final int w3 = (id[12] << 24) | (id[13] << 16) | (id[14] << 8) | id[15];
    final int w4 = q & m;
    // σ1 of the bit length of a step, 440 or 376
    final int s15 = n == 32 ? 0x00EB0000 : 0x00930000;
    int a = 0x6A09E667;
    int b = 0xBB67AE85;
    int c = 0x3C6EF372;
    int d = 0xA54FF53A;
    int e = 0x510E527F;
    int f = 0x9B05688C;
    int g = 0x1F83D9AB;
    int h = 0x5BE0CD19;
    // round 0
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x428A2F98 + w0;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    // round 1
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x71374491 + w1;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    // round 2
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0xB5C0FBCF + w2;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    // round 3
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0xE9B5DBA5 + w3;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    // round 4
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x3956C25B + w4;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    _ra = a;
    _rb = b;
    _rc = c;
    _rd = d;
    _re = e;
    _rf = f;
    _rg = g;
    _rh = h;
    _q = w4;
    t = (w1 >>> 7) ^ (w1 << 25) ^ (w1 >>> 18) ^ (w1 << 14) ^ (w1 >>> 3);
    _c16 = (t + w0) & m;
    t = (w2 >>> 7) ^ (w2 << 25) ^ (w2 >>> 18) ^ (w2 << 14) ^ (w2 >>> 3);
    _c17 = (s15 + t + w1) & m;
    t = (w3 >>> 7) ^ (w3 << 25) ^ (w3 >>> 18) ^ (w3 << 14) ^ (w3 >>> 3);
    _c18 = (t + w2) & m;
    t = (w4 >>> 7) ^ (w4 << 25) ^ (w4 >>> 18) ^ (w4 << 14) ^ (w4 >>> 3);
    _c19 = (t + w3) & m;
  }

  @override
  @pragma('vm:unsafe:no-bounds-checks')
  void chain(
    Uint8List out,
    int o,
    Uint8List inp,
    int p,
    int i,
    int from,
    int end,
  ) {
    // In range: the one caller is in this library, and gives [n] bytes of
    // [inp] from [p] inside a signature whose length it checked, and [n]
    // bytes of [out] from [o] inside a list it made for all the values.
    const int m = _mask32;
    final bool wide = n == 32;
    int v0, v1, v2, v3, v4, v5, v6 = 0, v7 = 0;
    if (from >= end) {
      for (int j = 0; j < n; j++) {
        out[o + j] = inp[p + j];
      }
      return;
    }
    // the element, above the step and the first byte of the value
    final int hi = (i & 0xFFFF) << 16;
    // the bit length of a step, and its σ0
    final int bits = wide ? 440 : 376;
    final int s15 = wide ? 0x706E0034 : 0xF05E002D;
    final int ra = _ra, rb = _rb, rc = _rc, rd = _rd;
    final int re = _re, rf = _rf, rg = _rg, rh = _rh;
    final int q = _q, c16 = _c16, c17 = _c17, c18 = _c18, c19 = _c19;
    int a, b, c, d, e, f, g, h, t, x;
    int w0, w1, w2, w3, w4, w5, w6, w7;
    int w8, w9, wa, wb, wc, wd, we, wf;
    v0 = (inp[p] << 24) | (inp[p + 1] << 16) | (inp[p + 2] << 8) | inp[p + 3];
    v1 = (inp[p + 4] << 24) |
        (inp[p + 4 + 1] << 16) |
        (inp[p + 4 + 2] << 8) |
        inp[p + 4 + 3];
    v2 = (inp[p + 8] << 24) |
        (inp[p + 8 + 1] << 16) |
        (inp[p + 8 + 2] << 8) |
        inp[p + 8 + 3];
    v3 = (inp[p + 12] << 24) |
        (inp[p + 12 + 1] << 16) |
        (inp[p + 12 + 2] << 8) |
        inp[p + 12 + 3];
    v4 = (inp[p + 16] << 24) |
        (inp[p + 16 + 1] << 16) |
        (inp[p + 16 + 2] << 8) |
        inp[p + 16 + 3];
    v5 = (inp[p + 20] << 24) |
        (inp[p + 20 + 1] << 16) |
        (inp[p + 20 + 2] << 8) |
        inp[p + 20 + 3];
    if (wide) {
      v6 = (inp[p + 24] << 24) |
          (inp[p + 24 + 1] << 16) |
          (inp[p + 24 + 2] << 8) |
          inp[p + 24 + 3];
      v7 = (inp[p + 28] << 24) |
          (inp[p + 28 + 1] << 16) |
          (inp[p + 28 + 2] << 8) |
          inp[p + 28 + 3];
    }
    for (; from < end; from++) {
      // Words 5 to 13: the element, the step and the value, then the
      // first padding byte
      w5 = hi | ((from & 0xFF) << 8) | (v0 >>> 24);
      w6 = ((v0 << 8) | (v1 >>> 24)) & m;
      w7 = ((v1 << 8) | (v2 >>> 24)) & m;
      w8 = ((v2 << 8) | (v3 >>> 24)) & m;
      w9 = ((v3 << 8) | (v4 >>> 24)) & m;
      wa = ((v4 << 8) | (v5 >>> 24)) & m;
      if (wide) {
        wb = ((v5 << 8) | (v6 >>> 24)) & m;
        wc = ((v6 << 8) | (v7 >>> 24)) & m;
        wd = ((v7 << 8) | 0x80) & m;
      } else {
        wb = ((v5 << 8) | 0x80) & m;
        wc = 0;
        wd = 0;
      }
      wf = bits;
      a = ra;
      b = rb;
      c = rc;
      d = rd;
      e = re;
      f = rf;
      g = rg;
      h = rh;
      // round 5
      t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
      t = (t ^ (h >>> 25) ^ (h << 7)) & m;
      t += c + (b ^ (h & (a ^ b))) + 0x59F111F1 + w5;
      g = (g + t) & m;
      c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
      c = (c ^ (d >>> 22) ^ (d << 10)) & m;
      c = (t + c + ((d & e) | (f & (d | e)))) & m;
      // round 6
      t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
      t = (t ^ (g >>> 25) ^ (g << 7)) & m;
      t += b + (a ^ (g & (h ^ a))) + 0x923F82A4 + w6;
      f = (f + t) & m;
      b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
      b = (b ^ (c >>> 22) ^ (c << 10)) & m;
      b = (t + b + ((c & d) | (e & (c | d)))) & m;
      // round 7
      t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
      t = (t ^ (f >>> 25) ^ (f << 7)) & m;
      t += a + (h ^ (f & (g ^ h))) + 0xAB1C5ED5 + w7;
      e = (e + t) & m;
      a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
      a = (a ^ (b >>> 22) ^ (b << 10)) & m;
      a = (t + a + ((b & c) | (d & (b | c)))) & m;
      // round 8
      t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
      t = (t ^ (e >>> 25) ^ (e << 7)) & m;
      t += h + (g ^ (e & (f ^ g))) + 0xD807AA98 + w8;
      d = (d + t) & m;
      h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
      h = (h ^ (a >>> 22) ^ (a << 10)) & m;
      h = (t + h + ((a & b) | (c & (a | b)))) & m;
      // round 9
      t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
      t = (t ^ (d >>> 25) ^ (d << 7)) & m;
      t += g + (f ^ (d & (e ^ f))) + 0x12835B01 + w9;
      c = (c + t) & m;
      g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
      g = (g ^ (h >>> 22) ^ (h << 10)) & m;
      g = (t + g + ((h & a) | (b & (h | a)))) & m;
      // round 10
      t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
      t = (t ^ (c >>> 25) ^ (c << 7)) & m;
      t += f + (e ^ (c & (d ^ e))) + 0x243185BE + wa;
      b = (b + t) & m;
      f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
      f = (f ^ (g >>> 22) ^ (g << 10)) & m;
      f = (t + f + ((g & h) | (a & (g | h)))) & m;
      // round 11
      t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
      t = (t ^ (b >>> 25) ^ (b << 7)) & m;
      t += e + (d ^ (b & (c ^ d))) + 0x550C7DC3 + wb;
      a = (a + t) & m;
      e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
      e = (e ^ (f >>> 22) ^ (f << 10)) & m;
      e = (t + e + ((f & g) | (h & (f | g)))) & m;
      // round 12
      t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
      t = (t ^ (a >>> 25) ^ (a << 7)) & m;
      t += d + (c ^ (a & (b ^ c))) + 0x72BE5D74 + wc;
      h = (h + t) & m;
      d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
      d = (d ^ (e >>> 22) ^ (e << 10)) & m;
      d = (t + d + ((e & f) | (g & (e | f)))) & m;
      // round 13
      t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
      t = (t ^ (h >>> 25) ^ (h << 7)) & m;
      t += c + (b ^ (h & (a ^ b))) + 0x80DEB1FE + wd;
      g = (g + t) & m;
      c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
      c = (c ^ (d >>> 22) ^ (d << 10)) & m;
      c = (t + c + ((d & e) | (f & (d | e)))) & m;
      // round 14
      t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
      t = (t ^ (g >>> 25) ^ (g << 7)) & m;
      t += b + (a ^ (g & (h ^ a))) + 0x9BDC06A7;
      f = (f + t) & m;
      b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
      b = (b ^ (c >>> 22) ^ (c << 10)) & m;
      b = (t + b + ((c & d) | (e & (c | d)))) & m;
      // round 15
      t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
      t = (t ^ (f >>> 25) ^ (f << 7)) & m;
      t += a + (h ^ (f & (g ^ h))) + 0xC19BF174 + wf;
      e = (e + t) & m;
      a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
      a = (a ^ (b >>> 22) ^ (b << 10)) & m;
      a = (t + a + ((b & c) | (d & (b | c)))) & m;
      w0 = (w9 + c16) & m;
      // round 16
      t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
      t = (t ^ (e >>> 25) ^ (e << 7)) & m;
      t += h + (g ^ (e & (f ^ g))) + 0xE49B69C1 + w0;
      d = (d + t) & m;
      h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
      h = (h ^ (a >>> 22) ^ (a << 10)) & m;
      h = (t + h + ((a & b) | (c & (a | b)))) & m;
      w1 = (wa + c17) & m;
      // round 17
      t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
      t = (t ^ (d >>> 25) ^ (d << 7)) & m;
      t += g + (f ^ (d & (e ^ f))) + 0xEFBE4786 + w1;
      c = (c + t) & m;
      g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
      g = (g ^ (h >>> 22) ^ (h << 10)) & m;
      g = (t + g + ((h & a) | (b & (h | a)))) & m;
      t = (w0 >>> 17) ^ (w0 << 15) ^ (w0 >>> 19) ^ (w0 << 13) ^ (w0 >>> 10);
      w2 = (t + wb + c18) & m;
      // round 18
      t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
      t = (t ^ (c >>> 25) ^ (c << 7)) & m;
      t += f + (e ^ (c & (d ^ e))) + 0x0FC19DC6 + w2;
      b = (b + t) & m;
      f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
      f = (f ^ (g >>> 22) ^ (g << 10)) & m;
      f = (t + f + ((g & h) | (a & (g | h)))) & m;
      t = (w1 >>> 17) ^ (w1 << 15) ^ (w1 >>> 19) ^ (w1 << 13) ^ (w1 >>> 10);
      w3 = (t + wc + c19) & m;
      // round 19
      t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
      t = (t ^ (b >>> 25) ^ (b << 7)) & m;
      t += e + (d ^ (b & (c ^ d))) + 0x240CA1CC + w3;
      a = (a + t) & m;
      e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
      e = (e ^ (f >>> 22) ^ (f << 10)) & m;
      e = (t + e + ((f & g) | (h & (f | g)))) & m;
      t = (w2 >>> 17) ^ (w2 << 15) ^ (w2 >>> 19) ^ (w2 << 13) ^ (w2 >>> 10);
      x = (w5 >>> 7) ^ (w5 << 25) ^ (w5 >>> 18) ^ (w5 << 14) ^ (w5 >>> 3);
      w4 = (t + wd + x + q) & m;
      // round 20
      t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
      t = (t ^ (a >>> 25) ^ (a << 7)) & m;
      t += d + (c ^ (a & (b ^ c))) + 0x2DE92C6F + w4;
      h = (h + t) & m;
      d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
      d = (d ^ (e >>> 22) ^ (e << 10)) & m;
      d = (t + d + ((e & f) | (g & (e | f)))) & m;
      t = (w3 >>> 17) ^ (w3 << 15) ^ (w3 >>> 19) ^ (w3 << 13) ^ (w3 >>> 10);
      x = (w6 >>> 7) ^ (w6 << 25) ^ (w6 >>> 18) ^ (w6 << 14) ^ (w6 >>> 3);
      w5 = (w5 + t + x) & m;
      // round 21
      t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
      t = (t ^ (h >>> 25) ^ (h << 7)) & m;
      t += c + (b ^ (h & (a ^ b))) + 0x4A7484AA + w5;
      g = (g + t) & m;
      c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
      c = (c ^ (d >>> 22) ^ (d << 10)) & m;
      c = (t + c + ((d & e) | (f & (d | e)))) & m;
      t = (w4 >>> 17) ^ (w4 << 15) ^ (w4 >>> 19) ^ (w4 << 13) ^ (w4 >>> 10);
      x = (w7 >>> 7) ^ (w7 << 25) ^ (w7 >>> 18) ^ (w7 << 14) ^ (w7 >>> 3);
      w6 = (w6 + t + wf + x) & m;
      // round 22
      t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
      t = (t ^ (g >>> 25) ^ (g << 7)) & m;
      t += b + (a ^ (g & (h ^ a))) + 0x5CB0A9DC + w6;
      f = (f + t) & m;
      b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
      b = (b ^ (c >>> 22) ^ (c << 10)) & m;
      b = (t + b + ((c & d) | (e & (c | d)))) & m;
      t = (w5 >>> 17) ^ (w5 << 15) ^ (w5 >>> 19) ^ (w5 << 13) ^ (w5 >>> 10);
      x = (w8 >>> 7) ^ (w8 << 25) ^ (w8 >>> 18) ^ (w8 << 14) ^ (w8 >>> 3);
      w7 = (w7 + t + w0 + x) & m;
      // round 23
      t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
      t = (t ^ (f >>> 25) ^ (f << 7)) & m;
      t += a + (h ^ (f & (g ^ h))) + 0x76F988DA + w7;
      e = (e + t) & m;
      a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
      a = (a ^ (b >>> 22) ^ (b << 10)) & m;
      a = (t + a + ((b & c) | (d & (b | c)))) & m;
      t = (w6 >>> 17) ^ (w6 << 15) ^ (w6 >>> 19) ^ (w6 << 13) ^ (w6 >>> 10);
      x = (w9 >>> 7) ^ (w9 << 25) ^ (w9 >>> 18) ^ (w9 << 14) ^ (w9 >>> 3);
      w8 = (w8 + t + w1 + x) & m;
      // round 24
      t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
      t = (t ^ (e >>> 25) ^ (e << 7)) & m;
      t += h + (g ^ (e & (f ^ g))) + 0x983E5152 + w8;
      d = (d + t) & m;
      h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
      h = (h ^ (a >>> 22) ^ (a << 10)) & m;
      h = (t + h + ((a & b) | (c & (a | b)))) & m;
      t = (w7 >>> 17) ^ (w7 << 15) ^ (w7 >>> 19) ^ (w7 << 13) ^ (w7 >>> 10);
      x = (wa >>> 7) ^ (wa << 25) ^ (wa >>> 18) ^ (wa << 14) ^ (wa >>> 3);
      w9 = (w9 + t + w2 + x) & m;
      // round 25
      t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
      t = (t ^ (d >>> 25) ^ (d << 7)) & m;
      t += g + (f ^ (d & (e ^ f))) + 0xA831C66D + w9;
      c = (c + t) & m;
      g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
      g = (g ^ (h >>> 22) ^ (h << 10)) & m;
      g = (t + g + ((h & a) | (b & (h | a)))) & m;
      t = (w8 >>> 17) ^ (w8 << 15) ^ (w8 >>> 19) ^ (w8 << 13) ^ (w8 >>> 10);
      x = (wb >>> 7) ^ (wb << 25) ^ (wb >>> 18) ^ (wb << 14) ^ (wb >>> 3);
      wa = (wa + t + w3 + x) & m;
      // round 26
      t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
      t = (t ^ (c >>> 25) ^ (c << 7)) & m;
      t += f + (e ^ (c & (d ^ e))) + 0xB00327C8 + wa;
      b = (b + t) & m;
      f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
      f = (f ^ (g >>> 22) ^ (g << 10)) & m;
      f = (t + f + ((g & h) | (a & (g | h)))) & m;
      t = (w9 >>> 17) ^ (w9 << 15) ^ (w9 >>> 19) ^ (w9 << 13) ^ (w9 >>> 10);
      x = (wc >>> 7) ^ (wc << 25) ^ (wc >>> 18) ^ (wc << 14) ^ (wc >>> 3);
      wb = (wb + t + w4 + x) & m;
      // round 27
      t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
      t = (t ^ (b >>> 25) ^ (b << 7)) & m;
      t += e + (d ^ (b & (c ^ d))) + 0xBF597FC7 + wb;
      a = (a + t) & m;
      e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
      e = (e ^ (f >>> 22) ^ (f << 10)) & m;
      e = (t + e + ((f & g) | (h & (f | g)))) & m;
      t = (wa >>> 17) ^ (wa << 15) ^ (wa >>> 19) ^ (wa << 13) ^ (wa >>> 10);
      x = (wd >>> 7) ^ (wd << 25) ^ (wd >>> 18) ^ (wd << 14) ^ (wd >>> 3);
      wc = (wc + t + w5 + x) & m;
      // round 28
      t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
      t = (t ^ (a >>> 25) ^ (a << 7)) & m;
      t += d + (c ^ (a & (b ^ c))) + 0xC6E00BF3 + wc;
      h = (h + t) & m;
      d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
      d = (d ^ (e >>> 22) ^ (e << 10)) & m;
      d = (t + d + ((e & f) | (g & (e | f)))) & m;
      t = (wb >>> 17) ^ (wb << 15) ^ (wb >>> 19) ^ (wb << 13) ^ (wb >>> 10);
      wd = (wd + t + w6) & m;
      // round 29
      t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
      t = (t ^ (h >>> 25) ^ (h << 7)) & m;
      t += c + (b ^ (h & (a ^ b))) + 0xD5A79147 + wd;
      g = (g + t) & m;
      c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
      c = (c ^ (d >>> 22) ^ (d << 10)) & m;
      c = (t + c + ((d & e) | (f & (d | e)))) & m;
      t = (wc >>> 17) ^ (wc << 15) ^ (wc >>> 19) ^ (wc << 13) ^ (wc >>> 10);
      we = (t + w7 + s15) & m;
      // round 30
      t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
      t = (t ^ (g >>> 25) ^ (g << 7)) & m;
      t += b + (a ^ (g & (h ^ a))) + 0x06CA6351 + we;
      f = (f + t) & m;
      b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
      b = (b ^ (c >>> 22) ^ (c << 10)) & m;
      b = (t + b + ((c & d) | (e & (c | d)))) & m;
      t = (wd >>> 17) ^ (wd << 15) ^ (wd >>> 19) ^ (wd << 13) ^ (wd >>> 10);
      x = (w0 >>> 7) ^ (w0 << 25) ^ (w0 >>> 18) ^ (w0 << 14) ^ (w0 >>> 3);
      wf = (wf + t + w8 + x) & m;
      // round 31
      t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
      t = (t ^ (f >>> 25) ^ (f << 7)) & m;
      t += a + (h ^ (f & (g ^ h))) + 0x14292967 + wf;
      e = (e + t) & m;
      a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
      a = (a ^ (b >>> 22) ^ (b << 10)) & m;
      a = (t + a + ((b & c) | (d & (b | c)))) & m;
      t = (we >>> 17) ^ (we << 15) ^ (we >>> 19) ^ (we << 13) ^ (we >>> 10);
      x = (w1 >>> 7) ^ (w1 << 25) ^ (w1 >>> 18) ^ (w1 << 14) ^ (w1 >>> 3);
      w0 = (w0 + t + w9 + x) & m;
      // round 32
      t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
      t = (t ^ (e >>> 25) ^ (e << 7)) & m;
      t += h + (g ^ (e & (f ^ g))) + 0x27B70A85 + w0;
      d = (d + t) & m;
      h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
      h = (h ^ (a >>> 22) ^ (a << 10)) & m;
      h = (t + h + ((a & b) | (c & (a | b)))) & m;
      t = (wf >>> 17) ^ (wf << 15) ^ (wf >>> 19) ^ (wf << 13) ^ (wf >>> 10);
      x = (w2 >>> 7) ^ (w2 << 25) ^ (w2 >>> 18) ^ (w2 << 14) ^ (w2 >>> 3);
      w1 = (w1 + t + wa + x) & m;
      // round 33
      t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
      t = (t ^ (d >>> 25) ^ (d << 7)) & m;
      t += g + (f ^ (d & (e ^ f))) + 0x2E1B2138 + w1;
      c = (c + t) & m;
      g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
      g = (g ^ (h >>> 22) ^ (h << 10)) & m;
      g = (t + g + ((h & a) | (b & (h | a)))) & m;
      t = (w0 >>> 17) ^ (w0 << 15) ^ (w0 >>> 19) ^ (w0 << 13) ^ (w0 >>> 10);
      x = (w3 >>> 7) ^ (w3 << 25) ^ (w3 >>> 18) ^ (w3 << 14) ^ (w3 >>> 3);
      w2 = (w2 + t + wb + x) & m;
      // round 34
      t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
      t = (t ^ (c >>> 25) ^ (c << 7)) & m;
      t += f + (e ^ (c & (d ^ e))) + 0x4D2C6DFC + w2;
      b = (b + t) & m;
      f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
      f = (f ^ (g >>> 22) ^ (g << 10)) & m;
      f = (t + f + ((g & h) | (a & (g | h)))) & m;
      t = (w1 >>> 17) ^ (w1 << 15) ^ (w1 >>> 19) ^ (w1 << 13) ^ (w1 >>> 10);
      x = (w4 >>> 7) ^ (w4 << 25) ^ (w4 >>> 18) ^ (w4 << 14) ^ (w4 >>> 3);
      w3 = (w3 + t + wc + x) & m;
      // round 35
      t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
      t = (t ^ (b >>> 25) ^ (b << 7)) & m;
      t += e + (d ^ (b & (c ^ d))) + 0x53380D13 + w3;
      a = (a + t) & m;
      e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
      e = (e ^ (f >>> 22) ^ (f << 10)) & m;
      e = (t + e + ((f & g) | (h & (f | g)))) & m;
      t = (w2 >>> 17) ^ (w2 << 15) ^ (w2 >>> 19) ^ (w2 << 13) ^ (w2 >>> 10);
      x = (w5 >>> 7) ^ (w5 << 25) ^ (w5 >>> 18) ^ (w5 << 14) ^ (w5 >>> 3);
      w4 = (w4 + t + wd + x) & m;
      // round 36
      t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
      t = (t ^ (a >>> 25) ^ (a << 7)) & m;
      t += d + (c ^ (a & (b ^ c))) + 0x650A7354 + w4;
      h = (h + t) & m;
      d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
      d = (d ^ (e >>> 22) ^ (e << 10)) & m;
      d = (t + d + ((e & f) | (g & (e | f)))) & m;
      t = (w3 >>> 17) ^ (w3 << 15) ^ (w3 >>> 19) ^ (w3 << 13) ^ (w3 >>> 10);
      x = (w6 >>> 7) ^ (w6 << 25) ^ (w6 >>> 18) ^ (w6 << 14) ^ (w6 >>> 3);
      w5 = (w5 + t + we + x) & m;
      // round 37
      t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
      t = (t ^ (h >>> 25) ^ (h << 7)) & m;
      t += c + (b ^ (h & (a ^ b))) + 0x766A0ABB + w5;
      g = (g + t) & m;
      c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
      c = (c ^ (d >>> 22) ^ (d << 10)) & m;
      c = (t + c + ((d & e) | (f & (d | e)))) & m;
      t = (w4 >>> 17) ^ (w4 << 15) ^ (w4 >>> 19) ^ (w4 << 13) ^ (w4 >>> 10);
      x = (w7 >>> 7) ^ (w7 << 25) ^ (w7 >>> 18) ^ (w7 << 14) ^ (w7 >>> 3);
      w6 = (w6 + t + wf + x) & m;
      // round 38
      t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
      t = (t ^ (g >>> 25) ^ (g << 7)) & m;
      t += b + (a ^ (g & (h ^ a))) + 0x81C2C92E + w6;
      f = (f + t) & m;
      b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
      b = (b ^ (c >>> 22) ^ (c << 10)) & m;
      b = (t + b + ((c & d) | (e & (c | d)))) & m;
      t = (w5 >>> 17) ^ (w5 << 15) ^ (w5 >>> 19) ^ (w5 << 13) ^ (w5 >>> 10);
      x = (w8 >>> 7) ^ (w8 << 25) ^ (w8 >>> 18) ^ (w8 << 14) ^ (w8 >>> 3);
      w7 = (w7 + t + w0 + x) & m;
      // round 39
      t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
      t = (t ^ (f >>> 25) ^ (f << 7)) & m;
      t += a + (h ^ (f & (g ^ h))) + 0x92722C85 + w7;
      e = (e + t) & m;
      a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
      a = (a ^ (b >>> 22) ^ (b << 10)) & m;
      a = (t + a + ((b & c) | (d & (b | c)))) & m;
      t = (w6 >>> 17) ^ (w6 << 15) ^ (w6 >>> 19) ^ (w6 << 13) ^ (w6 >>> 10);
      x = (w9 >>> 7) ^ (w9 << 25) ^ (w9 >>> 18) ^ (w9 << 14) ^ (w9 >>> 3);
      w8 = (w8 + t + w1 + x) & m;
      // round 40
      t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
      t = (t ^ (e >>> 25) ^ (e << 7)) & m;
      t += h + (g ^ (e & (f ^ g))) + 0xA2BFE8A1 + w8;
      d = (d + t) & m;
      h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
      h = (h ^ (a >>> 22) ^ (a << 10)) & m;
      h = (t + h + ((a & b) | (c & (a | b)))) & m;
      t = (w7 >>> 17) ^ (w7 << 15) ^ (w7 >>> 19) ^ (w7 << 13) ^ (w7 >>> 10);
      x = (wa >>> 7) ^ (wa << 25) ^ (wa >>> 18) ^ (wa << 14) ^ (wa >>> 3);
      w9 = (w9 + t + w2 + x) & m;
      // round 41
      t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
      t = (t ^ (d >>> 25) ^ (d << 7)) & m;
      t += g + (f ^ (d & (e ^ f))) + 0xA81A664B + w9;
      c = (c + t) & m;
      g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
      g = (g ^ (h >>> 22) ^ (h << 10)) & m;
      g = (t + g + ((h & a) | (b & (h | a)))) & m;
      t = (w8 >>> 17) ^ (w8 << 15) ^ (w8 >>> 19) ^ (w8 << 13) ^ (w8 >>> 10);
      x = (wb >>> 7) ^ (wb << 25) ^ (wb >>> 18) ^ (wb << 14) ^ (wb >>> 3);
      wa = (wa + t + w3 + x) & m;
      // round 42
      t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
      t = (t ^ (c >>> 25) ^ (c << 7)) & m;
      t += f + (e ^ (c & (d ^ e))) + 0xC24B8B70 + wa;
      b = (b + t) & m;
      f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
      f = (f ^ (g >>> 22) ^ (g << 10)) & m;
      f = (t + f + ((g & h) | (a & (g | h)))) & m;
      t = (w9 >>> 17) ^ (w9 << 15) ^ (w9 >>> 19) ^ (w9 << 13) ^ (w9 >>> 10);
      x = (wc >>> 7) ^ (wc << 25) ^ (wc >>> 18) ^ (wc << 14) ^ (wc >>> 3);
      wb = (wb + t + w4 + x) & m;
      // round 43
      t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
      t = (t ^ (b >>> 25) ^ (b << 7)) & m;
      t += e + (d ^ (b & (c ^ d))) + 0xC76C51A3 + wb;
      a = (a + t) & m;
      e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
      e = (e ^ (f >>> 22) ^ (f << 10)) & m;
      e = (t + e + ((f & g) | (h & (f | g)))) & m;
      t = (wa >>> 17) ^ (wa << 15) ^ (wa >>> 19) ^ (wa << 13) ^ (wa >>> 10);
      x = (wd >>> 7) ^ (wd << 25) ^ (wd >>> 18) ^ (wd << 14) ^ (wd >>> 3);
      wc = (wc + t + w5 + x) & m;
      // round 44
      t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
      t = (t ^ (a >>> 25) ^ (a << 7)) & m;
      t += d + (c ^ (a & (b ^ c))) + 0xD192E819 + wc;
      h = (h + t) & m;
      d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
      d = (d ^ (e >>> 22) ^ (e << 10)) & m;
      d = (t + d + ((e & f) | (g & (e | f)))) & m;
      t = (wb >>> 17) ^ (wb << 15) ^ (wb >>> 19) ^ (wb << 13) ^ (wb >>> 10);
      x = (we >>> 7) ^ (we << 25) ^ (we >>> 18) ^ (we << 14) ^ (we >>> 3);
      wd = (wd + t + w6 + x) & m;
      // round 45
      t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
      t = (t ^ (h >>> 25) ^ (h << 7)) & m;
      t += c + (b ^ (h & (a ^ b))) + 0xD6990624 + wd;
      g = (g + t) & m;
      c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
      c = (c ^ (d >>> 22) ^ (d << 10)) & m;
      c = (t + c + ((d & e) | (f & (d | e)))) & m;
      t = (wc >>> 17) ^ (wc << 15) ^ (wc >>> 19) ^ (wc << 13) ^ (wc >>> 10);
      x = (wf >>> 7) ^ (wf << 25) ^ (wf >>> 18) ^ (wf << 14) ^ (wf >>> 3);
      we = (we + t + w7 + x) & m;
      // round 46
      t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
      t = (t ^ (g >>> 25) ^ (g << 7)) & m;
      t += b + (a ^ (g & (h ^ a))) + 0xF40E3585 + we;
      f = (f + t) & m;
      b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
      b = (b ^ (c >>> 22) ^ (c << 10)) & m;
      b = (t + b + ((c & d) | (e & (c | d)))) & m;
      t = (wd >>> 17) ^ (wd << 15) ^ (wd >>> 19) ^ (wd << 13) ^ (wd >>> 10);
      x = (w0 >>> 7) ^ (w0 << 25) ^ (w0 >>> 18) ^ (w0 << 14) ^ (w0 >>> 3);
      wf = (wf + t + w8 + x) & m;
      // round 47
      t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
      t = (t ^ (f >>> 25) ^ (f << 7)) & m;
      t += a + (h ^ (f & (g ^ h))) + 0x106AA070 + wf;
      e = (e + t) & m;
      a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
      a = (a ^ (b >>> 22) ^ (b << 10)) & m;
      a = (t + a + ((b & c) | (d & (b | c)))) & m;
      t = (we >>> 17) ^ (we << 15) ^ (we >>> 19) ^ (we << 13) ^ (we >>> 10);
      x = (w1 >>> 7) ^ (w1 << 25) ^ (w1 >>> 18) ^ (w1 << 14) ^ (w1 >>> 3);
      w0 = (w0 + t + w9 + x) & m;
      // round 48
      t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
      t = (t ^ (e >>> 25) ^ (e << 7)) & m;
      t += h + (g ^ (e & (f ^ g))) + 0x19A4C116 + w0;
      d = (d + t) & m;
      h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
      h = (h ^ (a >>> 22) ^ (a << 10)) & m;
      h = (t + h + ((a & b) | (c & (a | b)))) & m;
      t = (wf >>> 17) ^ (wf << 15) ^ (wf >>> 19) ^ (wf << 13) ^ (wf >>> 10);
      x = (w2 >>> 7) ^ (w2 << 25) ^ (w2 >>> 18) ^ (w2 << 14) ^ (w2 >>> 3);
      w1 = (w1 + t + wa + x) & m;
      // round 49
      t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
      t = (t ^ (d >>> 25) ^ (d << 7)) & m;
      t += g + (f ^ (d & (e ^ f))) + 0x1E376C08 + w1;
      c = (c + t) & m;
      g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
      g = (g ^ (h >>> 22) ^ (h << 10)) & m;
      g = (t + g + ((h & a) | (b & (h | a)))) & m;
      t = (w0 >>> 17) ^ (w0 << 15) ^ (w0 >>> 19) ^ (w0 << 13) ^ (w0 >>> 10);
      x = (w3 >>> 7) ^ (w3 << 25) ^ (w3 >>> 18) ^ (w3 << 14) ^ (w3 >>> 3);
      w2 = (w2 + t + wb + x) & m;
      // round 50
      t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
      t = (t ^ (c >>> 25) ^ (c << 7)) & m;
      t += f + (e ^ (c & (d ^ e))) + 0x2748774C + w2;
      b = (b + t) & m;
      f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
      f = (f ^ (g >>> 22) ^ (g << 10)) & m;
      f = (t + f + ((g & h) | (a & (g | h)))) & m;
      t = (w1 >>> 17) ^ (w1 << 15) ^ (w1 >>> 19) ^ (w1 << 13) ^ (w1 >>> 10);
      x = (w4 >>> 7) ^ (w4 << 25) ^ (w4 >>> 18) ^ (w4 << 14) ^ (w4 >>> 3);
      w3 = (w3 + t + wc + x) & m;
      // round 51
      t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
      t = (t ^ (b >>> 25) ^ (b << 7)) & m;
      t += e + (d ^ (b & (c ^ d))) + 0x34B0BCB5 + w3;
      a = (a + t) & m;
      e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
      e = (e ^ (f >>> 22) ^ (f << 10)) & m;
      e = (t + e + ((f & g) | (h & (f | g)))) & m;
      t = (w2 >>> 17) ^ (w2 << 15) ^ (w2 >>> 19) ^ (w2 << 13) ^ (w2 >>> 10);
      x = (w5 >>> 7) ^ (w5 << 25) ^ (w5 >>> 18) ^ (w5 << 14) ^ (w5 >>> 3);
      w4 = (w4 + t + wd + x) & m;
      // round 52
      t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
      t = (t ^ (a >>> 25) ^ (a << 7)) & m;
      t += d + (c ^ (a & (b ^ c))) + 0x391C0CB3 + w4;
      h = (h + t) & m;
      d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
      d = (d ^ (e >>> 22) ^ (e << 10)) & m;
      d = (t + d + ((e & f) | (g & (e | f)))) & m;
      t = (w3 >>> 17) ^ (w3 << 15) ^ (w3 >>> 19) ^ (w3 << 13) ^ (w3 >>> 10);
      x = (w6 >>> 7) ^ (w6 << 25) ^ (w6 >>> 18) ^ (w6 << 14) ^ (w6 >>> 3);
      w5 = (w5 + t + we + x) & m;
      // round 53
      t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
      t = (t ^ (h >>> 25) ^ (h << 7)) & m;
      t += c + (b ^ (h & (a ^ b))) + 0x4ED8AA4A + w5;
      g = (g + t) & m;
      c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
      c = (c ^ (d >>> 22) ^ (d << 10)) & m;
      c = (t + c + ((d & e) | (f & (d | e)))) & m;
      t = (w4 >>> 17) ^ (w4 << 15) ^ (w4 >>> 19) ^ (w4 << 13) ^ (w4 >>> 10);
      x = (w7 >>> 7) ^ (w7 << 25) ^ (w7 >>> 18) ^ (w7 << 14) ^ (w7 >>> 3);
      w6 = (w6 + t + wf + x) & m;
      // round 54
      t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
      t = (t ^ (g >>> 25) ^ (g << 7)) & m;
      t += b + (a ^ (g & (h ^ a))) + 0x5B9CCA4F + w6;
      f = (f + t) & m;
      b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
      b = (b ^ (c >>> 22) ^ (c << 10)) & m;
      b = (t + b + ((c & d) | (e & (c | d)))) & m;
      t = (w5 >>> 17) ^ (w5 << 15) ^ (w5 >>> 19) ^ (w5 << 13) ^ (w5 >>> 10);
      x = (w8 >>> 7) ^ (w8 << 25) ^ (w8 >>> 18) ^ (w8 << 14) ^ (w8 >>> 3);
      w7 = (w7 + t + w0 + x) & m;
      // round 55
      t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
      t = (t ^ (f >>> 25) ^ (f << 7)) & m;
      t += a + (h ^ (f & (g ^ h))) + 0x682E6FF3 + w7;
      e = (e + t) & m;
      a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
      a = (a ^ (b >>> 22) ^ (b << 10)) & m;
      a = (t + a + ((b & c) | (d & (b | c)))) & m;
      t = (w6 >>> 17) ^ (w6 << 15) ^ (w6 >>> 19) ^ (w6 << 13) ^ (w6 >>> 10);
      x = (w9 >>> 7) ^ (w9 << 25) ^ (w9 >>> 18) ^ (w9 << 14) ^ (w9 >>> 3);
      w8 = (w8 + t + w1 + x) & m;
      // round 56
      t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
      t = (t ^ (e >>> 25) ^ (e << 7)) & m;
      t += h + (g ^ (e & (f ^ g))) + 0x748F82EE + w8;
      d = (d + t) & m;
      h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
      h = (h ^ (a >>> 22) ^ (a << 10)) & m;
      h = (t + h + ((a & b) | (c & (a | b)))) & m;
      t = (w7 >>> 17) ^ (w7 << 15) ^ (w7 >>> 19) ^ (w7 << 13) ^ (w7 >>> 10);
      x = (wa >>> 7) ^ (wa << 25) ^ (wa >>> 18) ^ (wa << 14) ^ (wa >>> 3);
      w9 = (w9 + t + w2 + x) & m;
      // round 57
      t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
      t = (t ^ (d >>> 25) ^ (d << 7)) & m;
      t += g + (f ^ (d & (e ^ f))) + 0x78A5636F + w9;
      c = (c + t) & m;
      g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
      g = (g ^ (h >>> 22) ^ (h << 10)) & m;
      g = (t + g + ((h & a) | (b & (h | a)))) & m;
      t = (w8 >>> 17) ^ (w8 << 15) ^ (w8 >>> 19) ^ (w8 << 13) ^ (w8 >>> 10);
      x = (wb >>> 7) ^ (wb << 25) ^ (wb >>> 18) ^ (wb << 14) ^ (wb >>> 3);
      wa = (wa + t + w3 + x) & m;
      // round 58
      t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
      t = (t ^ (c >>> 25) ^ (c << 7)) & m;
      t += f + (e ^ (c & (d ^ e))) + 0x84C87814 + wa;
      b = (b + t) & m;
      f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
      f = (f ^ (g >>> 22) ^ (g << 10)) & m;
      f = (t + f + ((g & h) | (a & (g | h)))) & m;
      t = (w9 >>> 17) ^ (w9 << 15) ^ (w9 >>> 19) ^ (w9 << 13) ^ (w9 >>> 10);
      x = (wc >>> 7) ^ (wc << 25) ^ (wc >>> 18) ^ (wc << 14) ^ (wc >>> 3);
      wb = (wb + t + w4 + x) & m;
      // round 59
      t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
      t = (t ^ (b >>> 25) ^ (b << 7)) & m;
      t += e + (d ^ (b & (c ^ d))) + 0x8CC70208 + wb;
      a = (a + t) & m;
      e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
      e = (e ^ (f >>> 22) ^ (f << 10)) & m;
      e = (t + e + ((f & g) | (h & (f | g)))) & m;
      t = (wa >>> 17) ^ (wa << 15) ^ (wa >>> 19) ^ (wa << 13) ^ (wa >>> 10);
      x = (wd >>> 7) ^ (wd << 25) ^ (wd >>> 18) ^ (wd << 14) ^ (wd >>> 3);
      wc = (wc + t + w5 + x) & m;
      // round 60
      t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
      t = (t ^ (a >>> 25) ^ (a << 7)) & m;
      t += d + (c ^ (a & (b ^ c))) + 0x90BEFFFA + wc;
      h = (h + t) & m;
      d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
      d = (d ^ (e >>> 22) ^ (e << 10)) & m;
      d = (t + d + ((e & f) | (g & (e | f)))) & m;
      t = (wb >>> 17) ^ (wb << 15) ^ (wb >>> 19) ^ (wb << 13) ^ (wb >>> 10);
      x = (we >>> 7) ^ (we << 25) ^ (we >>> 18) ^ (we << 14) ^ (we >>> 3);
      wd = (wd + t + w6 + x) & m;
      // round 61
      t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
      t = (t ^ (h >>> 25) ^ (h << 7)) & m;
      t += c + (b ^ (h & (a ^ b))) + 0xA4506CEB + wd;
      g = (g + t) & m;
      c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
      c = (c ^ (d >>> 22) ^ (d << 10)) & m;
      c = (t + c + ((d & e) | (f & (d | e)))) & m;
      t = (wc >>> 17) ^ (wc << 15) ^ (wc >>> 19) ^ (wc << 13) ^ (wc >>> 10);
      x = (wf >>> 7) ^ (wf << 25) ^ (wf >>> 18) ^ (wf << 14) ^ (wf >>> 3);
      we = (we + t + w7 + x) & m;
      // round 62
      t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
      t = (t ^ (g >>> 25) ^ (g << 7)) & m;
      t += b + (a ^ (g & (h ^ a))) + 0xBEF9A3F7 + we;
      f = (f + t) & m;
      b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
      b = (b ^ (c >>> 22) ^ (c << 10)) & m;
      b = (t + b + ((c & d) | (e & (c | d)))) & m;
      t = (wd >>> 17) ^ (wd << 15) ^ (wd >>> 19) ^ (wd << 13) ^ (wd >>> 10);
      x = (w0 >>> 7) ^ (w0 << 25) ^ (w0 >>> 18) ^ (w0 << 14) ^ (w0 >>> 3);
      wf = (wf + t + w8 + x) & m;
      // round 63
      t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
      t = (t ^ (f >>> 25) ^ (f << 7)) & m;
      t += a + (h ^ (f & (g ^ h))) + 0xC67178F2 + wf;
      e = (e + t) & m;
      a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
      a = (a ^ (b >>> 22) ^ (b << 10)) & m;
      a = (t + a + ((b & c) | (d & (b | c)))) & m;
      v0 = (a + 0x6A09E667) & m;
      v1 = (b + 0xBB67AE85) & m;
      v2 = (c + 0x3C6EF372) & m;
      v3 = (d + 0xA54FF53A) & m;
      v4 = (e + 0x510E527F) & m;
      v5 = (f + 0x9B05688C) & m;
      v6 = (g + 0x1F83D9AB) & m;
      v7 = (h + 0x5BE0CD19) & m;
    }
    out[o] = v0 >>> 24;
    out[o + 1] = v0 >>> 16;
    out[o + 2] = v0 >>> 8;
    out[o + 3] = v0;
    out[o + 4] = v1 >>> 24;
    out[o + 4 + 1] = v1 >>> 16;
    out[o + 4 + 2] = v1 >>> 8;
    out[o + 4 + 3] = v1;
    out[o + 8] = v2 >>> 24;
    out[o + 8 + 1] = v2 >>> 16;
    out[o + 8 + 2] = v2 >>> 8;
    out[o + 8 + 3] = v2;
    out[o + 12] = v3 >>> 24;
    out[o + 12 + 1] = v3 >>> 16;
    out[o + 12 + 2] = v3 >>> 8;
    out[o + 12 + 3] = v3;
    out[o + 16] = v4 >>> 24;
    out[o + 16 + 1] = v4 >>> 16;
    out[o + 16 + 2] = v4 >>> 8;
    out[o + 16 + 3] = v4;
    out[o + 20] = v5 >>> 24;
    out[o + 20 + 1] = v5 >>> 16;
    out[o + 20 + 2] = v5 >>> 8;
    out[o + 20 + 3] = v5;
    if (wide) {
      out[o + 24] = v6 >>> 24;
      out[o + 24 + 1] = v6 >>> 16;
      out[o + 24 + 2] = v6 >>> 8;
      out[o + 24 + 3] = v6;
      out[o + 28] = v7 >>> 24;
      out[o + 28 + 1] = v7 >>> 16;
      out[o + 28 + 2] = v7 >>> 8;
      out[o + 28 + 3] = v7;
    }
  }

  /// Takes the 64 bytes of [b] from [o] into the chaining state.
  @pragma('vm:unsafe:no-bounds-checks')
  void _block(Uint8List b, int o) {
    // In range: every caller is in this class, and gives either [_b],
    // which has 64 bytes, at 0, or a list at an offset that is 64 or
    // more below an end inside the list.
    const int m = _mask32;
    int a = _h0, k = _h1, c = _h2, d = _h3;
    int e = _h4, f = _h5, g = _h6, h = _h7;
    int w0, w1, w2, w3, w4, w5, w6, w7;
    int w8, w9, wa, wb, wc, wd, we, wf, t, x;
    w0 = (b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3];
    // round 0
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x428A2F98 + w0;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & k) | (c & (a | k)))) & m;
    w1 = (b[o + 4] << 24) |
        (b[o + 4 + 1] << 16) |
        (b[o + 4 + 2] << 8) |
        b[o + 4 + 3];
    // round 1
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x71374491 + w1;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (k & (h | a)))) & m;
    w2 = (b[o + 8] << 24) |
        (b[o + 8 + 1] << 16) |
        (b[o + 8 + 2] << 8) |
        b[o + 8 + 3];
    // round 2
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0xB5C0FBCF + w2;
    k = (k + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    w3 = (b[o + 12] << 24) |
        (b[o + 12 + 1] << 16) |
        (b[o + 12 + 2] << 8) |
        b[o + 12 + 3];
    // round 3
    t = (k >>> 6) ^ (k << 26) ^ (k >>> 11) ^ (k << 21);
    t = (t ^ (k >>> 25) ^ (k << 7)) & m;
    t += e + (d ^ (k & (c ^ d))) + 0xE9B5DBA5 + w3;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    w4 = (b[o + 16] << 24) |
        (b[o + 16 + 1] << 16) |
        (b[o + 16 + 2] << 8) |
        b[o + 16 + 3];
    // round 4
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (k ^ c))) + 0x3956C25B + w4;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    w5 = (b[o + 20] << 24) |
        (b[o + 20 + 1] << 16) |
        (b[o + 20 + 2] << 8) |
        b[o + 20 + 3];
    // round 5
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (k ^ (h & (a ^ k))) + 0x59F111F1 + w5;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    w6 = (b[o + 24] << 24) |
        (b[o + 24 + 1] << 16) |
        (b[o + 24 + 2] << 8) |
        b[o + 24 + 3];
    // round 6
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += k + (a ^ (g & (h ^ a))) + 0x923F82A4 + w6;
    f = (f + t) & m;
    k = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    k = (k ^ (c >>> 22) ^ (c << 10)) & m;
    k = (t + k + ((c & d) | (e & (c | d)))) & m;
    w7 = (b[o + 28] << 24) |
        (b[o + 28 + 1] << 16) |
        (b[o + 28 + 2] << 8) |
        b[o + 28 + 3];
    // round 7
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0xAB1C5ED5 + w7;
    e = (e + t) & m;
    a = (k >>> 2) ^ (k << 30) ^ (k >>> 13) ^ (k << 19);
    a = (a ^ (k >>> 22) ^ (k << 10)) & m;
    a = (t + a + ((k & c) | (d & (k | c)))) & m;
    w8 = (b[o + 32] << 24) |
        (b[o + 32 + 1] << 16) |
        (b[o + 32 + 2] << 8) |
        b[o + 32 + 3];
    // round 8
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0xD807AA98 + w8;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & k) | (c & (a | k)))) & m;
    w9 = (b[o + 36] << 24) |
        (b[o + 36 + 1] << 16) |
        (b[o + 36 + 2] << 8) |
        b[o + 36 + 3];
    // round 9
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x12835B01 + w9;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (k & (h | a)))) & m;
    wa = (b[o + 40] << 24) |
        (b[o + 40 + 1] << 16) |
        (b[o + 40 + 2] << 8) |
        b[o + 40 + 3];
    // round 10
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x243185BE + wa;
    k = (k + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    wb = (b[o + 44] << 24) |
        (b[o + 44 + 1] << 16) |
        (b[o + 44 + 2] << 8) |
        b[o + 44 + 3];
    // round 11
    t = (k >>> 6) ^ (k << 26) ^ (k >>> 11) ^ (k << 21);
    t = (t ^ (k >>> 25) ^ (k << 7)) & m;
    t += e + (d ^ (k & (c ^ d))) + 0x550C7DC3 + wb;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    wc = (b[o + 48] << 24) |
        (b[o + 48 + 1] << 16) |
        (b[o + 48 + 2] << 8) |
        b[o + 48 + 3];
    // round 12
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (k ^ c))) + 0x72BE5D74 + wc;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    wd = (b[o + 52] << 24) |
        (b[o + 52 + 1] << 16) |
        (b[o + 52 + 2] << 8) |
        b[o + 52 + 3];
    // round 13
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (k ^ (h & (a ^ k))) + 0x80DEB1FE + wd;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    we = (b[o + 56] << 24) |
        (b[o + 56 + 1] << 16) |
        (b[o + 56 + 2] << 8) |
        b[o + 56 + 3];
    // round 14
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += k + (a ^ (g & (h ^ a))) + 0x9BDC06A7 + we;
    f = (f + t) & m;
    k = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    k = (k ^ (c >>> 22) ^ (c << 10)) & m;
    k = (t + k + ((c & d) | (e & (c | d)))) & m;
    wf = (b[o + 60] << 24) |
        (b[o + 60 + 1] << 16) |
        (b[o + 60 + 2] << 8) |
        b[o + 60 + 3];
    // round 15
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0xC19BF174 + wf;
    e = (e + t) & m;
    a = (k >>> 2) ^ (k << 30) ^ (k >>> 13) ^ (k << 19);
    a = (a ^ (k >>> 22) ^ (k << 10)) & m;
    a = (t + a + ((k & c) | (d & (k | c)))) & m;
    t = (we >>> 17) ^ (we << 15) ^ (we >>> 19) ^ (we << 13) ^ (we >>> 10);
    x = (w1 >>> 7) ^ (w1 << 25) ^ (w1 >>> 18) ^ (w1 << 14) ^ (w1 >>> 3);
    w0 = (w0 + t + w9 + x) & m;
    // round 16
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0xE49B69C1 + w0;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & k) | (c & (a | k)))) & m;
    t = (wf >>> 17) ^ (wf << 15) ^ (wf >>> 19) ^ (wf << 13) ^ (wf >>> 10);
    x = (w2 >>> 7) ^ (w2 << 25) ^ (w2 >>> 18) ^ (w2 << 14) ^ (w2 >>> 3);
    w1 = (w1 + t + wa + x) & m;
    // round 17
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0xEFBE4786 + w1;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (k & (h | a)))) & m;
    t = (w0 >>> 17) ^ (w0 << 15) ^ (w0 >>> 19) ^ (w0 << 13) ^ (w0 >>> 10);
    x = (w3 >>> 7) ^ (w3 << 25) ^ (w3 >>> 18) ^ (w3 << 14) ^ (w3 >>> 3);
    w2 = (w2 + t + wb + x) & m;
    // round 18
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x0FC19DC6 + w2;
    k = (k + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (w1 >>> 17) ^ (w1 << 15) ^ (w1 >>> 19) ^ (w1 << 13) ^ (w1 >>> 10);
    x = (w4 >>> 7) ^ (w4 << 25) ^ (w4 >>> 18) ^ (w4 << 14) ^ (w4 >>> 3);
    w3 = (w3 + t + wc + x) & m;
    // round 19
    t = (k >>> 6) ^ (k << 26) ^ (k >>> 11) ^ (k << 21);
    t = (t ^ (k >>> 25) ^ (k << 7)) & m;
    t += e + (d ^ (k & (c ^ d))) + 0x240CA1CC + w3;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (w2 >>> 17) ^ (w2 << 15) ^ (w2 >>> 19) ^ (w2 << 13) ^ (w2 >>> 10);
    x = (w5 >>> 7) ^ (w5 << 25) ^ (w5 >>> 18) ^ (w5 << 14) ^ (w5 >>> 3);
    w4 = (w4 + t + wd + x) & m;
    // round 20
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (k ^ c))) + 0x2DE92C6F + w4;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (w3 >>> 17) ^ (w3 << 15) ^ (w3 >>> 19) ^ (w3 << 13) ^ (w3 >>> 10);
    x = (w6 >>> 7) ^ (w6 << 25) ^ (w6 >>> 18) ^ (w6 << 14) ^ (w6 >>> 3);
    w5 = (w5 + t + we + x) & m;
    // round 21
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (k ^ (h & (a ^ k))) + 0x4A7484AA + w5;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (w4 >>> 17) ^ (w4 << 15) ^ (w4 >>> 19) ^ (w4 << 13) ^ (w4 >>> 10);
    x = (w7 >>> 7) ^ (w7 << 25) ^ (w7 >>> 18) ^ (w7 << 14) ^ (w7 >>> 3);
    w6 = (w6 + t + wf + x) & m;
    // round 22
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += k + (a ^ (g & (h ^ a))) + 0x5CB0A9DC + w6;
    f = (f + t) & m;
    k = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    k = (k ^ (c >>> 22) ^ (c << 10)) & m;
    k = (t + k + ((c & d) | (e & (c | d)))) & m;
    t = (w5 >>> 17) ^ (w5 << 15) ^ (w5 >>> 19) ^ (w5 << 13) ^ (w5 >>> 10);
    x = (w8 >>> 7) ^ (w8 << 25) ^ (w8 >>> 18) ^ (w8 << 14) ^ (w8 >>> 3);
    w7 = (w7 + t + w0 + x) & m;
    // round 23
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x76F988DA + w7;
    e = (e + t) & m;
    a = (k >>> 2) ^ (k << 30) ^ (k >>> 13) ^ (k << 19);
    a = (a ^ (k >>> 22) ^ (k << 10)) & m;
    a = (t + a + ((k & c) | (d & (k | c)))) & m;
    t = (w6 >>> 17) ^ (w6 << 15) ^ (w6 >>> 19) ^ (w6 << 13) ^ (w6 >>> 10);
    x = (w9 >>> 7) ^ (w9 << 25) ^ (w9 >>> 18) ^ (w9 << 14) ^ (w9 >>> 3);
    w8 = (w8 + t + w1 + x) & m;
    // round 24
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x983E5152 + w8;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & k) | (c & (a | k)))) & m;
    t = (w7 >>> 17) ^ (w7 << 15) ^ (w7 >>> 19) ^ (w7 << 13) ^ (w7 >>> 10);
    x = (wa >>> 7) ^ (wa << 25) ^ (wa >>> 18) ^ (wa << 14) ^ (wa >>> 3);
    w9 = (w9 + t + w2 + x) & m;
    // round 25
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0xA831C66D + w9;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (k & (h | a)))) & m;
    t = (w8 >>> 17) ^ (w8 << 15) ^ (w8 >>> 19) ^ (w8 << 13) ^ (w8 >>> 10);
    x = (wb >>> 7) ^ (wb << 25) ^ (wb >>> 18) ^ (wb << 14) ^ (wb >>> 3);
    wa = (wa + t + w3 + x) & m;
    // round 26
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0xB00327C8 + wa;
    k = (k + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (w9 >>> 17) ^ (w9 << 15) ^ (w9 >>> 19) ^ (w9 << 13) ^ (w9 >>> 10);
    x = (wc >>> 7) ^ (wc << 25) ^ (wc >>> 18) ^ (wc << 14) ^ (wc >>> 3);
    wb = (wb + t + w4 + x) & m;
    // round 27
    t = (k >>> 6) ^ (k << 26) ^ (k >>> 11) ^ (k << 21);
    t = (t ^ (k >>> 25) ^ (k << 7)) & m;
    t += e + (d ^ (k & (c ^ d))) + 0xBF597FC7 + wb;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (wa >>> 17) ^ (wa << 15) ^ (wa >>> 19) ^ (wa << 13) ^ (wa >>> 10);
    x = (wd >>> 7) ^ (wd << 25) ^ (wd >>> 18) ^ (wd << 14) ^ (wd >>> 3);
    wc = (wc + t + w5 + x) & m;
    // round 28
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (k ^ c))) + 0xC6E00BF3 + wc;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (wb >>> 17) ^ (wb << 15) ^ (wb >>> 19) ^ (wb << 13) ^ (wb >>> 10);
    x = (we >>> 7) ^ (we << 25) ^ (we >>> 18) ^ (we << 14) ^ (we >>> 3);
    wd = (wd + t + w6 + x) & m;
    // round 29
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (k ^ (h & (a ^ k))) + 0xD5A79147 + wd;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (wc >>> 17) ^ (wc << 15) ^ (wc >>> 19) ^ (wc << 13) ^ (wc >>> 10);
    x = (wf >>> 7) ^ (wf << 25) ^ (wf >>> 18) ^ (wf << 14) ^ (wf >>> 3);
    we = (we + t + w7 + x) & m;
    // round 30
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += k + (a ^ (g & (h ^ a))) + 0x06CA6351 + we;
    f = (f + t) & m;
    k = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    k = (k ^ (c >>> 22) ^ (c << 10)) & m;
    k = (t + k + ((c & d) | (e & (c | d)))) & m;
    t = (wd >>> 17) ^ (wd << 15) ^ (wd >>> 19) ^ (wd << 13) ^ (wd >>> 10);
    x = (w0 >>> 7) ^ (w0 << 25) ^ (w0 >>> 18) ^ (w0 << 14) ^ (w0 >>> 3);
    wf = (wf + t + w8 + x) & m;
    // round 31
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x14292967 + wf;
    e = (e + t) & m;
    a = (k >>> 2) ^ (k << 30) ^ (k >>> 13) ^ (k << 19);
    a = (a ^ (k >>> 22) ^ (k << 10)) & m;
    a = (t + a + ((k & c) | (d & (k | c)))) & m;
    t = (we >>> 17) ^ (we << 15) ^ (we >>> 19) ^ (we << 13) ^ (we >>> 10);
    x = (w1 >>> 7) ^ (w1 << 25) ^ (w1 >>> 18) ^ (w1 << 14) ^ (w1 >>> 3);
    w0 = (w0 + t + w9 + x) & m;
    // round 32
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x27B70A85 + w0;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & k) | (c & (a | k)))) & m;
    t = (wf >>> 17) ^ (wf << 15) ^ (wf >>> 19) ^ (wf << 13) ^ (wf >>> 10);
    x = (w2 >>> 7) ^ (w2 << 25) ^ (w2 >>> 18) ^ (w2 << 14) ^ (w2 >>> 3);
    w1 = (w1 + t + wa + x) & m;
    // round 33
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x2E1B2138 + w1;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (k & (h | a)))) & m;
    t = (w0 >>> 17) ^ (w0 << 15) ^ (w0 >>> 19) ^ (w0 << 13) ^ (w0 >>> 10);
    x = (w3 >>> 7) ^ (w3 << 25) ^ (w3 >>> 18) ^ (w3 << 14) ^ (w3 >>> 3);
    w2 = (w2 + t + wb + x) & m;
    // round 34
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x4D2C6DFC + w2;
    k = (k + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (w1 >>> 17) ^ (w1 << 15) ^ (w1 >>> 19) ^ (w1 << 13) ^ (w1 >>> 10);
    x = (w4 >>> 7) ^ (w4 << 25) ^ (w4 >>> 18) ^ (w4 << 14) ^ (w4 >>> 3);
    w3 = (w3 + t + wc + x) & m;
    // round 35
    t = (k >>> 6) ^ (k << 26) ^ (k >>> 11) ^ (k << 21);
    t = (t ^ (k >>> 25) ^ (k << 7)) & m;
    t += e + (d ^ (k & (c ^ d))) + 0x53380D13 + w3;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (w2 >>> 17) ^ (w2 << 15) ^ (w2 >>> 19) ^ (w2 << 13) ^ (w2 >>> 10);
    x = (w5 >>> 7) ^ (w5 << 25) ^ (w5 >>> 18) ^ (w5 << 14) ^ (w5 >>> 3);
    w4 = (w4 + t + wd + x) & m;
    // round 36
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (k ^ c))) + 0x650A7354 + w4;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (w3 >>> 17) ^ (w3 << 15) ^ (w3 >>> 19) ^ (w3 << 13) ^ (w3 >>> 10);
    x = (w6 >>> 7) ^ (w6 << 25) ^ (w6 >>> 18) ^ (w6 << 14) ^ (w6 >>> 3);
    w5 = (w5 + t + we + x) & m;
    // round 37
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (k ^ (h & (a ^ k))) + 0x766A0ABB + w5;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (w4 >>> 17) ^ (w4 << 15) ^ (w4 >>> 19) ^ (w4 << 13) ^ (w4 >>> 10);
    x = (w7 >>> 7) ^ (w7 << 25) ^ (w7 >>> 18) ^ (w7 << 14) ^ (w7 >>> 3);
    w6 = (w6 + t + wf + x) & m;
    // round 38
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += k + (a ^ (g & (h ^ a))) + 0x81C2C92E + w6;
    f = (f + t) & m;
    k = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    k = (k ^ (c >>> 22) ^ (c << 10)) & m;
    k = (t + k + ((c & d) | (e & (c | d)))) & m;
    t = (w5 >>> 17) ^ (w5 << 15) ^ (w5 >>> 19) ^ (w5 << 13) ^ (w5 >>> 10);
    x = (w8 >>> 7) ^ (w8 << 25) ^ (w8 >>> 18) ^ (w8 << 14) ^ (w8 >>> 3);
    w7 = (w7 + t + w0 + x) & m;
    // round 39
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x92722C85 + w7;
    e = (e + t) & m;
    a = (k >>> 2) ^ (k << 30) ^ (k >>> 13) ^ (k << 19);
    a = (a ^ (k >>> 22) ^ (k << 10)) & m;
    a = (t + a + ((k & c) | (d & (k | c)))) & m;
    t = (w6 >>> 17) ^ (w6 << 15) ^ (w6 >>> 19) ^ (w6 << 13) ^ (w6 >>> 10);
    x = (w9 >>> 7) ^ (w9 << 25) ^ (w9 >>> 18) ^ (w9 << 14) ^ (w9 >>> 3);
    w8 = (w8 + t + w1 + x) & m;
    // round 40
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0xA2BFE8A1 + w8;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & k) | (c & (a | k)))) & m;
    t = (w7 >>> 17) ^ (w7 << 15) ^ (w7 >>> 19) ^ (w7 << 13) ^ (w7 >>> 10);
    x = (wa >>> 7) ^ (wa << 25) ^ (wa >>> 18) ^ (wa << 14) ^ (wa >>> 3);
    w9 = (w9 + t + w2 + x) & m;
    // round 41
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0xA81A664B + w9;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (k & (h | a)))) & m;
    t = (w8 >>> 17) ^ (w8 << 15) ^ (w8 >>> 19) ^ (w8 << 13) ^ (w8 >>> 10);
    x = (wb >>> 7) ^ (wb << 25) ^ (wb >>> 18) ^ (wb << 14) ^ (wb >>> 3);
    wa = (wa + t + w3 + x) & m;
    // round 42
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0xC24B8B70 + wa;
    k = (k + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (w9 >>> 17) ^ (w9 << 15) ^ (w9 >>> 19) ^ (w9 << 13) ^ (w9 >>> 10);
    x = (wc >>> 7) ^ (wc << 25) ^ (wc >>> 18) ^ (wc << 14) ^ (wc >>> 3);
    wb = (wb + t + w4 + x) & m;
    // round 43
    t = (k >>> 6) ^ (k << 26) ^ (k >>> 11) ^ (k << 21);
    t = (t ^ (k >>> 25) ^ (k << 7)) & m;
    t += e + (d ^ (k & (c ^ d))) + 0xC76C51A3 + wb;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (wa >>> 17) ^ (wa << 15) ^ (wa >>> 19) ^ (wa << 13) ^ (wa >>> 10);
    x = (wd >>> 7) ^ (wd << 25) ^ (wd >>> 18) ^ (wd << 14) ^ (wd >>> 3);
    wc = (wc + t + w5 + x) & m;
    // round 44
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (k ^ c))) + 0xD192E819 + wc;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (wb >>> 17) ^ (wb << 15) ^ (wb >>> 19) ^ (wb << 13) ^ (wb >>> 10);
    x = (we >>> 7) ^ (we << 25) ^ (we >>> 18) ^ (we << 14) ^ (we >>> 3);
    wd = (wd + t + w6 + x) & m;
    // round 45
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (k ^ (h & (a ^ k))) + 0xD6990624 + wd;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (wc >>> 17) ^ (wc << 15) ^ (wc >>> 19) ^ (wc << 13) ^ (wc >>> 10);
    x = (wf >>> 7) ^ (wf << 25) ^ (wf >>> 18) ^ (wf << 14) ^ (wf >>> 3);
    we = (we + t + w7 + x) & m;
    // round 46
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += k + (a ^ (g & (h ^ a))) + 0xF40E3585 + we;
    f = (f + t) & m;
    k = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    k = (k ^ (c >>> 22) ^ (c << 10)) & m;
    k = (t + k + ((c & d) | (e & (c | d)))) & m;
    t = (wd >>> 17) ^ (wd << 15) ^ (wd >>> 19) ^ (wd << 13) ^ (wd >>> 10);
    x = (w0 >>> 7) ^ (w0 << 25) ^ (w0 >>> 18) ^ (w0 << 14) ^ (w0 >>> 3);
    wf = (wf + t + w8 + x) & m;
    // round 47
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x106AA070 + wf;
    e = (e + t) & m;
    a = (k >>> 2) ^ (k << 30) ^ (k >>> 13) ^ (k << 19);
    a = (a ^ (k >>> 22) ^ (k << 10)) & m;
    a = (t + a + ((k & c) | (d & (k | c)))) & m;
    t = (we >>> 17) ^ (we << 15) ^ (we >>> 19) ^ (we << 13) ^ (we >>> 10);
    x = (w1 >>> 7) ^ (w1 << 25) ^ (w1 >>> 18) ^ (w1 << 14) ^ (w1 >>> 3);
    w0 = (w0 + t + w9 + x) & m;
    // round 48
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x19A4C116 + w0;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & k) | (c & (a | k)))) & m;
    t = (wf >>> 17) ^ (wf << 15) ^ (wf >>> 19) ^ (wf << 13) ^ (wf >>> 10);
    x = (w2 >>> 7) ^ (w2 << 25) ^ (w2 >>> 18) ^ (w2 << 14) ^ (w2 >>> 3);
    w1 = (w1 + t + wa + x) & m;
    // round 49
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x1E376C08 + w1;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (k & (h | a)))) & m;
    t = (w0 >>> 17) ^ (w0 << 15) ^ (w0 >>> 19) ^ (w0 << 13) ^ (w0 >>> 10);
    x = (w3 >>> 7) ^ (w3 << 25) ^ (w3 >>> 18) ^ (w3 << 14) ^ (w3 >>> 3);
    w2 = (w2 + t + wb + x) & m;
    // round 50
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x2748774C + w2;
    k = (k + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (w1 >>> 17) ^ (w1 << 15) ^ (w1 >>> 19) ^ (w1 << 13) ^ (w1 >>> 10);
    x = (w4 >>> 7) ^ (w4 << 25) ^ (w4 >>> 18) ^ (w4 << 14) ^ (w4 >>> 3);
    w3 = (w3 + t + wc + x) & m;
    // round 51
    t = (k >>> 6) ^ (k << 26) ^ (k >>> 11) ^ (k << 21);
    t = (t ^ (k >>> 25) ^ (k << 7)) & m;
    t += e + (d ^ (k & (c ^ d))) + 0x34B0BCB5 + w3;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (w2 >>> 17) ^ (w2 << 15) ^ (w2 >>> 19) ^ (w2 << 13) ^ (w2 >>> 10);
    x = (w5 >>> 7) ^ (w5 << 25) ^ (w5 >>> 18) ^ (w5 << 14) ^ (w5 >>> 3);
    w4 = (w4 + t + wd + x) & m;
    // round 52
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (k ^ c))) + 0x391C0CB3 + w4;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (w3 >>> 17) ^ (w3 << 15) ^ (w3 >>> 19) ^ (w3 << 13) ^ (w3 >>> 10);
    x = (w6 >>> 7) ^ (w6 << 25) ^ (w6 >>> 18) ^ (w6 << 14) ^ (w6 >>> 3);
    w5 = (w5 + t + we + x) & m;
    // round 53
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (k ^ (h & (a ^ k))) + 0x4ED8AA4A + w5;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (w4 >>> 17) ^ (w4 << 15) ^ (w4 >>> 19) ^ (w4 << 13) ^ (w4 >>> 10);
    x = (w7 >>> 7) ^ (w7 << 25) ^ (w7 >>> 18) ^ (w7 << 14) ^ (w7 >>> 3);
    w6 = (w6 + t + wf + x) & m;
    // round 54
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += k + (a ^ (g & (h ^ a))) + 0x5B9CCA4F + w6;
    f = (f + t) & m;
    k = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    k = (k ^ (c >>> 22) ^ (c << 10)) & m;
    k = (t + k + ((c & d) | (e & (c | d)))) & m;
    t = (w5 >>> 17) ^ (w5 << 15) ^ (w5 >>> 19) ^ (w5 << 13) ^ (w5 >>> 10);
    x = (w8 >>> 7) ^ (w8 << 25) ^ (w8 >>> 18) ^ (w8 << 14) ^ (w8 >>> 3);
    w7 = (w7 + t + w0 + x) & m;
    // round 55
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x682E6FF3 + w7;
    e = (e + t) & m;
    a = (k >>> 2) ^ (k << 30) ^ (k >>> 13) ^ (k << 19);
    a = (a ^ (k >>> 22) ^ (k << 10)) & m;
    a = (t + a + ((k & c) | (d & (k | c)))) & m;
    t = (w6 >>> 17) ^ (w6 << 15) ^ (w6 >>> 19) ^ (w6 << 13) ^ (w6 >>> 10);
    x = (w9 >>> 7) ^ (w9 << 25) ^ (w9 >>> 18) ^ (w9 << 14) ^ (w9 >>> 3);
    w8 = (w8 + t + w1 + x) & m;
    // round 56
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x748F82EE + w8;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & k) | (c & (a | k)))) & m;
    t = (w7 >>> 17) ^ (w7 << 15) ^ (w7 >>> 19) ^ (w7 << 13) ^ (w7 >>> 10);
    x = (wa >>> 7) ^ (wa << 25) ^ (wa >>> 18) ^ (wa << 14) ^ (wa >>> 3);
    w9 = (w9 + t + w2 + x) & m;
    // round 57
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x78A5636F + w9;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (k & (h | a)))) & m;
    t = (w8 >>> 17) ^ (w8 << 15) ^ (w8 >>> 19) ^ (w8 << 13) ^ (w8 >>> 10);
    x = (wb >>> 7) ^ (wb << 25) ^ (wb >>> 18) ^ (wb << 14) ^ (wb >>> 3);
    wa = (wa + t + w3 + x) & m;
    // round 58
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x84C87814 + wa;
    k = (k + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (w9 >>> 17) ^ (w9 << 15) ^ (w9 >>> 19) ^ (w9 << 13) ^ (w9 >>> 10);
    x = (wc >>> 7) ^ (wc << 25) ^ (wc >>> 18) ^ (wc << 14) ^ (wc >>> 3);
    wb = (wb + t + w4 + x) & m;
    // round 59
    t = (k >>> 6) ^ (k << 26) ^ (k >>> 11) ^ (k << 21);
    t = (t ^ (k >>> 25) ^ (k << 7)) & m;
    t += e + (d ^ (k & (c ^ d))) + 0x8CC70208 + wb;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (wa >>> 17) ^ (wa << 15) ^ (wa >>> 19) ^ (wa << 13) ^ (wa >>> 10);
    x = (wd >>> 7) ^ (wd << 25) ^ (wd >>> 18) ^ (wd << 14) ^ (wd >>> 3);
    wc = (wc + t + w5 + x) & m;
    // round 60
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (k ^ c))) + 0x90BEFFFA + wc;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (wb >>> 17) ^ (wb << 15) ^ (wb >>> 19) ^ (wb << 13) ^ (wb >>> 10);
    x = (we >>> 7) ^ (we << 25) ^ (we >>> 18) ^ (we << 14) ^ (we >>> 3);
    wd = (wd + t + w6 + x) & m;
    // round 61
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (k ^ (h & (a ^ k))) + 0xA4506CEB + wd;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (wc >>> 17) ^ (wc << 15) ^ (wc >>> 19) ^ (wc << 13) ^ (wc >>> 10);
    x = (wf >>> 7) ^ (wf << 25) ^ (wf >>> 18) ^ (wf << 14) ^ (wf >>> 3);
    we = (we + t + w7 + x) & m;
    // round 62
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += k + (a ^ (g & (h ^ a))) + 0xBEF9A3F7 + we;
    f = (f + t) & m;
    k = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    k = (k ^ (c >>> 22) ^ (c << 10)) & m;
    k = (t + k + ((c & d) | (e & (c | d)))) & m;
    t = (wd >>> 17) ^ (wd << 15) ^ (wd >>> 19) ^ (wd << 13) ^ (wd >>> 10);
    x = (w0 >>> 7) ^ (w0 << 25) ^ (w0 >>> 18) ^ (w0 << 14) ^ (w0 >>> 3);
    wf = (wf + t + w8 + x) & m;
    // round 63
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0xC67178F2 + wf;
    e = (e + t) & m;
    a = (k >>> 2) ^ (k << 30) ^ (k >>> 13) ^ (k << 19);
    a = (a ^ (k >>> 22) ^ (k << 10)) & m;
    a = (t + a + ((k & c) | (d & (k | c)))) & m;
    _h0 = (_h0 + a) & m;
    _h1 = (_h1 + k) & m;
    _h2 = (_h2 + c) & m;
    _h3 = (_h3 + d) & m;
    _h4 = (_h4 + e) & m;
    _h5 = (_h5 + f) & m;
    _h6 = (_h6 + g) & m;
    _h7 = (_h7 + h) & m;
  }

  /// Starts a hash: the initial state of SHA-256.
  @pragma('vm:prefer-inline')
  void _reset() {
    _h0 = 0x6A09E667;
    _h1 = 0xBB67AE85;
    _h2 = 0x3C6EF372;
    _h3 = 0xA54FF53A;
    _h4 = 0x510E527F;
    _h5 = 0x9B05688C;
    _h6 = 0x1F83D9AB;
    _h7 = 0x5BE0CD19;
  }

  /// Ends a hash of [total] bytes, of which the last [pos], fewer than 64,
  /// are in [_b]: the padding, then the length in bits.
  void _finish(int pos, int total) {
    final b = _b;
    final int bits = total << 3;
    b[pos++] = 0x80;
    if (pos > 56) {
      for (; pos < 64; pos++) {
        b[pos] = 0;
      }
      _block(b, 0);
      pos = 0;
    }
    for (; pos < 56; pos++) {
      b[pos] = 0;
    }
    b[56] = bits >>> 56;
    b[57] = bits >>> 48;
    b[58] = bits >>> 40;
    b[59] = bits >>> 32;
    b[60] = bits >>> 24;
    b[61] = bits >>> 16;
    b[62] = bits >>> 8;
    b[63] = bits;
    _block(b, 0);
  }

  /// Writes the first [n] bytes of the hash to [out] from [o].
  void _digest(Uint8List out, int o) {
    int x = _h0;
    out[o] = x >>> 24;
    out[o + 1] = x >>> 16;
    out[o + 2] = x >>> 8;
    out[o + 3] = x;
    x = _h1;
    out[o + 4] = x >>> 24;
    out[o + 5] = x >>> 16;
    out[o + 6] = x >>> 8;
    out[o + 7] = x;
    x = _h2;
    out[o + 8] = x >>> 24;
    out[o + 9] = x >>> 16;
    out[o + 10] = x >>> 8;
    out[o + 11] = x;
    x = _h3;
    out[o + 12] = x >>> 24;
    out[o + 13] = x >>> 16;
    out[o + 14] = x >>> 8;
    out[o + 15] = x;
    x = _h4;
    out[o + 16] = x >>> 24;
    out[o + 17] = x >>> 16;
    out[o + 18] = x >>> 8;
    out[o + 19] = x;
    x = _h5;
    out[o + 20] = x >>> 24;
    out[o + 21] = x >>> 16;
    out[o + 22] = x >>> 8;
    out[o + 23] = x;
    if (n == 32) {
      x = _h6;
      out[o + 24] = x >>> 24;
      out[o + 25] = x >>> 16;
      out[o + 26] = x >>> 8;
      out[o + 27] = x;
      x = _h7;
      out[o + 28] = x >>> 24;
      out[o + 29] = x >>> 16;
      out[o + 30] = x >>> 8;
      out[o + 31] = x;
    }
  }

  @override
  void message(
    Uint8List out,
    Uint8List sig,
    int c,
    List<int> message,
    int start,
    int end,
  ) {
    final b = _b;
    final id = _id;
    final int n = this.n;
    final int q = _q;
    int j, k = start, pos = 22 + n;
    for (j = 0; j < 16; j++) {
      b[j] = id[j];
    }
    b[16] = q >>> 24;
    b[17] = q >>> 16;
    b[18] = q >>> 8;
    b[19] = q;
    b[20] = 0x81;
    b[21] = 0x81;
    for (j = 0; j < n; j++) {
      b[22 + j] = sig[c + j];
    }
    _reset();
    // A store into the block keeps the low 8 bits of an element
    for (; pos < 64 && k < end; pos++, k++) {
      b[pos] = message[k];
    }
    if (pos == 64) {
      _block(b, 0);
      if (message is Uint8List) {
        // whole blocks where they are: each ends at or before [end]
        for (; k + 64 <= end; k += 64) {
          _block(message, k);
        }
      } else {
        for (; k + 64 <= end; k += 64) {
          for (j = 0; j < 64; j++) {
            b[j] = message[k + j];
          }
          _block(b, 0);
        }
      }
      for (pos = 0; k < end; pos++, k++) {
        b[pos] = message[k];
      }
    }
    _finish(pos, 22 + n + end - start);
    _digest(out, 0);
  }

  @override
  void tagged(
    Uint8List out,
    int o,
    int r,
    int d,
    Uint8List inp,
    int i,
    int len,
  ) {
    final b = _b;
    final id = _id;
    final int end = i + len;
    int j, pos = 22;
    for (j = 0; j < 16; j++) {
      b[j] = id[j];
    }
    b[16] = r >>> 24;
    b[17] = r >>> 16;
    b[18] = r >>> 8;
    b[19] = r;
    b[20] = d >>> 8;
    b[21] = d;
    _reset();
    for (; pos < 64 && i < end; pos++, i++) {
      b[pos] = inp[i];
    }
    if (pos == 64) {
      _block(b, 0);
      // whole blocks where they are: each ends at or before [end]
      for (; i + 64 <= end; i += 64) {
        _block(inp, i);
      }
      for (pos = 0; i < end; pos++, i++) {
        b[pos] = inp[i];
      }
    }
    _finish(pos, 22 + len);
    _digest(out, o);
  }
}
