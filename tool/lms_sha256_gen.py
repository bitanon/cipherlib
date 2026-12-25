# Copyright (c) 2026, Sudipto Chandra
# All rights reserved. Check LICENSE file for details.

"""Writes lib/src/algorithms/lms/sha256_64bit.dart: the SHA-256 kernel of LMS
for the VM, with the compression function written out.

Run it from the root of the repository, then format the file:

    python tool/lms_sha256_gen.py lib/src/algorithms/lms/sha256_64bit.dart
    dart format lib/src/algorithms/lms/sha256_64bit.dart

That gives the committed file, byte for byte.
"""
import sys

K = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1,
    0x923F82A4, 0xAB1C5ED5, 0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174, 0xE49B69C1, 0xEFBE4786,
    0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147,
    0x06CA6351, 0x14292967, 0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85, 0xA2BFE8A1, 0xA81A664B,
    0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A,
    0x5B9CCA4F, 0x682E6FF3, 0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
]
IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
      0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
NAMES = 'abcdefgh'
M = 0xFFFFFFFF


def rotr(x, k):
    return ((x >> k) | (x << (32 - k))) & M


def s0v(x):
    return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3)


def s1v(x):
    return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10)


def roles(r):
    return [NAMES[(k - r) % 8] for k in range(8)]


def big1(e):
    return (f'((({e} >>> 6) ^ ({e} << 26) ^ ({e} >>> 11) ^ ({e} << 21) ^ '
            f'({e} >>> 25) ^ ({e} << 7)) & m)')


def big0(a):
    return (f'((({a} >>> 2) ^ ({a} << 30) ^ ({a} >>> 13) ^ ({a} << 19) ^ '
            f'({a} >>> 22) ^ ({a} << 10)) & m)')


def small0(x):
    return (f'(({x} >>> 7) ^ ({x} << 25) ^ ({x} >>> 18) ^ ({x} << 14) ^ '
            f'({x} >>> 3))')


def small1(x):
    return (f'(({x} >>> 17) ^ ({x} << 15) ^ ({x} >>> 19) ^ ({x} << 13) ^ '
            f'({x} >>> 10))')


def round_lines(r, w, ind, bname='b'):
    """Round r; [w] is the name of its message word, or None for zero. The
    variable b of the round is named [bname]."""
    A, B, C, D, E, F, G, H = [(bname if x == 'b' else x) for x in roles(r)]
    k = f'0x{K[r]:08X}'
    out = [f'// round {r}']
    out.append(f't = ({E} >>> 6) ^ ({E} << 26) ^ ({E} >>> 11) ^ ({E} << 21);')
    out.append(f't = (t ^ ({E} >>> 25) ^ ({E} << 7)) & m;')
    out.append(f't += {H} + ({G} ^ ({E} & ({F} ^ {G}))) + {k}'
               + (f' + {w};' if w else ';'))
    out.append(f'{D} = ({D} + t) & m;')
    out.append(f'{H} = ({A} >>> 2) ^ ({A} << 30) ^ ({A} >>> 13) ^ ({A} << 19);')
    out.append(f'{H} = ({H} ^ ({A} >>> 22) ^ ({A} << 10)) & m;')
    out.append(f'{H} = (t + {H} + (({A} & {B}) | ({C} & ({A} | {B})))) & m;')
    return [ind + s for s in out]


def v(i):
    return 'w' + '0123456789abcdef'[i % 16]


def small0(x):
    return (f'({x} >>> 7) ^ ({x} << 25) ^ ({x} >>> 18) ^ ({x} << 14) ^ '
            f'({x} >>> 3)')


def small1(x):
    return (f'({x} >>> 17) ^ ({x} << 15) ^ ({x} >>> 19) ^ ({x} << 13) ^ '
            f'({x} >>> 10)')


def schedule(r):
    """Word r of the schedule, in the place of word r - 16."""
    return [f't = {small1(v(r - 2))};',
            f'x = {small0(v(r - 15))};',
            f'{v(r)} = ({v(r)} + t + {v(r - 7)} + x) & m;']


def schedule_step(r):
    """Word r of the schedule of a chain step, its constant parts folded."""
    t = v(r)
    if r == 16:
        return [f'{t} = (w9 + c16) & m;']
    if r == 17:
        return [f'{t} = (wa + c17) & m;']
    if r == 18:
        return [f't = {small1(v(16))};', f'{t} = (t + wb + c18) & m;']
    if r == 19:
        return [f't = {small1(v(17))};', f'{t} = (t + wc + c19) & m;']
    if r == 20:
        return [f't = {small1(v(18))};', f'x = {small0("w5")};',
                f'{t} = (t + wd + x + q) & m;']
    if r == 21:
        return [f't = {small1(v(19))};', f'x = {small0("w6")};',
                f'{t} = ({t} + t + x) & m;']
    if r == 29:
        return [f't = {small1(v(27))};', f'{t} = ({t} + t + {v(22)}) & m;']
    if r == 30:
        return [f't = {small1(v(28))};', f'{t} = (t + {v(23)} + s15) & m;']
    return schedule(r)


def be(buf, p, i):
    q = f'{p} + {4 * i}' if i else p
    return [f'({buf}[{q}] << 24) |', f'    ({buf}[{q} + 1] << 16) |',
            f'    ({buf}[{q} + 2] << 8) |', f'    {buf}[{q} + 3];']


def put(buf, p, i, x):
    q = f'{p} + {4 * i}' if i else p
    return [f'{buf}[{q}] = {x} >>> 24;', f'{buf}[{q} + 1] = {x} >>> 16;',
            f'{buf}[{q} + 2] = {x} >>> 8;', f'{buf}[{q} + 3] = {x};']


HEAD = r'''// Copyright (c) 2026, Sudipto Chandra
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
'''


def start_method():
    o = []
    o.append('  @override')
    o.append('  void start(Uint8List key, int o, int q) {')
    o.append('    const int m = _mask32;')
    o.append('    final id = _id;')
    o.append('    int t;')
    o.append('    for (t = 0; t < 16; t++) {')
    o.append('      id[t] = key[o + t];')
    o.append('    }')
    for i in range(4):
        o.append(f'    final int w{i} =')
        o.append(f'        (id[{4 * i}] << 24) | (id[{4 * i + 1}] << 16) | '
                 f'(id[{4 * i + 2}] << 8) | id[{4 * i + 3}];')
    o.append('    final int w4 = q & m;')
    o.append('    // σ1 of the bit length of a step, 440 or 376')
    o.append(f'    final int s15 = n == 32 ? 0x{s1v(440):08X} : 0x{s1v(376):08X};')
    for i, nm in enumerate(NAMES):
        o.append(f'    int {nm} = 0x{IV[i]:08X};')
    for r in range(5):
        o += round_lines(r, f'w{r}', '    ')
    for nm in NAMES:
        o.append(f'    _r{nm} = {nm};')
    o.append('    _q = w4;')
    o.append(f'    t = {small0("w1")};')
    o.append('    _c16 = (t + w0) & m;')
    o.append(f'    t = {small0("w2")};')
    o.append('    _c17 = (s15 + t + w1) & m;')
    o.append(f'    t = {small0("w3")};')
    o.append('    _c18 = (t + w2) & m;')
    o.append(f'    t = {small0("w4")};')
    o.append('    _c19 = (t + w3) & m;')
    o.append('  }')
    return o


def block_method():
    o = []
    o.append('  /// Takes the 64 bytes of [b] from [o] into the chaining state.')
    o.append("  @pragma('vm:unsafe:no-bounds-checks')")
    o.append('  void _block(Uint8List b, int o) {')
    o.append('    // In range: every caller is in this class, and gives either [_b],')
    o.append('    // which has 64 bytes, at 0, or a list at an offset that is 64 or')
    o.append('    // more below an end inside the list.')
    o.append('    const int m = _mask32;')
    o.append('    int a = _h0, k = _h1, c = _h2, d = _h3;')
    o.append('    int e = _h4, f = _h5, g = _h6, h = _h7;')
    o.append('    int w0, w1, w2, w3, w4, w5, w6, w7;')
    o.append('    int w8, w9, wa, wb, wc, wd, we, wf, t, x;')
    for r in range(64):
        if r < 16:
            lines = be('b', 'o', r)
            o.append(f'    {v(r)} = {lines[0]}')
            o += ['    ' + s for s in lines[1:]]
        else:
            o += ['    ' + s for s in schedule(r)]
        o += round_lines(r, v(r), '    ', 'k')
    o.append('    _h0 = (_h0 + a) & m;')
    o.append('    _h1 = (_h1 + k) & m;')
    for i, nm in list(enumerate(NAMES))[2:]:
        o.append(f'    _h{i} = (_h{i} + {nm}) & m;')
    o.append('  }')
    return o


def chain_method():
    ind = '      '
    o = []
    o.append('  @override')
    o.append("  @pragma('vm:unsafe:no-bounds-checks')")
    o.append('  void chain(')
    o.append('    Uint8List out,')
    o.append('    int o,')
    o.append('    Uint8List inp,')
    o.append('    int p,')
    o.append('    int i,')
    o.append('    int from,')
    o.append('    int end,')
    o.append('  ) {')
    o.append('    // In range: the one caller is in this library, and gives [n] bytes of')
    o.append('    // [inp] from [p] inside a signature whose length it checked, and [n]')
    o.append('    // bytes of [out] from [o] inside a list it made for all the values.')
    o.append('    const int m = _mask32;')
    o.append('    final bool wide = n == 32;')
    o.append('    int v0, v1, v2, v3, v4, v5, v6 = 0, v7 = 0;')
    o.append('    if (from >= end) {')
    o.append('      for (int j = 0; j < n; j++) {')
    o.append('        out[o + j] = inp[p + j];')
    o.append('      }')
    o.append('      return;')
    o.append('    }')
    o.append('    // the element, above the step and the first byte of the value')
    o.append('    final int hi = (i & 0xFFFF) << 16;')
    o.append('    // the bit length of a step, and its σ0')
    o.append('    final int bits = wide ? 440 : 376;')
    o.append(f'    final int s15 = wide ? 0x{s0v(440):08X} : 0x{s0v(376):08X};')
    o.append('    final int ra = _ra, rb = _rb, rc = _rc, rd = _rd;')
    o.append('    final int re = _re, rf = _rf, rg = _rg, rh = _rh;')
    o.append('    final int q = _q, c16 = _c16, c17 = _c17, c18 = _c18, c19 = _c19;')
    o.append('    int a, b, c, d, e, f, g, h, t, x;')
    o.append('    int w0, w1, w2, w3, w4, w5, w6, w7;')
    o.append('    int w8, w9, wa, wb, wc, wd, we, wf;')
    for i in range(6):
        lines = be('inp', 'p', i)
        o.append(f'    v{i} = {lines[0]}')
        o += ['    ' + s for s in lines[1:]]
    o.append('    if (wide) {')
    for i in (6, 7):
        lines = be('inp', 'p', i)
        o.append(f'      v{i} = {lines[0]}')
        o += ['      ' + s for s in lines[1:]]
    o.append('    }')
    o.append('    for (; from < end; from++) {')
    o.append(f'{ind}// Words 5 to 13: the element, the step and the value, then the')
    o.append(f'{ind}// first padding byte')
    o.append(f'{ind}w5 = hi | ((from & 0xFF) << 8) | (v0 >>> 24);')
    for i in range(6, 11):
        o.append(f'{ind}{v(i)} = ((v{i - 6} << 8) | (v{i - 5} >>> 24)) & m;')
    o.append(f'{ind}if (wide) {{')
    o.append(f'{ind}  wb = ((v5 << 8) | (v6 >>> 24)) & m;')
    o.append(f'{ind}  wc = ((v6 << 8) | (v7 >>> 24)) & m;')
    o.append(f'{ind}  wd = ((v7 << 8) | 0x80) & m;')
    o.append(f'{ind}}} else {{')
    o.append(f'{ind}  wb = ((v5 << 8) | 0x80) & m;')
    o.append(f'{ind}  wc = 0;')
    o.append(f'{ind}  wd = 0;')
    o.append(f'{ind}}}')
    o.append(f'{ind}wf = bits;')
    for nm in NAMES:
        o.append(f'{ind}{nm} = r{nm};')
    for r in range(5, 64):
        if r >= 16:
            o += [ind + s for s in schedule_step(r)]
        o += round_lines(r, None if r == 14 else v(r), ind)
    for i, nm in enumerate(NAMES):
        o.append(f'{ind}v{i} = ({nm} + 0x{IV[i]:08X}) & m;')
    o.append('    }')
    for i in range(6):
        o += ['    ' + s for s in put('out', 'o', i, f'v{i}')]
    o.append('    if (wide) {')
    for i in (6, 7):
        o += ['      ' + s for s in put('out', 'o', i, f'v{i}')]
    o.append('    }')
    o.append('  }')
    return o


REST = r'''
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
'''


def main():
    o = [HEAD.rstrip('\n'), '']
    o += start_method()
    o.append('')
    o += chain_method()
    o.append('')
    o += block_method()
    text = '\n'.join(o) + '\n' + REST
    with open(sys.argv[1], 'w', newline='\n', encoding='utf-8') as fh:
        fh.write(text)


main()
