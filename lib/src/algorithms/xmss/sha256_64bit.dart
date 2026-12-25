// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The SHA-256 family of XMSS for the VM: SHA-256 (RFC 8391, section 5.1),
// and SHA-256/192, its first 24 bytes (NIST SP 800-208, section 5.2).
//
// The compression function of SHA-256 (FIPS 180-4, section 6.2.2) is written
// out here: its schedule words and 8 working variables are locals and its
// constants are in the code, which the VM compiles to 32-bit arithmetic in
// registers. A round adds T1 to the variable that holds d and writes
// T1 + T2 into the one that holds h, so the roles rotate by one a round and
// are back in place after eight. Ch(e, f, g) is g ^ (e & (f ^ g)), and
// Maj(a, b, c) is (a & b) | (c & (a | b)).
//
// Every hash of a signature but that of the message has a fixed length, so
// its blocks are put together from words: a value stays words from one hash
// to the next, and bytes are touched only where a chain or a node starts
// and ends. Each kind of block has its own rounds, written by
// tool/xmss_sha256_gen.py, which knows which of its words are numbers and
// which change when:
//
// - A word of padding is a number, so it goes into the round constant, and
//   a schedule word of numbers alone is one too. The block of the padding
//   alone has no schedule left.
// - Rounds that take only numbers from the initial state are worked out by
//   the script: F and H start with a domain number in zeros.
// - With hash values of 32 bytes the first block of PRF is the domain
//   number and SEED, the same for a whole key: its state is kept. With 24,
//   they are the first 7 words of its block: their rounds run once a key.
// - The PRFs of a chain differ in the last two words of the address, and
//   those of a node in the last: the rounds of the six words before run
//   once a chain or a node, with the parts of the schedule they give.

import 'dart:typed_data';

import 'package:hashlib/hashlib.dart' show sha256;

import 'hash.dart';

const int _mask32 = 0xFFFFFFFF;

/// SHA-256 when [n] is 32, and SHA-256/192 when it is 24.
final class $XmssSha256 extends $XmssHash {
  $XmssSha256(super.n);

  /// The chaining state of the hash in progress
  int _h0 = 0, _h1 = 0, _h2 = 0, _h3 = 0, _h4 = 0, _h5 = 0, _h6 = 0, _h7 = 0;

  /// With hash values of 32 bytes, the state after the first block of PRF;
  /// with 24, the words of SEED in the first six
  int _m0 = 0, _m1 = 0, _m2 = 0, _m3 = 0, _m4 = 0, _m5 = 0, _m6 = 0, _m7 = 0;

  /// The layer and the tree of the address
  int _a0 = 0, _a1 = 0, _a2 = 0;

  /// The value of the last PRF
  int _o0 = 0, _o1 = 0, _o2 = 0, _o3 = 0, _o4 = 0, _o5 = 0, _o6 = 0, _o7 = 0;

  /// The working variables of PRF after the rounds of SEED, with hash
  /// values of 24 bytes
  int _ka = 0, _kb = 0, _kc = 0, _kd = 0, _ke = 0, _kf = 0, _kg = 0, _kh = 0;

  /// The working variables of PRF after the rounds of the words of the
  /// address that a chain or a node shares
  int _pa = 0, _pb = 0, _pc = 0, _pd = 0, _pe = 0, _pf = 0, _pg = 0, _ph = 0;

  /// The schedule words of PRF, and the parts of them, that SEED and the
  /// shared words of the address give
  int _px12 = 0, _px16 = 0, _px17 = 0, _px18 = 0, _px19 = 0, _px20 = 0;
  int _py16 = 0, _py17 = 0, _py18 = 0, _py19 = 0, _py20 = 0, _py21 = 0;
  int _py22 = 0, _py23 = 0, _py24 = 0, _py25 = 0, _py26 = 0, _py27 = 0;
  int _py31 = 0, _py32 = 0, _py33 = 0, _py34 = 0, _py35 = 0;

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

  @override
  void start(Uint8List key, int o) {
    _m0 = (key[o] << 24) | (key[o + 1] << 16) | (key[o + 2] << 8) | key[o + 3];
    _m1 = (key[o + 4] << 24) |
        (key[o + 5] << 16) |
        (key[o + 6] << 8) |
        key[o + 7];
    _m2 = (key[o + 8] << 24) |
        (key[o + 9] << 16) |
        (key[o + 10] << 8) |
        key[o + 11];
    _m3 = (key[o + 12] << 24) |
        (key[o + 13] << 16) |
        (key[o + 14] << 8) |
        key[o + 15];
    _m4 = (key[o + 16] << 24) |
        (key[o + 17] << 16) |
        (key[o + 18] << 8) |
        key[o + 19];
    _m5 = (key[o + 20] << 24) |
        (key[o + 21] << 16) |
        (key[o + 22] << 8) |
        key[o + 23];
    if (n == 32) {
      _m6 = (key[o + 24] << 24) |
          (key[o + 25] << 16) |
          (key[o + 26] << 8) |
          key[o + 27];
      _m7 = (key[o + 28] << 24) |
          (key[o + 29] << 16) |
          (key[o + 30] << 8) |
          key[o + 31];
      // the number 3 in 32 bytes, then SEED
      _reset();
      _block(0, 0, 0, 0, 0, 0, 0, 3, _m0, _m1, _m2, _m3, _m4, _m5, _m6, _m7);
      _m0 = _h0;
      _m1 = _h1;
      _m2 = _h2;
      _m3 = _h3;
      _m4 = _h4;
      _m5 = _h5;
      _m6 = _h6;
      _m7 = _h7;
    } else {
      _seed24();
    }
  }

  @override
  void message(
    Uint8List out,
    Uint8List sig,
    int idxLen,
    Uint8List key,
    List<int> message,
    int start,
    int end,
  ) {
    final s = sha256.createSink();
    final int p = n == 32 ? 32 : 4;
    // the number 2, r, the root, and the leaf number in n bytes
    final head = Uint8List(p + 3 * n);
    int j;
    head[p - 1] = 2;
    for (j = 0; j < n; j++) {
      head[p + j] = sig[idxLen + j];
      head[p + n + j] = key[4 + j];
    }
    for (j = 0; j < idxLen; j++) {
      head[p + 3 * n - idxLen + j] = sig[j];
    }
    s.add(head);
    s.add(message, start, end);
    final d = s.digest().bytes;
    for (j = 0; j < n; j++) {
      out[j] = d[j];
    }
  }

  @override
  void tree(int layer, int treeHi, int treeLo) {
    _a0 = layer;
    _a1 = treeHi;
    _a2 = treeLo;
  }

  @override
  void chain(
    Uint8List out,
    int o,
    Uint8List inp,
    int p,
    int leaf,
    int i,
    int from,
    int end,
  ) {
    if (from >= end) {
      for (int j = 0; j < n; j++) {
        out[o + j] = inp[p + j];
      }
    } else if (n == 32) {
      _chain32(out, o, inp, p, leaf, i, from, end);
    } else {
      _chain24(out, o, inp, p, leaf, i, from, end);
    }
  }

  @override
  void node(
    Uint8List out,
    int o,
    Uint8List left,
    int l,
    Uint8List right,
    int r,
    int type,
    int a,
    int height,
    int index,
  ) {
    if (n == 32) {
      _node32(out, o, left, l, right, r, type, a, height, index);
    } else {
      _node24(out, o, left, l, right, r, type, a, height, index);
    }
  }

  /// [chain] with hash values of 32 bytes, and a step to take.
  void _chain32(
    Uint8List out,
    int o,
    Uint8List inp,
    int p,
    int leaf,
    int i,
    int from,
    int end,
  ) {
    int v0 =
        (inp[p] << 24) | (inp[p + 1] << 16) | (inp[p + 2] << 8) | inp[p + 3];
    int v1 = (inp[p + 4] << 24) |
        (inp[p + 4 + 1] << 16) |
        (inp[p + 4 + 2] << 8) |
        inp[p + 4 + 3];
    int v2 = (inp[p + 8] << 24) |
        (inp[p + 8 + 1] << 16) |
        (inp[p + 8 + 2] << 8) |
        inp[p + 8 + 3];
    int v3 = (inp[p + 12] << 24) |
        (inp[p + 12 + 1] << 16) |
        (inp[p + 12 + 2] << 8) |
        inp[p + 12 + 3];
    int v4 = (inp[p + 16] << 24) |
        (inp[p + 16 + 1] << 16) |
        (inp[p + 16 + 2] << 8) |
        inp[p + 16 + 3];
    int v5 = (inp[p + 20] << 24) |
        (inp[p + 20 + 1] << 16) |
        (inp[p + 20 + 2] << 8) |
        inp[p + 20 + 3];
    int v6 = (inp[p + 24] << 24) |
        (inp[p + 24 + 1] << 16) |
        (inp[p + 24 + 2] << 8) |
        inp[p + 24 + 3];
    int v7 = (inp[p + 28] << 24) |
        (inp[p + 28 + 1] << 16) |
        (inp[p + 28 + 2] << 8) |
        inp[p + 28 + 3];
    // the type of the address is 0, and the step its seventh word
    _prefix32(0, leaf, i);
    for (; from < end; from++) {
      // the key, then the value under the mask
      _tail32(from, 0);
      _key32(0);
      _tail32(from, 1);
      _pad32(
        v0 ^ _o0,
        v1 ^ _o1,
        v2 ^ _o2,
        v3 ^ _o3,
        v4 ^ _o4,
        v5 ^ _o5,
        v6 ^ _o6,
        v7 ^ _o7,
      );
      v0 = _h0;
      v1 = _h1;
      v2 = _h2;
      v3 = _h3;
      v4 = _h4;
      v5 = _h5;
      v6 = _h6;
      v7 = _h7;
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
    out[o + 24] = v6 >>> 24;
    out[o + 24 + 1] = v6 >>> 16;
    out[o + 24 + 2] = v6 >>> 8;
    out[o + 24 + 3] = v6;
    out[o + 28] = v7 >>> 24;
    out[o + 28 + 1] = v7 >>> 16;
    out[o + 28 + 2] = v7 >>> 8;
    out[o + 28 + 3] = v7;
  }

  /// [chain] with hash values of 24 bytes, and a step to take.
  void _chain24(
    Uint8List out,
    int o,
    Uint8List inp,
    int p,
    int leaf,
    int i,
    int from,
    int end,
  ) {
    int k0, k1, k2, k3, k4, k5;
    int v0 =
        (inp[p] << 24) | (inp[p + 1] << 16) | (inp[p + 2] << 8) | inp[p + 3];
    int v1 = (inp[p + 4] << 24) |
        (inp[p + 4 + 1] << 16) |
        (inp[p + 4 + 2] << 8) |
        inp[p + 4 + 3];
    int v2 = (inp[p + 8] << 24) |
        (inp[p + 8 + 1] << 16) |
        (inp[p + 8 + 2] << 8) |
        inp[p + 8 + 3];
    int v3 = (inp[p + 12] << 24) |
        (inp[p + 12 + 1] << 16) |
        (inp[p + 12 + 2] << 8) |
        inp[p + 12 + 3];
    int v4 = (inp[p + 16] << 24) |
        (inp[p + 16 + 1] << 16) |
        (inp[p + 16 + 2] << 8) |
        inp[p + 16 + 3];
    int v5 = (inp[p + 20] << 24) |
        (inp[p + 20 + 1] << 16) |
        (inp[p + 20 + 2] << 8) |
        inp[p + 20 + 3];
    // the type of the address is 0, and the step its seventh word
    _prefix24(0, leaf, i);
    for (; from < end; from++) {
      // the key, then the value under the mask
      _tail24(from, 0);
      k0 = _o0;
      k1 = _o1;
      k2 = _o2;
      k3 = _o3;
      k4 = _o4;
      k5 = _o5;
      _tail24(from, 1);
      _f24(
        k0,
        k1,
        k2,
        k3,
        k4,
        k5,
        v0 ^ _o0,
        v1 ^ _o1,
        v2 ^ _o2,
        v3 ^ _o3,
        v4 ^ _o4,
        v5 ^ _o5,
      );
      v0 = _h0;
      v1 = _h1;
      v2 = _h2;
      v3 = _h3;
      v4 = _h4;
      v5 = _h5;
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
  }

  /// [node] with hash values of 32 bytes.
  void _node32(
    Uint8List out,
    int o,
    Uint8List left,
    int l,
    Uint8List right,
    int r,
    int type,
    int a,
    int height,
    int index,
  ) {
    // the key, then each node under its mask
    _prefix32(type, a, height);
    _tail32(index, 0);
    _key32(1);
    _tail32(index, 1);
    final int x0 = ((left[l] << 24) |
            (left[l + 1] << 16) |
            (left[l + 2] << 8) |
            left[l + 3]) ^
        _o0;
    final int x1 = ((left[l + 4] << 24) |
            (left[l + 4 + 1] << 16) |
            (left[l + 4 + 2] << 8) |
            left[l + 4 + 3]) ^
        _o1;
    final int x2 = ((left[l + 8] << 24) |
            (left[l + 8 + 1] << 16) |
            (left[l + 8 + 2] << 8) |
            left[l + 8 + 3]) ^
        _o2;
    final int x3 = ((left[l + 12] << 24) |
            (left[l + 12 + 1] << 16) |
            (left[l + 12 + 2] << 8) |
            left[l + 12 + 3]) ^
        _o3;
    final int x4 = ((left[l + 16] << 24) |
            (left[l + 16 + 1] << 16) |
            (left[l + 16 + 2] << 8) |
            left[l + 16 + 3]) ^
        _o4;
    final int x5 = ((left[l + 20] << 24) |
            (left[l + 20 + 1] << 16) |
            (left[l + 20 + 2] << 8) |
            left[l + 20 + 3]) ^
        _o5;
    final int x6 = ((left[l + 24] << 24) |
            (left[l + 24 + 1] << 16) |
            (left[l + 24 + 2] << 8) |
            left[l + 24 + 3]) ^
        _o6;
    final int x7 = ((left[l + 28] << 24) |
            (left[l + 28 + 1] << 16) |
            (left[l + 28 + 2] << 8) |
            left[l + 28 + 3]) ^
        _o7;
    _tail32(index, 2);
    final int y0 = ((right[r] << 24) |
            (right[r + 1] << 16) |
            (right[r + 2] << 8) |
            right[r + 3]) ^
        _o0;
    final int y1 = ((right[r + 4] << 24) |
            (right[r + 4 + 1] << 16) |
            (right[r + 4 + 2] << 8) |
            right[r + 4 + 3]) ^
        _o1;
    final int y2 = ((right[r + 8] << 24) |
            (right[r + 8 + 1] << 16) |
            (right[r + 8 + 2] << 8) |
            right[r + 8 + 3]) ^
        _o2;
    final int y3 = ((right[r + 12] << 24) |
            (right[r + 12 + 1] << 16) |
            (right[r + 12 + 2] << 8) |
            right[r + 12 + 3]) ^
        _o3;
    final int y4 = ((right[r + 16] << 24) |
            (right[r + 16 + 1] << 16) |
            (right[r + 16 + 2] << 8) |
            right[r + 16 + 3]) ^
        _o4;
    final int y5 = ((right[r + 20] << 24) |
            (right[r + 20 + 1] << 16) |
            (right[r + 20 + 2] << 8) |
            right[r + 20 + 3]) ^
        _o5;
    final int y6 = ((right[r + 24] << 24) |
            (right[r + 24 + 1] << 16) |
            (right[r + 24 + 2] << 8) |
            right[r + 24 + 3]) ^
        _o6;
    final int y7 = ((right[r + 28] << 24) |
            (right[r + 28 + 1] << 16) |
            (right[r + 28 + 2] << 8) |
            right[r + 28 + 3]) ^
        _o7;
    _block(x0, x1, x2, x3, x4, x5, x6, x7, y0, y1, y2, y3, y4, y5, y6, y7);
    // the padding of 128 bytes
    _block(0x80000000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1024);
    out[o] = _h0 >>> 24;
    out[o + 1] = _h0 >>> 16;
    out[o + 2] = _h0 >>> 8;
    out[o + 3] = _h0;
    out[o + 4] = _h1 >>> 24;
    out[o + 4 + 1] = _h1 >>> 16;
    out[o + 4 + 2] = _h1 >>> 8;
    out[o + 4 + 3] = _h1;
    out[o + 8] = _h2 >>> 24;
    out[o + 8 + 1] = _h2 >>> 16;
    out[o + 8 + 2] = _h2 >>> 8;
    out[o + 8 + 3] = _h2;
    out[o + 12] = _h3 >>> 24;
    out[o + 12 + 1] = _h3 >>> 16;
    out[o + 12 + 2] = _h3 >>> 8;
    out[o + 12 + 3] = _h3;
    out[o + 16] = _h4 >>> 24;
    out[o + 16 + 1] = _h4 >>> 16;
    out[o + 16 + 2] = _h4 >>> 8;
    out[o + 16 + 3] = _h4;
    out[o + 20] = _h5 >>> 24;
    out[o + 20 + 1] = _h5 >>> 16;
    out[o + 20 + 2] = _h5 >>> 8;
    out[o + 20 + 3] = _h5;
    out[o + 24] = _h6 >>> 24;
    out[o + 24 + 1] = _h6 >>> 16;
    out[o + 24 + 2] = _h6 >>> 8;
    out[o + 24 + 3] = _h6;
    out[o + 28] = _h7 >>> 24;
    out[o + 28 + 1] = _h7 >>> 16;
    out[o + 28 + 2] = _h7 >>> 8;
    out[o + 28 + 3] = _h7;
  }

  /// [node] with hash values of 24 bytes.
  void _node24(
    Uint8List out,
    int o,
    Uint8List left,
    int l,
    Uint8List right,
    int r,
    int type,
    int a,
    int height,
    int index,
  ) {
    // the key, then each node under its mask
    _prefix24(type, a, height);
    _tail24(index, 0);
    final int k0 = _o0;
    final int k1 = _o1;
    final int k2 = _o2;
    final int k3 = _o3;
    final int k4 = _o4;
    final int k5 = _o5;
    _tail24(index, 1);
    final int x0 = ((left[l] << 24) |
            (left[l + 1] << 16) |
            (left[l + 2] << 8) |
            left[l + 3]) ^
        _o0;
    final int x1 = ((left[l + 4] << 24) |
            (left[l + 4 + 1] << 16) |
            (left[l + 4 + 2] << 8) |
            left[l + 4 + 3]) ^
        _o1;
    final int x2 = ((left[l + 8] << 24) |
            (left[l + 8 + 1] << 16) |
            (left[l + 8 + 2] << 8) |
            left[l + 8 + 3]) ^
        _o2;
    final int x3 = ((left[l + 12] << 24) |
            (left[l + 12 + 1] << 16) |
            (left[l + 12 + 2] << 8) |
            left[l + 12 + 3]) ^
        _o3;
    final int x4 = ((left[l + 16] << 24) |
            (left[l + 16 + 1] << 16) |
            (left[l + 16 + 2] << 8) |
            left[l + 16 + 3]) ^
        _o4;
    final int x5 = ((left[l + 20] << 24) |
            (left[l + 20 + 1] << 16) |
            (left[l + 20 + 2] << 8) |
            left[l + 20 + 3]) ^
        _o5;
    _tail24(index, 2);
    final int y0 = ((right[r] << 24) |
            (right[r + 1] << 16) |
            (right[r + 2] << 8) |
            right[r + 3]) ^
        _o0;
    final int y1 = ((right[r + 4] << 24) |
            (right[r + 4 + 1] << 16) |
            (right[r + 4 + 2] << 8) |
            right[r + 4 + 3]) ^
        _o1;
    final int y2 = ((right[r + 8] << 24) |
            (right[r + 8 + 1] << 16) |
            (right[r + 8 + 2] << 8) |
            right[r + 8 + 3]) ^
        _o2;
    final int y3 = ((right[r + 12] << 24) |
            (right[r + 12 + 1] << 16) |
            (right[r + 12 + 2] << 8) |
            right[r + 12 + 3]) ^
        _o3;
    final int y4 = ((right[r + 16] << 24) |
            (right[r + 16 + 1] << 16) |
            (right[r + 16 + 2] << 8) |
            right[r + 16 + 3]) ^
        _o4;
    final int y5 = ((right[r + 20] << 24) |
            (right[r + 20 + 1] << 16) |
            (right[r + 20 + 2] << 8) |
            right[r + 20 + 3]) ^
        _o5;
    // the number 1 in 4 bytes, the key and the nodes, then the
    // padding of 76 bytes
    _reset();
    _block(1, k0, k1, k2, k3, k4, k5, x0, x1, x2, x3, x4, x5, y0, y1, y2);
    _block(y3, y4, y5, 0x80000000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 608);
    out[o] = _h0 >>> 24;
    out[o + 1] = _h0 >>> 16;
    out[o + 2] = _h0 >>> 8;
    out[o + 3] = _h0;
    out[o + 4] = _h1 >>> 24;
    out[o + 4 + 1] = _h1 >>> 16;
    out[o + 4 + 2] = _h1 >>> 8;
    out[o + 4 + 3] = _h1;
    out[o + 8] = _h2 >>> 24;
    out[o + 8 + 1] = _h2 >>> 16;
    out[o + 8 + 2] = _h2 >>> 8;
    out[o + 8 + 3] = _h2;
    out[o + 12] = _h3 >>> 24;
    out[o + 12 + 1] = _h3 >>> 16;
    out[o + 12 + 2] = _h3 >>> 8;
    out[o + 12 + 3] = _h3;
    out[o + 16] = _h4 >>> 24;
    out[o + 16 + 1] = _h4 >>> 16;
    out[o + 16 + 2] = _h4 >>> 8;
    out[o + 16 + 3] = _h4;
    out[o + 20] = _h5 >>> 24;
    out[o + 20 + 1] = _h5 >>> 16;
    out[o + 20 + 2] = _h5 >>> 8;
    out[o + 20 + 3] = _h5;
  }

  /// Starts the PRFs of one chain or node, with hash values of 32
  /// bytes: the rounds of the words 0 to 5 of the address, of which
  /// [x3], [x4] and [x5] are the last, and the parts of the schedule
  /// they give.
  void _prefix32(int x3, int x4, int x5) {
    const int m = _mask32;
    final int x0 = _a0, x1 = _a1, x2 = _a2;
    int a = _m0;
    int b = _m1;
    int c = _m2;
    int d = _m3;
    int e = _m4;
    int f = _m5;
    int g = _m6;
    int h = _m7;
    int t, u;
    // round 0
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x428A2F98 + x0;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    // round 1
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x71374491 + x1;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    // round 2
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0xB5C0FBCF + x2;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    // round 3
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0xE9B5DBA5 + x3;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    // round 4
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x3956C25B + x4;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    // round 5
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x59F111F1 + x5;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x1 >>> 7) ^ (x1 << 25) ^ (x1 >>> 18);
    t ^= (x1 << 14) ^ (x1 >>> 3);
    final int x16 = (t + x0) & m;
    t = (x2 >>> 7) ^ (x2 << 25) ^ (x2 >>> 18);
    t ^= (x2 << 14) ^ (x2 >>> 3);
    final int x17 = (t + x1 + 0x01E00000) & m;
    t = (x16 >>> 17) ^ (x16 << 15) ^ (x16 >>> 19);
    t ^= (x16 << 13) ^ (x16 >>> 10);
    u = (x3 >>> 7) ^ (x3 << 25) ^ (x3 >>> 18);
    u ^= (x3 << 14) ^ (x3 >>> 3);
    final int x18 = (t + u + x2) & m;
    t = (x17 >>> 17) ^ (x17 << 15) ^ (x17 >>> 19);
    t ^= (x17 << 13) ^ (x17 >>> 10);
    u = (x4 >>> 7) ^ (x4 << 25) ^ (x4 >>> 18);
    u ^= (x4 << 14) ^ (x4 >>> 3);
    final int x19 = (t + u + x3) & m;
    t = (x18 >>> 17) ^ (x18 << 15) ^ (x18 >>> 19);
    t ^= (x18 << 13) ^ (x18 >>> 10);
    u = (x5 >>> 7) ^ (x5 << 25) ^ (x5 >>> 18);
    u ^= (x5 << 14) ^ (x5 >>> 3);
    final int x20 = (t + u + x4) & m;
    t = (x19 >>> 17) ^ (x19 << 15) ^ (x19 >>> 19);
    t ^= (x19 << 13) ^ (x19 >>> 10);
    final int y21 = (t + x5) & m;
    t = (x20 >>> 17) ^ (x20 << 15) ^ (x20 >>> 19);
    t ^= (x20 << 13) ^ (x20 >>> 10);
    final int y22 = (t + 0x00000300) & m;
    t = (x16 >>> 7) ^ (x16 << 25) ^ (x16 >>> 18);
    t ^= (x16 << 14) ^ (x16 >>> 3);
    final int y31 = (t + 0x00000300) & m;
    t = (x17 >>> 7) ^ (x17 << 25) ^ (x17 >>> 18);
    t ^= (x17 << 14) ^ (x17 >>> 3);
    final int y32 = (t + x16) & m;
    t = (x18 >>> 7) ^ (x18 << 25) ^ (x18 >>> 18);
    t ^= (x18 << 14) ^ (x18 >>> 3);
    final int y33 = (t + x17) & m;
    t = (x19 >>> 7) ^ (x19 << 25) ^ (x19 >>> 18);
    t ^= (x19 << 14) ^ (x19 >>> 3);
    final int y34 = (t + x18) & m;
    t = (x20 >>> 7) ^ (x20 << 25) ^ (x20 >>> 18);
    t ^= (x20 << 14) ^ (x20 >>> 3);
    final int y35 = (t + x19) & m;
    _pa = a;
    _pb = b;
    _pc = c;
    _pd = d;
    _pe = e;
    _pf = f;
    _pg = g;
    _ph = h;
    _px16 = x16;
    _px17 = x17;
    _px18 = x18;
    _px19 = x19;
    _px20 = x20;
    _py21 = y21;
    _py22 = y22;
    _py31 = y31;
    _py32 = y32;
    _py33 = y33;
    _py34 = y34;
    _py35 = y35;
  }

  /// Ends a PRF that [_prefix32] started, with the words [x6] and
  /// [x7] of the address: the other 58 rounds. Leaves the value in
  /// [_o0] to [_o7].
  void _tail32(int x6, int x7) {
    const int m = _mask32;
    final int x16 = _px16;
    final int x17 = _px17;
    final int x18 = _px18;
    final int x19 = _px19;
    final int x20 = _px20;
    final int y21 = _py21;
    final int y22 = _py22;
    final int y31 = _py31;
    final int y32 = _py32;
    final int y33 = _py33;
    final int y34 = _py34;
    final int y35 = _py35;
    int a = _pa;
    int b = _pb;
    int c = _pc;
    int d = _pd;
    int e = _pe;
    int f = _pf;
    int g = _pg;
    int h = _ph;
    int t, u;
    // round 6
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x923F82A4 + x6;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    // round 7
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0xAB1C5ED5 + x7;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    // round 8
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x5807AA98;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    // round 9
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x12835B01;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    // round 10
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x243185BE;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    // round 11
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x550C7DC3;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    // round 12
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x72BE5D74;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    // round 13
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x80DEB1FE;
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
    t += a + (h ^ (f & (g ^ h))) + 0xC19BF474;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    // round 16
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0xE49B69C1 + x16;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    // round 17
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0xEFBE4786 + x17;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    // round 18
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x0FC19DC6 + x18;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    // round 19
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x240CA1CC + x19;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    // round 20
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x2DE92C6F + x20;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x6 >>> 7) ^ (x6 << 25) ^ (x6 >>> 18);
    t ^= (x6 << 14) ^ (x6 >>> 3);
    final int x21 = (y21 + t) & m;
    // round 21
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x4A7484AA + x21;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x7 >>> 7) ^ (x7 << 25) ^ (x7 >>> 18);
    t ^= (x7 << 14) ^ (x7 >>> 3);
    final int x22 = (y22 + t + x6) & m;
    // round 22
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x5CB0A9DC + x22;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x21 >>> 17) ^ (x21 << 15) ^ (x21 >>> 19);
    t ^= (x21 << 13) ^ (x21 >>> 10);
    final int x23 = (t + x16 + x7 + 0x11002000) & m;
    // round 23
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x76F988DA + x23;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x22 >>> 17) ^ (x22 << 15) ^ (x22 >>> 19);
    t ^= (x22 << 13) ^ (x22 >>> 10);
    final int x24 = (t + x17 + 0x80000000) & m;
    // round 24
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x983E5152 + x24;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (x23 >>> 17) ^ (x23 << 15) ^ (x23 >>> 19);
    t ^= (x23 << 13) ^ (x23 >>> 10);
    final int x25 = (t + x18) & m;
    // round 25
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0xA831C66D + x25;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x24 >>> 17) ^ (x24 << 15) ^ (x24 >>> 19);
    t ^= (x24 << 13) ^ (x24 >>> 10);
    final int x26 = (t + x19) & m;
    // round 26
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0xB00327C8 + x26;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (x25 >>> 17) ^ (x25 << 15) ^ (x25 >>> 19);
    t ^= (x25 << 13) ^ (x25 >>> 10);
    final int x27 = (t + x20) & m;
    // round 27
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0xBF597FC7 + x27;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x26 >>> 17) ^ (x26 << 15) ^ (x26 >>> 19);
    t ^= (x26 << 13) ^ (x26 >>> 10);
    final int x28 = (t + x21) & m;
    // round 28
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0xC6E00BF3 + x28;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x27 >>> 17) ^ (x27 << 15) ^ (x27 >>> 19);
    t ^= (x27 << 13) ^ (x27 >>> 10);
    final int x29 = (t + x22) & m;
    // round 29
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0xD5A79147 + x29;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x28 >>> 17) ^ (x28 << 15) ^ (x28 >>> 19);
    t ^= (x28 << 13) ^ (x28 >>> 10);
    final int x30 = (t + x23 + 0x00C00066) & m;
    // round 30
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x06CA6351 + x30;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x29 >>> 17) ^ (x29 << 15) ^ (x29 >>> 19);
    t ^= (x29 << 13) ^ (x29 >>> 10);
    final int x31 = (y31 + t + x24) & m;
    // round 31
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x14292967 + x31;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x30 >>> 17) ^ (x30 << 15) ^ (x30 >>> 19);
    t ^= (x30 << 13) ^ (x30 >>> 10);
    final int x32 = (y32 + t + x25) & m;
    // round 32
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x27B70A85 + x32;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (x31 >>> 17) ^ (x31 << 15) ^ (x31 >>> 19);
    t ^= (x31 << 13) ^ (x31 >>> 10);
    final int x33 = (y33 + t + x26) & m;
    // round 33
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x2E1B2138 + x33;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x32 >>> 17) ^ (x32 << 15) ^ (x32 >>> 19);
    t ^= (x32 << 13) ^ (x32 >>> 10);
    final int x34 = (y34 + t + x27) & m;
    // round 34
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x4D2C6DFC + x34;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (x33 >>> 17) ^ (x33 << 15) ^ (x33 >>> 19);
    t ^= (x33 << 13) ^ (x33 >>> 10);
    final int x35 = (y35 + t + x28) & m;
    // round 35
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x53380D13 + x35;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x34 >>> 17) ^ (x34 << 15) ^ (x34 >>> 19);
    t ^= (x34 << 13) ^ (x34 >>> 10);
    u = (x21 >>> 7) ^ (x21 << 25) ^ (x21 >>> 18);
    u ^= (x21 << 14) ^ (x21 >>> 3);
    final int x36 = (t + x29 + u + x20) & m;
    // round 36
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x650A7354 + x36;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x35 >>> 17) ^ (x35 << 15) ^ (x35 >>> 19);
    t ^= (x35 << 13) ^ (x35 >>> 10);
    u = (x22 >>> 7) ^ (x22 << 25) ^ (x22 >>> 18);
    u ^= (x22 << 14) ^ (x22 >>> 3);
    final int x37 = (t + x30 + u + x21) & m;
    // round 37
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x766A0ABB + x37;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x36 >>> 17) ^ (x36 << 15) ^ (x36 >>> 19);
    t ^= (x36 << 13) ^ (x36 >>> 10);
    u = (x23 >>> 7) ^ (x23 << 25) ^ (x23 >>> 18);
    u ^= (x23 << 14) ^ (x23 >>> 3);
    final int x38 = (t + x31 + u + x22) & m;
    // round 38
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x81C2C92E + x38;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x37 >>> 17) ^ (x37 << 15) ^ (x37 >>> 19);
    t ^= (x37 << 13) ^ (x37 >>> 10);
    u = (x24 >>> 7) ^ (x24 << 25) ^ (x24 >>> 18);
    u ^= (x24 << 14) ^ (x24 >>> 3);
    final int x39 = (t + x32 + u + x23) & m;
    // round 39
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x92722C85 + x39;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x38 >>> 17) ^ (x38 << 15) ^ (x38 >>> 19);
    t ^= (x38 << 13) ^ (x38 >>> 10);
    u = (x25 >>> 7) ^ (x25 << 25) ^ (x25 >>> 18);
    u ^= (x25 << 14) ^ (x25 >>> 3);
    final int x40 = (t + x33 + u + x24) & m;
    // round 40
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0xA2BFE8A1 + x40;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (x39 >>> 17) ^ (x39 << 15) ^ (x39 >>> 19);
    t ^= (x39 << 13) ^ (x39 >>> 10);
    u = (x26 >>> 7) ^ (x26 << 25) ^ (x26 >>> 18);
    u ^= (x26 << 14) ^ (x26 >>> 3);
    final int x41 = (t + x34 + u + x25) & m;
    // round 41
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0xA81A664B + x41;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x40 >>> 17) ^ (x40 << 15) ^ (x40 >>> 19);
    t ^= (x40 << 13) ^ (x40 >>> 10);
    u = (x27 >>> 7) ^ (x27 << 25) ^ (x27 >>> 18);
    u ^= (x27 << 14) ^ (x27 >>> 3);
    final int x42 = (t + x35 + u + x26) & m;
    // round 42
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0xC24B8B70 + x42;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (x41 >>> 17) ^ (x41 << 15) ^ (x41 >>> 19);
    t ^= (x41 << 13) ^ (x41 >>> 10);
    u = (x28 >>> 7) ^ (x28 << 25) ^ (x28 >>> 18);
    u ^= (x28 << 14) ^ (x28 >>> 3);
    final int x43 = (t + x36 + u + x27) & m;
    // round 43
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0xC76C51A3 + x43;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x42 >>> 17) ^ (x42 << 15) ^ (x42 >>> 19);
    t ^= (x42 << 13) ^ (x42 >>> 10);
    u = (x29 >>> 7) ^ (x29 << 25) ^ (x29 >>> 18);
    u ^= (x29 << 14) ^ (x29 >>> 3);
    final int x44 = (t + x37 + u + x28) & m;
    // round 44
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0xD192E819 + x44;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x43 >>> 17) ^ (x43 << 15) ^ (x43 >>> 19);
    t ^= (x43 << 13) ^ (x43 >>> 10);
    u = (x30 >>> 7) ^ (x30 << 25) ^ (x30 >>> 18);
    u ^= (x30 << 14) ^ (x30 >>> 3);
    final int x45 = (t + x38 + u + x29) & m;
    // round 45
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0xD6990624 + x45;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x44 >>> 17) ^ (x44 << 15) ^ (x44 >>> 19);
    t ^= (x44 << 13) ^ (x44 >>> 10);
    u = (x31 >>> 7) ^ (x31 << 25) ^ (x31 >>> 18);
    u ^= (x31 << 14) ^ (x31 >>> 3);
    final int x46 = (t + x39 + u + x30) & m;
    // round 46
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0xF40E3585 + x46;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x45 >>> 17) ^ (x45 << 15) ^ (x45 >>> 19);
    t ^= (x45 << 13) ^ (x45 >>> 10);
    u = (x32 >>> 7) ^ (x32 << 25) ^ (x32 >>> 18);
    u ^= (x32 << 14) ^ (x32 >>> 3);
    final int x47 = (t + x40 + u + x31) & m;
    // round 47
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x106AA070 + x47;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x46 >>> 17) ^ (x46 << 15) ^ (x46 >>> 19);
    t ^= (x46 << 13) ^ (x46 >>> 10);
    u = (x33 >>> 7) ^ (x33 << 25) ^ (x33 >>> 18);
    u ^= (x33 << 14) ^ (x33 >>> 3);
    final int x48 = (t + x41 + u + x32) & m;
    // round 48
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x19A4C116 + x48;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (x47 >>> 17) ^ (x47 << 15) ^ (x47 >>> 19);
    t ^= (x47 << 13) ^ (x47 >>> 10);
    u = (x34 >>> 7) ^ (x34 << 25) ^ (x34 >>> 18);
    u ^= (x34 << 14) ^ (x34 >>> 3);
    final int x49 = (t + x42 + u + x33) & m;
    // round 49
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x1E376C08 + x49;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x48 >>> 17) ^ (x48 << 15) ^ (x48 >>> 19);
    t ^= (x48 << 13) ^ (x48 >>> 10);
    u = (x35 >>> 7) ^ (x35 << 25) ^ (x35 >>> 18);
    u ^= (x35 << 14) ^ (x35 >>> 3);
    final int x50 = (t + x43 + u + x34) & m;
    // round 50
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x2748774C + x50;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (x49 >>> 17) ^ (x49 << 15) ^ (x49 >>> 19);
    t ^= (x49 << 13) ^ (x49 >>> 10);
    u = (x36 >>> 7) ^ (x36 << 25) ^ (x36 >>> 18);
    u ^= (x36 << 14) ^ (x36 >>> 3);
    final int x51 = (t + x44 + u + x35) & m;
    // round 51
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x34B0BCB5 + x51;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x50 >>> 17) ^ (x50 << 15) ^ (x50 >>> 19);
    t ^= (x50 << 13) ^ (x50 >>> 10);
    u = (x37 >>> 7) ^ (x37 << 25) ^ (x37 >>> 18);
    u ^= (x37 << 14) ^ (x37 >>> 3);
    final int x52 = (t + x45 + u + x36) & m;
    // round 52
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x391C0CB3 + x52;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x51 >>> 17) ^ (x51 << 15) ^ (x51 >>> 19);
    t ^= (x51 << 13) ^ (x51 >>> 10);
    u = (x38 >>> 7) ^ (x38 << 25) ^ (x38 >>> 18);
    u ^= (x38 << 14) ^ (x38 >>> 3);
    final int x53 = (t + x46 + u + x37) & m;
    // round 53
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x4ED8AA4A + x53;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x52 >>> 17) ^ (x52 << 15) ^ (x52 >>> 19);
    t ^= (x52 << 13) ^ (x52 >>> 10);
    u = (x39 >>> 7) ^ (x39 << 25) ^ (x39 >>> 18);
    u ^= (x39 << 14) ^ (x39 >>> 3);
    final int x54 = (t + x47 + u + x38) & m;
    // round 54
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x5B9CCA4F + x54;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x53 >>> 17) ^ (x53 << 15) ^ (x53 >>> 19);
    t ^= (x53 << 13) ^ (x53 >>> 10);
    u = (x40 >>> 7) ^ (x40 << 25) ^ (x40 >>> 18);
    u ^= (x40 << 14) ^ (x40 >>> 3);
    final int x55 = (t + x48 + u + x39) & m;
    // round 55
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x682E6FF3 + x55;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x54 >>> 17) ^ (x54 << 15) ^ (x54 >>> 19);
    t ^= (x54 << 13) ^ (x54 >>> 10);
    u = (x41 >>> 7) ^ (x41 << 25) ^ (x41 >>> 18);
    u ^= (x41 << 14) ^ (x41 >>> 3);
    final int x56 = (t + x49 + u + x40) & m;
    // round 56
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x748F82EE + x56;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (x55 >>> 17) ^ (x55 << 15) ^ (x55 >>> 19);
    t ^= (x55 << 13) ^ (x55 >>> 10);
    u = (x42 >>> 7) ^ (x42 << 25) ^ (x42 >>> 18);
    u ^= (x42 << 14) ^ (x42 >>> 3);
    final int x57 = (t + x50 + u + x41) & m;
    // round 57
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x78A5636F + x57;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x56 >>> 17) ^ (x56 << 15) ^ (x56 >>> 19);
    t ^= (x56 << 13) ^ (x56 >>> 10);
    u = (x43 >>> 7) ^ (x43 << 25) ^ (x43 >>> 18);
    u ^= (x43 << 14) ^ (x43 >>> 3);
    final int x58 = (t + x51 + u + x42) & m;
    // round 58
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x84C87814 + x58;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (x57 >>> 17) ^ (x57 << 15) ^ (x57 >>> 19);
    t ^= (x57 << 13) ^ (x57 >>> 10);
    u = (x44 >>> 7) ^ (x44 << 25) ^ (x44 >>> 18);
    u ^= (x44 << 14) ^ (x44 >>> 3);
    final int x59 = (t + x52 + u + x43) & m;
    // round 59
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x8CC70208 + x59;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x58 >>> 17) ^ (x58 << 15) ^ (x58 >>> 19);
    t ^= (x58 << 13) ^ (x58 >>> 10);
    u = (x45 >>> 7) ^ (x45 << 25) ^ (x45 >>> 18);
    u ^= (x45 << 14) ^ (x45 >>> 3);
    final int x60 = (t + x53 + u + x44) & m;
    // round 60
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x90BEFFFA + x60;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x59 >>> 17) ^ (x59 << 15) ^ (x59 >>> 19);
    t ^= (x59 << 13) ^ (x59 >>> 10);
    u = (x46 >>> 7) ^ (x46 << 25) ^ (x46 >>> 18);
    u ^= (x46 << 14) ^ (x46 >>> 3);
    final int x61 = (t + x54 + u + x45) & m;
    // round 61
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0xA4506CEB + x61;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x60 >>> 17) ^ (x60 << 15) ^ (x60 >>> 19);
    t ^= (x60 << 13) ^ (x60 >>> 10);
    u = (x47 >>> 7) ^ (x47 << 25) ^ (x47 >>> 18);
    u ^= (x47 << 14) ^ (x47 >>> 3);
    final int x62 = (t + x55 + u + x46) & m;
    // round 62
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0xBEF9A3F7 + x62;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x61 >>> 17) ^ (x61 << 15) ^ (x61 >>> 19);
    t ^= (x61 << 13) ^ (x61 >>> 10);
    u = (x48 >>> 7) ^ (x48 << 25) ^ (x48 >>> 18);
    u ^= (x48 << 14) ^ (x48 >>> 3);
    final int x63 = (t + x56 + u + x47) & m;
    // round 63
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0xC67178F2 + x63;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    _o0 = (_m0 + a) & m;
    _o1 = (_m1 + b) & m;
    _o2 = (_m2 + c) & m;
    _o3 = (_m3 + d) & m;
    _o4 = (_m4 + e) & m;
    _o5 = (_m5 + f) & m;
    _o6 = (_m6 + g) & m;
    _o7 = (_m7 + h) & m;
  }

  /// Starts F or H with hash values of 32 bytes: the block of the
  /// domain number [x7] and the key in [_o0] to [_o7]. Its first 7
  /// words are 0, so the state after their rounds is in the code.
  void _key32(int x7) {
    const int m = _mask32;
    final int x8 = _o0;
    final int x9 = _o1;
    final int x10 = _o2;
    final int x11 = _o3;
    final int x12 = _o4;
    final int x13 = _o5;
    final int x14 = _o6;
    final int x15 = _o7;
    int a, b, c, d, e, f, g, h;
    int t, u;
    a = 0x909CF5C9;
    b = 0x965ECAE2;
    c = 0x6BB2DA87;
    d = 0x489FC27E;
    e = 0x0A24B1AA;
    f = 0x79C76DDA;
    g = 0x9D120F96;
    h = 0x2CAB14AA;
    // round 7
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0xAB1C5ED5 + x7;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    // round 8
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0xD807AA98 + x8;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    // round 9
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x12835B01 + x9;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    // round 10
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x243185BE + x10;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    // round 11
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x550C7DC3 + x11;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    // round 12
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x72BE5D74 + x12;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    // round 13
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x80DEB1FE + x13;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    // round 14
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x9BDC06A7 + x14;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    // round 15
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0xC19BF174 + x15;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x14 >>> 17) ^ (x14 << 15) ^ (x14 >>> 19);
    t ^= (x14 << 13) ^ (x14 >>> 10);
    final int x16 = (t + x9) & m;
    // round 16
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0xE49B69C1 + x16;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (x15 >>> 17) ^ (x15 << 15) ^ (x15 >>> 19);
    t ^= (x15 << 13) ^ (x15 >>> 10);
    final int x17 = (t + x10) & m;
    // round 17
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0xEFBE4786 + x17;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x16 >>> 17) ^ (x16 << 15) ^ (x16 >>> 19);
    t ^= (x16 << 13) ^ (x16 >>> 10);
    final int x18 = (t + x11) & m;
    // round 18
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x0FC19DC6 + x18;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (x17 >>> 17) ^ (x17 << 15) ^ (x17 >>> 19);
    t ^= (x17 << 13) ^ (x17 >>> 10);
    final int x19 = (t + x12) & m;
    // round 19
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x240CA1CC + x19;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x18 >>> 17) ^ (x18 << 15) ^ (x18 >>> 19);
    t ^= (x18 << 13) ^ (x18 >>> 10);
    final int x20 = (t + x13) & m;
    // round 20
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x2DE92C6F + x20;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x19 >>> 17) ^ (x19 << 15) ^ (x19 >>> 19);
    t ^= (x19 << 13) ^ (x19 >>> 10);
    final int x21 = (t + x14) & m;
    // round 21
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x4A7484AA + x21;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x20 >>> 17) ^ (x20 << 15) ^ (x20 >>> 19);
    t ^= (x20 << 13) ^ (x20 >>> 10);
    u = (x7 >>> 7) ^ (x7 << 25) ^ (x7 >>> 18);
    u ^= (x7 << 14) ^ (x7 >>> 3);
    final int x22 = (t + x15 + u) & m;
    // round 22
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x5CB0A9DC + x22;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x21 >>> 17) ^ (x21 << 15) ^ (x21 >>> 19);
    t ^= (x21 << 13) ^ (x21 >>> 10);
    u = (x8 >>> 7) ^ (x8 << 25) ^ (x8 >>> 18);
    u ^= (x8 << 14) ^ (x8 >>> 3);
    final int x23 = (t + x16 + u + x7) & m;
    // round 23
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x76F988DA + x23;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x22 >>> 17) ^ (x22 << 15) ^ (x22 >>> 19);
    t ^= (x22 << 13) ^ (x22 >>> 10);
    u = (x9 >>> 7) ^ (x9 << 25) ^ (x9 >>> 18);
    u ^= (x9 << 14) ^ (x9 >>> 3);
    final int x24 = (t + x17 + u + x8) & m;
    // round 24
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x983E5152 + x24;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (x23 >>> 17) ^ (x23 << 15) ^ (x23 >>> 19);
    t ^= (x23 << 13) ^ (x23 >>> 10);
    u = (x10 >>> 7) ^ (x10 << 25) ^ (x10 >>> 18);
    u ^= (x10 << 14) ^ (x10 >>> 3);
    final int x25 = (t + x18 + u + x9) & m;
    // round 25
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0xA831C66D + x25;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x24 >>> 17) ^ (x24 << 15) ^ (x24 >>> 19);
    t ^= (x24 << 13) ^ (x24 >>> 10);
    u = (x11 >>> 7) ^ (x11 << 25) ^ (x11 >>> 18);
    u ^= (x11 << 14) ^ (x11 >>> 3);
    final int x26 = (t + x19 + u + x10) & m;
    // round 26
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0xB00327C8 + x26;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (x25 >>> 17) ^ (x25 << 15) ^ (x25 >>> 19);
    t ^= (x25 << 13) ^ (x25 >>> 10);
    u = (x12 >>> 7) ^ (x12 << 25) ^ (x12 >>> 18);
    u ^= (x12 << 14) ^ (x12 >>> 3);
    final int x27 = (t + x20 + u + x11) & m;
    // round 27
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0xBF597FC7 + x27;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x26 >>> 17) ^ (x26 << 15) ^ (x26 >>> 19);
    t ^= (x26 << 13) ^ (x26 >>> 10);
    u = (x13 >>> 7) ^ (x13 << 25) ^ (x13 >>> 18);
    u ^= (x13 << 14) ^ (x13 >>> 3);
    final int x28 = (t + x21 + u + x12) & m;
    // round 28
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0xC6E00BF3 + x28;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x27 >>> 17) ^ (x27 << 15) ^ (x27 >>> 19);
    t ^= (x27 << 13) ^ (x27 >>> 10);
    u = (x14 >>> 7) ^ (x14 << 25) ^ (x14 >>> 18);
    u ^= (x14 << 14) ^ (x14 >>> 3);
    final int x29 = (t + x22 + u + x13) & m;
    // round 29
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0xD5A79147 + x29;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x28 >>> 17) ^ (x28 << 15) ^ (x28 >>> 19);
    t ^= (x28 << 13) ^ (x28 >>> 10);
    u = (x15 >>> 7) ^ (x15 << 25) ^ (x15 >>> 18);
    u ^= (x15 << 14) ^ (x15 >>> 3);
    final int x30 = (t + x23 + u + x14) & m;
    // round 30
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x06CA6351 + x30;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x29 >>> 17) ^ (x29 << 15) ^ (x29 >>> 19);
    t ^= (x29 << 13) ^ (x29 >>> 10);
    u = (x16 >>> 7) ^ (x16 << 25) ^ (x16 >>> 18);
    u ^= (x16 << 14) ^ (x16 >>> 3);
    final int x31 = (t + x24 + u + x15) & m;
    // round 31
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x14292967 + x31;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x30 >>> 17) ^ (x30 << 15) ^ (x30 >>> 19);
    t ^= (x30 << 13) ^ (x30 >>> 10);
    u = (x17 >>> 7) ^ (x17 << 25) ^ (x17 >>> 18);
    u ^= (x17 << 14) ^ (x17 >>> 3);
    final int x32 = (t + x25 + u + x16) & m;
    // round 32
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x27B70A85 + x32;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (x31 >>> 17) ^ (x31 << 15) ^ (x31 >>> 19);
    t ^= (x31 << 13) ^ (x31 >>> 10);
    u = (x18 >>> 7) ^ (x18 << 25) ^ (x18 >>> 18);
    u ^= (x18 << 14) ^ (x18 >>> 3);
    final int x33 = (t + x26 + u + x17) & m;
    // round 33
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x2E1B2138 + x33;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x32 >>> 17) ^ (x32 << 15) ^ (x32 >>> 19);
    t ^= (x32 << 13) ^ (x32 >>> 10);
    u = (x19 >>> 7) ^ (x19 << 25) ^ (x19 >>> 18);
    u ^= (x19 << 14) ^ (x19 >>> 3);
    final int x34 = (t + x27 + u + x18) & m;
    // round 34
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x4D2C6DFC + x34;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (x33 >>> 17) ^ (x33 << 15) ^ (x33 >>> 19);
    t ^= (x33 << 13) ^ (x33 >>> 10);
    u = (x20 >>> 7) ^ (x20 << 25) ^ (x20 >>> 18);
    u ^= (x20 << 14) ^ (x20 >>> 3);
    final int x35 = (t + x28 + u + x19) & m;
    // round 35
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x53380D13 + x35;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x34 >>> 17) ^ (x34 << 15) ^ (x34 >>> 19);
    t ^= (x34 << 13) ^ (x34 >>> 10);
    u = (x21 >>> 7) ^ (x21 << 25) ^ (x21 >>> 18);
    u ^= (x21 << 14) ^ (x21 >>> 3);
    final int x36 = (t + x29 + u + x20) & m;
    // round 36
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x650A7354 + x36;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x35 >>> 17) ^ (x35 << 15) ^ (x35 >>> 19);
    t ^= (x35 << 13) ^ (x35 >>> 10);
    u = (x22 >>> 7) ^ (x22 << 25) ^ (x22 >>> 18);
    u ^= (x22 << 14) ^ (x22 >>> 3);
    final int x37 = (t + x30 + u + x21) & m;
    // round 37
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x766A0ABB + x37;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x36 >>> 17) ^ (x36 << 15) ^ (x36 >>> 19);
    t ^= (x36 << 13) ^ (x36 >>> 10);
    u = (x23 >>> 7) ^ (x23 << 25) ^ (x23 >>> 18);
    u ^= (x23 << 14) ^ (x23 >>> 3);
    final int x38 = (t + x31 + u + x22) & m;
    // round 38
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x81C2C92E + x38;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x37 >>> 17) ^ (x37 << 15) ^ (x37 >>> 19);
    t ^= (x37 << 13) ^ (x37 >>> 10);
    u = (x24 >>> 7) ^ (x24 << 25) ^ (x24 >>> 18);
    u ^= (x24 << 14) ^ (x24 >>> 3);
    final int x39 = (t + x32 + u + x23) & m;
    // round 39
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x92722C85 + x39;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x38 >>> 17) ^ (x38 << 15) ^ (x38 >>> 19);
    t ^= (x38 << 13) ^ (x38 >>> 10);
    u = (x25 >>> 7) ^ (x25 << 25) ^ (x25 >>> 18);
    u ^= (x25 << 14) ^ (x25 >>> 3);
    final int x40 = (t + x33 + u + x24) & m;
    // round 40
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0xA2BFE8A1 + x40;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (x39 >>> 17) ^ (x39 << 15) ^ (x39 >>> 19);
    t ^= (x39 << 13) ^ (x39 >>> 10);
    u = (x26 >>> 7) ^ (x26 << 25) ^ (x26 >>> 18);
    u ^= (x26 << 14) ^ (x26 >>> 3);
    final int x41 = (t + x34 + u + x25) & m;
    // round 41
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0xA81A664B + x41;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x40 >>> 17) ^ (x40 << 15) ^ (x40 >>> 19);
    t ^= (x40 << 13) ^ (x40 >>> 10);
    u = (x27 >>> 7) ^ (x27 << 25) ^ (x27 >>> 18);
    u ^= (x27 << 14) ^ (x27 >>> 3);
    final int x42 = (t + x35 + u + x26) & m;
    // round 42
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0xC24B8B70 + x42;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (x41 >>> 17) ^ (x41 << 15) ^ (x41 >>> 19);
    t ^= (x41 << 13) ^ (x41 >>> 10);
    u = (x28 >>> 7) ^ (x28 << 25) ^ (x28 >>> 18);
    u ^= (x28 << 14) ^ (x28 >>> 3);
    final int x43 = (t + x36 + u + x27) & m;
    // round 43
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0xC76C51A3 + x43;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x42 >>> 17) ^ (x42 << 15) ^ (x42 >>> 19);
    t ^= (x42 << 13) ^ (x42 >>> 10);
    u = (x29 >>> 7) ^ (x29 << 25) ^ (x29 >>> 18);
    u ^= (x29 << 14) ^ (x29 >>> 3);
    final int x44 = (t + x37 + u + x28) & m;
    // round 44
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0xD192E819 + x44;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x43 >>> 17) ^ (x43 << 15) ^ (x43 >>> 19);
    t ^= (x43 << 13) ^ (x43 >>> 10);
    u = (x30 >>> 7) ^ (x30 << 25) ^ (x30 >>> 18);
    u ^= (x30 << 14) ^ (x30 >>> 3);
    final int x45 = (t + x38 + u + x29) & m;
    // round 45
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0xD6990624 + x45;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x44 >>> 17) ^ (x44 << 15) ^ (x44 >>> 19);
    t ^= (x44 << 13) ^ (x44 >>> 10);
    u = (x31 >>> 7) ^ (x31 << 25) ^ (x31 >>> 18);
    u ^= (x31 << 14) ^ (x31 >>> 3);
    final int x46 = (t + x39 + u + x30) & m;
    // round 46
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0xF40E3585 + x46;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x45 >>> 17) ^ (x45 << 15) ^ (x45 >>> 19);
    t ^= (x45 << 13) ^ (x45 >>> 10);
    u = (x32 >>> 7) ^ (x32 << 25) ^ (x32 >>> 18);
    u ^= (x32 << 14) ^ (x32 >>> 3);
    final int x47 = (t + x40 + u + x31) & m;
    // round 47
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x106AA070 + x47;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x46 >>> 17) ^ (x46 << 15) ^ (x46 >>> 19);
    t ^= (x46 << 13) ^ (x46 >>> 10);
    u = (x33 >>> 7) ^ (x33 << 25) ^ (x33 >>> 18);
    u ^= (x33 << 14) ^ (x33 >>> 3);
    final int x48 = (t + x41 + u + x32) & m;
    // round 48
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x19A4C116 + x48;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (x47 >>> 17) ^ (x47 << 15) ^ (x47 >>> 19);
    t ^= (x47 << 13) ^ (x47 >>> 10);
    u = (x34 >>> 7) ^ (x34 << 25) ^ (x34 >>> 18);
    u ^= (x34 << 14) ^ (x34 >>> 3);
    final int x49 = (t + x42 + u + x33) & m;
    // round 49
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x1E376C08 + x49;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x48 >>> 17) ^ (x48 << 15) ^ (x48 >>> 19);
    t ^= (x48 << 13) ^ (x48 >>> 10);
    u = (x35 >>> 7) ^ (x35 << 25) ^ (x35 >>> 18);
    u ^= (x35 << 14) ^ (x35 >>> 3);
    final int x50 = (t + x43 + u + x34) & m;
    // round 50
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x2748774C + x50;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (x49 >>> 17) ^ (x49 << 15) ^ (x49 >>> 19);
    t ^= (x49 << 13) ^ (x49 >>> 10);
    u = (x36 >>> 7) ^ (x36 << 25) ^ (x36 >>> 18);
    u ^= (x36 << 14) ^ (x36 >>> 3);
    final int x51 = (t + x44 + u + x35) & m;
    // round 51
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x34B0BCB5 + x51;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x50 >>> 17) ^ (x50 << 15) ^ (x50 >>> 19);
    t ^= (x50 << 13) ^ (x50 >>> 10);
    u = (x37 >>> 7) ^ (x37 << 25) ^ (x37 >>> 18);
    u ^= (x37 << 14) ^ (x37 >>> 3);
    final int x52 = (t + x45 + u + x36) & m;
    // round 52
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x391C0CB3 + x52;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x51 >>> 17) ^ (x51 << 15) ^ (x51 >>> 19);
    t ^= (x51 << 13) ^ (x51 >>> 10);
    u = (x38 >>> 7) ^ (x38 << 25) ^ (x38 >>> 18);
    u ^= (x38 << 14) ^ (x38 >>> 3);
    final int x53 = (t + x46 + u + x37) & m;
    // round 53
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x4ED8AA4A + x53;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x52 >>> 17) ^ (x52 << 15) ^ (x52 >>> 19);
    t ^= (x52 << 13) ^ (x52 >>> 10);
    u = (x39 >>> 7) ^ (x39 << 25) ^ (x39 >>> 18);
    u ^= (x39 << 14) ^ (x39 >>> 3);
    final int x54 = (t + x47 + u + x38) & m;
    // round 54
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x5B9CCA4F + x54;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x53 >>> 17) ^ (x53 << 15) ^ (x53 >>> 19);
    t ^= (x53 << 13) ^ (x53 >>> 10);
    u = (x40 >>> 7) ^ (x40 << 25) ^ (x40 >>> 18);
    u ^= (x40 << 14) ^ (x40 >>> 3);
    final int x55 = (t + x48 + u + x39) & m;
    // round 55
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x682E6FF3 + x55;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x54 >>> 17) ^ (x54 << 15) ^ (x54 >>> 19);
    t ^= (x54 << 13) ^ (x54 >>> 10);
    u = (x41 >>> 7) ^ (x41 << 25) ^ (x41 >>> 18);
    u ^= (x41 << 14) ^ (x41 >>> 3);
    final int x56 = (t + x49 + u + x40) & m;
    // round 56
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x748F82EE + x56;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (x55 >>> 17) ^ (x55 << 15) ^ (x55 >>> 19);
    t ^= (x55 << 13) ^ (x55 >>> 10);
    u = (x42 >>> 7) ^ (x42 << 25) ^ (x42 >>> 18);
    u ^= (x42 << 14) ^ (x42 >>> 3);
    final int x57 = (t + x50 + u + x41) & m;
    // round 57
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x78A5636F + x57;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x56 >>> 17) ^ (x56 << 15) ^ (x56 >>> 19);
    t ^= (x56 << 13) ^ (x56 >>> 10);
    u = (x43 >>> 7) ^ (x43 << 25) ^ (x43 >>> 18);
    u ^= (x43 << 14) ^ (x43 >>> 3);
    final int x58 = (t + x51 + u + x42) & m;
    // round 58
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x84C87814 + x58;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (x57 >>> 17) ^ (x57 << 15) ^ (x57 >>> 19);
    t ^= (x57 << 13) ^ (x57 >>> 10);
    u = (x44 >>> 7) ^ (x44 << 25) ^ (x44 >>> 18);
    u ^= (x44 << 14) ^ (x44 >>> 3);
    final int x59 = (t + x52 + u + x43) & m;
    // round 59
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x8CC70208 + x59;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x58 >>> 17) ^ (x58 << 15) ^ (x58 >>> 19);
    t ^= (x58 << 13) ^ (x58 >>> 10);
    u = (x45 >>> 7) ^ (x45 << 25) ^ (x45 >>> 18);
    u ^= (x45 << 14) ^ (x45 >>> 3);
    final int x60 = (t + x53 + u + x44) & m;
    // round 60
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x90BEFFFA + x60;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x59 >>> 17) ^ (x59 << 15) ^ (x59 >>> 19);
    t ^= (x59 << 13) ^ (x59 >>> 10);
    u = (x46 >>> 7) ^ (x46 << 25) ^ (x46 >>> 18);
    u ^= (x46 << 14) ^ (x46 >>> 3);
    final int x61 = (t + x54 + u + x45) & m;
    // round 61
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0xA4506CEB + x61;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x60 >>> 17) ^ (x60 << 15) ^ (x60 >>> 19);
    t ^= (x60 << 13) ^ (x60 >>> 10);
    u = (x47 >>> 7) ^ (x47 << 25) ^ (x47 >>> 18);
    u ^= (x47 << 14) ^ (x47 >>> 3);
    final int x62 = (t + x55 + u + x46) & m;
    // round 62
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0xBEF9A3F7 + x62;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x61 >>> 17) ^ (x61 << 15) ^ (x61 >>> 19);
    t ^= (x61 << 13) ^ (x61 >>> 10);
    u = (x48 >>> 7) ^ (x48 << 25) ^ (x48 >>> 18);
    u ^= (x48 << 14) ^ (x48 >>> 3);
    final int x63 = (t + x56 + u + x47) & m;
    // round 63
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0xC67178F2 + x63;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    _h0 = (a + 0x6A09E667) & m;
    _h1 = (b + 0xBB67AE85) & m;
    _h2 = (c + 0x3C6EF372) & m;
    _h3 = (d + 0xA54FF53A) & m;
    _h4 = (e + 0x510E527F) & m;
    _h5 = (f + 0x9B05688C) & m;
    _h6 = (g + 0x1F83D9AB) & m;
    _h7 = (h + 0x5BE0CD19) & m;
  }

  /// Ends F with hash values of 32 bytes: the block of the value
  /// under its mask, 8 words, and the padding.
  void _pad32(
    int x0,
    int x1,
    int x2,
    int x3,
    int x4,
    int x5,
    int x6,
    int x7,
  ) {
    const int m = _mask32;
    int a = _h0;
    int b = _h1;
    int c = _h2;
    int d = _h3;
    int e = _h4;
    int f = _h5;
    int g = _h6;
    int h = _h7;
    int t, u;
    // round 0
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x428A2F98 + x0;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    // round 1
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x71374491 + x1;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    // round 2
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0xB5C0FBCF + x2;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    // round 3
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0xE9B5DBA5 + x3;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    // round 4
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x3956C25B + x4;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    // round 5
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x59F111F1 + x5;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    // round 6
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x923F82A4 + x6;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    // round 7
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0xAB1C5ED5 + x7;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    // round 8
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x5807AA98;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    // round 9
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x12835B01;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    // round 10
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x243185BE;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    // round 11
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x550C7DC3;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    // round 12
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x72BE5D74;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    // round 13
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x80DEB1FE;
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
    t += a + (h ^ (f & (g ^ h))) + 0xC19BF474;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x1 >>> 7) ^ (x1 << 25) ^ (x1 >>> 18);
    t ^= (x1 << 14) ^ (x1 >>> 3);
    final int x16 = (t + x0) & m;
    // round 16
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0xE49B69C1 + x16;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (x2 >>> 7) ^ (x2 << 25) ^ (x2 >>> 18);
    t ^= (x2 << 14) ^ (x2 >>> 3);
    final int x17 = (t + x1 + 0x01E00000) & m;
    // round 17
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0xEFBE4786 + x17;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x16 >>> 17) ^ (x16 << 15) ^ (x16 >>> 19);
    t ^= (x16 << 13) ^ (x16 >>> 10);
    u = (x3 >>> 7) ^ (x3 << 25) ^ (x3 >>> 18);
    u ^= (x3 << 14) ^ (x3 >>> 3);
    final int x18 = (t + u + x2) & m;
    // round 18
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x0FC19DC6 + x18;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (x17 >>> 17) ^ (x17 << 15) ^ (x17 >>> 19);
    t ^= (x17 << 13) ^ (x17 >>> 10);
    u = (x4 >>> 7) ^ (x4 << 25) ^ (x4 >>> 18);
    u ^= (x4 << 14) ^ (x4 >>> 3);
    final int x19 = (t + u + x3) & m;
    // round 19
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x240CA1CC + x19;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x18 >>> 17) ^ (x18 << 15) ^ (x18 >>> 19);
    t ^= (x18 << 13) ^ (x18 >>> 10);
    u = (x5 >>> 7) ^ (x5 << 25) ^ (x5 >>> 18);
    u ^= (x5 << 14) ^ (x5 >>> 3);
    final int x20 = (t + u + x4) & m;
    // round 20
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x2DE92C6F + x20;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x19 >>> 17) ^ (x19 << 15) ^ (x19 >>> 19);
    t ^= (x19 << 13) ^ (x19 >>> 10);
    u = (x6 >>> 7) ^ (x6 << 25) ^ (x6 >>> 18);
    u ^= (x6 << 14) ^ (x6 >>> 3);
    final int x21 = (t + u + x5) & m;
    // round 21
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x4A7484AA + x21;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x20 >>> 17) ^ (x20 << 15) ^ (x20 >>> 19);
    t ^= (x20 << 13) ^ (x20 >>> 10);
    u = (x7 >>> 7) ^ (x7 << 25) ^ (x7 >>> 18);
    u ^= (x7 << 14) ^ (x7 >>> 3);
    final int x22 = (t + u + x6 + 0x00000300) & m;
    // round 22
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x5CB0A9DC + x22;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x21 >>> 17) ^ (x21 << 15) ^ (x21 >>> 19);
    t ^= (x21 << 13) ^ (x21 >>> 10);
    final int x23 = (t + x16 + x7 + 0x11002000) & m;
    // round 23
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x76F988DA + x23;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x22 >>> 17) ^ (x22 << 15) ^ (x22 >>> 19);
    t ^= (x22 << 13) ^ (x22 >>> 10);
    final int x24 = (t + x17 + 0x80000000) & m;
    // round 24
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x983E5152 + x24;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (x23 >>> 17) ^ (x23 << 15) ^ (x23 >>> 19);
    t ^= (x23 << 13) ^ (x23 >>> 10);
    final int x25 = (t + x18) & m;
    // round 25
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0xA831C66D + x25;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x24 >>> 17) ^ (x24 << 15) ^ (x24 >>> 19);
    t ^= (x24 << 13) ^ (x24 >>> 10);
    final int x26 = (t + x19) & m;
    // round 26
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0xB00327C8 + x26;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (x25 >>> 17) ^ (x25 << 15) ^ (x25 >>> 19);
    t ^= (x25 << 13) ^ (x25 >>> 10);
    final int x27 = (t + x20) & m;
    // round 27
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0xBF597FC7 + x27;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x26 >>> 17) ^ (x26 << 15) ^ (x26 >>> 19);
    t ^= (x26 << 13) ^ (x26 >>> 10);
    final int x28 = (t + x21) & m;
    // round 28
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0xC6E00BF3 + x28;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x27 >>> 17) ^ (x27 << 15) ^ (x27 >>> 19);
    t ^= (x27 << 13) ^ (x27 >>> 10);
    final int x29 = (t + x22) & m;
    // round 29
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0xD5A79147 + x29;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x28 >>> 17) ^ (x28 << 15) ^ (x28 >>> 19);
    t ^= (x28 << 13) ^ (x28 >>> 10);
    final int x30 = (t + x23 + 0x00C00066) & m;
    // round 30
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x06CA6351 + x30;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x29 >>> 17) ^ (x29 << 15) ^ (x29 >>> 19);
    t ^= (x29 << 13) ^ (x29 >>> 10);
    u = (x16 >>> 7) ^ (x16 << 25) ^ (x16 >>> 18);
    u ^= (x16 << 14) ^ (x16 >>> 3);
    final int x31 = (t + x24 + u + 0x00000300) & m;
    // round 31
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x14292967 + x31;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x30 >>> 17) ^ (x30 << 15) ^ (x30 >>> 19);
    t ^= (x30 << 13) ^ (x30 >>> 10);
    u = (x17 >>> 7) ^ (x17 << 25) ^ (x17 >>> 18);
    u ^= (x17 << 14) ^ (x17 >>> 3);
    final int x32 = (t + x25 + u + x16) & m;
    // round 32
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x27B70A85 + x32;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (x31 >>> 17) ^ (x31 << 15) ^ (x31 >>> 19);
    t ^= (x31 << 13) ^ (x31 >>> 10);
    u = (x18 >>> 7) ^ (x18 << 25) ^ (x18 >>> 18);
    u ^= (x18 << 14) ^ (x18 >>> 3);
    final int x33 = (t + x26 + u + x17) & m;
    // round 33
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x2E1B2138 + x33;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x32 >>> 17) ^ (x32 << 15) ^ (x32 >>> 19);
    t ^= (x32 << 13) ^ (x32 >>> 10);
    u = (x19 >>> 7) ^ (x19 << 25) ^ (x19 >>> 18);
    u ^= (x19 << 14) ^ (x19 >>> 3);
    final int x34 = (t + x27 + u + x18) & m;
    // round 34
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x4D2C6DFC + x34;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (x33 >>> 17) ^ (x33 << 15) ^ (x33 >>> 19);
    t ^= (x33 << 13) ^ (x33 >>> 10);
    u = (x20 >>> 7) ^ (x20 << 25) ^ (x20 >>> 18);
    u ^= (x20 << 14) ^ (x20 >>> 3);
    final int x35 = (t + x28 + u + x19) & m;
    // round 35
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x53380D13 + x35;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x34 >>> 17) ^ (x34 << 15) ^ (x34 >>> 19);
    t ^= (x34 << 13) ^ (x34 >>> 10);
    u = (x21 >>> 7) ^ (x21 << 25) ^ (x21 >>> 18);
    u ^= (x21 << 14) ^ (x21 >>> 3);
    final int x36 = (t + x29 + u + x20) & m;
    // round 36
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x650A7354 + x36;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x35 >>> 17) ^ (x35 << 15) ^ (x35 >>> 19);
    t ^= (x35 << 13) ^ (x35 >>> 10);
    u = (x22 >>> 7) ^ (x22 << 25) ^ (x22 >>> 18);
    u ^= (x22 << 14) ^ (x22 >>> 3);
    final int x37 = (t + x30 + u + x21) & m;
    // round 37
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x766A0ABB + x37;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x36 >>> 17) ^ (x36 << 15) ^ (x36 >>> 19);
    t ^= (x36 << 13) ^ (x36 >>> 10);
    u = (x23 >>> 7) ^ (x23 << 25) ^ (x23 >>> 18);
    u ^= (x23 << 14) ^ (x23 >>> 3);
    final int x38 = (t + x31 + u + x22) & m;
    // round 38
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x81C2C92E + x38;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x37 >>> 17) ^ (x37 << 15) ^ (x37 >>> 19);
    t ^= (x37 << 13) ^ (x37 >>> 10);
    u = (x24 >>> 7) ^ (x24 << 25) ^ (x24 >>> 18);
    u ^= (x24 << 14) ^ (x24 >>> 3);
    final int x39 = (t + x32 + u + x23) & m;
    // round 39
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x92722C85 + x39;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x38 >>> 17) ^ (x38 << 15) ^ (x38 >>> 19);
    t ^= (x38 << 13) ^ (x38 >>> 10);
    u = (x25 >>> 7) ^ (x25 << 25) ^ (x25 >>> 18);
    u ^= (x25 << 14) ^ (x25 >>> 3);
    final int x40 = (t + x33 + u + x24) & m;
    // round 40
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0xA2BFE8A1 + x40;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (x39 >>> 17) ^ (x39 << 15) ^ (x39 >>> 19);
    t ^= (x39 << 13) ^ (x39 >>> 10);
    u = (x26 >>> 7) ^ (x26 << 25) ^ (x26 >>> 18);
    u ^= (x26 << 14) ^ (x26 >>> 3);
    final int x41 = (t + x34 + u + x25) & m;
    // round 41
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0xA81A664B + x41;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x40 >>> 17) ^ (x40 << 15) ^ (x40 >>> 19);
    t ^= (x40 << 13) ^ (x40 >>> 10);
    u = (x27 >>> 7) ^ (x27 << 25) ^ (x27 >>> 18);
    u ^= (x27 << 14) ^ (x27 >>> 3);
    final int x42 = (t + x35 + u + x26) & m;
    // round 42
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0xC24B8B70 + x42;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (x41 >>> 17) ^ (x41 << 15) ^ (x41 >>> 19);
    t ^= (x41 << 13) ^ (x41 >>> 10);
    u = (x28 >>> 7) ^ (x28 << 25) ^ (x28 >>> 18);
    u ^= (x28 << 14) ^ (x28 >>> 3);
    final int x43 = (t + x36 + u + x27) & m;
    // round 43
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0xC76C51A3 + x43;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x42 >>> 17) ^ (x42 << 15) ^ (x42 >>> 19);
    t ^= (x42 << 13) ^ (x42 >>> 10);
    u = (x29 >>> 7) ^ (x29 << 25) ^ (x29 >>> 18);
    u ^= (x29 << 14) ^ (x29 >>> 3);
    final int x44 = (t + x37 + u + x28) & m;
    // round 44
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0xD192E819 + x44;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x43 >>> 17) ^ (x43 << 15) ^ (x43 >>> 19);
    t ^= (x43 << 13) ^ (x43 >>> 10);
    u = (x30 >>> 7) ^ (x30 << 25) ^ (x30 >>> 18);
    u ^= (x30 << 14) ^ (x30 >>> 3);
    final int x45 = (t + x38 + u + x29) & m;
    // round 45
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0xD6990624 + x45;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x44 >>> 17) ^ (x44 << 15) ^ (x44 >>> 19);
    t ^= (x44 << 13) ^ (x44 >>> 10);
    u = (x31 >>> 7) ^ (x31 << 25) ^ (x31 >>> 18);
    u ^= (x31 << 14) ^ (x31 >>> 3);
    final int x46 = (t + x39 + u + x30) & m;
    // round 46
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0xF40E3585 + x46;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x45 >>> 17) ^ (x45 << 15) ^ (x45 >>> 19);
    t ^= (x45 << 13) ^ (x45 >>> 10);
    u = (x32 >>> 7) ^ (x32 << 25) ^ (x32 >>> 18);
    u ^= (x32 << 14) ^ (x32 >>> 3);
    final int x47 = (t + x40 + u + x31) & m;
    // round 47
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x106AA070 + x47;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x46 >>> 17) ^ (x46 << 15) ^ (x46 >>> 19);
    t ^= (x46 << 13) ^ (x46 >>> 10);
    u = (x33 >>> 7) ^ (x33 << 25) ^ (x33 >>> 18);
    u ^= (x33 << 14) ^ (x33 >>> 3);
    final int x48 = (t + x41 + u + x32) & m;
    // round 48
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x19A4C116 + x48;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (x47 >>> 17) ^ (x47 << 15) ^ (x47 >>> 19);
    t ^= (x47 << 13) ^ (x47 >>> 10);
    u = (x34 >>> 7) ^ (x34 << 25) ^ (x34 >>> 18);
    u ^= (x34 << 14) ^ (x34 >>> 3);
    final int x49 = (t + x42 + u + x33) & m;
    // round 49
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x1E376C08 + x49;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x48 >>> 17) ^ (x48 << 15) ^ (x48 >>> 19);
    t ^= (x48 << 13) ^ (x48 >>> 10);
    u = (x35 >>> 7) ^ (x35 << 25) ^ (x35 >>> 18);
    u ^= (x35 << 14) ^ (x35 >>> 3);
    final int x50 = (t + x43 + u + x34) & m;
    // round 50
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x2748774C + x50;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (x49 >>> 17) ^ (x49 << 15) ^ (x49 >>> 19);
    t ^= (x49 << 13) ^ (x49 >>> 10);
    u = (x36 >>> 7) ^ (x36 << 25) ^ (x36 >>> 18);
    u ^= (x36 << 14) ^ (x36 >>> 3);
    final int x51 = (t + x44 + u + x35) & m;
    // round 51
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x34B0BCB5 + x51;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x50 >>> 17) ^ (x50 << 15) ^ (x50 >>> 19);
    t ^= (x50 << 13) ^ (x50 >>> 10);
    u = (x37 >>> 7) ^ (x37 << 25) ^ (x37 >>> 18);
    u ^= (x37 << 14) ^ (x37 >>> 3);
    final int x52 = (t + x45 + u + x36) & m;
    // round 52
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x391C0CB3 + x52;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x51 >>> 17) ^ (x51 << 15) ^ (x51 >>> 19);
    t ^= (x51 << 13) ^ (x51 >>> 10);
    u = (x38 >>> 7) ^ (x38 << 25) ^ (x38 >>> 18);
    u ^= (x38 << 14) ^ (x38 >>> 3);
    final int x53 = (t + x46 + u + x37) & m;
    // round 53
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x4ED8AA4A + x53;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x52 >>> 17) ^ (x52 << 15) ^ (x52 >>> 19);
    t ^= (x52 << 13) ^ (x52 >>> 10);
    u = (x39 >>> 7) ^ (x39 << 25) ^ (x39 >>> 18);
    u ^= (x39 << 14) ^ (x39 >>> 3);
    final int x54 = (t + x47 + u + x38) & m;
    // round 54
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x5B9CCA4F + x54;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x53 >>> 17) ^ (x53 << 15) ^ (x53 >>> 19);
    t ^= (x53 << 13) ^ (x53 >>> 10);
    u = (x40 >>> 7) ^ (x40 << 25) ^ (x40 >>> 18);
    u ^= (x40 << 14) ^ (x40 >>> 3);
    final int x55 = (t + x48 + u + x39) & m;
    // round 55
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x682E6FF3 + x55;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x54 >>> 17) ^ (x54 << 15) ^ (x54 >>> 19);
    t ^= (x54 << 13) ^ (x54 >>> 10);
    u = (x41 >>> 7) ^ (x41 << 25) ^ (x41 >>> 18);
    u ^= (x41 << 14) ^ (x41 >>> 3);
    final int x56 = (t + x49 + u + x40) & m;
    // round 56
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x748F82EE + x56;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (x55 >>> 17) ^ (x55 << 15) ^ (x55 >>> 19);
    t ^= (x55 << 13) ^ (x55 >>> 10);
    u = (x42 >>> 7) ^ (x42 << 25) ^ (x42 >>> 18);
    u ^= (x42 << 14) ^ (x42 >>> 3);
    final int x57 = (t + x50 + u + x41) & m;
    // round 57
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x78A5636F + x57;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x56 >>> 17) ^ (x56 << 15) ^ (x56 >>> 19);
    t ^= (x56 << 13) ^ (x56 >>> 10);
    u = (x43 >>> 7) ^ (x43 << 25) ^ (x43 >>> 18);
    u ^= (x43 << 14) ^ (x43 >>> 3);
    final int x58 = (t + x51 + u + x42) & m;
    // round 58
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x84C87814 + x58;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (x57 >>> 17) ^ (x57 << 15) ^ (x57 >>> 19);
    t ^= (x57 << 13) ^ (x57 >>> 10);
    u = (x44 >>> 7) ^ (x44 << 25) ^ (x44 >>> 18);
    u ^= (x44 << 14) ^ (x44 >>> 3);
    final int x59 = (t + x52 + u + x43) & m;
    // round 59
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x8CC70208 + x59;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x58 >>> 17) ^ (x58 << 15) ^ (x58 >>> 19);
    t ^= (x58 << 13) ^ (x58 >>> 10);
    u = (x45 >>> 7) ^ (x45 << 25) ^ (x45 >>> 18);
    u ^= (x45 << 14) ^ (x45 >>> 3);
    final int x60 = (t + x53 + u + x44) & m;
    // round 60
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x90BEFFFA + x60;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x59 >>> 17) ^ (x59 << 15) ^ (x59 >>> 19);
    t ^= (x59 << 13) ^ (x59 >>> 10);
    u = (x46 >>> 7) ^ (x46 << 25) ^ (x46 >>> 18);
    u ^= (x46 << 14) ^ (x46 >>> 3);
    final int x61 = (t + x54 + u + x45) & m;
    // round 61
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0xA4506CEB + x61;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x60 >>> 17) ^ (x60 << 15) ^ (x60 >>> 19);
    t ^= (x60 << 13) ^ (x60 >>> 10);
    u = (x47 >>> 7) ^ (x47 << 25) ^ (x47 >>> 18);
    u ^= (x47 << 14) ^ (x47 >>> 3);
    final int x62 = (t + x55 + u + x46) & m;
    // round 62
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0xBEF9A3F7 + x62;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x61 >>> 17) ^ (x61 << 15) ^ (x61 >>> 19);
    t ^= (x61 << 13) ^ (x61 >>> 10);
    u = (x48 >>> 7) ^ (x48 << 25) ^ (x48 >>> 18);
    u ^= (x48 << 14) ^ (x48 >>> 3);
    final int x63 = (t + x56 + u + x47) & m;
    // round 63
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0xC67178F2 + x63;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    _h0 = (_h0 + a) & m;
    _h1 = (_h1 + b) & m;
    _h2 = (_h2 + c) & m;
    _h3 = (_h3 + d) & m;
    _h4 = (_h4 + e) & m;
    _h5 = (_h5 + f) & m;
    _h6 = (_h6 + g) & m;
    _h7 = (_h7 + h) & m;
  }

  /// Starts every PRF of a key with hash values of 24 bytes: the
  /// rounds of the number 3 and SEED, the words 0 to 6 of its first
  /// block, and the parts of the schedule they give.
  void _seed24() {
    const int m = _mask32;
    final int x1 = _m0;
    final int x2 = _m1;
    final int x3 = _m2;
    final int x4 = _m3;
    final int x5 = _m4;
    final int x6 = _m5;
    int a, b, c, d, e, f, g, h;
    int t;
    a = 0x6A09E667;
    b = 0xBB67AE85;
    c = 0x3C6EF372;
    d = 0x98C7E2A5;
    e = 0x510E527F;
    f = 0x9B05688C;
    g = 0x1F83D9AB;
    h = 0xFC088850;
    // round 1
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x71374491 + x1;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    // round 2
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0xB5C0FBCF + x2;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    // round 3
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0xE9B5DBA5 + x3;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    // round 4
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x3956C25B + x4;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    // round 5
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x59F111F1 + x5;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    // round 6
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x923F82A4 + x6;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x2 >>> 7) ^ (x2 << 25) ^ (x2 >>> 18);
    t ^= (x2 << 14) ^ (x2 >>> 3);
    final int y17 = (t + x1 + 0x00205000) & m;
    t = (x4 >>> 7) ^ (x4 << 25) ^ (x4 >>> 18);
    t ^= (x4 << 14) ^ (x4 >>> 3);
    final int y19 = (t + x3) & m;
    t = (x5 >>> 7) ^ (x5 << 25) ^ (x5 >>> 18);
    t ^= (x5 << 14) ^ (x5 >>> 3);
    final int y20 = (t + x4) & m;
    _ka = a;
    _kb = b;
    _kc = c;
    _kd = d;
    _ke = e;
    _kf = f;
    _kg = g;
    _kh = h;
    _py17 = y17;
    _py19 = y19;
    _py20 = y20;
  }

  /// Starts the PRFs of one chain or node, with hash values of 24
  /// bytes: the rounds of the words 0 to 5 of the address, of which
  /// [x10], [x11] and [x12] are the last.
  void _prefix24(int x10, int x11, int x12) {
    const int m = _mask32;
    final int x7 = _a0, x8 = _a1, x9 = _a2;
    final int x1 = _m0;
    final int y17 = _py17;
    final int x3 = _m2;
    final int x2 = _m1;
    final int y19 = _py19;
    final int x6 = _m5;
    final int x5 = _m4;
    int a = _ka;
    int b = _kb;
    int c = _kc;
    int d = _kd;
    int e = _ke;
    int f = _kf;
    int g = _kg;
    int h = _kh;
    int t, u;
    // round 7
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0xAB1C5ED5 + x7;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    // round 8
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0xD807AA98 + x8;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    // round 9
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x12835B01 + x9;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    // round 10
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x243185BE + x10;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    // round 11
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x550C7DC3 + x11;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    // round 12
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x72BE5D74 + x12;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x1 >>> 7) ^ (x1 << 25) ^ (x1 >>> 18);
    t ^= (x1 << 14) ^ (x1 >>> 3);
    final int y16 = (x9 + t + 0x00000003) & m;
    final int x17 = (y17 + x10) & m;
    t = (x3 >>> 7) ^ (x3 << 25) ^ (x3 >>> 18);
    t ^= (x3 << 14) ^ (x3 >>> 3);
    final int y18 = (x11 + t + x2) & m;
    t = (x17 >>> 17) ^ (x17 << 15) ^ (x17 >>> 19);
    t ^= (x17 << 13) ^ (x17 >>> 10);
    final int x19 = (y19 + t + x12) & m;
    t = (x19 >>> 17) ^ (x19 << 15) ^ (x19 >>> 19);
    t ^= (x19 << 13) ^ (x19 >>> 10);
    u = (x6 >>> 7) ^ (x6 << 25) ^ (x6 >>> 18);
    u ^= (x6 << 14) ^ (x6 >>> 3);
    final int y21 = (t + u + x5) & m;
    t = (x7 >>> 7) ^ (x7 << 25) ^ (x7 >>> 18);
    t ^= (x7 << 14) ^ (x7 >>> 3);
    final int y22 = (t + x6 + 0x80000000) & m;
    t = (x8 >>> 7) ^ (x8 << 25) ^ (x8 >>> 18);
    t ^= (x8 << 14) ^ (x8 >>> 3);
    final int y23 = (t + x7) & m;
    t = (x9 >>> 7) ^ (x9 << 25) ^ (x9 >>> 18);
    t ^= (x9 << 14) ^ (x9 >>> 3);
    final int y24 = (x17 + t + x8) & m;
    t = (x10 >>> 7) ^ (x10 << 25) ^ (x10 >>> 18);
    t ^= (x10 << 14) ^ (x10 >>> 3);
    final int y25 = (t + x9) & m;
    t = (x11 >>> 7) ^ (x11 << 25) ^ (x11 >>> 18);
    t ^= (x11 << 14) ^ (x11 >>> 3);
    final int y26 = (x19 + t + x10) & m;
    t = (x12 >>> 7) ^ (x12 << 25) ^ (x12 >>> 18);
    t ^= (x12 << 14) ^ (x12 >>> 3);
    final int y27 = (t + x11) & m;
    t = (x17 >>> 7) ^ (x17 << 25) ^ (x17 >>> 18);
    t ^= (x17 << 14) ^ (x17 >>> 3);
    final int y32 = (t) & m;
    t = (x19 >>> 7) ^ (x19 << 25) ^ (x19 >>> 18);
    t ^= (x19 << 14) ^ (x19 >>> 3);
    final int y34 = (t) & m;
    _pa = a;
    _pb = b;
    _pc = c;
    _pd = d;
    _pe = e;
    _pf = f;
    _pg = g;
    _ph = h;
    _py16 = y16;
    _px17 = x17;
    _py18 = y18;
    _px19 = x19;
    _py21 = y21;
    _py22 = y22;
    _py23 = y23;
    _py24 = y24;
    _py25 = y25;
    _py26 = y26;
    _py27 = y27;
    _px12 = x12;
    _py32 = y32;
    _py34 = y34;
  }

  /// Ends a PRF that [_prefix24] started, with the words [x13] and
  /// [x14] of the address: the other rounds of its block, then the
  /// block of the padding, whose schedule is in the code. Leaves the
  /// value in [_o0] to [_o5].
  void _tail24(int x13, int x14) {
    const int m = _mask32;
    final int y16 = _py16;
    final int x17 = _px17;
    final int y18 = _py18;
    final int x19 = _px19;
    final int y20 = _py20;
    final int y21 = _py21;
    final int y22 = _py22;
    final int y23 = _py23;
    final int y24 = _py24;
    final int y25 = _py25;
    final int y26 = _py26;
    final int y27 = _py27;
    final int x12 = _px12;
    final int y32 = _py32;
    final int y34 = _py34;
    int a = _pa;
    int b = _pb;
    int c = _pc;
    int d = _pd;
    int e = _pe;
    int f = _pf;
    int g = _pg;
    int h = _ph;
    int t, u;
    // round 13
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x80DEB1FE + x13;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    // round 14
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x9BDC06A7 + x14;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    // round 15
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x419BF174;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x14 >>> 17) ^ (x14 << 15) ^ (x14 >>> 19);
    t ^= (x14 << 13) ^ (x14 >>> 10);
    final int x16 = (y16 + t) & m;
    // round 16
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0xE49B69C1 + x16;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    // round 17
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0xEFBE4786 + x17;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x16 >>> 17) ^ (x16 << 15) ^ (x16 >>> 19);
    t ^= (x16 << 13) ^ (x16 >>> 10);
    final int x18 = (y18 + t) & m;
    // round 18
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x0FC19DC6 + x18;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    // round 19
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x240CA1CC + x19;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x18 >>> 17) ^ (x18 << 15) ^ (x18 >>> 19);
    t ^= (x18 << 13) ^ (x18 >>> 10);
    final int x20 = (y20 + t + x13) & m;
    // round 20
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x2DE92C6F + x20;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    final int x21 = (y21 + x14) & m;
    // round 21
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x4A7484AA + x21;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x20 >>> 17) ^ (x20 << 15) ^ (x20 >>> 19);
    t ^= (x20 << 13) ^ (x20 >>> 10);
    final int x22 = (y22 + t) & m;
    // round 22
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x5CB0A9DC + x22;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x21 >>> 17) ^ (x21 << 15) ^ (x21 >>> 19);
    t ^= (x21 << 13) ^ (x21 >>> 10);
    final int x23 = (y23 + t + x16) & m;
    // round 23
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x76F988DA + x23;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x22 >>> 17) ^ (x22 << 15) ^ (x22 >>> 19);
    t ^= (x22 << 13) ^ (x22 >>> 10);
    final int x24 = (y24 + t) & m;
    // round 24
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x983E5152 + x24;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (x23 >>> 17) ^ (x23 << 15) ^ (x23 >>> 19);
    t ^= (x23 << 13) ^ (x23 >>> 10);
    final int x25 = (y25 + t + x18) & m;
    // round 25
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0xA831C66D + x25;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x24 >>> 17) ^ (x24 << 15) ^ (x24 >>> 19);
    t ^= (x24 << 13) ^ (x24 >>> 10);
    final int x26 = (y26 + t) & m;
    // round 26
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0xB00327C8 + x26;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (x25 >>> 17) ^ (x25 << 15) ^ (x25 >>> 19);
    t ^= (x25 << 13) ^ (x25 >>> 10);
    final int x27 = (y27 + t + x20) & m;
    // round 27
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0xBF597FC7 + x27;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x26 >>> 17) ^ (x26 << 15) ^ (x26 >>> 19);
    t ^= (x26 << 13) ^ (x26 >>> 10);
    u = (x13 >>> 7) ^ (x13 << 25) ^ (x13 >>> 18);
    u ^= (x13 << 14) ^ (x13 >>> 3);
    final int x28 = (t + x21 + u + x12) & m;
    // round 28
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0xC6E00BF3 + x28;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x27 >>> 17) ^ (x27 << 15) ^ (x27 >>> 19);
    t ^= (x27 << 13) ^ (x27 >>> 10);
    u = (x14 >>> 7) ^ (x14 << 25) ^ (x14 >>> 18);
    u ^= (x14 << 14) ^ (x14 >>> 3);
    final int x29 = (t + x22 + u + x13) & m;
    // round 29
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0xD5A79147 + x29;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x28 >>> 17) ^ (x28 << 15) ^ (x28 >>> 19);
    t ^= (x28 << 13) ^ (x28 >>> 10);
    final int x30 = (t + x23 + x14 + 0x11002000) & m;
    // round 30
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x06CA6351 + x30;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x29 >>> 17) ^ (x29 << 15) ^ (x29 >>> 19);
    t ^= (x29 << 13) ^ (x29 >>> 10);
    u = (x16 >>> 7) ^ (x16 << 25) ^ (x16 >>> 18);
    u ^= (x16 << 14) ^ (x16 >>> 3);
    final int x31 = (t + x24 + u + 0x80000000) & m;
    // round 31
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x14292967 + x31;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x30 >>> 17) ^ (x30 << 15) ^ (x30 >>> 19);
    t ^= (x30 << 13) ^ (x30 >>> 10);
    final int x32 = (y32 + t + x25 + x16) & m;
    // round 32
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x27B70A85 + x32;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (x31 >>> 17) ^ (x31 << 15) ^ (x31 >>> 19);
    t ^= (x31 << 13) ^ (x31 >>> 10);
    u = (x18 >>> 7) ^ (x18 << 25) ^ (x18 >>> 18);
    u ^= (x18 << 14) ^ (x18 >>> 3);
    final int x33 = (t + x26 + u + x17) & m;
    // round 33
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x2E1B2138 + x33;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x32 >>> 17) ^ (x32 << 15) ^ (x32 >>> 19);
    t ^= (x32 << 13) ^ (x32 >>> 10);
    final int x34 = (y34 + t + x27 + x18) & m;
    // round 34
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x4D2C6DFC + x34;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (x33 >>> 17) ^ (x33 << 15) ^ (x33 >>> 19);
    t ^= (x33 << 13) ^ (x33 >>> 10);
    u = (x20 >>> 7) ^ (x20 << 25) ^ (x20 >>> 18);
    u ^= (x20 << 14) ^ (x20 >>> 3);
    final int x35 = (t + x28 + u + x19) & m;
    // round 35
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x53380D13 + x35;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x34 >>> 17) ^ (x34 << 15) ^ (x34 >>> 19);
    t ^= (x34 << 13) ^ (x34 >>> 10);
    u = (x21 >>> 7) ^ (x21 << 25) ^ (x21 >>> 18);
    u ^= (x21 << 14) ^ (x21 >>> 3);
    final int x36 = (t + x29 + u + x20) & m;
    // round 36
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x650A7354 + x36;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x35 >>> 17) ^ (x35 << 15) ^ (x35 >>> 19);
    t ^= (x35 << 13) ^ (x35 >>> 10);
    u = (x22 >>> 7) ^ (x22 << 25) ^ (x22 >>> 18);
    u ^= (x22 << 14) ^ (x22 >>> 3);
    final int x37 = (t + x30 + u + x21) & m;
    // round 37
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x766A0ABB + x37;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x36 >>> 17) ^ (x36 << 15) ^ (x36 >>> 19);
    t ^= (x36 << 13) ^ (x36 >>> 10);
    u = (x23 >>> 7) ^ (x23 << 25) ^ (x23 >>> 18);
    u ^= (x23 << 14) ^ (x23 >>> 3);
    final int x38 = (t + x31 + u + x22) & m;
    // round 38
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x81C2C92E + x38;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x37 >>> 17) ^ (x37 << 15) ^ (x37 >>> 19);
    t ^= (x37 << 13) ^ (x37 >>> 10);
    u = (x24 >>> 7) ^ (x24 << 25) ^ (x24 >>> 18);
    u ^= (x24 << 14) ^ (x24 >>> 3);
    final int x39 = (t + x32 + u + x23) & m;
    // round 39
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x92722C85 + x39;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x38 >>> 17) ^ (x38 << 15) ^ (x38 >>> 19);
    t ^= (x38 << 13) ^ (x38 >>> 10);
    u = (x25 >>> 7) ^ (x25 << 25) ^ (x25 >>> 18);
    u ^= (x25 << 14) ^ (x25 >>> 3);
    final int x40 = (t + x33 + u + x24) & m;
    // round 40
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0xA2BFE8A1 + x40;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (x39 >>> 17) ^ (x39 << 15) ^ (x39 >>> 19);
    t ^= (x39 << 13) ^ (x39 >>> 10);
    u = (x26 >>> 7) ^ (x26 << 25) ^ (x26 >>> 18);
    u ^= (x26 << 14) ^ (x26 >>> 3);
    final int x41 = (t + x34 + u + x25) & m;
    // round 41
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0xA81A664B + x41;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x40 >>> 17) ^ (x40 << 15) ^ (x40 >>> 19);
    t ^= (x40 << 13) ^ (x40 >>> 10);
    u = (x27 >>> 7) ^ (x27 << 25) ^ (x27 >>> 18);
    u ^= (x27 << 14) ^ (x27 >>> 3);
    final int x42 = (t + x35 + u + x26) & m;
    // round 42
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0xC24B8B70 + x42;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (x41 >>> 17) ^ (x41 << 15) ^ (x41 >>> 19);
    t ^= (x41 << 13) ^ (x41 >>> 10);
    u = (x28 >>> 7) ^ (x28 << 25) ^ (x28 >>> 18);
    u ^= (x28 << 14) ^ (x28 >>> 3);
    final int x43 = (t + x36 + u + x27) & m;
    // round 43
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0xC76C51A3 + x43;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x42 >>> 17) ^ (x42 << 15) ^ (x42 >>> 19);
    t ^= (x42 << 13) ^ (x42 >>> 10);
    u = (x29 >>> 7) ^ (x29 << 25) ^ (x29 >>> 18);
    u ^= (x29 << 14) ^ (x29 >>> 3);
    final int x44 = (t + x37 + u + x28) & m;
    // round 44
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0xD192E819 + x44;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x43 >>> 17) ^ (x43 << 15) ^ (x43 >>> 19);
    t ^= (x43 << 13) ^ (x43 >>> 10);
    u = (x30 >>> 7) ^ (x30 << 25) ^ (x30 >>> 18);
    u ^= (x30 << 14) ^ (x30 >>> 3);
    final int x45 = (t + x38 + u + x29) & m;
    // round 45
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0xD6990624 + x45;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x44 >>> 17) ^ (x44 << 15) ^ (x44 >>> 19);
    t ^= (x44 << 13) ^ (x44 >>> 10);
    u = (x31 >>> 7) ^ (x31 << 25) ^ (x31 >>> 18);
    u ^= (x31 << 14) ^ (x31 >>> 3);
    final int x46 = (t + x39 + u + x30) & m;
    // round 46
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0xF40E3585 + x46;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x45 >>> 17) ^ (x45 << 15) ^ (x45 >>> 19);
    t ^= (x45 << 13) ^ (x45 >>> 10);
    u = (x32 >>> 7) ^ (x32 << 25) ^ (x32 >>> 18);
    u ^= (x32 << 14) ^ (x32 >>> 3);
    final int x47 = (t + x40 + u + x31) & m;
    // round 47
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x106AA070 + x47;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x46 >>> 17) ^ (x46 << 15) ^ (x46 >>> 19);
    t ^= (x46 << 13) ^ (x46 >>> 10);
    u = (x33 >>> 7) ^ (x33 << 25) ^ (x33 >>> 18);
    u ^= (x33 << 14) ^ (x33 >>> 3);
    final int x48 = (t + x41 + u + x32) & m;
    // round 48
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x19A4C116 + x48;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (x47 >>> 17) ^ (x47 << 15) ^ (x47 >>> 19);
    t ^= (x47 << 13) ^ (x47 >>> 10);
    u = (x34 >>> 7) ^ (x34 << 25) ^ (x34 >>> 18);
    u ^= (x34 << 14) ^ (x34 >>> 3);
    final int x49 = (t + x42 + u + x33) & m;
    // round 49
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x1E376C08 + x49;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x48 >>> 17) ^ (x48 << 15) ^ (x48 >>> 19);
    t ^= (x48 << 13) ^ (x48 >>> 10);
    u = (x35 >>> 7) ^ (x35 << 25) ^ (x35 >>> 18);
    u ^= (x35 << 14) ^ (x35 >>> 3);
    final int x50 = (t + x43 + u + x34) & m;
    // round 50
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x2748774C + x50;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (x49 >>> 17) ^ (x49 << 15) ^ (x49 >>> 19);
    t ^= (x49 << 13) ^ (x49 >>> 10);
    u = (x36 >>> 7) ^ (x36 << 25) ^ (x36 >>> 18);
    u ^= (x36 << 14) ^ (x36 >>> 3);
    final int x51 = (t + x44 + u + x35) & m;
    // round 51
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x34B0BCB5 + x51;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x50 >>> 17) ^ (x50 << 15) ^ (x50 >>> 19);
    t ^= (x50 << 13) ^ (x50 >>> 10);
    u = (x37 >>> 7) ^ (x37 << 25) ^ (x37 >>> 18);
    u ^= (x37 << 14) ^ (x37 >>> 3);
    final int x52 = (t + x45 + u + x36) & m;
    // round 52
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x391C0CB3 + x52;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x51 >>> 17) ^ (x51 << 15) ^ (x51 >>> 19);
    t ^= (x51 << 13) ^ (x51 >>> 10);
    u = (x38 >>> 7) ^ (x38 << 25) ^ (x38 >>> 18);
    u ^= (x38 << 14) ^ (x38 >>> 3);
    final int x53 = (t + x46 + u + x37) & m;
    // round 53
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x4ED8AA4A + x53;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x52 >>> 17) ^ (x52 << 15) ^ (x52 >>> 19);
    t ^= (x52 << 13) ^ (x52 >>> 10);
    u = (x39 >>> 7) ^ (x39 << 25) ^ (x39 >>> 18);
    u ^= (x39 << 14) ^ (x39 >>> 3);
    final int x54 = (t + x47 + u + x38) & m;
    // round 54
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x5B9CCA4F + x54;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x53 >>> 17) ^ (x53 << 15) ^ (x53 >>> 19);
    t ^= (x53 << 13) ^ (x53 >>> 10);
    u = (x40 >>> 7) ^ (x40 << 25) ^ (x40 >>> 18);
    u ^= (x40 << 14) ^ (x40 >>> 3);
    final int x55 = (t + x48 + u + x39) & m;
    // round 55
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x682E6FF3 + x55;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x54 >>> 17) ^ (x54 << 15) ^ (x54 >>> 19);
    t ^= (x54 << 13) ^ (x54 >>> 10);
    u = (x41 >>> 7) ^ (x41 << 25) ^ (x41 >>> 18);
    u ^= (x41 << 14) ^ (x41 >>> 3);
    final int x56 = (t + x49 + u + x40) & m;
    // round 56
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x748F82EE + x56;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (x55 >>> 17) ^ (x55 << 15) ^ (x55 >>> 19);
    t ^= (x55 << 13) ^ (x55 >>> 10);
    u = (x42 >>> 7) ^ (x42 << 25) ^ (x42 >>> 18);
    u ^= (x42 << 14) ^ (x42 >>> 3);
    final int x57 = (t + x50 + u + x41) & m;
    // round 57
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x78A5636F + x57;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x56 >>> 17) ^ (x56 << 15) ^ (x56 >>> 19);
    t ^= (x56 << 13) ^ (x56 >>> 10);
    u = (x43 >>> 7) ^ (x43 << 25) ^ (x43 >>> 18);
    u ^= (x43 << 14) ^ (x43 >>> 3);
    final int x58 = (t + x51 + u + x42) & m;
    // round 58
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x84C87814 + x58;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (x57 >>> 17) ^ (x57 << 15) ^ (x57 >>> 19);
    t ^= (x57 << 13) ^ (x57 >>> 10);
    u = (x44 >>> 7) ^ (x44 << 25) ^ (x44 >>> 18);
    u ^= (x44 << 14) ^ (x44 >>> 3);
    final int x59 = (t + x52 + u + x43) & m;
    // round 59
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x8CC70208 + x59;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x58 >>> 17) ^ (x58 << 15) ^ (x58 >>> 19);
    t ^= (x58 << 13) ^ (x58 >>> 10);
    u = (x45 >>> 7) ^ (x45 << 25) ^ (x45 >>> 18);
    u ^= (x45 << 14) ^ (x45 >>> 3);
    final int x60 = (t + x53 + u + x44) & m;
    // round 60
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x90BEFFFA + x60;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x59 >>> 17) ^ (x59 << 15) ^ (x59 >>> 19);
    t ^= (x59 << 13) ^ (x59 >>> 10);
    u = (x46 >>> 7) ^ (x46 << 25) ^ (x46 >>> 18);
    u ^= (x46 << 14) ^ (x46 >>> 3);
    final int x61 = (t + x54 + u + x45) & m;
    // round 61
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0xA4506CEB + x61;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x60 >>> 17) ^ (x60 << 15) ^ (x60 >>> 19);
    t ^= (x60 << 13) ^ (x60 >>> 10);
    u = (x47 >>> 7) ^ (x47 << 25) ^ (x47 >>> 18);
    u ^= (x47 << 14) ^ (x47 >>> 3);
    final int x62 = (t + x55 + u + x46) & m;
    // round 62
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0xBEF9A3F7 + x62;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x61 >>> 17) ^ (x61 << 15) ^ (x61 >>> 19);
    t ^= (x61 << 13) ^ (x61 >>> 10);
    u = (x48 >>> 7) ^ (x48 << 25) ^ (x48 >>> 18);
    u ^= (x48 << 14) ^ (x48 >>> 3);
    final int x63 = (t + x56 + u + x47) & m;
    // round 63
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0xC67178F2 + x63;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    a = (a + 0x6A09E667) & m;
    b = (b + 0xBB67AE85) & m;
    c = (c + 0x3C6EF372) & m;
    d = (d + 0xA54FF53A) & m;
    e = (e + 0x510E527F) & m;
    f = (f + 0x9B05688C) & m;
    g = (g + 0x1F83D9AB) & m;
    h = (h + 0x5BE0CD19) & m;
    final int s0 = a, s1 = b, s2 = c, s3 = d;
    final int s4 = e, s5 = f;
    // round 0
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x428A2F98;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    // round 1
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x71374491;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    // round 2
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0xB5C0FBCF;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    // round 3
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0xE9B5DBA5;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    // round 4
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x3956C25B;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    // round 5
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x59F111F1;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    // round 6
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x923F82A4;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    // round 7
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0xAB1C5ED5;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    // round 8
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0xD807AA98;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    // round 9
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x12835B01;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    // round 10
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x243185BE;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    // round 11
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x550C7DC3;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    // round 12
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x72BE5D74;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    // round 13
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x80DEB1FE;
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
    t += a + (h ^ (f & (g ^ h))) + 0xC19BF354;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    // round 16
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0xE49B69C1;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    // round 17
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0xF08A4786;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    // round 18
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x0FC19DC6;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    // round 19
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0xA40CD54B;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    // round 20
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x2DE92C6F;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    // round 21
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x6A64B4B6;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    // round 22
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x5CB0ABBC;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    // round 23
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x94F9F8E4;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    // round 24
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x99D65152;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    // round 25
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0xDE359349;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    // round 26
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x3003C246;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    // round 27
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x5F519CF9;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    // round 28
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x4520CC25;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    // round 29
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0xE2C0752B;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    // round 30
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x5D43B472;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    // round 31
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x834EEC5E;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    // round 32
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0xE0740F3B;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    // round 33
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x08264EBC;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    // round 34
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0xF3E8153F;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    // round 35
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x44BD7553;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    // round 36
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x31464238;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    // round 37
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0xC65F93CF;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    // round 38
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x9B8508CF;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    // round 39
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0xDF1B2511;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    // round 40
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x242168FD;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    // round 41
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0xB3BE12E4;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    // round 42
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x95636B8C;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    // round 43
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x32B5901D;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    // round 44
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x9D42966D;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    // round 45
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0xD2886143;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    // round 46
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x4D89BE8D;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    // round 47
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x831051CF;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    // round 48
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x6D4D313E;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    // round 49
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0xB43E621A;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    // round 50
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x3516C27F;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    // round 51
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0xBB7AA916;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    // round 52
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x3168154F;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    // round 53
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x92CA8427;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    // round 54
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x9C980946;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    // round 55
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0xA97FA1EA;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    // round 56
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x5CF2E02B;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    // round 57
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x2CB05F0F;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    // round 58
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x59CEC5DC;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    // round 59
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x6E5D2FD5;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    // round 60
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x86168509;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    // round 61
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0xAE81C0E0;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    // round 62
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x68C7D2B6;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    // round 63
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0xEBD979A7;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    _o0 = (s0 + a) & m;
    _o1 = (s1 + b) & m;
    _o2 = (s2 + c) & m;
    _o3 = (s3 + d) & m;
    _o4 = (s4 + e) & m;
    _o5 = (s5 + f) & m;
  }

  /// F with hash values of 24 bytes: one block of the key, [x1] to
  /// [x6], the value under its mask, [x7] to [x12], and the padding.
  /// Leaves the value in [_h0] to [_h5].
  void _f24(
    int x1,
    int x2,
    int x3,
    int x4,
    int x5,
    int x6,
    int x7,
    int x8,
    int x9,
    int x10,
    int x11,
    int x12,
  ) {
    const int m = _mask32;
    int a, b, c, d, e, f, g, h;
    int t, u;
    a = 0x6A09E667;
    b = 0xBB67AE85;
    c = 0x3C6EF372;
    d = 0x98C7E2A2;
    e = 0x510E527F;
    f = 0x9B05688C;
    g = 0x1F83D9AB;
    h = 0xFC08884D;
    // round 1
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x71374491 + x1;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    // round 2
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0xB5C0FBCF + x2;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    // round 3
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0xE9B5DBA5 + x3;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    // round 4
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x3956C25B + x4;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    // round 5
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x59F111F1 + x5;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    // round 6
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x923F82A4 + x6;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    // round 7
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0xAB1C5ED5 + x7;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    // round 8
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0xD807AA98 + x8;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    // round 9
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x12835B01 + x9;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    // round 10
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x243185BE + x10;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    // round 11
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x550C7DC3 + x11;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    // round 12
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x72BE5D74 + x12;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    // round 13
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x00DEB1FE;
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
    t += a + (h ^ (f & (g ^ h))) + 0xC19BF314;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x1 >>> 7) ^ (x1 << 25) ^ (x1 >>> 18);
    t ^= (x1 << 14) ^ (x1 >>> 3);
    final int x16 = (x9 + t) & m;
    // round 16
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0xE49B69C1 + x16;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (x2 >>> 7) ^ (x2 << 25) ^ (x2 >>> 18);
    t ^= (x2 << 14) ^ (x2 >>> 3);
    final int x17 = (x10 + t + x1 + 0x00E40000) & m;
    // round 17
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0xEFBE4786 + x17;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x16 >>> 17) ^ (x16 << 15) ^ (x16 >>> 19);
    t ^= (x16 << 13) ^ (x16 >>> 10);
    u = (x3 >>> 7) ^ (x3 << 25) ^ (x3 >>> 18);
    u ^= (x3 << 14) ^ (x3 >>> 3);
    final int x18 = (t + x11 + u + x2) & m;
    // round 18
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x0FC19DC6 + x18;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (x17 >>> 17) ^ (x17 << 15) ^ (x17 >>> 19);
    t ^= (x17 << 13) ^ (x17 >>> 10);
    u = (x4 >>> 7) ^ (x4 << 25) ^ (x4 >>> 18);
    u ^= (x4 << 14) ^ (x4 >>> 3);
    final int x19 = (t + x12 + u + x3) & m;
    // round 19
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x240CA1CC + x19;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x18 >>> 17) ^ (x18 << 15) ^ (x18 >>> 19);
    t ^= (x18 << 13) ^ (x18 >>> 10);
    u = (x5 >>> 7) ^ (x5 << 25) ^ (x5 >>> 18);
    u ^= (x5 << 14) ^ (x5 >>> 3);
    final int x20 = (t + u + x4 + 0x80000000) & m;
    // round 20
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x2DE92C6F + x20;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x19 >>> 17) ^ (x19 << 15) ^ (x19 >>> 19);
    t ^= (x19 << 13) ^ (x19 >>> 10);
    u = (x6 >>> 7) ^ (x6 << 25) ^ (x6 >>> 18);
    u ^= (x6 << 14) ^ (x6 >>> 3);
    final int x21 = (t + u + x5) & m;
    // round 21
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x4A7484AA + x21;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x20 >>> 17) ^ (x20 << 15) ^ (x20 >>> 19);
    t ^= (x20 << 13) ^ (x20 >>> 10);
    u = (x7 >>> 7) ^ (x7 << 25) ^ (x7 >>> 18);
    u ^= (x7 << 14) ^ (x7 >>> 3);
    final int x22 = (t + u + x6 + 0x000001A0) & m;
    // round 22
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x5CB0A9DC + x22;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x21 >>> 17) ^ (x21 << 15) ^ (x21 >>> 19);
    t ^= (x21 << 13) ^ (x21 >>> 10);
    u = (x8 >>> 7) ^ (x8 << 25) ^ (x8 >>> 18);
    u ^= (x8 << 14) ^ (x8 >>> 3);
    final int x23 = (t + x16 + u + x7) & m;
    // round 23
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x76F988DA + x23;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x22 >>> 17) ^ (x22 << 15) ^ (x22 >>> 19);
    t ^= (x22 << 13) ^ (x22 >>> 10);
    u = (x9 >>> 7) ^ (x9 << 25) ^ (x9 >>> 18);
    u ^= (x9 << 14) ^ (x9 >>> 3);
    final int x24 = (t + x17 + u + x8) & m;
    // round 24
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x983E5152 + x24;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (x23 >>> 17) ^ (x23 << 15) ^ (x23 >>> 19);
    t ^= (x23 << 13) ^ (x23 >>> 10);
    u = (x10 >>> 7) ^ (x10 << 25) ^ (x10 >>> 18);
    u ^= (x10 << 14) ^ (x10 >>> 3);
    final int x25 = (t + x18 + u + x9) & m;
    // round 25
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0xA831C66D + x25;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x24 >>> 17) ^ (x24 << 15) ^ (x24 >>> 19);
    t ^= (x24 << 13) ^ (x24 >>> 10);
    u = (x11 >>> 7) ^ (x11 << 25) ^ (x11 >>> 18);
    u ^= (x11 << 14) ^ (x11 >>> 3);
    final int x26 = (t + x19 + u + x10) & m;
    // round 26
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0xB00327C8 + x26;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (x25 >>> 17) ^ (x25 << 15) ^ (x25 >>> 19);
    t ^= (x25 << 13) ^ (x25 >>> 10);
    u = (x12 >>> 7) ^ (x12 << 25) ^ (x12 >>> 18);
    u ^= (x12 << 14) ^ (x12 >>> 3);
    final int x27 = (t + x20 + u + x11) & m;
    // round 27
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0xBF597FC7 + x27;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x26 >>> 17) ^ (x26 << 15) ^ (x26 >>> 19);
    t ^= (x26 << 13) ^ (x26 >>> 10);
    final int x28 = (t + x21 + x12 + 0x11002000) & m;
    // round 28
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0xC6E00BF3 + x28;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x27 >>> 17) ^ (x27 << 15) ^ (x27 >>> 19);
    t ^= (x27 << 13) ^ (x27 >>> 10);
    final int x29 = (t + x22 + 0x80000000) & m;
    // round 29
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0xD5A79147 + x29;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x28 >>> 17) ^ (x28 << 15) ^ (x28 >>> 19);
    t ^= (x28 << 13) ^ (x28 >>> 10);
    final int x30 = (t + x23 + 0x40680037) & m;
    // round 30
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x06CA6351 + x30;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x29 >>> 17) ^ (x29 << 15) ^ (x29 >>> 19);
    t ^= (x29 << 13) ^ (x29 >>> 10);
    u = (x16 >>> 7) ^ (x16 << 25) ^ (x16 >>> 18);
    u ^= (x16 << 14) ^ (x16 >>> 3);
    final int x31 = (t + x24 + u + 0x000001A0) & m;
    // round 31
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x14292967 + x31;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x30 >>> 17) ^ (x30 << 15) ^ (x30 >>> 19);
    t ^= (x30 << 13) ^ (x30 >>> 10);
    u = (x17 >>> 7) ^ (x17 << 25) ^ (x17 >>> 18);
    u ^= (x17 << 14) ^ (x17 >>> 3);
    final int x32 = (t + x25 + u + x16) & m;
    // round 32
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x27B70A85 + x32;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (x31 >>> 17) ^ (x31 << 15) ^ (x31 >>> 19);
    t ^= (x31 << 13) ^ (x31 >>> 10);
    u = (x18 >>> 7) ^ (x18 << 25) ^ (x18 >>> 18);
    u ^= (x18 << 14) ^ (x18 >>> 3);
    final int x33 = (t + x26 + u + x17) & m;
    // round 33
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x2E1B2138 + x33;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x32 >>> 17) ^ (x32 << 15) ^ (x32 >>> 19);
    t ^= (x32 << 13) ^ (x32 >>> 10);
    u = (x19 >>> 7) ^ (x19 << 25) ^ (x19 >>> 18);
    u ^= (x19 << 14) ^ (x19 >>> 3);
    final int x34 = (t + x27 + u + x18) & m;
    // round 34
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x4D2C6DFC + x34;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (x33 >>> 17) ^ (x33 << 15) ^ (x33 >>> 19);
    t ^= (x33 << 13) ^ (x33 >>> 10);
    u = (x20 >>> 7) ^ (x20 << 25) ^ (x20 >>> 18);
    u ^= (x20 << 14) ^ (x20 >>> 3);
    final int x35 = (t + x28 + u + x19) & m;
    // round 35
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x53380D13 + x35;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x34 >>> 17) ^ (x34 << 15) ^ (x34 >>> 19);
    t ^= (x34 << 13) ^ (x34 >>> 10);
    u = (x21 >>> 7) ^ (x21 << 25) ^ (x21 >>> 18);
    u ^= (x21 << 14) ^ (x21 >>> 3);
    final int x36 = (t + x29 + u + x20) & m;
    // round 36
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x650A7354 + x36;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x35 >>> 17) ^ (x35 << 15) ^ (x35 >>> 19);
    t ^= (x35 << 13) ^ (x35 >>> 10);
    u = (x22 >>> 7) ^ (x22 << 25) ^ (x22 >>> 18);
    u ^= (x22 << 14) ^ (x22 >>> 3);
    final int x37 = (t + x30 + u + x21) & m;
    // round 37
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x766A0ABB + x37;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x36 >>> 17) ^ (x36 << 15) ^ (x36 >>> 19);
    t ^= (x36 << 13) ^ (x36 >>> 10);
    u = (x23 >>> 7) ^ (x23 << 25) ^ (x23 >>> 18);
    u ^= (x23 << 14) ^ (x23 >>> 3);
    final int x38 = (t + x31 + u + x22) & m;
    // round 38
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x81C2C92E + x38;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x37 >>> 17) ^ (x37 << 15) ^ (x37 >>> 19);
    t ^= (x37 << 13) ^ (x37 >>> 10);
    u = (x24 >>> 7) ^ (x24 << 25) ^ (x24 >>> 18);
    u ^= (x24 << 14) ^ (x24 >>> 3);
    final int x39 = (t + x32 + u + x23) & m;
    // round 39
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x92722C85 + x39;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x38 >>> 17) ^ (x38 << 15) ^ (x38 >>> 19);
    t ^= (x38 << 13) ^ (x38 >>> 10);
    u = (x25 >>> 7) ^ (x25 << 25) ^ (x25 >>> 18);
    u ^= (x25 << 14) ^ (x25 >>> 3);
    final int x40 = (t + x33 + u + x24) & m;
    // round 40
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0xA2BFE8A1 + x40;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (x39 >>> 17) ^ (x39 << 15) ^ (x39 >>> 19);
    t ^= (x39 << 13) ^ (x39 >>> 10);
    u = (x26 >>> 7) ^ (x26 << 25) ^ (x26 >>> 18);
    u ^= (x26 << 14) ^ (x26 >>> 3);
    final int x41 = (t + x34 + u + x25) & m;
    // round 41
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0xA81A664B + x41;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x40 >>> 17) ^ (x40 << 15) ^ (x40 >>> 19);
    t ^= (x40 << 13) ^ (x40 >>> 10);
    u = (x27 >>> 7) ^ (x27 << 25) ^ (x27 >>> 18);
    u ^= (x27 << 14) ^ (x27 >>> 3);
    final int x42 = (t + x35 + u + x26) & m;
    // round 42
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0xC24B8B70 + x42;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (x41 >>> 17) ^ (x41 << 15) ^ (x41 >>> 19);
    t ^= (x41 << 13) ^ (x41 >>> 10);
    u = (x28 >>> 7) ^ (x28 << 25) ^ (x28 >>> 18);
    u ^= (x28 << 14) ^ (x28 >>> 3);
    final int x43 = (t + x36 + u + x27) & m;
    // round 43
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0xC76C51A3 + x43;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x42 >>> 17) ^ (x42 << 15) ^ (x42 >>> 19);
    t ^= (x42 << 13) ^ (x42 >>> 10);
    u = (x29 >>> 7) ^ (x29 << 25) ^ (x29 >>> 18);
    u ^= (x29 << 14) ^ (x29 >>> 3);
    final int x44 = (t + x37 + u + x28) & m;
    // round 44
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0xD192E819 + x44;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x43 >>> 17) ^ (x43 << 15) ^ (x43 >>> 19);
    t ^= (x43 << 13) ^ (x43 >>> 10);
    u = (x30 >>> 7) ^ (x30 << 25) ^ (x30 >>> 18);
    u ^= (x30 << 14) ^ (x30 >>> 3);
    final int x45 = (t + x38 + u + x29) & m;
    // round 45
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0xD6990624 + x45;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x44 >>> 17) ^ (x44 << 15) ^ (x44 >>> 19);
    t ^= (x44 << 13) ^ (x44 >>> 10);
    u = (x31 >>> 7) ^ (x31 << 25) ^ (x31 >>> 18);
    u ^= (x31 << 14) ^ (x31 >>> 3);
    final int x46 = (t + x39 + u + x30) & m;
    // round 46
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0xF40E3585 + x46;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x45 >>> 17) ^ (x45 << 15) ^ (x45 >>> 19);
    t ^= (x45 << 13) ^ (x45 >>> 10);
    u = (x32 >>> 7) ^ (x32 << 25) ^ (x32 >>> 18);
    u ^= (x32 << 14) ^ (x32 >>> 3);
    final int x47 = (t + x40 + u + x31) & m;
    // round 47
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x106AA070 + x47;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x46 >>> 17) ^ (x46 << 15) ^ (x46 >>> 19);
    t ^= (x46 << 13) ^ (x46 >>> 10);
    u = (x33 >>> 7) ^ (x33 << 25) ^ (x33 >>> 18);
    u ^= (x33 << 14) ^ (x33 >>> 3);
    final int x48 = (t + x41 + u + x32) & m;
    // round 48
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x19A4C116 + x48;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (x47 >>> 17) ^ (x47 << 15) ^ (x47 >>> 19);
    t ^= (x47 << 13) ^ (x47 >>> 10);
    u = (x34 >>> 7) ^ (x34 << 25) ^ (x34 >>> 18);
    u ^= (x34 << 14) ^ (x34 >>> 3);
    final int x49 = (t + x42 + u + x33) & m;
    // round 49
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x1E376C08 + x49;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x48 >>> 17) ^ (x48 << 15) ^ (x48 >>> 19);
    t ^= (x48 << 13) ^ (x48 >>> 10);
    u = (x35 >>> 7) ^ (x35 << 25) ^ (x35 >>> 18);
    u ^= (x35 << 14) ^ (x35 >>> 3);
    final int x50 = (t + x43 + u + x34) & m;
    // round 50
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x2748774C + x50;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (x49 >>> 17) ^ (x49 << 15) ^ (x49 >>> 19);
    t ^= (x49 << 13) ^ (x49 >>> 10);
    u = (x36 >>> 7) ^ (x36 << 25) ^ (x36 >>> 18);
    u ^= (x36 << 14) ^ (x36 >>> 3);
    final int x51 = (t + x44 + u + x35) & m;
    // round 51
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x34B0BCB5 + x51;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x50 >>> 17) ^ (x50 << 15) ^ (x50 >>> 19);
    t ^= (x50 << 13) ^ (x50 >>> 10);
    u = (x37 >>> 7) ^ (x37 << 25) ^ (x37 >>> 18);
    u ^= (x37 << 14) ^ (x37 >>> 3);
    final int x52 = (t + x45 + u + x36) & m;
    // round 52
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x391C0CB3 + x52;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x51 >>> 17) ^ (x51 << 15) ^ (x51 >>> 19);
    t ^= (x51 << 13) ^ (x51 >>> 10);
    u = (x38 >>> 7) ^ (x38 << 25) ^ (x38 >>> 18);
    u ^= (x38 << 14) ^ (x38 >>> 3);
    final int x53 = (t + x46 + u + x37) & m;
    // round 53
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x4ED8AA4A + x53;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x52 >>> 17) ^ (x52 << 15) ^ (x52 >>> 19);
    t ^= (x52 << 13) ^ (x52 >>> 10);
    u = (x39 >>> 7) ^ (x39 << 25) ^ (x39 >>> 18);
    u ^= (x39 << 14) ^ (x39 >>> 3);
    final int x54 = (t + x47 + u + x38) & m;
    // round 54
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x5B9CCA4F + x54;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x53 >>> 17) ^ (x53 << 15) ^ (x53 >>> 19);
    t ^= (x53 << 13) ^ (x53 >>> 10);
    u = (x40 >>> 7) ^ (x40 << 25) ^ (x40 >>> 18);
    u ^= (x40 << 14) ^ (x40 >>> 3);
    final int x55 = (t + x48 + u + x39) & m;
    // round 55
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x682E6FF3 + x55;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (x54 >>> 17) ^ (x54 << 15) ^ (x54 >>> 19);
    t ^= (x54 << 13) ^ (x54 >>> 10);
    u = (x41 >>> 7) ^ (x41 << 25) ^ (x41 >>> 18);
    u ^= (x41 << 14) ^ (x41 >>> 3);
    final int x56 = (t + x49 + u + x40) & m;
    // round 56
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x748F82EE + x56;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (x55 >>> 17) ^ (x55 << 15) ^ (x55 >>> 19);
    t ^= (x55 << 13) ^ (x55 >>> 10);
    u = (x42 >>> 7) ^ (x42 << 25) ^ (x42 >>> 18);
    u ^= (x42 << 14) ^ (x42 >>> 3);
    final int x57 = (t + x50 + u + x41) & m;
    // round 57
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x78A5636F + x57;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (x56 >>> 17) ^ (x56 << 15) ^ (x56 >>> 19);
    t ^= (x56 << 13) ^ (x56 >>> 10);
    u = (x43 >>> 7) ^ (x43 << 25) ^ (x43 >>> 18);
    u ^= (x43 << 14) ^ (x43 >>> 3);
    final int x58 = (t + x51 + u + x42) & m;
    // round 58
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x84C87814 + x58;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (x57 >>> 17) ^ (x57 << 15) ^ (x57 >>> 19);
    t ^= (x57 << 13) ^ (x57 >>> 10);
    u = (x44 >>> 7) ^ (x44 << 25) ^ (x44 >>> 18);
    u ^= (x44 << 14) ^ (x44 >>> 3);
    final int x59 = (t + x52 + u + x43) & m;
    // round 59
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x8CC70208 + x59;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (x58 >>> 17) ^ (x58 << 15) ^ (x58 >>> 19);
    t ^= (x58 << 13) ^ (x58 >>> 10);
    u = (x45 >>> 7) ^ (x45 << 25) ^ (x45 >>> 18);
    u ^= (x45 << 14) ^ (x45 >>> 3);
    final int x60 = (t + x53 + u + x44) & m;
    // round 60
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x90BEFFFA + x60;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (x59 >>> 17) ^ (x59 << 15) ^ (x59 >>> 19);
    t ^= (x59 << 13) ^ (x59 >>> 10);
    u = (x46 >>> 7) ^ (x46 << 25) ^ (x46 >>> 18);
    u ^= (x46 << 14) ^ (x46 >>> 3);
    final int x61 = (t + x54 + u + x45) & m;
    // round 61
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0xA4506CEB + x61;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (x60 >>> 17) ^ (x60 << 15) ^ (x60 >>> 19);
    t ^= (x60 << 13) ^ (x60 >>> 10);
    u = (x47 >>> 7) ^ (x47 << 25) ^ (x47 >>> 18);
    u ^= (x47 << 14) ^ (x47 >>> 3);
    final int x62 = (t + x55 + u + x46) & m;
    // round 62
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0xBEF9A3F7 + x62;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (x61 >>> 17) ^ (x61 << 15) ^ (x61 >>> 19);
    t ^= (x61 << 13) ^ (x61 >>> 10);
    u = (x48 >>> 7) ^ (x48 << 25) ^ (x48 >>> 18);
    u ^= (x48 << 14) ^ (x48 >>> 3);
    final int x63 = (t + x56 + u + x47) & m;
    // round 63
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0xC67178F2 + x63;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    _h0 = (a + 0x6A09E667) & m;
    _h1 = (b + 0xBB67AE85) & m;
    _h2 = (c + 0x3C6EF372) & m;
    _h3 = (d + 0xA54FF53A) & m;
    _h4 = (e + 0x510E527F) & m;
    _h5 = (f + 0x9B05688C) & m;
  }

  /// Takes a block of 16 words into the chaining state.
  void _block(
    int w0,
    int w1,
    int w2,
    int w3,
    int w4,
    int w5,
    int w6,
    int w7,
    int w8,
    int w9,
    int wa,
    int wb,
    int wc,
    int wd,
    int we,
    int wf,
  ) {
    const int m = _mask32;
    int a = _h0, b = _h1, c = _h2, d = _h3;
    int e = _h4, f = _h5, g = _h6, h = _h7;
    int t, x;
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
    t += b + (a ^ (g & (h ^ a))) + 0x9BDC06A7 + we;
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
    t = (we >>> 17) ^ (we << 15) ^ (we >>> 19);
    t ^= (we << 13) ^ (we >>> 10);
    x = (w1 >>> 7) ^ (w1 << 25) ^ (w1 >>> 18);
    x ^= (w1 << 14) ^ (w1 >>> 3);
    w0 = (w0 + t + w9 + x) & m;
    // round 16
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0xE49B69C1 + w0;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (wf >>> 17) ^ (wf << 15) ^ (wf >>> 19);
    t ^= (wf << 13) ^ (wf >>> 10);
    x = (w2 >>> 7) ^ (w2 << 25) ^ (w2 >>> 18);
    x ^= (w2 << 14) ^ (w2 >>> 3);
    w1 = (w1 + t + wa + x) & m;
    // round 17
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0xEFBE4786 + w1;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (w0 >>> 17) ^ (w0 << 15) ^ (w0 >>> 19);
    t ^= (w0 << 13) ^ (w0 >>> 10);
    x = (w3 >>> 7) ^ (w3 << 25) ^ (w3 >>> 18);
    x ^= (w3 << 14) ^ (w3 >>> 3);
    w2 = (w2 + t + wb + x) & m;
    // round 18
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x0FC19DC6 + w2;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (w1 >>> 17) ^ (w1 << 15) ^ (w1 >>> 19);
    t ^= (w1 << 13) ^ (w1 >>> 10);
    x = (w4 >>> 7) ^ (w4 << 25) ^ (w4 >>> 18);
    x ^= (w4 << 14) ^ (w4 >>> 3);
    w3 = (w3 + t + wc + x) & m;
    // round 19
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x240CA1CC + w3;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (w2 >>> 17) ^ (w2 << 15) ^ (w2 >>> 19);
    t ^= (w2 << 13) ^ (w2 >>> 10);
    x = (w5 >>> 7) ^ (w5 << 25) ^ (w5 >>> 18);
    x ^= (w5 << 14) ^ (w5 >>> 3);
    w4 = (w4 + t + wd + x) & m;
    // round 20
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x2DE92C6F + w4;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (w3 >>> 17) ^ (w3 << 15) ^ (w3 >>> 19);
    t ^= (w3 << 13) ^ (w3 >>> 10);
    x = (w6 >>> 7) ^ (w6 << 25) ^ (w6 >>> 18);
    x ^= (w6 << 14) ^ (w6 >>> 3);
    w5 = (w5 + t + we + x) & m;
    // round 21
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x4A7484AA + w5;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (w4 >>> 17) ^ (w4 << 15) ^ (w4 >>> 19);
    t ^= (w4 << 13) ^ (w4 >>> 10);
    x = (w7 >>> 7) ^ (w7 << 25) ^ (w7 >>> 18);
    x ^= (w7 << 14) ^ (w7 >>> 3);
    w6 = (w6 + t + wf + x) & m;
    // round 22
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x5CB0A9DC + w6;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (w5 >>> 17) ^ (w5 << 15) ^ (w5 >>> 19);
    t ^= (w5 << 13) ^ (w5 >>> 10);
    x = (w8 >>> 7) ^ (w8 << 25) ^ (w8 >>> 18);
    x ^= (w8 << 14) ^ (w8 >>> 3);
    w7 = (w7 + t + w0 + x) & m;
    // round 23
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x76F988DA + w7;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (w6 >>> 17) ^ (w6 << 15) ^ (w6 >>> 19);
    t ^= (w6 << 13) ^ (w6 >>> 10);
    x = (w9 >>> 7) ^ (w9 << 25) ^ (w9 >>> 18);
    x ^= (w9 << 14) ^ (w9 >>> 3);
    w8 = (w8 + t + w1 + x) & m;
    // round 24
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x983E5152 + w8;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (w7 >>> 17) ^ (w7 << 15) ^ (w7 >>> 19);
    t ^= (w7 << 13) ^ (w7 >>> 10);
    x = (wa >>> 7) ^ (wa << 25) ^ (wa >>> 18);
    x ^= (wa << 14) ^ (wa >>> 3);
    w9 = (w9 + t + w2 + x) & m;
    // round 25
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0xA831C66D + w9;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (w8 >>> 17) ^ (w8 << 15) ^ (w8 >>> 19);
    t ^= (w8 << 13) ^ (w8 >>> 10);
    x = (wb >>> 7) ^ (wb << 25) ^ (wb >>> 18);
    x ^= (wb << 14) ^ (wb >>> 3);
    wa = (wa + t + w3 + x) & m;
    // round 26
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0xB00327C8 + wa;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (w9 >>> 17) ^ (w9 << 15) ^ (w9 >>> 19);
    t ^= (w9 << 13) ^ (w9 >>> 10);
    x = (wc >>> 7) ^ (wc << 25) ^ (wc >>> 18);
    x ^= (wc << 14) ^ (wc >>> 3);
    wb = (wb + t + w4 + x) & m;
    // round 27
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0xBF597FC7 + wb;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (wa >>> 17) ^ (wa << 15) ^ (wa >>> 19);
    t ^= (wa << 13) ^ (wa >>> 10);
    x = (wd >>> 7) ^ (wd << 25) ^ (wd >>> 18);
    x ^= (wd << 14) ^ (wd >>> 3);
    wc = (wc + t + w5 + x) & m;
    // round 28
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0xC6E00BF3 + wc;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (wb >>> 17) ^ (wb << 15) ^ (wb >>> 19);
    t ^= (wb << 13) ^ (wb >>> 10);
    x = (we >>> 7) ^ (we << 25) ^ (we >>> 18);
    x ^= (we << 14) ^ (we >>> 3);
    wd = (wd + t + w6 + x) & m;
    // round 29
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0xD5A79147 + wd;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (wc >>> 17) ^ (wc << 15) ^ (wc >>> 19);
    t ^= (wc << 13) ^ (wc >>> 10);
    x = (wf >>> 7) ^ (wf << 25) ^ (wf >>> 18);
    x ^= (wf << 14) ^ (wf >>> 3);
    we = (we + t + w7 + x) & m;
    // round 30
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x06CA6351 + we;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (wd >>> 17) ^ (wd << 15) ^ (wd >>> 19);
    t ^= (wd << 13) ^ (wd >>> 10);
    x = (w0 >>> 7) ^ (w0 << 25) ^ (w0 >>> 18);
    x ^= (w0 << 14) ^ (w0 >>> 3);
    wf = (wf + t + w8 + x) & m;
    // round 31
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x14292967 + wf;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (we >>> 17) ^ (we << 15) ^ (we >>> 19);
    t ^= (we << 13) ^ (we >>> 10);
    x = (w1 >>> 7) ^ (w1 << 25) ^ (w1 >>> 18);
    x ^= (w1 << 14) ^ (w1 >>> 3);
    w0 = (w0 + t + w9 + x) & m;
    // round 32
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x27B70A85 + w0;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (wf >>> 17) ^ (wf << 15) ^ (wf >>> 19);
    t ^= (wf << 13) ^ (wf >>> 10);
    x = (w2 >>> 7) ^ (w2 << 25) ^ (w2 >>> 18);
    x ^= (w2 << 14) ^ (w2 >>> 3);
    w1 = (w1 + t + wa + x) & m;
    // round 33
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x2E1B2138 + w1;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (w0 >>> 17) ^ (w0 << 15) ^ (w0 >>> 19);
    t ^= (w0 << 13) ^ (w0 >>> 10);
    x = (w3 >>> 7) ^ (w3 << 25) ^ (w3 >>> 18);
    x ^= (w3 << 14) ^ (w3 >>> 3);
    w2 = (w2 + t + wb + x) & m;
    // round 34
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x4D2C6DFC + w2;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (w1 >>> 17) ^ (w1 << 15) ^ (w1 >>> 19);
    t ^= (w1 << 13) ^ (w1 >>> 10);
    x = (w4 >>> 7) ^ (w4 << 25) ^ (w4 >>> 18);
    x ^= (w4 << 14) ^ (w4 >>> 3);
    w3 = (w3 + t + wc + x) & m;
    // round 35
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x53380D13 + w3;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (w2 >>> 17) ^ (w2 << 15) ^ (w2 >>> 19);
    t ^= (w2 << 13) ^ (w2 >>> 10);
    x = (w5 >>> 7) ^ (w5 << 25) ^ (w5 >>> 18);
    x ^= (w5 << 14) ^ (w5 >>> 3);
    w4 = (w4 + t + wd + x) & m;
    // round 36
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x650A7354 + w4;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (w3 >>> 17) ^ (w3 << 15) ^ (w3 >>> 19);
    t ^= (w3 << 13) ^ (w3 >>> 10);
    x = (w6 >>> 7) ^ (w6 << 25) ^ (w6 >>> 18);
    x ^= (w6 << 14) ^ (w6 >>> 3);
    w5 = (w5 + t + we + x) & m;
    // round 37
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x766A0ABB + w5;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (w4 >>> 17) ^ (w4 << 15) ^ (w4 >>> 19);
    t ^= (w4 << 13) ^ (w4 >>> 10);
    x = (w7 >>> 7) ^ (w7 << 25) ^ (w7 >>> 18);
    x ^= (w7 << 14) ^ (w7 >>> 3);
    w6 = (w6 + t + wf + x) & m;
    // round 38
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x81C2C92E + w6;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (w5 >>> 17) ^ (w5 << 15) ^ (w5 >>> 19);
    t ^= (w5 << 13) ^ (w5 >>> 10);
    x = (w8 >>> 7) ^ (w8 << 25) ^ (w8 >>> 18);
    x ^= (w8 << 14) ^ (w8 >>> 3);
    w7 = (w7 + t + w0 + x) & m;
    // round 39
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x92722C85 + w7;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (w6 >>> 17) ^ (w6 << 15) ^ (w6 >>> 19);
    t ^= (w6 << 13) ^ (w6 >>> 10);
    x = (w9 >>> 7) ^ (w9 << 25) ^ (w9 >>> 18);
    x ^= (w9 << 14) ^ (w9 >>> 3);
    w8 = (w8 + t + w1 + x) & m;
    // round 40
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0xA2BFE8A1 + w8;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (w7 >>> 17) ^ (w7 << 15) ^ (w7 >>> 19);
    t ^= (w7 << 13) ^ (w7 >>> 10);
    x = (wa >>> 7) ^ (wa << 25) ^ (wa >>> 18);
    x ^= (wa << 14) ^ (wa >>> 3);
    w9 = (w9 + t + w2 + x) & m;
    // round 41
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0xA81A664B + w9;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (w8 >>> 17) ^ (w8 << 15) ^ (w8 >>> 19);
    t ^= (w8 << 13) ^ (w8 >>> 10);
    x = (wb >>> 7) ^ (wb << 25) ^ (wb >>> 18);
    x ^= (wb << 14) ^ (wb >>> 3);
    wa = (wa + t + w3 + x) & m;
    // round 42
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0xC24B8B70 + wa;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (w9 >>> 17) ^ (w9 << 15) ^ (w9 >>> 19);
    t ^= (w9 << 13) ^ (w9 >>> 10);
    x = (wc >>> 7) ^ (wc << 25) ^ (wc >>> 18);
    x ^= (wc << 14) ^ (wc >>> 3);
    wb = (wb + t + w4 + x) & m;
    // round 43
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0xC76C51A3 + wb;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (wa >>> 17) ^ (wa << 15) ^ (wa >>> 19);
    t ^= (wa << 13) ^ (wa >>> 10);
    x = (wd >>> 7) ^ (wd << 25) ^ (wd >>> 18);
    x ^= (wd << 14) ^ (wd >>> 3);
    wc = (wc + t + w5 + x) & m;
    // round 44
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0xD192E819 + wc;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (wb >>> 17) ^ (wb << 15) ^ (wb >>> 19);
    t ^= (wb << 13) ^ (wb >>> 10);
    x = (we >>> 7) ^ (we << 25) ^ (we >>> 18);
    x ^= (we << 14) ^ (we >>> 3);
    wd = (wd + t + w6 + x) & m;
    // round 45
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0xD6990624 + wd;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (wc >>> 17) ^ (wc << 15) ^ (wc >>> 19);
    t ^= (wc << 13) ^ (wc >>> 10);
    x = (wf >>> 7) ^ (wf << 25) ^ (wf >>> 18);
    x ^= (wf << 14) ^ (wf >>> 3);
    we = (we + t + w7 + x) & m;
    // round 46
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0xF40E3585 + we;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (wd >>> 17) ^ (wd << 15) ^ (wd >>> 19);
    t ^= (wd << 13) ^ (wd >>> 10);
    x = (w0 >>> 7) ^ (w0 << 25) ^ (w0 >>> 18);
    x ^= (w0 << 14) ^ (w0 >>> 3);
    wf = (wf + t + w8 + x) & m;
    // round 47
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x106AA070 + wf;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (we >>> 17) ^ (we << 15) ^ (we >>> 19);
    t ^= (we << 13) ^ (we >>> 10);
    x = (w1 >>> 7) ^ (w1 << 25) ^ (w1 >>> 18);
    x ^= (w1 << 14) ^ (w1 >>> 3);
    w0 = (w0 + t + w9 + x) & m;
    // round 48
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x19A4C116 + w0;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (wf >>> 17) ^ (wf << 15) ^ (wf >>> 19);
    t ^= (wf << 13) ^ (wf >>> 10);
    x = (w2 >>> 7) ^ (w2 << 25) ^ (w2 >>> 18);
    x ^= (w2 << 14) ^ (w2 >>> 3);
    w1 = (w1 + t + wa + x) & m;
    // round 49
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x1E376C08 + w1;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (w0 >>> 17) ^ (w0 << 15) ^ (w0 >>> 19);
    t ^= (w0 << 13) ^ (w0 >>> 10);
    x = (w3 >>> 7) ^ (w3 << 25) ^ (w3 >>> 18);
    x ^= (w3 << 14) ^ (w3 >>> 3);
    w2 = (w2 + t + wb + x) & m;
    // round 50
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x2748774C + w2;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (w1 >>> 17) ^ (w1 << 15) ^ (w1 >>> 19);
    t ^= (w1 << 13) ^ (w1 >>> 10);
    x = (w4 >>> 7) ^ (w4 << 25) ^ (w4 >>> 18);
    x ^= (w4 << 14) ^ (w4 >>> 3);
    w3 = (w3 + t + wc + x) & m;
    // round 51
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x34B0BCB5 + w3;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (w2 >>> 17) ^ (w2 << 15) ^ (w2 >>> 19);
    t ^= (w2 << 13) ^ (w2 >>> 10);
    x = (w5 >>> 7) ^ (w5 << 25) ^ (w5 >>> 18);
    x ^= (w5 << 14) ^ (w5 >>> 3);
    w4 = (w4 + t + wd + x) & m;
    // round 52
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x391C0CB3 + w4;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (w3 >>> 17) ^ (w3 << 15) ^ (w3 >>> 19);
    t ^= (w3 << 13) ^ (w3 >>> 10);
    x = (w6 >>> 7) ^ (w6 << 25) ^ (w6 >>> 18);
    x ^= (w6 << 14) ^ (w6 >>> 3);
    w5 = (w5 + t + we + x) & m;
    // round 53
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0x4ED8AA4A + w5;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (w4 >>> 17) ^ (w4 << 15) ^ (w4 >>> 19);
    t ^= (w4 << 13) ^ (w4 >>> 10);
    x = (w7 >>> 7) ^ (w7 << 25) ^ (w7 >>> 18);
    x ^= (w7 << 14) ^ (w7 >>> 3);
    w6 = (w6 + t + wf + x) & m;
    // round 54
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0x5B9CCA4F + w6;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (w5 >>> 17) ^ (w5 << 15) ^ (w5 >>> 19);
    t ^= (w5 << 13) ^ (w5 >>> 10);
    x = (w8 >>> 7) ^ (w8 << 25) ^ (w8 >>> 18);
    x ^= (w8 << 14) ^ (w8 >>> 3);
    w7 = (w7 + t + w0 + x) & m;
    // round 55
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0x682E6FF3 + w7;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    t = (w6 >>> 17) ^ (w6 << 15) ^ (w6 >>> 19);
    t ^= (w6 << 13) ^ (w6 >>> 10);
    x = (w9 >>> 7) ^ (w9 << 25) ^ (w9 >>> 18);
    x ^= (w9 << 14) ^ (w9 >>> 3);
    w8 = (w8 + t + w1 + x) & m;
    // round 56
    t = (e >>> 6) ^ (e << 26) ^ (e >>> 11) ^ (e << 21);
    t = (t ^ (e >>> 25) ^ (e << 7)) & m;
    t += h + (g ^ (e & (f ^ g))) + 0x748F82EE + w8;
    d = (d + t) & m;
    h = (a >>> 2) ^ (a << 30) ^ (a >>> 13) ^ (a << 19);
    h = (h ^ (a >>> 22) ^ (a << 10)) & m;
    h = (t + h + ((a & b) | (c & (a | b)))) & m;
    t = (w7 >>> 17) ^ (w7 << 15) ^ (w7 >>> 19);
    t ^= (w7 << 13) ^ (w7 >>> 10);
    x = (wa >>> 7) ^ (wa << 25) ^ (wa >>> 18);
    x ^= (wa << 14) ^ (wa >>> 3);
    w9 = (w9 + t + w2 + x) & m;
    // round 57
    t = (d >>> 6) ^ (d << 26) ^ (d >>> 11) ^ (d << 21);
    t = (t ^ (d >>> 25) ^ (d << 7)) & m;
    t += g + (f ^ (d & (e ^ f))) + 0x78A5636F + w9;
    c = (c + t) & m;
    g = (h >>> 2) ^ (h << 30) ^ (h >>> 13) ^ (h << 19);
    g = (g ^ (h >>> 22) ^ (h << 10)) & m;
    g = (t + g + ((h & a) | (b & (h | a)))) & m;
    t = (w8 >>> 17) ^ (w8 << 15) ^ (w8 >>> 19);
    t ^= (w8 << 13) ^ (w8 >>> 10);
    x = (wb >>> 7) ^ (wb << 25) ^ (wb >>> 18);
    x ^= (wb << 14) ^ (wb >>> 3);
    wa = (wa + t + w3 + x) & m;
    // round 58
    t = (c >>> 6) ^ (c << 26) ^ (c >>> 11) ^ (c << 21);
    t = (t ^ (c >>> 25) ^ (c << 7)) & m;
    t += f + (e ^ (c & (d ^ e))) + 0x84C87814 + wa;
    b = (b + t) & m;
    f = (g >>> 2) ^ (g << 30) ^ (g >>> 13) ^ (g << 19);
    f = (f ^ (g >>> 22) ^ (g << 10)) & m;
    f = (t + f + ((g & h) | (a & (g | h)))) & m;
    t = (w9 >>> 17) ^ (w9 << 15) ^ (w9 >>> 19);
    t ^= (w9 << 13) ^ (w9 >>> 10);
    x = (wc >>> 7) ^ (wc << 25) ^ (wc >>> 18);
    x ^= (wc << 14) ^ (wc >>> 3);
    wb = (wb + t + w4 + x) & m;
    // round 59
    t = (b >>> 6) ^ (b << 26) ^ (b >>> 11) ^ (b << 21);
    t = (t ^ (b >>> 25) ^ (b << 7)) & m;
    t += e + (d ^ (b & (c ^ d))) + 0x8CC70208 + wb;
    a = (a + t) & m;
    e = (f >>> 2) ^ (f << 30) ^ (f >>> 13) ^ (f << 19);
    e = (e ^ (f >>> 22) ^ (f << 10)) & m;
    e = (t + e + ((f & g) | (h & (f | g)))) & m;
    t = (wa >>> 17) ^ (wa << 15) ^ (wa >>> 19);
    t ^= (wa << 13) ^ (wa >>> 10);
    x = (wd >>> 7) ^ (wd << 25) ^ (wd >>> 18);
    x ^= (wd << 14) ^ (wd >>> 3);
    wc = (wc + t + w5 + x) & m;
    // round 60
    t = (a >>> 6) ^ (a << 26) ^ (a >>> 11) ^ (a << 21);
    t = (t ^ (a >>> 25) ^ (a << 7)) & m;
    t += d + (c ^ (a & (b ^ c))) + 0x90BEFFFA + wc;
    h = (h + t) & m;
    d = (e >>> 2) ^ (e << 30) ^ (e >>> 13) ^ (e << 19);
    d = (d ^ (e >>> 22) ^ (e << 10)) & m;
    d = (t + d + ((e & f) | (g & (e | f)))) & m;
    t = (wb >>> 17) ^ (wb << 15) ^ (wb >>> 19);
    t ^= (wb << 13) ^ (wb >>> 10);
    x = (we >>> 7) ^ (we << 25) ^ (we >>> 18);
    x ^= (we << 14) ^ (we >>> 3);
    wd = (wd + t + w6 + x) & m;
    // round 61
    t = (h >>> 6) ^ (h << 26) ^ (h >>> 11) ^ (h << 21);
    t = (t ^ (h >>> 25) ^ (h << 7)) & m;
    t += c + (b ^ (h & (a ^ b))) + 0xA4506CEB + wd;
    g = (g + t) & m;
    c = (d >>> 2) ^ (d << 30) ^ (d >>> 13) ^ (d << 19);
    c = (c ^ (d >>> 22) ^ (d << 10)) & m;
    c = (t + c + ((d & e) | (f & (d | e)))) & m;
    t = (wc >>> 17) ^ (wc << 15) ^ (wc >>> 19);
    t ^= (wc << 13) ^ (wc >>> 10);
    x = (wf >>> 7) ^ (wf << 25) ^ (wf >>> 18);
    x ^= (wf << 14) ^ (wf >>> 3);
    we = (we + t + w7 + x) & m;
    // round 62
    t = (g >>> 6) ^ (g << 26) ^ (g >>> 11) ^ (g << 21);
    t = (t ^ (g >>> 25) ^ (g << 7)) & m;
    t += b + (a ^ (g & (h ^ a))) + 0xBEF9A3F7 + we;
    f = (f + t) & m;
    b = (c >>> 2) ^ (c << 30) ^ (c >>> 13) ^ (c << 19);
    b = (b ^ (c >>> 22) ^ (c << 10)) & m;
    b = (t + b + ((c & d) | (e & (c | d)))) & m;
    t = (wd >>> 17) ^ (wd << 15) ^ (wd >>> 19);
    t ^= (wd << 13) ^ (wd >>> 10);
    x = (w0 >>> 7) ^ (w0 << 25) ^ (w0 >>> 18);
    x ^= (w0 << 14) ^ (w0 >>> 3);
    wf = (wf + t + w8 + x) & m;
    // round 63
    t = (f >>> 6) ^ (f << 26) ^ (f >>> 11) ^ (f << 21);
    t = (t ^ (f >>> 25) ^ (f << 7)) & m;
    t += a + (h ^ (f & (g ^ h))) + 0xC67178F2 + wf;
    e = (e + t) & m;
    a = (b >>> 2) ^ (b << 30) ^ (b >>> 13) ^ (b << 19);
    a = (a ^ (b >>> 22) ^ (b << 10)) & m;
    a = (t + a + ((b & c) | (d & (b | c)))) & m;
    _h0 = (_h0 + a) & m;
    _h1 = (_h1 + b) & m;
    _h2 = (_h2 + c) & m;
    _h3 = (_h3 + d) & m;
    _h4 = (_h4 + e) & m;
    _h5 = (_h5 + f) & m;
    _h6 = (_h6 + g) & m;
    _h7 = (_h7 + h) & m;
  }
}
