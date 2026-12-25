// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The SHAKE family of XMSS for the VM, where an `int` has 64 bits: SHAKE256
// with an output of 32 or 24 bytes (NIST SP 800-208, sections 5.3 and 5.4).
//
// hashlib's 64-bit Keccak keeps its 200-byte state in the sink's buffer, as
// 25 lanes, and `$update()` permutes it. Every hash of a signature but that
// of the message is at most 128 bytes, less than the 136 a state takes: one
// block, put together here from lanes with the padding as constants. A hash
// value is the first lanes of the state, and stays lanes from one hash to
// the next: bytes are touched only where a chain or a node starts and ends.
//
// With hash values of 32 bytes a domain number takes 32 bytes, so every
// part of a block is whole lanes. With 24 it takes 4, so each lane of a part
// is split over two of the block. A word of the address has its high byte
// first, and a lane its low byte: the words go in with their bytes reversed.

import 'dart:typed_data';

import 'package:hashlib/hashlib.dart' show Shake256;

import 'hash.dart';

/// The last padding bit of a SHAKE256 block, at byte 135: the top of lane 16
const int _last = 0x80 << 56;

/// The 8 bytes of [b] from [p] as a lane, the first the lowest.
@pragma('vm:prefer-inline')
int _lane(Uint8List b, int p) =>
    b[p] |
    (b[p + 1] << 8) |
    (b[p + 2] << 16) |
    (b[p + 3] << 24) |
    (b[p + 4] << 32) |
    (b[p + 5] << 40) |
    (b[p + 6] << 48) |
    (b[p + 7] << 56);

/// The word [x] of 32 bits with its 4 bytes reversed.
@pragma('vm:prefer-inline')
int _swap(int x) =>
    ((x & 0xFF) << 24) |
    ((x & 0xFF00) << 8) |
    ((x >>> 8) & 0xFF00) |
    ((x >>> 24) & 0xFF);

/// SHAKE256/256 when [n] is 32, and SHAKE256/192 when it is 24.
final class $XmssShake extends $XmssHash {
  $XmssShake(super.n);

  final _x = const Shake256(0).createSink();

  /// The 25 lanes of the Keccak state, of which the first 17 take input
  late final Uint64List _q = _x.qstate;

  /// SEED in the block of PRF. With hash values of 32 bytes, its four
  /// lanes; with 24, the first three lanes of the block and the low half of
  /// the fourth: the number 3 in 4 bytes, then SEED.
  int _s0 = 0, _s1 = 0, _s2 = 0, _s3 = 0;

  /// The layer and the two halves of the tree, each with its bytes reversed
  int _a0 = 0, _a1 = 0, _a2 = 0;

  @override
  void start(Uint8List key, int o) {
    final int l0 = _lane(key, o);
    final int l1 = _lane(key, o + 8);
    final int l2 = _lane(key, o + 16);
    if (n == 32) {
      _s0 = l0;
      _s1 = l1;
      _s2 = l2;
      _s3 = _lane(key, o + 24);
    } else {
      _s0 = (3 << 24) | (l0 << 32);
      _s1 = (l0 >>> 32) | (l1 << 32);
      _s2 = (l1 >>> 32) | (l2 << 32);
      _s3 = l2 >>> 32;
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
    final s = Shake256(n).createSink();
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
    _a0 = _swap(layer);
    _a1 = _swap(treeHi);
    _a2 = _swap(treeLo);
  }

  /// Runs PRF of SEED and the address: the layer and the tree, then the
  /// words [w3] to [w7], each with its bytes reversed. Leaves the value in
  /// the first lanes of the state.
  void _prf(int w3, int w4, int w5, int w6, int w7) {
    final q = _q;
    if (n == 32) {
      // the number 3 in 32 bytes, SEED, and the address in lanes 8 to 11
      q[0] = 0;
      q[1] = 0;
      q[2] = 0;
      q[3] = 3 << 56;
      q[4] = _s0;
      q[5] = _s1;
      q[6] = _s2;
      q[7] = _s3;
      q[8] = _a0 | (_a1 << 32);
      q[9] = _a2 | (w3 << 32);
      q[10] = w4 | (w5 << 32);
      q[11] = w6 | (w7 << 32);
      q[12] = 0x1F;
    } else {
      // the number 3 in 4 bytes and SEED, then the address from byte 28
      q[0] = _s0;
      q[1] = _s1;
      q[2] = _s2;
      q[3] = _s3 | (_a0 << 32);
      q[4] = _a1 | (_a2 << 32);
      q[5] = w3 | (w4 << 32);
      q[6] = w5 | (w6 << 32);
      q[7] = w7 | (0x1F << 32);
      q[8] = 0;
      q[9] = 0;
      q[10] = 0;
      q[11] = 0;
      q[12] = 0;
    }
    q[13] = 0;
    q[14] = 0;
    q[15] = 0;
    q[16] = _last;
    q[17] = 0;
    q[18] = 0;
    q[19] = 0;
    q[20] = 0;
    q[21] = 0;
    q[22] = 0;
    q[23] = 0;
    q[24] = 0;
    _x.$update();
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
    final q = _q;
    final bool wide = n == 32;
    int k0, k1, k2, k3, v0, v1, v2, v3 = 0;
    if (from >= end) {
      for (v0 = 0; v0 < n; v0++) {
        out[o + v0] = inp[p + v0];
      }
      return;
    }
    // the words of the address after its type, which is 0
    final int w4 = _swap(leaf);
    final int w5 = _swap(i);
    v0 = _lane(inp, p);
    v1 = _lane(inp, p + 8);
    v2 = _lane(inp, p + 16);
    if (wide) {
      v3 = _lane(inp, p + 24);
    }
    for (; from < end; from++) {
      // the key, then the value under the mask
      _prf(0, w4, w5, from << 24, 0);
      k0 = q[0];
      k1 = q[1];
      k2 = q[2];
      k3 = q[3];
      _prf(0, w4, w5, from << 24, 1 << 24);
      v0 ^= q[0];
      v1 ^= q[1];
      v2 ^= q[2];
      if (wide) {
        // the number 0 in 32 bytes, the key and the value: 12 lanes
        v3 ^= q[3];
        q[0] = 0;
        q[1] = 0;
        q[2] = 0;
        q[3] = 0;
        q[4] = k0;
        q[5] = k1;
        q[6] = k2;
        q[7] = k3;
        q[8] = v0;
        q[9] = v1;
        q[10] = v2;
        q[11] = v3;
        q[12] = 0x1F;
      } else {
        // the number 0 in 4 bytes, then the key and the value: each lane
        // of theirs gives its low half to the top of one lane of the block
        // and its high half to the next
        q[0] = k0 << 32;
        q[1] = (k0 >>> 32) | (k1 << 32);
        q[2] = (k1 >>> 32) | (k2 << 32);
        q[3] = (k2 >>> 32) | (v0 << 32);
        q[4] = (v0 >>> 32) | (v1 << 32);
        q[5] = (v1 >>> 32) | (v2 << 32);
        q[6] = (v2 >>> 32) | (0x1F << 32);
        q[7] = 0;
        q[8] = 0;
        q[9] = 0;
        q[10] = 0;
        q[11] = 0;
        q[12] = 0;
      }
      q[13] = 0;
      q[14] = 0;
      q[15] = 0;
      q[16] = _last;
      q[17] = 0;
      q[18] = 0;
      q[19] = 0;
      q[20] = 0;
      q[21] = 0;
      q[22] = 0;
      q[23] = 0;
      q[24] = 0;
      _x.$update();
      v0 = q[0];
      v1 = q[1];
      v2 = q[2];
      v3 = q[3];
    }
    out[o] = v0;
    out[o + 1] = v0 >>> 8;
    out[o + 2] = v0 >>> 16;
    out[o + 3] = v0 >>> 24;
    out[o + 4] = v0 >>> 32;
    out[o + 5] = v0 >>> 40;
    out[o + 6] = v0 >>> 48;
    out[o + 7] = v0 >>> 56;
    out[o + 8] = v1;
    out[o + 9] = v1 >>> 8;
    out[o + 10] = v1 >>> 16;
    out[o + 11] = v1 >>> 24;
    out[o + 12] = v1 >>> 32;
    out[o + 13] = v1 >>> 40;
    out[o + 14] = v1 >>> 48;
    out[o + 15] = v1 >>> 56;
    out[o + 16] = v2;
    out[o + 17] = v2 >>> 8;
    out[o + 18] = v2 >>> 16;
    out[o + 19] = v2 >>> 24;
    out[o + 20] = v2 >>> 32;
    out[o + 21] = v2 >>> 40;
    out[o + 22] = v2 >>> 48;
    out[o + 23] = v2 >>> 56;
    if (wide) {
      out[o + 24] = v3;
      out[o + 25] = v3 >>> 8;
      out[o + 26] = v3 >>> 16;
      out[o + 27] = v3 >>> 24;
      out[o + 28] = v3 >>> 32;
      out[o + 29] = v3 >>> 40;
      out[o + 30] = v3 >>> 48;
      out[o + 31] = v3 >>> 56;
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
    final q = _q;
    final bool wide = n == 32;
    final int w3 = type << 24;
    final int w4 = _swap(a);
    final int w5 = _swap(height);
    final int w6 = _swap(index);
    int x3 = 0, y3 = 0;
    // the key, then each node under its mask
    _prf(w3, w4, w5, w6, 0);
    final int k0 = q[0], k1 = q[1], k2 = q[2], k3 = q[3];
    _prf(w3, w4, w5, w6, 1 << 24);
    final int x0 = _lane(left, l) ^ q[0];
    final int x1 = _lane(left, l + 8) ^ q[1];
    final int x2 = _lane(left, l + 16) ^ q[2];
    if (wide) {
      x3 = _lane(left, l + 24) ^ q[3];
    }
    _prf(w3, w4, w5, w6, 2 << 24);
    final int y0 = _lane(right, r) ^ q[0];
    final int y1 = _lane(right, r + 8) ^ q[1];
    final int y2 = _lane(right, r + 16) ^ q[2];
    if (wide) {
      // the number 1 in 32 bytes, the key and the two nodes: 16 lanes, and
      // the first padding byte at the bottom of the lane of the last
      y3 = _lane(right, r + 24) ^ q[3];
      q[0] = 0;
      q[1] = 0;
      q[2] = 0;
      q[3] = 1 << 56;
      q[4] = k0;
      q[5] = k1;
      q[6] = k2;
      q[7] = k3;
      q[8] = x0;
      q[9] = x1;
      q[10] = x2;
      q[11] = x3;
      q[12] = y0;
      q[13] = y1;
      q[14] = y2;
      q[15] = y3;
      q[16] = _last | 0x1F;
    } else {
      // the number 1 in 4 bytes, then the key and the two nodes in halves
      q[0] = (1 << 24) | (k0 << 32);
      q[1] = (k0 >>> 32) | (k1 << 32);
      q[2] = (k1 >>> 32) | (k2 << 32);
      q[3] = (k2 >>> 32) | (x0 << 32);
      q[4] = (x0 >>> 32) | (x1 << 32);
      q[5] = (x1 >>> 32) | (x2 << 32);
      q[6] = (x2 >>> 32) | (y0 << 32);
      q[7] = (y0 >>> 32) | (y1 << 32);
      q[8] = (y1 >>> 32) | (y2 << 32);
      q[9] = (y2 >>> 32) | (0x1F << 32);
      q[10] = 0;
      q[11] = 0;
      q[12] = 0;
      q[13] = 0;
      q[14] = 0;
      q[15] = 0;
      q[16] = _last;
    }
    q[17] = 0;
    q[18] = 0;
    q[19] = 0;
    q[20] = 0;
    q[21] = 0;
    q[22] = 0;
    q[23] = 0;
    q[24] = 0;
    _x.$update();
    final int v0 = q[0], v1 = q[1], v2 = q[2];
    out[o] = v0;
    out[o + 1] = v0 >>> 8;
    out[o + 2] = v0 >>> 16;
    out[o + 3] = v0 >>> 24;
    out[o + 4] = v0 >>> 32;
    out[o + 5] = v0 >>> 40;
    out[o + 6] = v0 >>> 48;
    out[o + 7] = v0 >>> 56;
    out[o + 8] = v1;
    out[o + 9] = v1 >>> 8;
    out[o + 10] = v1 >>> 16;
    out[o + 11] = v1 >>> 24;
    out[o + 12] = v1 >>> 32;
    out[o + 13] = v1 >>> 40;
    out[o + 14] = v1 >>> 48;
    out[o + 15] = v1 >>> 56;
    out[o + 16] = v2;
    out[o + 17] = v2 >>> 8;
    out[o + 18] = v2 >>> 16;
    out[o + 19] = v2 >>> 24;
    out[o + 20] = v2 >>> 32;
    out[o + 21] = v2 >>> 40;
    out[o + 22] = v2 >>> 48;
    out[o + 23] = v2 >>> 56;
    if (wide) {
      final int v3 = q[3];
      out[o + 24] = v3;
      out[o + 25] = v3 >>> 8;
      out[o + 26] = v3 >>> 16;
      out[o + 27] = v3 >>> 24;
      out[o + 28] = v3 >>> 32;
      out[o + 29] = v3 >>> 40;
      out[o + 30] = v3 >>> 48;
      out[o + 31] = v3 >>> 56;
    }
  }
}
