// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The SHAKE family of SLH-DSA for the VM, where an `int` has 64 bits.
//
// hashlib's 64-bit Keccak keeps its 200-byte state in the sink's buffer, as
// 25 lanes, and `$update()` permutes it. PK.seed, the address and a value of
// n bytes are whole lanes (n is 16, 24 or 32), so a call of F or H writes
// the 25 lanes of its one block, permutes, and reads its value back as
// lanes: a chain keeps its value in locals from step to step, and touches
// bytes only at its two ends.
//
// A lane is little-endian and the address is big-endian, so a field of the
// address is kept with its bytes swapped, at its place in its lane.

import 'dart:typed_data';

import 'package:hashlib/hashlib.dart' show Shake256;

import '../../utils/wipe.dart';
import 'hash.dart';

/// The last padding bit of a SHAKE256 block, at byte 135: the top of lane 16
const int _last = 0x80 << 56;

/// The 4 bytes of [v] in the other order
@pragma('vm:prefer-inline')
int _swap32(int v) =>
    ((v & 0xFF) << 24) |
    ((v & 0xFF00) << 8) |
    ((v >>> 8) & 0xFF00) |
    ((v >>> 24) & 0xFF);

/// The SHAKE family (FIPS 205, section 11.1): SHAKE256 for every function.
final class $SlhShake extends $SlhHash {
  $SlhShake(super.n) : _s = n >>> 3;

  final _x = const Shake256(0).createSink();

  /// The 25 lanes of the Keccak state, of which the first 17 take input
  late final Uint64List _q = _x.qstate;

  /// The bytes of the Keccak state
  late final Uint8List _st = _x.buffer;

  /// The lanes of a value: [n] / 8
  final int _s;

  /// PK.seed, in [_s] lanes
  final _seed = Uint64List(4);

  /// The address in 4 lanes: the layer; the tree; the type and the key
  /// pair; and its last two words
  int _a0 = 0;
  int _a1 = 0;
  int _a2 = 0;
  int _a3 = 0;

  @override
  void seed(Uint8List pk, int o) {
    final sd = _seed;
    for (int i = 0; i < _s; i++, o += 8) {
      sd[i] = pk[o] |
          (pk[o + 1] << 8) |
          (pk[o + 2] << 16) |
          (pk[o + 3] << 24) |
          (pk[o + 4] << 32) |
          (pk[o + 5] << 40) |
          (pk[o + 6] << 48) |
          (pk[o + 7] << 56);
    }
  }

  @override
  void layer(int v) {
    // bytes 0 to 3, of which 4 to 7 are zeros: at most 255
    _a0 = v << 24;
  }

  @override
  void tree(int hi, int lo) {
    // bytes 8 to 15; bytes 4 to 7, in the first lane, are zeros
    _a1 = _swap32(hi) | (_swap32(lo) << 32);
  }

  @override
  void type(int v) {
    // bytes 16 to 19: at most 6
    _a2 = (_a2 & ~0xFFFFFFFF) | (v << 24);
  }

  @override
  void keyPair(int v) {
    // bytes 20 to 23
    _a2 = (_a2 & 0xFFFFFFFF) | (_swap32(v) << 32);
  }

  @override
  void word1(int v) {
    // bytes 24 to 27
    _a3 = (_a3 & ~0xFFFFFFFF) | _swap32(v);
  }

  @override
  void word2(int v) {
    // bytes 28 to 31
    _a3 = (_a3 & 0xFFFFFFFF) | (_swap32(v) << 32);
  }

  @override
  @pragma('vm:unsafe:no-bounds-checks')
  void f(Uint8List out, int o, Uint8List inp, int i) {
    // In range: [_q] has the 25 lanes of the sink's 200-byte buffer and
    // [_seed] 4; [_s] is 2, 3 or 4, so the lanes written are 0 to 24. Every
    // caller is in this library, and gives [n] bytes of [inp] from [i] and
    // of [out] from [o] inside lists it made at the set's sizes, or checked
    // against them (a key, a signature).
    final q = _q;
    final sd = _seed;
    final int s = _s;
    int j, p, x;
    for (j = 0; j < s; j++) {
      q[j] = sd[j];
    }
    q[s] = _a0;
    q[s + 1] = _a1;
    q[s + 2] = _a2;
    q[s + 3] = _a3;
    p = s + 4;
    for (j = 0; j < s; j++, i += 8, p++) {
      q[p] = inp[i] |
          (inp[i + 1] << 8) |
          (inp[i + 2] << 16) |
          (inp[i + 3] << 24) |
          (inp[i + 4] << 32) |
          (inp[i + 5] << 40) |
          (inp[i + 6] << 48) |
          (inp[i + 7] << 56);
    }
    // One block: 2 s + 4 lanes are at most 12 of the 17
    q[p++] = 0x1F;
    for (; p < 25; p++) {
      q[p] = 0;
    }
    q[16] = _last;
    _x.$update();
    for (j = 0; j < s; j++, o += 8) {
      x = q[j];
      out[o] = x;
      out[o + 1] = x >>> 8;
      out[o + 2] = x >>> 16;
      out[o + 3] = x >>> 24;
      out[o + 4] = x >>> 32;
      out[o + 5] = x >>> 40;
      out[o + 6] = x >>> 48;
      out[o + 7] = x >>> 56;
    }
  }

  @override
  @pragma('vm:unsafe:no-bounds-checks')
  void chain(Uint8List buf, int o, int start, int steps) {
    // In range: as in [f], with [n] bytes of [buf] from [o]. A step's hash
    // address is below 16, so it is one byte: the top of the last lane.
    final q = _q;
    final sd = _seed;
    final int s = _s;
    final int end = start + steps;
    final int s0 = sd[0], s1 = sd[1], s2 = sd[2], s3 = sd[3];
    final int a0 = _a0, a1 = _a1, a2 = _a2, a3 = _a3 & 0xFFFFFFFF;
    int j, p, v0, v1, v2 = 0, v3 = 0;
    if (steps <= 0) return;
    p = o;
    v0 = buf[p] |
        (buf[p + 1] << 8) |
        (buf[p + 2] << 16) |
        (buf[p + 3] << 24) |
        (buf[p + 4] << 32) |
        (buf[p + 5] << 40) |
        (buf[p + 6] << 48) |
        (buf[p + 7] << 56);
    p += 8;
    v1 = buf[p] |
        (buf[p + 1] << 8) |
        (buf[p + 2] << 16) |
        (buf[p + 3] << 24) |
        (buf[p + 4] << 32) |
        (buf[p + 5] << 40) |
        (buf[p + 6] << 48) |
        (buf[p + 7] << 56);
    if (s > 2) {
      p += 8;
      v2 = buf[p] |
          (buf[p + 1] << 8) |
          (buf[p + 2] << 16) |
          (buf[p + 3] << 24) |
          (buf[p + 4] << 32) |
          (buf[p + 5] << 40) |
          (buf[p + 6] << 48) |
          (buf[p + 7] << 56);
    }
    if (s > 3) {
      p += 8;
      v3 = buf[p] |
          (buf[p + 1] << 8) |
          (buf[p + 2] << 16) |
          (buf[p + 3] << 24) |
          (buf[p + 4] << 32) |
          (buf[p + 5] << 40) |
          (buf[p + 6] << 48) |
          (buf[p + 7] << 56);
    }
    for (; start < end; start++) {
      // PK.seed, the address and the value: 8, 11 or 14 lanes, the padding
      // byte after them, zeros up to lane 24, and the last bit in lane 16
      if (s == 2) {
        q[0] = s0;
        q[1] = s1;
        q[2] = a0;
        q[3] = a1;
        q[4] = a2;
        q[5] = a3 | (start << 56);
        q[6] = v0;
        q[7] = v1;
        q[8] = 0x1F;
        q[9] = 0;
        q[10] = 0;
        q[11] = 0;
        q[12] = 0;
        q[13] = 0;
        q[14] = 0;
      } else if (s == 3) {
        q[0] = s0;
        q[1] = s1;
        q[2] = s2;
        q[3] = a0;
        q[4] = a1;
        q[5] = a2;
        q[6] = a3 | (start << 56);
        q[7] = v0;
        q[8] = v1;
        q[9] = v2;
        q[10] = 0x1F;
        q[11] = 0;
        q[12] = 0;
        q[13] = 0;
        q[14] = 0;
      } else {
        q[0] = s0;
        q[1] = s1;
        q[2] = s2;
        q[3] = s3;
        q[4] = a0;
        q[5] = a1;
        q[6] = a2;
        q[7] = a3 | (start << 56);
        q[8] = v0;
        q[9] = v1;
        q[10] = v2;
        q[11] = v3;
        q[12] = 0x1F;
        q[13] = 0;
        q[14] = 0;
      }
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
    // the address keeps the hash of the last step, as a setter leaves it
    _a3 = a3 | ((end - 1) << 56);
    q[0] = v0;
    q[1] = v1;
    q[2] = v2;
    q[3] = v3;
    p = o;
    for (j = 0; j < s; j++, p += 8) {
      v0 = q[j];
      buf[p] = v0;
      buf[p + 1] = v0 >>> 8;
      buf[p + 2] = v0 >>> 16;
      buf[p + 3] = v0 >>> 24;
      buf[p + 4] = v0 >>> 32;
      buf[p + 5] = v0 >>> 40;
      buf[p + 6] = v0 >>> 48;
      buf[p + 7] = v0 >>> 56;
    }
  }

  @override
  @pragma('vm:unsafe:no-bounds-checks')
  void h(Uint8List out, int o, Uint8List l, int li, Uint8List r, int ri) {
    // In range: as in [f], with [n] bytes of [l] from [li] and of [r] from
    // [ri]. One block: 3 s + 4 lanes are at most 16 of the 17, so the
    // padding byte is in lane 16 at most, with the last bit.
    final q = _q;
    final sd = _seed;
    final int s = _s;
    int j, p, x;
    for (j = 0; j < s; j++) {
      q[j] = sd[j];
    }
    q[s] = _a0;
    q[s + 1] = _a1;
    q[s + 2] = _a2;
    q[s + 3] = _a3;
    p = s + 4;
    for (j = 0; j < s; j++, li += 8, p++) {
      q[p] = l[li] |
          (l[li + 1] << 8) |
          (l[li + 2] << 16) |
          (l[li + 3] << 24) |
          (l[li + 4] << 32) |
          (l[li + 5] << 40) |
          (l[li + 6] << 48) |
          (l[li + 7] << 56);
    }
    for (j = 0; j < s; j++, ri += 8, p++) {
      q[p] = r[ri] |
          (r[ri + 1] << 8) |
          (r[ri + 2] << 16) |
          (r[ri + 3] << 24) |
          (r[ri + 4] << 32) |
          (r[ri + 5] << 40) |
          (r[ri + 6] << 48) |
          (r[ri + 7] << 56);
    }
    x = p;
    for (; p < 25; p++) {
      q[p] = 0;
    }
    q[x] = 0x1F;
    q[16] |= _last;
    _x.$update();
    for (j = 0; j < s; j++, o += 8) {
      x = q[j];
      out[o] = x;
      out[o + 1] = x >>> 8;
      out[o + 2] = x >>> 16;
      out[o + 3] = x >>> 24;
      out[o + 4] = x >>> 32;
      out[o + 5] = x >>> 40;
      out[o + 6] = x >>> 48;
      out[o + 7] = x >>> 56;
    }
  }

  @override
  void t(Uint8List out, int o, Uint8List inp, int i, int len) {
    final q = _q;
    final st = _st;
    final sd = _seed;
    final int s = _s;
    final int n = this.n;
    final int end = i + len;
    int j, p;
    for (j = 0; j < s; j++) {
      q[j] = sd[j];
    }
    q[s] = _a0;
    q[s + 1] = _a1;
    q[s + 2] = _a2;
    q[s + 3] = _a3;
    for (j = s + 4; j < 25; j++) {
      q[j] = 0;
    }
    for (p = n + 32; i < end; i++) {
      st[p++] ^= inp[i];
      if (p == 136) {
        _x.$update();
        p = 0;
      }
    }
    st[p] ^= 0x1F;
    st[135] ^= 0x80;
    _x.$update();
    for (j = 0; j < n; j++) {
      out[o + j] = st[j];
    }
  }

  @override
  Uint8List prfMsg(
    Uint8List sk,
    int o,
    Uint8List optRand,
    Uint8List prefix,
    List<int> message,
  ) {
    // SHAKE256(SK.prf || opt_rand || M, 8 n)
    final sink = Shake256(n).createSink();
    try {
      sink.add(sk, o, o + n);
      sink.add(optRand);
      sink.add(prefix);
      sink.add(message);
      return sink.digest().bytes;
    } finally {
      sink.dispose();
    }
  }

  @override
  Uint8List hMsg(
    Uint8List sig,
    Uint8List pk,
    int o,
    Uint8List prefix,
    List<int> message,
    int m,
  ) {
    // SHAKE256(R || PK.seed || PK.root || M, 8 m)
    final sink = Shake256(m).createSink();
    sink.add(sig, 0, n);
    sink.add(pk, o, o + n + n);
    sink.add(prefix);
    sink.add(message);
    return sink.digest().bytes;
  }

  @override
  void erase() {
    _x.dispose();
    wipe(_seed);
    _a0 = _a1 = _a2 = _a3 = 0;
  }
}
