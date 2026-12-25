// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The SHAKE family of LMS for the VM, where an `int` has 64 bits: SHAKE256
// with an output of 32 or 24 bytes (RFC 9858, sections 2.2 and 2.3).
//
// hashlib's 64-bit Keccak keeps its 200-byte state in the sink's buffer, as
// 25 lanes, and `$update()` permutes it. A step of a Winternitz chain hashes
// 55 bytes, or 47: one block. I is two whole lanes; q, the element and the
// step are 7 bytes of the third, so a value starts at the last byte of that
// lane and each of its lanes is split over two of the block. A chain keeps
// its value in locals as lanes from step to step, and touches bytes only at
// its two ends.

import 'dart:typed_data';

import 'package:hashlib/hashlib.dart' show Shake256;

import 'hash.dart';

/// The last padding bit of a SHAKE256 block, at byte 135: the top of lane 16
const int _last = 0x80 << 56;

/// The first padding byte of SHAKE, at the top of a lane
const int _pad = 0x1F << 56;

/// SHAKE256/256 when [n] is 32, and SHAKE256/192 when it is 24.
final class $LmsShake extends $LmsHash {
  $LmsShake(super.n);

  final _x = const Shake256(0).createSink();

  /// The 25 lanes of the Keccak state, of which the first 17 take input
  late final Uint64List _q = _x.qstate;

  /// The bytes of the Keccak state
  late final Uint8List _st = _x.buffer;

  /// I, then q in 4 bytes
  final _head = Uint8List(20);

  /// I as two lanes
  int _i0 = 0;
  int _i1 = 0;

  /// q as the low 4 bytes of a lane
  int _lq = 0;

  @override
  void start(Uint8List key, int o, int q) {
    final h = _head;
    for (int j = 0; j < 16; j++) {
      h[j] = key[o + j];
    }
    h[16] = q >>> 24;
    h[17] = q >>> 16;
    h[18] = q >>> 8;
    h[19] = q;
    _i0 = h[0] |
        (h[1] << 8) |
        (h[2] << 16) |
        (h[3] << 24) |
        (h[4] << 32) |
        (h[5] << 40) |
        (h[6] << 48) |
        (h[7] << 56);
    _i1 = h[8] |
        (h[9] << 8) |
        (h[10] << 16) |
        (h[11] << 24) |
        (h[12] << 32) |
        (h[13] << 40) |
        (h[14] << 48) |
        (h[15] << 56);
    _lq = h[16] | (h[17] << 8) | (h[18] << 16) | (h[19] << 24);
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
    final s = Shake256(n).createSink();
    s.add(_head);
    s.add(const [0x81, 0x81]);
    s.add(sig, c, c + n);
    s.add(message, start, end);
    final d = s.digest().bytes;
    for (int j = 0; j < n; j++) {
      out[j] = d[j];
    }
  }

  @override
  @pragma('vm:unsafe:no-bounds-checks')
  void chain(
    Uint8List out,
    int o,
    Uint8List buf,
    int p,
    int i,
    int from,
    int end,
  ) {
    // In range: [_q] has the 25 lanes of the sink's 200-byte buffer, and the
    // lanes written are 0 to 24. The one caller is in this library, and
    // gives [n] bytes of [buf] from [p] inside a signature whose length it
    // checked, and [n] bytes of [out] from [o] inside a list it made for all
    // the values.
    final q = _q;
    final bool wide = n == 32;
    final int i0 = _i0, i1 = _i1;
    // q, then the element in 2 bytes: bytes 16 to 21 of the block
    final int hd = _lq | ((i >>> 8) << 32) | ((i & 0xFF) << 40);
    int v0, v1, v2, v3 = 0;
    if (from >= end) {
      for (v0 = 0; v0 < n; v0++) {
        out[o + v0] = buf[p + v0];
      }
      return;
    }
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
    p += 8;
    v2 = buf[p] |
        (buf[p + 1] << 8) |
        (buf[p + 2] << 16) |
        (buf[p + 3] << 24) |
        (buf[p + 4] << 32) |
        (buf[p + 5] << 40) |
        (buf[p + 6] << 48) |
        (buf[p + 7] << 56);
    if (wide) {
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
    for (; from < end; from++) {
      // The step is byte 22 and the value starts at byte 23, the top of
      // lane 2: each lane of the value gives its low byte to the top of one
      // lane and its 7 others to the next. The padding byte follows it, at
      // the top of lane 6 or 5, and the last bit is in lane 16.
      q[0] = i0;
      q[1] = i1;
      q[2] = hd | (from << 48) | (v0 << 56);
      q[3] = (v0 >>> 8) | (v1 << 56);
      q[4] = (v1 >>> 8) | (v2 << 56);
      if (wide) {
        q[5] = (v2 >>> 8) | (v3 << 56);
        q[6] = (v3 >>> 8) | _pad;
      } else {
        q[5] = (v2 >>> 8) | _pad;
        q[6] = 0;
      }
      q[7] = 0;
      q[8] = 0;
      q[9] = 0;
      q[10] = 0;
      q[11] = 0;
      q[12] = 0;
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
    p = o;
    out[p] = v0;
    out[p + 1] = v0 >>> 8;
    out[p + 2] = v0 >>> 16;
    out[p + 3] = v0 >>> 24;
    out[p + 4] = v0 >>> 32;
    out[p + 5] = v0 >>> 40;
    out[p + 6] = v0 >>> 48;
    out[p + 7] = v0 >>> 56;
    p += 8;
    out[p] = v1;
    out[p + 1] = v1 >>> 8;
    out[p + 2] = v1 >>> 16;
    out[p + 3] = v1 >>> 24;
    out[p + 4] = v1 >>> 32;
    out[p + 5] = v1 >>> 40;
    out[p + 6] = v1 >>> 48;
    out[p + 7] = v1 >>> 56;
    p += 8;
    out[p] = v2;
    out[p + 1] = v2 >>> 8;
    out[p + 2] = v2 >>> 16;
    out[p + 3] = v2 >>> 24;
    out[p + 4] = v2 >>> 32;
    out[p + 5] = v2 >>> 40;
    out[p + 6] = v2 >>> 48;
    out[p + 7] = v2 >>> 56;
    if (wide) {
      p += 8;
      out[p] = v3;
      out[p + 1] = v3 >>> 8;
      out[p + 2] = v3 >>> 16;
      out[p + 3] = v3 >>> 24;
      out[p + 4] = v3 >>> 32;
      out[p + 5] = v3 >>> 40;
      out[p + 6] = v3 >>> 48;
      out[p + 7] = v3 >>> 56;
    }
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
    final q = _q;
    final st = _st;
    final int n = this.n;
    final int end = i + len;
    int j, p;
    // I, r in 4 bytes and d in 2: the first 22 bytes of a state of zeros
    q[0] = _i0;
    q[1] = _i1;
    for (j = 2; j < 25; j++) {
      q[j] = 0;
    }
    st[16] = r >>> 24;
    st[17] = r >>> 16;
    st[18] = r >>> 8;
    st[19] = r;
    st[20] = d >>> 8;
    st[21] = d;
    // bytes up to a lane, whole lanes, then the bytes left; a full block is
    // permuted before the next byte goes in
    for (p = 22; i < end && p < 24; i++) {
      st[p++] ^= inp[i];
    }
    for (; end - i >= 8; i += 8, p += 8) {
      if (p == 136) {
        _x.$update();
        p = 0;
      }
      q[p >>> 3] ^= inp[i] |
          (inp[i + 1] << 8) |
          (inp[i + 2] << 16) |
          (inp[i + 3] << 24) |
          (inp[i + 4] << 32) |
          (inp[i + 5] << 40) |
          (inp[i + 6] << 48) |
          (inp[i + 7] << 56);
    }
    for (; i < end; i++) {
      if (p == 136) {
        _x.$update();
        p = 0;
      }
      st[p++] ^= inp[i];
    }
    if (p == 136) {
      _x.$update();
      p = 0;
    }
    st[p] ^= 0x1F;
    st[135] ^= 0x80;
    _x.$update();
    for (j = 0; j < n; j++) {
      out[o + j] = st[j];
    }
  }
}
