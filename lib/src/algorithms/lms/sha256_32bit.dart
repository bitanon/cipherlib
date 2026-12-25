// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The SHA-256 family of LMS for the web: SHA-256 (RFC 8554), and
// SHA-256/192, its first 24 bytes (RFC 9858, section 2.1).
//
// A step of a Winternitz chain hashes I, q, the number of the element, the
// step and a value: 55 bytes, or 47 with a value of 24, which the padding of
// SHA-256 fills to one block. A chain keeps that block, changes the step in
// it, and runs one compression of hashlib's sink from the initial state; the
// value goes from the state back into the block.

import 'dart:typed_data';

import 'package:hashlib/hashlib.dart'
    show BlockHashSink, ChainingStateSink, sha256;

import 'hash.dart';

/// SHA-256 when [n] is 32, and SHA-256/192 when it is 24.
final class $LmsSha256 extends $LmsHash {
  $LmsSha256(int n) : this._(n, sha256.createSink());

  $LmsSha256._(super.n, this._s) : _st = (_s as ChainingStateSink).state {
    // The sink is new, so its state is the initial one
    _iv.setAll(0, _st);
    // The padding of a step: its message is 23 + n bytes
    final int bits = (23 + n) << 3;
    _b[23 + n] = 0x80;
    _b[62] = bits >>> 8;
    _b[63] = bits;
  }

  final BlockHashSink _s;

  /// The chaining state of [_s], 8 words
  final Uint32List _st;

  /// The initial state of SHA-256
  final _iv = Uint32List(8);

  /// The block of a step: I, q, the element in 2 bytes, the step in 1, the
  /// value, and the padding. Its first 22 bytes are the start of every other
  /// hash, with the 2 bytes of its kind for the element.
  final _b = Uint8List(64);

  @override
  void start(Uint8List key, int o, int q) {
    final b = _b;
    for (int j = 0; j < 16; j++) {
      b[j] = key[o + j];
    }
    b[16] = q >>> 24;
    b[17] = q >>> 16;
    b[18] = q >>> 8;
    b[19] = q;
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
    final s = _s;
    b[20] = 0x81;
    b[21] = 0x81;
    s.reset();
    s.add(b, 0, 22);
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
    Uint8List inp,
    int p,
    int i,
    int from,
    int end,
  ) {
    // In range: [n] is 32 or 24, so the bytes of the block written, 20 to
    // 22 + n, are inside its 64; both states have 8 words, of which n / 4
    // are read. The one caller is in this library, and gives [n] bytes of
    // [inp] from [p] inside a signature whose length it checked, and [n]
    // bytes of [out] from [o] inside a list it made for all the values.
    final b = _b;
    final st = _st;
    final iv = _iv;
    final int n = this.n;
    int j, k, x;
    b[20] = i >>> 8;
    b[21] = i;
    for (j = 0; j < n; j++) {
      b[23 + j] = inp[p + j];
    }
    for (; from < end; from++) {
      b[22] = from;
      for (j = 0; j < 8; j++) {
        st[j] = iv[j];
      }
      _s.$update(b);
      k = 23;
      for (j = 0; j < n; j += 4, k += 4) {
        x = st[j >>> 2];
        b[k] = x >>> 24;
        b[k + 1] = x >>> 16;
        b[k + 2] = x >>> 8;
        b[k + 3] = x;
      }
    }
    for (j = 0; j < n; j++) {
      out[o + j] = b[23 + j];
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
    final s = _s;
    final h = Uint8List(22);
    int j;
    for (j = 0; j < 16; j++) {
      h[j] = _b[j];
    }
    h[16] = r >>> 24;
    h[17] = r >>> 16;
    h[18] = r >>> 8;
    h[19] = r;
    h[20] = d >>> 8;
    h[21] = d;
    s.reset();
    s.add(h);
    s.add(inp, i, i + len);
    final v = s.digest().bytes;
    for (j = 0; j < n; j++) {
      out[o + j] = v[j];
    }
  }
}
