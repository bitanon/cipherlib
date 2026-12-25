// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The SHAKE family of LMS for the web: SHAKE256 with an output of 32 or 24
// bytes (RFC 9858, sections 2.2 and 2.3), on the bytes of the state of
// hashlib's Keccak.

import 'dart:typed_data';

import 'package:hashlib/hashlib.dart' show Shake256;

import 'hash.dart';

/// SHAKE256/256 when [n] is 32, and SHAKE256/192 when it is 24.
final class $LmsShake extends $LmsHash {
  $LmsShake(super.n);

  final _x = const Shake256(0).createSink();

  /// The 200 bytes of the Keccak state, of which the first 136 take input
  late final Uint8List _st = _x.buffer;

  /// I, then q in 4 bytes
  final _head = Uint8List(20);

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
  void chain(
    Uint8List buf,
    int o,
    Uint8List inp,
    int p,
    int i,
    int from,
    int end,
  ) {
    final st = _st;
    final h = _head;
    final int n = this.n;
    int j;
    for (j = 0; j < n; j++) {
      buf[o + j] = inp[p + j];
    }
    for (; from < end; from++) {
      // One block: 23 + n bytes are at most 55 of the 136
      for (j = 0; j < 20; j++) {
        st[j] = h[j];
      }
      st[20] = i >>> 8;
      st[21] = i;
      st[22] = from;
      for (j = 0; j < n; j++) {
        st[23 + j] = buf[o + j];
      }
      st[23 + n] = 0x1F;
      for (j = 24 + n; j < 200; j++) {
        st[j] = 0;
      }
      st[135] = 0x80;
      _x.$update();
      for (j = 0; j < n; j++) {
        buf[o + j] = st[j];
      }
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
    final st = _st;
    final h = _head;
    final int n = this.n;
    final int end = i + len;
    int j, p;
    // I, r in 4 bytes and d in 2: the first 22 bytes of a state of zeros
    for (j = 0; j < 16; j++) {
      st[j] = h[j];
    }
    st[16] = r >>> 24;
    st[17] = r >>> 16;
    st[18] = r >>> 8;
    st[19] = r;
    st[20] = d >>> 8;
    st[21] = d;
    for (j = 22; j < 200; j++) {
      st[j] = 0;
    }
    for (p = 22; i < end; i++) {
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
}
