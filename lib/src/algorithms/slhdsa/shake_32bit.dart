// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:hashlib/hashlib.dart' show Shake256;

import '../../utils/wipe.dart';
import 'hash.dart';

/// The SHAKE family (FIPS 205, section 11.1): SHAKE256 for every function.
final class $SlhShake extends $SlhHash {
  $SlhShake(super.n) : _head = Uint8List(n + 32);

  final _x = const Shake256(0).createSink();

  /// The 200 bytes of the Keccak state, of which the first 136 take input
  late final Uint8List _st = _x.buffer;

  /// PK.seed, then the address in 32 bytes
  final Uint8List _head;

  @override
  void seed(Uint8List pk, int o) {
    final head = _head;
    for (int i = 0; i < n; i++) {
      head[i] = pk[o + i];
    }
  }

  @override
  void layer(int v) {
    _head[n + 3] = v;
  }

  @override
  void tree(int hi, int lo) {
    final b = _head;
    final int p = n + 8;
    b[p] = hi >>> 24;
    b[p + 1] = hi >>> 16;
    b[p + 2] = hi >>> 8;
    b[p + 3] = hi;
    b[p + 4] = lo >>> 24;
    b[p + 5] = lo >>> 16;
    b[p + 6] = lo >>> 8;
    b[p + 7] = lo;
  }

  @override
  void type(int v) {
    _head[n + 19] = v;
  }

  @override
  void keyPair(int v) {
    final b = _head;
    final int p = n + 20;
    b[p] = v >>> 24;
    b[p + 1] = v >>> 16;
    b[p + 2] = v >>> 8;
    b[p + 3] = v;
  }

  @override
  void word1(int v) {
    final b = _head;
    final int p = n + 24;
    b[p] = v >>> 24;
    b[p + 1] = v >>> 16;
    b[p + 2] = v >>> 8;
    b[p + 3] = v;
  }

  @override
  void word2(int v) {
    final b = _head;
    final int p = n + 28;
    b[p] = v >>> 24;
    b[p + 1] = v >>> 16;
    b[p + 2] = v >>> 8;
    b[p + 3] = v;
  }

  /// Starts a hash: PK.seed and the address at the start of a state of
  /// zeros. Returns the position of the next byte.
  int _begin() {
    final st = _st;
    final head = _head;
    final int m = n + 32;
    int j;
    for (j = 0; j < m; j++) {
      st[j] = head[j];
    }
    for (; j < 200; j++) {
      st[j] = 0;
    }
    return m;
  }

  /// Ends a hash whose next byte is at [p]: the padding of SHAKE, a
  /// permutation, and [n] bytes written at [out] from [o].
  void _end(int p, Uint8List out, int o) {
    final st = _st;
    final int n = this.n;
    st[p] ^= 0x1F;
    st[135] ^= 0x80;
    _x.$update();
    for (int j = 0; j < n; j++) {
      out[o + j] = st[j];
    }
  }

  @override
  void f(Uint8List out, int o, Uint8List inp, int i) {
    // One block: 2 n + 32 bytes are at most 96 of the 136
    final st = _st;
    final int n = this.n;
    final int p = _begin();
    for (int j = 0; j < n; j++) {
      st[p + j] = inp[i + j];
    }
    _end(p + n, out, o);
  }

  @override
  void chain(Uint8List buf, int o, int start, int steps) {
    final int end = start + steps;
    for (; start < end; start++) {
      word2(start);
      f(buf, o, buf, o);
    }
  }

  @override
  void h(Uint8List out, int o, Uint8List l, int li, Uint8List r, int ri) {
    // One block: 3 n + 32 bytes are at most 128 of the 136
    final st = _st;
    final int n = this.n;
    final int p = _begin();
    for (int j = 0; j < n; j++) {
      st[p + j] = l[li + j];
      st[p + n + j] = r[ri + j];
    }
    _end(p + n + n, out, o);
  }

  @override
  void t(Uint8List out, int o, Uint8List inp, int i, int len) {
    final st = _st;
    final int end = i + len;
    int p = _begin();
    for (; i < end; i++) {
      st[p++] ^= inp[i];
      if (p == 136) {
        _x.$update();
        p = 0;
      }
    }
    _end(p, out, o);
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
    wipe(_head);
  }
}
