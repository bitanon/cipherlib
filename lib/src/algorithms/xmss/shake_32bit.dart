// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The SHAKE family of XMSS for the web: SHAKE256 with an output of 32 or 24
// bytes (NIST SP 800-208, sections 5.3 and 5.4), on the bytes of the state
// of hashlib's Keccak.
//
// Every hash of a signature but that of the message is at most 128 bytes,
// less than the 136 a state takes: each kind keeps its one block with the
// padding in place, and a hash is one permutation.

import 'dart:typed_data';

import 'package:hashlib/hashlib.dart' show Shake256;

import 'hash.dart';

/// SHAKE256/256 when [n] is 32, and SHAKE256/192 when it is 24.
final class $XmssShake extends $XmssHash {
  $XmssShake(super.n) : _pad = n == 32 ? 32 : 4 {
    final int p = _pad;
    // PRF: the number 3, SEED and the address
    _prf[p - 1] = 3;
    _prf[p + n + 32] = 0x1F;
    _prf[135] = 0x80;
    // F: the number 0, a key and a value
    _f[p + n + n] = 0x1F;
    _f[135] = 0x80;
    // H: the number 1, a key and two nodes
    _h[p - 1] = 1;
    _h[p + 3 * n] = 0x1F;
    _h[135] = 0x80;
  }

  final _x = const Shake256(0).createSink();

  /// The 200 bytes of the Keccak state, of which the first 136 take input
  late final Uint8List _st = _x.buffer;

  /// The byte length of a domain number
  final int _pad;

  /// The blocks of PRF, of F and of H, each with its padding
  final _prf = Uint8List(136);
  final _f = Uint8List(136);
  final _h = Uint8List(136);

  /// Hashes the block [b], and leaves the value at the start of the state.
  void _all(Uint8List b) {
    final st = _st;
    int j;
    for (j = 0; j < 136; j++) {
      st[j] = b[j];
    }
    for (; j < 200; j++) {
      st[j] = 0;
    }
    _x.$update();
  }

  /// Runs PRF of SEED and the address with [km] as its last word, and
  /// leaves the value at the start of the state.
  void _run(int km) {
    _prf[_pad + n + 31] = km;
    _all(_prf);
  }

  @override
  void start(Uint8List key, int o) {
    final b = _prf;
    final int p = _pad;
    for (int j = 0; j < n; j++) {
      b[p + j] = key[o + j];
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
    final int p = _pad;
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
    final b = _prf;
    final int a = _pad + n;
    b[a] = layer >>> 24;
    b[a + 1] = layer >>> 16;
    b[a + 2] = layer >>> 8;
    b[a + 3] = layer;
    b[a + 4] = treeHi >>> 24;
    b[a + 5] = treeHi >>> 16;
    b[a + 6] = treeHi >>> 8;
    b[a + 7] = treeHi;
    b[a + 8] = treeLo >>> 24;
    b[a + 9] = treeLo >>> 16;
    b[a + 10] = treeLo >>> 8;
    b[a + 11] = treeLo;
  }

  /// Sets the words of the address after the tree: the [type], then [a],
  /// [b] and [c].
  void _address(int type, int a, int b, int c) {
    final x = _prf;
    final int t = _pad + n + 12;
    x[t + 3] = type;
    x[t + 4] = a >>> 24;
    x[t + 5] = a >>> 16;
    x[t + 6] = a >>> 8;
    x[t + 7] = a;
    x[t + 8] = b >>> 24;
    x[t + 9] = b >>> 16;
    x[t + 10] = b >>> 8;
    x[t + 11] = b;
    x[t + 12] = c >>> 24;
    x[t + 13] = c >>> 16;
    x[t + 14] = c >>> 8;
    x[t + 15] = c;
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
    final f = _f;
    final st = _st;
    final int n = this.n;
    final int k = _pad;
    final int v = k + n;
    int j;
    for (j = 0; j < n; j++) {
      out[o + j] = inp[p + j];
    }
    for (; from < end; from++) {
      _address(0, leaf, i, from);
      // the key, then the value under the mask
      _run(0);
      for (j = 0; j < n; j++) {
        f[k + j] = st[j];
      }
      _run(1);
      for (j = 0; j < n; j++) {
        f[v + j] = out[o + j] ^ st[j];
      }
      _all(f);
      for (j = 0; j < n; j++) {
        out[o + j] = st[j];
      }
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
    final h = _h;
    final st = _st;
    final int n = this.n;
    final int k = _pad;
    int j, v;
    _address(type, a, height, index);
    _run(0);
    for (j = 0; j < n; j++) {
      h[k + j] = st[j];
    }
    _run(1);
    v = k + n;
    for (j = 0; j < n; j++) {
      h[v + j] = left[l + j] ^ st[j];
    }
    _run(2);
    v += n;
    for (j = 0; j < n; j++) {
      h[v + j] = right[r + j] ^ st[j];
    }
    _all(h);
    for (j = 0; j < n; j++) {
      out[o + j] = st[j];
    }
  }
}
