// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The SHA-256 family of XMSS for the web: SHA-256 (RFC 8391, section 5.1),
// and SHA-256/192, its first 24 bytes (NIST SP 800-208, section 5.2).
//
// Every hash of a signature but that of the message has a fixed length, so
// each kind keeps its blocks with the padding in place, and runs the
// compression of hashlib's sink over them from the initial state. With hash
// values of 32 bytes the first block of PRF is the domain number and SEED,
// the same for a whole key: its state is kept, and a PRF is one compression.

import 'dart:typed_data';

import 'package:hashlib/hashlib.dart'
    show BlockHashSink, ChainingStateSink, sha256;

import 'hash.dart';

/// SHA-256 when [n] is 32, and SHA-256/192 when it is 24.
final class $XmssSha256 extends $XmssHash {
  $XmssSha256(int n) : this._(n, sha256.createSink());

  $XmssSha256._(super.n, this._s)
      : _st = (_s as ChainingStateSink).state,
        _pad = n == 32 ? 32 : 4 {
    // The sink is new, so its state is the initial one
    _iv.setAll(0, _st);
    final int p = _pad;
    // PRF: the number 3, SEED and the address
    _prf[p - 1] = 3;
    _end(_prf, p + n + 32);
    // F: the number 0, a key and a value
    _end(_f, p + n + n);
    // H: the number 1, a key and two nodes
    _h[p - 1] = 1;
    _end(_h, p + 3 * n);
  }

  final BlockHashSink _s;

  /// The chaining state of [_s], 8 words
  final Uint32List _st;

  /// The byte length of a domain number
  final int _pad;

  /// The initial state of SHA-256
  final _iv = Uint32List(8);

  /// The state after the first block of PRF, with hash values of 32 bytes
  final _mid = Uint32List(8);

  /// The blocks of PRF, of F and of H, each with its padding
  final _prf = Uint8List(128);
  final _f = Uint8List(128);
  final _h = Uint8List(192);

  /// Writes the padding of a message of [len] bytes into [b], whose length
  /// is that of its blocks.
  static void _end(Uint8List b, int len) {
    final int bits = len << 3;
    final int last = ((len + 72) & ~63) - 1;
    b[len] = 0x80;
    b[last - 1] = bits >>> 8;
    b[last] = bits;
  }

  /// Writes the [n] bytes of the state to [out] from [o].
  @pragma('vm:prefer-inline')
  @pragma('dart2js:prefer-inline')
  void _out(Uint8List out, int o) {
    final st = _st;
    int x;
    for (int j = 0; j < n; j += 4, o += 4) {
      x = st[j >>> 2];
      out[o] = x >>> 24;
      out[o + 1] = x >>> 16;
      out[o + 2] = x >>> 8;
      out[o + 3] = x;
    }
  }

  /// Runs PRF of SEED and the address with [km] as its last word, and
  /// leaves the value in the state.
  void _run(int km) {
    final b = _prf;
    final st = _st;
    int j;
    b[_pad + n + 31] = km;
    if (n == 32) {
      final mid = _mid;
      for (j = 0; j < 8; j++) {
        st[j] = mid[j];
      }
    } else {
      final iv = _iv;
      for (j = 0; j < 8; j++) {
        st[j] = iv[j];
      }
      _s.$update(b);
    }
    _s.$update(b, 64);
  }

  /// Runs the blocks of [b], [blocks] of them, from the initial state.
  void _all(Uint8List b, int blocks) {
    final st = _st;
    final iv = _iv;
    int j;
    for (j = 0; j < 8; j++) {
      st[j] = iv[j];
    }
    for (j = 0; j < blocks; j++) {
      _s.$update(b, j << 6);
    }
  }

  @override
  void start(Uint8List key, int o) {
    final b = _prf;
    final st = _st;
    final int p = _pad;
    int j;
    for (j = 0; j < n; j++) {
      b[p + j] = key[o + j];
    }
    if (n == 32) {
      final iv = _iv;
      final mid = _mid;
      for (j = 0; j < 8; j++) {
        st[j] = iv[j];
      }
      _s.$update(b);
      for (j = 0; j < 8; j++) {
        mid[j] = st[j];
      }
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
    final s = _s;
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
    s.reset();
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
    final int blocks = n == 32 ? 2 : 1;
    int j, x;
    for (j = 0; j < n; j++) {
      out[o + j] = inp[p + j];
    }
    for (; from < end; from++) {
      _address(0, leaf, i, from);
      // the key, then the value under the mask
      _run(0);
      _out(f, k);
      _run(1);
      for (j = 0; j < n; j += 4) {
        x = st[j >>> 2];
        f[v + j] = out[o + j] ^ (x >>> 24);
        f[v + j + 1] = out[o + j + 1] ^ ((x >>> 16) & 0xFF);
        f[v + j + 2] = out[o + j + 2] ^ ((x >>> 8) & 0xFF);
        f[v + j + 3] = out[o + j + 3] ^ (x & 0xFF);
      }
      _all(f, blocks);
      _out(out, o);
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
    int j, x, v;
    _address(type, a, height, index);
    _run(0);
    _out(h, k);
    _run(1);
    v = k + n;
    for (j = 0; j < n; j += 4) {
      x = st[j >>> 2];
      h[v + j] = left[l + j] ^ (x >>> 24);
      h[v + j + 1] = left[l + j + 1] ^ ((x >>> 16) & 0xFF);
      h[v + j + 2] = left[l + j + 2] ^ ((x >>> 8) & 0xFF);
      h[v + j + 3] = left[l + j + 3] ^ (x & 0xFF);
    }
    _run(2);
    v += n;
    for (j = 0; j < n; j += 4) {
      x = st[j >>> 2];
      h[v + j] = right[r + j] ^ (x >>> 24);
      h[v + j + 1] = right[r + j + 1] ^ ((x >>> 16) & 0xFF);
      h[v + j + 2] = right[r + j + 2] ^ ((x >>> 8) & 0xFF);
      h[v + j + 3] = right[r + j + 3] ^ (x & 0xFF);
    }
    _all(h, n == 32 ? 3 : 2);
    _out(out, o);
  }
}
