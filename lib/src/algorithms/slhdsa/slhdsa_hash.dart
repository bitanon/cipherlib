// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../slhdsa.dart';

// The hash functions of SLH-DSA (FIPS 205, section 11) on hashlib's sinks.
//
// Every call of F, H and T_l hashes PK.seed, then an address, then its
// input. A hasher keeps the address, which the algorithms change a field at
// a time, and what the seed leaves behind:
//
// - The SHA-2 family pads PK.seed to one block, so the state after that
//   block is saved once, and a call starts from it: F is then one
//   compression of SHA-256. The address goes in compressed, 22 bytes.
// - The SHAKE family writes PK.seed, the 32-byte address and the input
//   straight into the Keccak state, which is the sink's buffer, and permutes
//   it: F and H are one permutation each.

/// The address types (FIPS 205, Table 1)
const int _wotsHash = 0;
const int _wotsPk = 1;
const int _tree = 2;
const int _forsTree = 3;
const int _forsRoots = 4;
const int _wotsPrf = 5;
const int _forsPrf = 6;

/// The SHA-2 family (FIPS 205, sections 11.2.1 and 11.2.2): SHA-256 for F and
/// PRF, and for H and T_l when [n] is 16; SHA-512 for H and T_l otherwise.
final class _Sha2 extends $SlhHash {
  _Sha2(int n) : this._(n, sha256.createSink(), sha512.createSink());

  _Sha2._(super.n, this._s256, this._s512)
      : _wide = n > 16,
        _st256 = (_s256 as ChainingStateSink).state,
        _st512 = (_s512 as ChainingStateSink).state {
    // The padding of F: its message is one block, 22 + n bytes after the
    // block of PK.seed.
    final int bits = (86 + n) << 3;
    _fb[22 + n] = 0x80;
    _fb[62] = bits >>> 8;
    _fb[63] = bits;
  }

  /// Whether H and T_l take SHA-512
  final bool _wide;

  final BlockHashSink _s256;
  final BlockHashSink _s512;

  /// The chaining state of [_s256], 8 words
  final Uint32List _st256;

  /// The chaining state of [_s512], 16 words: the high half of each of its
  /// 8 first
  final Uint32List _st512;

  /// The state of SHA-256 after the block of PK.seed
  final _m256 = Uint32List(8);

  /// The state of SHA-512 after the block of PK.seed
  final _m512 = Uint32List(16);

  /// The block of F: the compressed address in 22 bytes, the input, and the
  /// padding
  final _fb = Uint8List(64);

  /// The input of H and T_l, with room for the padding: at most 22 bytes of
  /// address and 67 values of 32 bytes
  final _tb = Uint8List(2304);

  @override
  void seed(Uint8List pk, int o) {
    final tb = _tb;
    final int n = this.n;
    int i;
    for (i = 0; i < n; i++) {
      tb[i] = pk[o + i];
    }
    for (; i < 128; i++) {
      tb[i] = 0;
    }
    _s256.$update(tb);
    _m256.setAll(0, _st256);
    if (_wide) {
      _s512.$update(tb);
      _m512.setAll(0, _st512);
    }
  }

  @override
  void layer(int v) {
    _fb[0] = v;
  }

  @override
  void tree(int hi, int lo) {
    final b = _fb;
    b[1] = hi >>> 24;
    b[2] = hi >>> 16;
    b[3] = hi >>> 8;
    b[4] = hi;
    b[5] = lo >>> 24;
    b[6] = lo >>> 16;
    b[7] = lo >>> 8;
    b[8] = lo;
  }

  @override
  void type(int v) {
    _fb[9] = v;
  }

  @override
  void keyPair(int v) {
    final b = _fb;
    b[10] = v >>> 24;
    b[11] = v >>> 16;
    b[12] = v >>> 8;
    b[13] = v;
  }

  @override
  void word1(int v) {
    final b = _fb;
    b[14] = v >>> 24;
    b[15] = v >>> 16;
    b[16] = v >>> 8;
    b[17] = v;
  }

  @override
  void word2(int v) {
    final b = _fb;
    b[18] = v >>> 24;
    b[19] = v >>> 16;
    b[20] = v >>> 8;
    b[21] = v;
  }

  @override
  @pragma('vm:unsafe:no-bounds-checks')
  void f(Uint8List out, int o, Uint8List inp, int i) {
    // In range: [n] is 16, 24 or 32, so the block's bytes written, 22 to
    // 21 + n, are inside its 64; both states have 8 words, and n / 4 of them
    // are read. Every caller is in this library, and gives [n] bytes of
    // [inp] from [i] and of [out] from [o] inside lists it made at the set's
    // sizes, or checked against them (a key, a signature).
    final b = _fb;
    final st = _st256;
    final mid = _m256;
    final int n = this.n;
    int j, x;
    for (j = 0; j < n; j++) {
      b[22 + j] = inp[i + j];
    }
    for (j = 0; j < 8; j++) {
      st[j] = mid[j];
    }
    _s256.$update(b);
    for (j = 0; j < n; j += 4, o += 4) {
      x = st[j >>> 2];
      out[o] = x >>> 24;
      out[o + 1] = x >>> 16;
      out[o + 2] = x >>> 8;
      out[o + 3] = x;
    }
  }

  @override
  @pragma('vm:unsafe:no-bounds-checks')
  void chain(Uint8List buf, int o, int start, int steps) {
    // In range: as in [f], with [n] bytes of [buf] from [o]. A step's hash
    // address is below 16, so it is the last byte of the address.
    final b = _fb;
    final st = _st256;
    final mid = _m256;
    final int n = this.n;
    final int end = start + steps;
    int j, x, p;
    b[18] = 0;
    b[19] = 0;
    b[20] = 0;
    for (; start < end; start++) {
      b[21] = start;
      for (j = 0; j < n; j++) {
        b[22 + j] = buf[o + j];
      }
      for (j = 0; j < 8; j++) {
        st[j] = mid[j];
      }
      _s256.$update(b);
      p = o;
      for (j = 0; j < n; j += 4, p += 4) {
        x = st[j >>> 2];
        buf[p] = x >>> 24;
        buf[p + 1] = x >>> 16;
        buf[p + 2] = x >>> 8;
        buf[p + 3] = x;
      }
    }
  }

  @override
  @pragma('vm:unsafe:no-bounds-checks')
  void h(Uint8List out, int o, Uint8List l, int li, Uint8List r, int ri) {
    // In range: bytes 22 to 21 + 2 n of [_tb], at most 85 of its 2304. The
    // callers give [n] bytes of [l] from [li] and of [r] from [ri], as in
    // [f].
    final tb = _tb;
    final int n = this.n;
    int j;
    for (j = 0; j < n; j++) {
      tb[22 + j] = l[li + j];
      tb[22 + n + j] = r[ri + j];
    }
    _finish(out, o, 22 + n + n);
  }

  @override
  @pragma('vm:unsafe:no-bounds-checks')
  void t(Uint8List out, int o, Uint8List inp, int i, int len) {
    // In range: [len] is at most 67 values of 32 bytes, the longest WOTS+
    // key, so the bytes of [_tb] written end at 2165 of its 2304. The
    // callers give [len] bytes of [inp] from [i], lists they made.
    final tb = _tb;
    for (int j = 0; j < len; j++) {
      tb[22 + j] = inp[i + j];
    }
    _finish(out, o, 22 + len);
  }

  /// Hashes the address and the input in [_tb], [total] bytes with the 22 of
  /// the address, after the block of PK.seed, and writes [n] bytes at [out]
  /// from [o].
  @pragma('vm:unsafe:no-bounds-checks')
  void _finish(Uint8List out, int o, int total) {
    // In range: [total] is at most 2166, so the padded length is at most
    // 2304 bytes with SHA-512 and 2176 with SHA-256, inside [_tb]. A state
    // has 8 words or 16, of which n / 4, at most 8, are read. [h] and [t]
    // give [n] bytes of [out] from [o].
    final tb = _tb;
    final fb = _fb;
    final int n = this.n;
    final Uint32List st;
    int j, x, end, bits;
    for (j = 0; j < 22; j++) {
      tb[j] = fb[j];
    }
    tb[total] = 0x80;
    if (_wide) {
      // SHA-512: blocks of 128 bytes, a length of 16
      end = (total + 144) & ~127;
      bits = (128 + total) << 3;
      for (j = total + 1; j < end - 2; j++) {
        tb[j] = 0;
      }
      tb[end - 2] = bits >>> 8;
      tb[end - 1] = bits;
      st = _st512;
      st.setAll(0, _m512);
      for (j = 0; j < end; j += 128) {
        _s512.$update(tb, j);
      }
    } else {
      // SHA-256: blocks of 64 bytes, a length of 8
      end = (total + 72) & ~63;
      bits = (64 + total) << 3;
      for (j = total + 1; j < end - 2; j++) {
        tb[j] = 0;
      }
      tb[end - 2] = bits >>> 8;
      tb[end - 1] = bits;
      st = _st256;
      st.setAll(0, _m256);
      for (j = 0; j < end; j += 64) {
        _s256.$update(tb, j);
      }
    }
    for (j = 0; j < n; j += 4, o += 4) {
      x = st[j >>> 2];
      out[o] = x >>> 24;
      out[o + 1] = x >>> 16;
      out[o + 2] = x >>> 8;
      out[o + 3] = x;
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
    // Trunc_n(HMAC(SK.prf, opt_rand || M))
    final BlockHashBase hash = _wide ? sha512 : sha256;
    // A copy, not a view: a view's class in the program slows every list
    final key = sk.sublist(o, o + n);
    final mac = HMAC(hash).by(key);
    final sink = mac.createSink();
    Uint8List? tag;
    try {
      sink.add(optRand);
      sink.add(prefix);
      sink.add(message);
      tag = sink.digest().bytes;
      return tag.sublist(0, n);
    } finally {
      // The bytes past the n of R are never published
      if (tag != null) wipe(tag);
      sink.dispose();
      mac.dispose();
      wipe(key);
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
    // MGF1(R || PK.seed || Hash(R || PK.seed || PK.root || M), m)
    final BlockHashBase hash = _wide ? sha512 : sha256;
    final out = Uint8List(m);
    final counter = Uint8List(4);
    var sink = hash.createSink();
    sink.add(sig, 0, n);
    sink.add(pk, o, o + n + n);
    sink.add(prefix);
    sink.add(message);
    final inner = sink.digest().bytes;
    Uint8List block;
    int i, j;
    for (i = 0; i < m; counter[3]++) {
      sink = hash.createSink();
      sink.add(sig, 0, n);
      sink.add(pk, o, o + n);
      sink.add(inner);
      sink.add(counter);
      block = sink.digest().bytes;
      for (j = 0; j < block.length && i < m; j++, i++) {
        out[i] = block[j];
      }
    }
    return out;
  }

  @override
  void erase() {
    _s256.dispose();
    _s512.dispose();
    wipe(_m256);
    wipe(_m512);
    wipe(_fb);
    wipe(_tb);
  }
}
