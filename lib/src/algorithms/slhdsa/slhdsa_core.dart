// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../slhdsa.dart';

// The algorithms of SLH-DSA (FIPS 205, sections 5 to 9), on the hash
// functions of `slhdsa_hash.dart`.
//
// A signature is R, a FORS signature of the message digest, and a hypertree
// signature of the FORS public key: `d` XMSS signatures, each a WOTS+
// signature and an authentication path. Every value is `n` bytes, and the
// algorithms write each one where it belongs in the signature, with no list
// made per value.
//
// A tree index has up to 64 bits (SLH-DSA-SHAKE-256f), so it goes as two
// halves of 32 bits, which are exact on the web too.

const int _mask32 = 0xFFFFFFFF;

/// A parameter set (FIPS 205, Table 2)
final class _Params {
  const _Params(
    this.name,
    this.shake,
    this.n,
    this.h,
    this.d,
    this.hp,
    this.a,
    this.k,
    this.m,
  );

  /// The name, after `SLH-DSA-`
  final String name;

  /// Whether the hash family is SHAKE, not SHA-2
  final bool shake;

  /// The security parameter: the byte length of a hash value
  final int n;

  /// The height of the hypertree
  final int h;

  /// The number of layers of the hypertree
  final int d;

  /// The height of an XMSS tree, `h / d`
  final int hp;

  /// The height of a FORS tree
  final int a;

  /// The number of FORS trees
  final int k;

  /// The byte length of a message digest
  final int m;

  /// The number of WOTS+ chains: 2 n digits of 4 bits, and 3 of a checksum
  int get len => n + n + 3;

  int get pkSize => n + n;

  int get skSize => n << 2;

  int get sigSize => (1 + k * (1 + a) + h + d * len) * n;
}

const _sha2s128 = _Params('SHA2-128s', false, 16, 63, 7, 9, 12, 14, 30);
const _sha2f128 = _Params('SHA2-128f', false, 16, 66, 22, 3, 6, 33, 34);
const _sha2s192 = _Params('SHA2-192s', false, 24, 63, 7, 9, 14, 17, 39);
const _sha2f192 = _Params('SHA2-192f', false, 24, 66, 22, 3, 8, 33, 42);
const _sha2s256 = _Params('SHA2-256s', false, 32, 64, 8, 8, 14, 22, 47);
const _sha2f256 = _Params('SHA2-256f', false, 32, 68, 17, 4, 9, 35, 49);
const _shakes128 = _Params('SHAKE-128s', true, 16, 63, 7, 9, 12, 14, 30);
const _shakef128 = _Params('SHAKE-128f', true, 16, 66, 22, 3, 6, 33, 34);
const _shakes192 = _Params('SHAKE-192s', true, 24, 63, 7, 9, 14, 17, 39);
const _shakef192 = _Params('SHAKE-192f', true, 24, 66, 22, 3, 8, 33, 42);
const _shakes256 = _Params('SHAKE-256s', true, 32, 64, 8, 8, 14, 22, 47);
const _shakef256 = _Params('SHAKE-256f', true, 32, 68, 17, 4, 9, 35, 49);

/// One key generation, signature or verification: the hash functions keyed
/// with PK.seed, SK.seed when there is one, and the buffers the algorithms
/// share.
final class _Engine {
  _Engine(this.p, Uint8List key, int pkSeed, [int skSeed = -1])
      : n = p.n,
        len = p.len,
        hs = p.shake ? $SlhShake(p.n) : _Sha2(p.n),
        _sk = Uint8List(p.n),
        _wots = Uint8List(p.len * p.n),
        _digits = Uint8List(p.len),
        _stack = Uint8List(((p.hp > p.a ? p.hp : p.a) + 1) * p.n),
        _roots = Uint8List(p.k * p.n),
        _node = Uint8List(p.n),
        _indices = Uint32List(p.k) {
    hs.seed(key, pkSeed);
    if (skSeed >= 0) {
      for (int i = 0; i < n; i++) {
        _sk[i] = key[skSeed + i];
      }
    }
  }

  final _Params p;
  final int n;
  final int len;
  final $SlhHash hs;

  /// SK.seed
  final Uint8List _sk;

  /// The [len] values of one WOTS+ key
  final Uint8List _wots;

  /// The [len] digits of 4 bits a WOTS+ key signs
  final Uint8List _digits;

  /// The nodes a tree hash holds: at most one a level
  final Uint8List _stack;

  /// The roots of the FORS trees
  final Uint8List _roots;

  /// The node a signature is checked up to: a FORS public key, then the root
  /// of each XMSS tree
  final Uint8List _node;

  /// The leaf of each FORS tree a message digest picks
  final Uint32List _indices;

  /// Sets to zero SK.seed and every value made from it.
  void erase() {
    hs.erase();
    wipe(_sk);
    wipe(_wots);
    wipe(_digits);
    wipe(_stack);
    wipe(_roots);
    wipe(_node);
    wipe(_indices);
  }

  /// Splits the [n] bytes of [msg] from [o] into the [len] digits of 4 bits
  /// WOTS+ signs: the message, then its checksum (FIPS 205, Algorithm 7,
  /// steps 1 to 7).
  void _toDigits(Uint8List msg, int o) {
    final dg = _digits;
    final int n = this.n;
    int i, x, c = 0;
    for (i = 0; i < n; i++) {
      x = msg[o + i];
      dg[i + i] = x >>> 4;
      dg[i + i + 1] = x & 15;
      c += 30 - (x >>> 4) - (x & 15);
    }
    // at most 64 * 15, which three digits hold
    dg[n + n] = c >>> 8;
    dg[n + n + 1] = (c >>> 4) & 15;
    dg[n + n + 2] = c & 15;
  }

  /// wots_pkGen (FIPS 205, Algorithm 6): writes at [out] from [o] the WOTS+
  /// public key of the leaf [leaf] in the tree the address names.
  void _wotsPkGen(Uint8List out, int o, int leaf) {
    final hs = this.hs;
    final w = _wots;
    final sk = _sk;
    final int n = this.n;
    final int len = this.len;
    int i, p;
    hs.keyPair(leaf);
    p = 0;
    for (i = 0; i < len; i++, p += n) {
      hs.type(_wotsPrf);
      hs.word1(i);
      hs.word2(0);
      hs.f(w, p, sk, 0);
      hs.type(_wotsHash);
      hs.chain(w, p, 0, 15);
    }
    hs.type(_wotsPk);
    hs.word1(0);
    hs.word2(0);
    hs.t(out, o, w, 0, len * n);
  }

  /// xmss_node (FIPS 205, Algorithm 9): writes at [out] from [o] the node
  /// [i] at height [z] of the XMSS tree the address names.
  void _xmssNode(Uint8List out, int o, int i, int z) {
    final hs = this.hs;
    final st = _stack;
    final int n = this.n;
    final int end = (i + 1) << z;
    int leaf, j, t, sp = 0;
    for (leaf = i << z; leaf < end; leaf++) {
      _wotsPkGen(st, sp, leaf);
      sp += n;
      // A right child joins its left sibling, up to the height asked for
      hs.type(_tree);
      hs.keyPair(0);
      t = 1;
      for (j = leaf; t <= z && (j & 1) == 1; t++) {
        j >>>= 1;
        hs.word1(t);
        hs.word2(j);
        sp -= n;
        hs.h(st, sp - n, st, sp - n, st, sp);
      }
    }
    for (j = 0; j < n; j++) {
      out[o + j] = st[j];
    }
  }

  /// xmss_sign (FIPS 205, Algorithm 10): writes at [sig] from [o] the WOTS+
  /// signature of the [n] bytes of [msg] by the leaf [idx] of the XMSS tree
  /// the address names, then its authentication path.
  void _xmssSign(Uint8List sig, int o, Uint8List msg, int idx) {
    final hs = this.hs;
    final dg = _digits;
    final sk = _sk;
    final int n = this.n;
    final int len = this.len;
    final int hp = p.hp;
    int i, j;
    // wots_sign (Algorithm 7)
    _toDigits(msg, 0);
    hs.keyPair(idx);
    for (i = 0; i < len; i++, o += n) {
      hs.type(_wotsPrf);
      hs.word1(i);
      hs.word2(0);
      hs.f(sig, o, sk, 0);
      hs.type(_wotsHash);
      hs.chain(sig, o, 0, dg[i]);
    }
    for (j = 0; j < hp; j++, o += n) {
      _xmssNode(sig, o, (idx >>> j) ^ 1, j);
    }
  }

  /// xmss_pkFromSig (FIPS 205, Algorithm 11): replaces [_node], which the
  /// XMSS signature in [sig] from [o] signs by the leaf [idx], with the root
  /// that signature leads to.
  void _xmssPkFromSig(Uint8List sig, int o, int idx) {
    final hs = this.hs;
    final dg = _digits;
    final w = _wots;
    final node = _node;
    final int n = this.n;
    final int len = this.len;
    final int hp = p.hp;
    final int size = len * n;
    int i, j, k, x;
    // wots_pkFromSig (Algorithm 8)
    _toDigits(node, 0);
    for (i = 0; i < size; i++) {
      w[i] = sig[o + i];
    }
    o += size;
    hs.type(_wotsHash);
    hs.keyPair(idx);
    j = 0;
    for (i = 0; i < len; i++, j += n) {
      x = dg[i];
      hs.word1(i);
      hs.chain(w, j, x, 15 - x);
    }
    hs.type(_wotsPk);
    hs.word1(0);
    hs.word2(0);
    hs.t(node, 0, w, 0, size);
    hs.type(_tree);
    hs.keyPair(0);
    for (k = 0; k < hp; k++, o += n) {
      hs.word1(k + 1);
      hs.word2(idx >>> (k + 1));
      if ((idx >>> k) & 1 == 0) {
        hs.h(node, 0, node, 0, sig, o);
      } else {
        hs.h(node, 0, sig, o, node, 0);
      }
    }
  }

  /// Reads from the message digest [md] the leaf of each FORS tree: [p].k
  /// numbers of [p].a bits (base_2b; FIPS 205, Algorithm 4).
  void _forsIndices(Uint8List md) {
    final ix = _indices;
    final int a = p.a;
    final int k = p.k;
    int i, pos = 0, bits = 0, acc = 0;
    for (i = 0; i < k; i++) {
      // below 2^22: at most 7 bits left over, a byte, and 14 bits
      while (bits < a) {
        acc = (acc << 8) | md[pos++];
        bits += 8;
      }
      bits -= a;
      ix[i] = acc >>> bits;
      acc &= (1 << bits) - 1;
    }
  }

  /// fors_node (FIPS 205, Algorithm 15): writes at [out] from [o] the node
  /// [i] at height [z] of the FORS trees of the key pair the address names.
  void _forsNode(Uint8List out, int o, int i, int z) {
    final hs = this.hs;
    final st = _stack;
    final sk = _sk;
    final int n = this.n;
    final int end = (i + 1) << z;
    int leaf, j, t, sp = 0;
    for (leaf = i << z; leaf < end; leaf++) {
      hs.type(_forsPrf);
      hs.word1(0);
      hs.word2(leaf);
      hs.f(st, sp, sk, 0);
      hs.type(_forsTree);
      hs.f(st, sp, st, sp);
      sp += n;
      t = 1;
      for (j = leaf; t <= z && (j & 1) == 1; t++) {
        j >>>= 1;
        hs.word1(t);
        hs.word2(j);
        sp -= n;
        hs.h(st, sp - n, st, sp - n, st, sp);
      }
    }
    for (j = 0; j < n; j++) {
      out[o + j] = st[j];
    }
  }

  /// fors_sign (FIPS 205, Algorithm 16): writes at [sig] from [o] the FORS
  /// signature of the digest [_forsIndices] read, by the key pair the
  /// address names.
  void _forsSign(Uint8List sig, int o) {
    final hs = this.hs;
    final ix = _indices;
    final sk = _sk;
    final int n = this.n;
    final int a = p.a;
    final int k = p.k;
    int i, j, x;
    for (i = 0; i < k; i++) {
      x = ix[i];
      hs.type(_forsPrf);
      hs.word1(0);
      hs.word2((i << a) + x);
      hs.f(sig, o, sk, 0);
      o += n;
      for (j = 0; j < a; j++, o += n) {
        _forsNode(sig, o, (i << (a - j)) + ((x >>> j) ^ 1), j);
      }
    }
  }

  /// fors_pkFromSig (FIPS 205, Algorithm 17): writes to [_node] the FORS
  /// public key the signature in [sig] from [o] leads to, for the digest
  /// [_forsIndices] read and the key pair the address names.
  void _forsPkFromSig(Uint8List sig, int o) {
    final hs = this.hs;
    final ix = _indices;
    final roots = _roots;
    final int n = this.n;
    final int a = p.a;
    final int k = p.k;
    int i, j, r, t;
    hs.type(_forsTree);
    r = 0;
    for (i = 0; i < k; i++, r += n) {
      t = (i << a) + ix[i];
      hs.word1(0);
      hs.word2(t);
      hs.f(roots, r, sig, o);
      o += n;
      for (j = 0; j < a; j++, o += n) {
        hs.word1(j + 1);
        hs.word2(t >>> 1);
        if (t & 1 == 0) {
          hs.h(roots, r, roots, r, sig, o);
        } else {
          hs.h(roots, r, sig, o, roots, r);
        }
        t >>>= 1;
      }
    }
    hs.type(_forsRoots);
    hs.word1(0);
    hs.word2(0);
    hs.t(_node, 0, roots, 0, k * n);
  }

  /// The public key root: the root of the top XMSS tree, written at [out]
  /// from [o] (FIPS 205, Algorithm 18, steps 1 to 3).
  void root(Uint8List out, int o) {
    hs.layer(p.d - 1);
    hs.tree(0, 0);
    _xmssNode(out, o, 0, p.hp);
  }

  /// Signs the [digest] of a message, H_msg's output, into [sig] after its
  /// first [n] bytes (FIPS 205, Algorithm 19, steps 6 to 17, with ht_sign,
  /// Algorithm 12).
  void sign(Uint8List sig, Uint8List digest) {
    final hs = this.hs;
    final node = _node;
    final int n = this.n;
    final int hp = p.hp;
    final int d = p.d;
    final int step = (len + hp) * n;
    int o = n, j;
    _split(digest);
    hs.layer(0);
    hs.tree(_treeHi, _treeLo);
    hs.keyPair(_leaf);
    _forsSign(sig, o);
    _forsPkFromSig(sig, o);
    o += p.k * (1 + p.a) * n;
    for (j = 0; j < d; j++, o += step) {
      hs.layer(j);
      hs.tree(_treeHi, _treeLo);
      _xmssSign(sig, o, node, _leaf);
      if (j + 1 < d) {
        _xmssPkFromSig(sig, o, _leaf);
        _up();
      }
    }
  }

  /// Returns whether [sig] signs the [digest] of a message, H_msg's output,
  /// under the root in [pk] from [o] (FIPS 205, Algorithm 20, steps 8 to 18,
  /// with ht_verify, Algorithm 13).
  bool verify(Uint8List sig, Uint8List digest, Uint8List pk, int o) {
    final hs = this.hs;
    final node = _node;
    final int n = this.n;
    final int d = p.d;
    final int step = (len + p.hp) * n;
    int s = n, j, x = 0;
    _split(digest);
    hs.layer(0);
    hs.tree(_treeHi, _treeLo);
    hs.keyPair(_leaf);
    _forsPkFromSig(sig, s);
    s += p.k * (1 + p.a) * n;
    for (j = 0; j < d; j++, s += step) {
      hs.layer(j);
      hs.tree(_treeHi, _treeLo);
      _xmssPkFromSig(sig, s, _leaf);
      _up();
    }
    for (j = 0; j < n; j++) {
      x |= node[j] ^ pk[o + j];
    }
    return x == 0;
  }

  /// The tree a message is signed in, in two halves of 32 bits, and the leaf
  /// in it
  int _treeHi = 0;
  int _treeLo = 0;
  int _leaf = 0;

  /// Reads the FORS leaves, the tree and the leaf from the [digest] of a
  /// message (FIPS 205, Algorithm 19, steps 6 to 10).
  void _split(Uint8List digest) {
    final int hp = p.hp;
    final int bits = p.h - hp;
    final int treeBytes = (bits + 7) >>> 3;
    final int leafBytes = (hp + 7) >>> 3;
    int pos = (p.k * p.a + 7) >>> 3;
    int i, hi = 0, lo = 0, leaf = 0;
    _forsIndices(digest);
    for (i = 0; i < treeBytes; i++) {
      hi = ((hi << 8) | (lo >>> 24)) & _mask32;
      lo = ((lo << 8) | digest[pos++]) & _mask32;
    }
    // at least 54 bits, so the low half is whole
    if (bits < 64) {
      hi &= (1 << (bits - 32)) - 1;
    }
    for (i = 0; i < leafBytes; i++) {
      leaf = (leaf << 8) | digest[pos++];
    }
    _treeHi = hi;
    _treeLo = lo;
    _leaf = leaf & ((1 << hp) - 1);
  }

  /// Moves a layer up: the leaf is the low bits of the tree, and the tree
  /// loses them (FIPS 205, Algorithm 12, steps 7 and 8).
  void _up() {
    final int hp = p.hp;
    final int hi = _treeHi;
    final int lo = _treeLo;
    _leaf = lo & ((1 << hp) - 1);
    _treeLo = ((lo >>> hp) | (hi << (32 - hp))) & _mask32;
    _treeHi = hi >>> hp;
  }
}

/// slh_keygen_internal (FIPS 205, Algorithm 18): the key pair of the 3 n
/// bytes of [seed], which are SK.seed, SK.prf and PK.seed.
KeyPair _keygen(_Params p, Uint8List seed) {
  final int n = p.n;
  final sk = Uint8List(n << 2);
  final e = _Engine(p, seed, n + n, 0);
  try {
    sk.setRange(0, 3 * n, seed);
    e.root(sk, 3 * n);
    return KeyPair(sk, sk.sublist(n + n));
  } finally {
    e.erase();
  }
}

/// slh_sign_internal (FIPS 205, Algorithm 19): the signature of `M =
/// prefix || message` with the private key [sk]. [addrnd] is n bytes of
/// randomness, or null for the deterministic variant, which takes PK.seed.
Uint8List _sign(
  _Params p,
  Uint8List sk,
  Uint8List prefix,
  List<int> message,
  Uint8List? addrnd,
) {
  final int n = p.n;
  final e = _Engine(p, sk, n + n, 0);
  Uint8List? digest;
  try {
    final optRand = addrnd ?? sk.sublist(n + n, 3 * n);
    final r = e.hs.prfMsg(sk, n, optRand, prefix, message);
    final sig = Uint8List(p.sigSize);
    sig.setRange(0, n, r);
    digest = e.hs.hMsg(sig, sk, n + n, prefix, message, p.m);
    e.sign(sig, digest);
    return sig;
  } finally {
    e.erase();
    if (digest != null) wipe(digest);
  }
}

/// slh_verify_internal (FIPS 205, Algorithm 20): whether [sig], of the set's
/// length, is a signature of `M = prefix || message` under the public key
/// [pk].
bool _verify(
  _Params p,
  Uint8List pk,
  Uint8List prefix,
  List<int> message,
  Uint8List sig,
) {
  final e = _Engine(p, pk, 0);
  final digest = e.hs.hMsg(sig, pk, 0, prefix, message, p.m);
  return e.verify(sig, digest, pk, p.n);
}
