// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

/// The hash functions of one XMSS key (RFC 8391, section 5.1, and NIST SP
/// 800-208, section 5): each is the hash of a domain number, a key and a
/// message. The number is `toByte(x, 32)` with hash values of 32 bytes and
/// `toByte(x, 4)` with values of 24.
///
/// A hasher keeps SEED of the key and the address ADRS of the hash it
/// makes: 8 words, the layer, the tree in two, the type, three words by the
/// type, and the one that tells a key from a mask.
abstract class $XmssHash {
  $XmssHash(this.n);

  /// The byte length of every hash value: 32 or 24
  final int n;

  /// Takes SEED, the [n] bytes of [key] from [o]. It comes once, before any
  /// hash.
  void start(Uint8List key, int o);

  /// The hash of a message (RFC 8391, Algorithm 14):
  /// `H_msg(r || root || toByte(idx, n), M)`, where idx is the first
  /// [idxLen] bytes of [sig], r its next [n] bytes, the root the [n] bytes
  /// of [key] from 4, and M the elements of [message] from [start] to
  /// [end]. Writes its [n] bytes at the start of [out].
  void message(
    Uint8List out,
    Uint8List sig,
    int idxLen,
    Uint8List key,
    List<int> message,
    int start,
    int end,
  );

  /// Sets the layer and the tree of the address, the tree as two halves of
  /// 32 bits, for the hashes that follow.
  void tree(int layer, int treeHi, int treeLo);

  /// A chain of WOTS+ (RFC 8391, Algorithm 2), in the one-time key [leaf],
  /// for its value number [i]: applies
  /// `tmp = F(PRF(SEED, ADRS), tmp XOR PRF(SEED, ADRS'))` to the [n] bytes
  /// of [inp] from [p], with the hash address j from [from] up to [end] - 1,
  /// and writes the result to [out] from [o]: a copy when there is no step
  /// to take.
  void chain(
    Uint8List out,
    int o,
    Uint8List inp,
    int p,
    int leaf,
    int i,
    int from,
    int end,
  );

  /// The randomized hash of two nodes (RFC 8391, Algorithm 7): H of a key
  /// and the two with a mask each, all three from PRF. The nodes are the
  /// [n] bytes of [left] from [l] and of [right] from [r]. The address has
  /// the [type] 1 in an L-tree and 2 in the hash tree, then [a] (the leaf of
  /// an L-tree, 0 in the hash tree), the [height] and the [index]. Writes
  /// its [n] bytes at [out] from [o], which may be where a node was: both
  /// are read first.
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
  );
}
