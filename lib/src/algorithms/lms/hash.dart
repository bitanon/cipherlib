// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

/// The hash function of one LMS key: every hash of a signature starts with
/// the 16-byte identifier I of the key, which a hasher keeps with the leaf
/// number q.
abstract class $LmsHash {
  $LmsHash(this.n);

  /// The byte length of every hash value: 32 or 24
  final int n;

  /// Takes the identifier I, the 16 bytes of [key] from [o], and the leaf
  /// number [q]. It comes once, before any hash.
  void start(Uint8List key, int o, int q);

  /// The hash of a message (RFC 8554, Algorithm 4b):
  /// `H(I || u32str(q) || u16str(D_MESG) || C || message)`, where C is the
  /// [n] bytes of [sig] from [c] and the message the elements of [message]
  /// from [start] to [end]. Writes its [n] bytes at the start of [out].
  void message(
    Uint8List out,
    Uint8List sig,
    int c,
    List<int> message,
    int start,
    int end,
  );

  /// A Winternitz chain (RFC 8554, Algorithm 4b): applies
  /// `tmp = H(I || u32str(q) || u16str(i) || u8str(j) || tmp)` to the [n]
  /// bytes of [inp] from [p], for j from [from] up to [end] - 1, and writes
  /// the result to [out] from [o]: a copy when there is no step to take.
  void chain(
    Uint8List out,
    int o,
    Uint8List inp,
    int p,
    int i,
    int from,
    int end,
  );

  /// `H(I || u32str(r) || u16str(d) || input)`, where the input is the [len]
  /// bytes of [inp] from [i]: the public key of a one-time signature, a leaf
  /// or an inner node of the tree, by [d]. Writes its [n] bytes at [out]
  /// from [o].
  void tagged(
    Uint8List out,
    int o,
    int r,
    int d,
    Uint8List inp,
    int i,
    int len,
  );
}
