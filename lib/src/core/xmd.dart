// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:hashlib/hashlib.dart' show BlockHashBase;

/// expand_message_xmd of RFC 9380, section 5.3.1: [length] bytes that are
/// uniformly random for a random oracle [hash], from the parts of a message
/// [msg], in order, and the domain separation tag [dst]. [blockSize] is the
/// input block of [hash] in bytes. Hashing to a curve reads its field
/// elements from them.
///
/// Throws [ArgumentError] if [dst] is longer than 255 bytes, or if [length]
/// is above 65535 or 255 digests of [hash].
Uint8List expandMessageXmd(
  BlockHashBase hash,
  int blockSize,
  List<List<int>> msg,
  List<int> dst,
  int length,
) {
  final n = dst.length;
  if (n > 255) {
    throw ArgumentError.value(n, 'dst', 'length must be at most 255 bytes');
  }
  final sink = hash.createSink();
  final b = sink.hashLength;
  final ell = (length + b - 1) ~/ b;
  if (ell > 255 || length > 65535) {
    throw ArgumentError.value(length, 'length', 'too many bytes for the hash');
  }
  // DST_prime = DST || I2OSP(len(DST), 1), after one byte for the counter
  final tail = Uint8List(n + 2);
  int i, j;
  for (i = 0; i < n; i++) {
    tail[1 + i] = dst[i];
  }
  tail[1 + n] = n;

  // b_0 = H(Z_pad || msg || I2OSP(length, 2) || I2OSP(0, 1) || DST_prime)
  sink.add(Uint8List(blockSize));
  for (i = 0; i < msg.length; i++) {
    sink.add(msg[i]);
  }
  sink.add([length >>> 8, length & 0xFF]);
  sink.add(tail);
  final b0 = sink.digest().bytes;

  // b_1 = H(b_0 || I2OSP(1, 1) || DST_prime), and b_i = H(strxor(b_0,
  // b_(i - 1)) || I2OSP(i, 1) || DST_prime)
  final out = Uint8List(length);
  final x = Uint8List(b);
  x.setRange(0, b, b0);
  for (i = 1; i <= ell; i++) {
    tail[0] = i;
    sink.reset();
    sink.add(x);
    sink.add(tail);
    final bi = sink.digest().bytes;
    final at = (i - 1) * b;
    for (j = 0; j < b; j++) {
      if (at + j < length) out[at + j] = bi[j];
      x[j] = b0[j] ^ bi[j];
    }
  }
  sink.dispose();
  return out;
}
