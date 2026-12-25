// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/hashlib.dart' show Shake256, sha256;
import 'package:microbench/microbench.dart';

import '_common.dart';

/// The hash functions of LMS, in the order of their type codes
const families = ['SHA-256', 'SHA-256/192', 'SHAKE256/256', 'SHAKE256/192'];

/// The Winternitz widths, in the order of their type codes
const widths = [1, 2, 4, 8];

final _message = Uint8List.fromList(List.generate(64, (i) => i * 7 + 3));

/// H of the [family] over the whole [input]
Uint8List _hash(int family, List<int> input) {
  final int n = (family & 1) == 0 ? 32 : 24;
  return family < 2
      ? sha256.convert(input).bytes.sublist(0, n)
      : Shake256(n).convert(input).bytes;
}

List<int> _u32(int v) => [v >>> 24, (v >>> 16) & 255, (v >>> 8) & 255, v & 255];

/// An LMS public key of a tree of height 10 and its signature of [_message]
/// at leaf 500, in the [family] with the Winternitz width [widths] of [wi].
///
/// The tree is not built, which would take minutes: the one-time key signs
/// (RFC 8554, Algorithm 3), a fixed path stands for the other leaves, and
/// the public key holds the root that path leads to (Algorithm 6a), which is
/// all a verification sees of a tree.
(Uint8List, Uint8List) _sign(int family, int wi) {
  const int h = 10, q = 500;
  final int n = (family & 1) == 0 ? 32 : 24;
  final int w = widths[wi];
  final int max = (1 << w) - 1;
  // p and ls (RFC 8554, Appendix B)
  final int u = (8 * n + w - 1) ~/ w;
  final int v = ((max * u).bitLength + w - 1) ~/ w;
  final int ls = 16 - v * w;
  final int p = u + v;
  final lms = _u32(5 + 5 * family + 1);
  final ots = _u32(1 + 4 * family + wi);
  final id = List<int>.generate(16, (i) => 0xA0 + i);
  final head = [...id, ..._u32(q)];
  final c = List<int>.generate(n, (i) => 0x30 + i);

  final digest = _hash(family, [...head, 0x81, 0x81, ...c, ..._message]);
  int sum = 0;
  int coef(List<int> s, int i) =>
      (s[(i * w) >> 3] >> (8 - (w * (i % (8 ~/ w)) + w))) & max;
  for (int i = 0; i < u; ++i) {
    sum += max - coef(digest, i);
  }
  sum = (sum << ls) & 0xFFFF;
  final qc = [...digest, sum >> 8, sum & 255];

  final sig = <int>[..._u32(q), ...ots, ...c];
  final key = <int>[...head, 0x80, 0x80];
  for (int i = 0; i < p; ++i) {
    // the private value of this element, then its chain: the signature
    // holds the value after a steps, the public key hashes the last
    var x = _hash(family, [...head, i >> 8, i & 255, 0xFF, 0x5E, 0xED]);
    final int a = coef(qc, i);
    for (int j = 0; j < max; ++j) {
      if (j == a) sig.addAll(x);
      x = _hash(family, [...head, i >> 8, i & 255, j, ...x]);
    }
    if (a == max) sig.addAll(x);
    key.addAll(x);
  }
  sig.addAll(lms);
  int node = (1 << h) + q;
  var t =
      _hash(family, [...id, ..._u32(node), 0x82, 0x82, ..._hash(family, key)]);
  for (int i = 0; i < h; ++i, node >>= 1) {
    final other = _hash(family, [0x9A, i, family, wi]);
    sig.addAll(other);
    t = _hash(family, [
      ...id,
      ..._u32(node >> 1),
      0x83,
      0x83,
      if (node.isOdd) ...other,
      ...t,
      if (node.isEven) ...other,
    ]);
  }
  return (
    Uint8List.fromList([...lms, ...ots, ...id, ...t]),
    Uint8List.fromList(sig),
  );
}

class CipherlibLmsBenchmark extends SyncBenchmark {
  final int family;
  final int wi;
  late Uint8List publicKey, signature;

  CipherlibLmsBenchmark(this.family, this.wi) : super('cipherlib');

  @override
  void setup() {
    final (pk, sig) = _sign(family, wi);
    if (!const LMS().verify(pk, _message, sig)) {
      throw StateError('the signature of ${families[family]} is not valid');
    }
    publicKey = pk;
    signature = sig;
  }

  @override
  Object? run() => const LMS().verify(publicKey, _message, signature);
}

class CipherlibHssBenchmark extends SyncBenchmark {
  final int family;
  final int wi;
  late Uint8List publicKey, signature;

  CipherlibHssBenchmark(this.family, this.wi) : super('cipherlib');

  @override
  void setup() {
    final (pk, sig) = _sign(family, wi);
    publicKey = Uint8List.fromList([0, 0, 0, 1, ...pk]);
    signature = Uint8List.fromList([0, 0, 0, 0, ...sig]);
    if (!const HSS().verify(publicKey, _message, signature)) {
      throw StateError('the signature of ${families[family]} is not valid');
    }
  }

  @override
  Object? run() => const HSS().verify(publicKey, _message, signature);
}

/// One suite per hash function, with its row for one Winternitz width (an
/// index into [widths]): the verification of an LMS signature of a tree of
/// height 10. No other Dart package has LMS, so cipherlib is the only row.
final Map<String, List<Benchmark> Function(int wi)> lmsSuites = {
  for (int f = 0; f < 4; ++f)
    'LMS ${families[f]}': (wi) => [CipherlibLmsBenchmark(f, wi)],
};

/// The same through HSS with one level, measured by this file alone: it
/// reads 8 bytes more.
final Map<String, List<Benchmark> Function(int wi)> hssSuites = {
  for (int f = 0; f < 4; ++f)
    'HSS ${families[f]}': (wi) => [CipherlibHssBenchmark(f, wi)],
};

Future<void> main(List<String> args) => microbench(args, () async {
      await measureTable<int>(
        'LMS Verification',
        [0, 1, 2, 3],
        (wi) => 'W = ${widths[wi]}',
        {...lmsSuites, ...hssSuites},
        metric: Metric.rate,
      );
    });
