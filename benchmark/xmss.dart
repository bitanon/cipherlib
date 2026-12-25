// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/hashlib.dart' show Shake256, sha256;
import 'package:microbench/microbench.dart';

import '_common.dart';

/// The hash functions of XMSS, in the order of their parameter sets
const families = ['SHA-256', 'SHA-256/192', 'SHAKE256/256', 'SHAKE256/192'];

/// The shapes measured: the scheme, the height of the whole tree, and its
/// number of layers
const shapes = [
  ['XMSS', 10, 1],
  ['XMSS', 20, 1],
  ['XMSS^MT', 20, 2],
  ['XMSS^MT', 60, 12],
];

/// The name of the shape [si], as `XMSS, h = 10` or `XMSS^MT, 60/12`
String shapeName(int si) => shapes[si][2] == 1
    ? '${shapes[si][0]}, h = ${shapes[si][1]}'
    : '${shapes[si][0]}, ${shapes[si][1]}/${shapes[si][2]}';

final _message = Uint8List.fromList(List.generate(64, (i) => i * 7 + 3));

List<int> _u32(int v) => [v >>> 24, (v >>> 16) & 255, (v >>> 8) & 255, v & 255];

/// The hash functions of a [family] over whole inputs (RFC 8391, section
/// 5.1, and NIST SP 800-208, section 5), with a seed
class _Hash {
  _Hash(this.family, this.seed)
      : n = (family & 1) == 0 ? 32 : 24,
        pad = (family & 1) == 0 ? 32 : 4;

  final int family;
  final int n;
  final int pad;
  final List<int> seed;

  Uint8List core(List<int> input) => family < 2
      ? sha256.convert(input).bytes.sublist(0, n)
      : Shake256(n).convert(input).bytes;

  List<int> toByte(int x) => [...List.filled(pad - 1, 0), x];

  Uint8List prf(List<int> adrs, int km) {
    final a = [for (int i = 0; i < 7; ++i) ..._u32(adrs[i]), ..._u32(km)];
    return core([...toByte(3), ...seed, ...a]);
  }

  /// F of the value [x] under the address [adrs] (7 words)
  Uint8List f(List<int> adrs, List<int> x) {
    final key = prf(adrs, 0);
    final mask = prf(adrs, 1);
    return core([
      ...toByte(0),
      ...key,
      for (int i = 0; i < n; ++i) x[i] ^ mask[i],
    ]);
  }

  /// H of two nodes under the address [adrs] (7 words)
  Uint8List h(List<int> adrs, List<int> l, List<int> r) {
    final key = prf(adrs, 0);
    final m0 = prf(adrs, 1);
    final m1 = prf(adrs, 2);
    return core([
      ...toByte(1),
      ...key,
      for (int i = 0; i < n; ++i) l[i] ^ m0[i],
      for (int i = 0; i < n; ++i) r[i] ^ m1[i],
    ]);
  }
}

/// A public key of the [family] in the shape [si], and its signature of
/// [_message] at a leaf in the middle of the tree.
///
/// No tree is built, which would take minutes: each layer's one-time key
/// signs (RFC 8391, Algorithm 5), a fixed path stands for the other leaves,
/// and the public key holds the root the last path leads to (Algorithm 13),
/// which is all a verification sees of a tree.
(Uint8List, Uint8List) _sign(int family, int si) {
  final bool mt = shapes[si][2] != 1;
  final int h = shapes[si][1] as int;
  final int d = shapes[si][2] as int;
  final int th = h ~/ d;
  // the three heights of XMSS, and the eight shapes of XMSS^MT
  final int shape = mt
      ? const ['20/2', '20/4', '40/2', '40/4', '40/8', '60/3', '60/6', '60/12']
          .indexOf('$h/$d')
      : const [10, 16, 20].indexOf(h);
  final int oid = mt
      ? (family == 0 ? 1 : 25 + 8 * family) + shape
      : (family == 0 ? 1 : 10 + 3 * family) + shape;
  final hash = _Hash(family, List<int>.generate(32, (i) => 0xA0 + i));
  final int n = hash.n;
  hash.seed.length = n;
  final int len = 2 * n + 3;
  final int idxLen = mt ? (h + 7) >> 3 : 4;
  // a leaf in the middle of each tree: the number has up to 60 bits, more
  // than an int holds on the web
  BigInt idx = BigInt.zero;
  for (int i = 0; i < d; ++i) {
    idx = (idx << th) | BigInt.from((1 << th) ~/ 2 + 13 + i);
  }
  final mask = BigInt.from((1 << th) - 1);
  final word = BigInt.from(0xFFFFFFFF);
  final r = List<int>.generate(n, (i) => 0x30 + i);
  final index = [
    for (int i = idxLen - 1; i >= 0; --i) ((idx >> (8 * i)).toInt()) & 255,
  ];

  // The values each layer signs with, the leaf they give, and the root at
  // the end of an arbitrary path
  final secrets = <List<Uint8List>>[];
  final paths = <List<Uint8List>>[];
  final roots = <Uint8List>[];
  BigInt t = idx;
  for (int layer = 0; layer < d; ++layer) {
    final int leaf = (t & mask).toInt();
    t >>= th;
    final tree = [layer, (t >> 32).toInt(), (t & word).toInt()];
    final sk = [
      for (int i = 0; i < len; ++i)
        hash.core([0x5E, 0xED, family, si, layer, i]),
    ];
    var nodes = <Uint8List>[];
    for (int i = 0; i < len; ++i) {
      var x = sk[i];
      for (int j = 0; j < 15; ++j) {
        x = hash.f([...tree, 0, leaf, i, j], x);
      }
      nodes.add(x);
    }
    for (int height = 0; nodes.length > 1; ++height) {
      nodes = [
        for (int i = 0; i + 1 < nodes.length; i += 2)
          hash.h([...tree, 1, leaf, height, i >> 1], nodes[i], nodes[i + 1]),
        if (nodes.length.isOdd) nodes.last,
      ];
    }
    var node = nodes[0];
    final path = <Uint8List>[];
    for (int k = 0; k < th; ++k) {
      final other = hash.core([0x9A, family, si, layer, k]);
      path.add(other);
      final adrs = [...tree, 2, 0, k, leaf >> (k + 1)];
      node = ((leaf >> k) & 1) == 0
          ? hash.h(adrs, node, other)
          : hash.h(adrs, other, node);
    }
    secrets.add(sk);
    paths.add(path);
    roots.add(node);
  }

  // The first layer signs the hash of the message, each other the root below
  var signed = hash.core([
    ...hash.toByte(2),
    ...r,
    ...roots.last,
    ...List.filled(n - idxLen, 0),
    ...index,
    ..._message,
  ]);
  final sig = <int>[...index, ...r];
  t = idx;
  for (int layer = 0; layer < d; ++layer) {
    final int leaf = (t & mask).toInt();
    t >>= th;
    final tree = [layer, (t >> 32).toInt(), (t & word).toInt()];
    final digits = [
      for (final b in signed) ...[b >> 4, b & 15],
    ];
    final int sum = digits.fold(0, (s, a) => s + 15 - a);
    digits.addAll([sum >> 8, (sum >> 4) & 15, sum & 15]);
    for (int i = 0; i < len; ++i) {
      var x = secrets[layer][i];
      for (int j = 0; j < digits[i]; ++j) {
        x = hash.f([...tree, 0, leaf, i, j], x);
      }
      sig.addAll(x);
    }
    for (final node in paths[layer]) {
      sig.addAll(node);
    }
    signed = roots[layer];
  }
  return (
    Uint8List.fromList([..._u32(oid), ...roots.last, ...hash.seed]),
    Uint8List.fromList(sig),
  );
}

class CipherlibXmssBenchmark extends SyncBenchmark {
  final int family;
  final int si;
  late Uint8List publicKey, signature;

  CipherlibXmssBenchmark(this.family, this.si) : super('cipherlib');

  bool get mt => shapes[si][2] != 1;

  @override
  void setup() {
    final (pk, sig) = _sign(family, si);
    publicKey = pk;
    signature = sig;
    if (run() != true) {
      throw StateError('the signature of ${families[family]} is not valid');
    }
  }

  @override
  Object? run() => mt
      ? const XMSSMT().verify(publicKey, _message, signature)
      : const XMSS().verify(publicKey, _message, signature);
}

/// One suite per hash function, with its row for one shape (an index into
/// [shapes]): the verification of a signature. No other Dart package has
/// XMSS, so cipherlib is the only row.
final Map<String, List<Benchmark> Function(int si)> xmssSuites = {
  for (int f = 0; f < 4; ++f)
    'XMSS ${families[f]}': (si) => [CipherlibXmssBenchmark(f, si)],
};

Future<void> main(List<String> args) => microbench(args, () async {
      await measureTable<int>(
        'XMSS Verification',
        [0, 1, 2, 3],
        shapeName,
        xmssSuites,
        metric: Metric.rate,
      );
    });
