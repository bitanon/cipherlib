// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:microbench/microbench.dart';

import '_common.dart';

/// One group, with the same keys in every run.
class Group {
  Group(this.dh)
      : seed = Uint8List.fromList(List.filled(dh.seedSize, 0x9f)),
        privateKey = Uint8List.fromList(List.filled(dh.privateKeySize, 0x9f)),
        otherKey = Uint8List.fromList(List.filled(dh.privateKeySize, 0x2f));

  final DH dh;

  /// The seed of the key pair: 8 bytes more than a private key, as SP
  /// 800-56A, section 5.6.1.1.3, takes.
  final Uint8List seed;

  /// The private key: a short exponent, of the size RFC 7919 gives.
  final Uint8List privateKey;

  /// The other party's private key, whose public key each run takes.
  final Uint8List otherKey;
}

class CipherlibKeygenBenchmark extends SyncBenchmark {
  final Group g;

  CipherlibKeygenBenchmark(this.g) : super('cipherlib');

  @override
  Object? run() => g.dh.keygen(seed: g.seed).publicKey;
}

class CipherlibSharedSecretBenchmark extends SyncBenchmark {
  final Group g;
  late Uint8List publicKey;

  CipherlibSharedSecretBenchmark(this.g) : super('cipherlib');

  @override
  void setup() {
    publicKey = g.dh.publicKey(g.otherKey);
  }

  /// The public key is checked in each run: its range and its order.
  @override
  Object? run() => g.dh.sharedSecret(g.privateKey, publicKey).bytes;
}

/// The table columns, one per operation.
const operations = ['Key Generation', 'Shared Secret'];

/// The rows of one group for one operation (an index into [operations]).
List<Benchmark> _rows(Group g, int op) => op == 0
    ? [CipherlibKeygenBenchmark(g)]
    : [CipherlibSharedSecretBenchmark(g)];

final _ffdhe2048 = Group(const DH.ffdhe2048());

final _ffdhe3072 = Group(const DH.ffdhe3072());

final _ffdhe4096 = Group(const DH.ffdhe4096());

/// The DH suites, one per group. The RFC 3526 group of a size takes the
/// time of the RFC 7919 one.
final Map<String, List<Benchmark> Function(int op)> agreementSuites = {
  'DH ffdhe2048': (op) => _rows(_ffdhe2048, op),
  'DH ffdhe3072': (op) => _rows(_ffdhe3072, op),
  'DH ffdhe4096': (op) => _rows(_ffdhe4096, op),
};

Future<void> main(List<String> args) => microbench(args, () async {
      await measureTable<int>(
        'Key Agreement',
        [0, 1],
        (op) => operations[op],
        agreementSuites,
        metric: Metric.rate,
      );
    });
