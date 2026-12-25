// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:microbench/microbench.dart';

import '_common.dart';

/// The input: 32 bytes, as a block hash or a round's seed is.
final Uint8List _input = Uint8List.fromList(List.filled(32, 0x3f));

/// The private key: below n on P-256, as its first byte is 0, and a seed
/// on edwards25519.
final Uint8List _privateKey = Uint8List.fromList([0, ...List.filled(31, 0x9f)]);

class CipherlibProveBenchmark extends SyncBenchmark {
  final ECVRF vrf;

  CipherlibProveBenchmark(this.vrf) : super('cipherlib');

  @override
  Object? run() => vrf.prove(_privateKey, _input);
}

class CipherlibVerifyBenchmark extends SyncBenchmark {
  final ECVRF vrf;
  late Uint8List publicKey, proof;

  CipherlibVerifyBenchmark(this.vrf) : super('cipherlib');

  @override
  void setup() {
    publicKey = vrf.publicKey(_privateKey);
    proof = vrf.prove(_privateKey, _input);
  }

  @override
  Object? run() => vrf.verify(publicKey, _input, proof);
}

/// The table columns, one per operation.
const operations = ['Prove', 'Verify'];

const _suites = [
  ECVRF.p256Tai(),
  ECVRF.p256Sswu(),
  ECVRF.edwards25519Tai(),
  ECVRF.edwards25519Ell2(),
];

/// The ECVRF suites, by the name of RFC 9381, each with its rows for one
/// operation (an index into [operations]). No other package here has an
/// ECVRF of the RFC.
final Map<String, List<Benchmark> Function(int op)> vrfSuites = {
  for (final vrf in _suites)
    vrf.name: (op) => op == 0
        ? [CipherlibProveBenchmark(vrf)]
        : [CipherlibVerifyBenchmark(vrf)],
};

Future<void> main(List<String> args) => microbench(args, () async {
      await measureTable<int>(
        'ECVRF',
        [0, 1],
        (op) => operations[op],
        vrfSuites,
        metric: Metric.rate,
      );
    });
