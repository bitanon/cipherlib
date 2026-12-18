// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/src/hybrid.dart' show $mlkem1024p384EncapsDerand;
import 'package:microbench/microbench.dart';

import '_common.dart';

/// The 32-byte seed, which is the decapsulation key.
final Uint8List _seed = Uint8List.fromList(List.filled(32, 0x9f));

/// The 80 bytes of randomness, so that encapsulation skips the random
/// generator, as the ML-KEM rows do: 32 for ML-KEM-1024, then a P-384
/// private key from 1 to n - 1.
final Uint8List _randomness = Uint8List.fromList(List.filled(80, 0x2f));

const _kem = MLKEM1024P384();

class CipherlibKeygenBenchmark extends SyncBenchmark {
  CipherlibKeygenBenchmark() : super('cipherlib');

  @override
  Object? run() {
    final keys = _kem.keygen(seed: _seed);
    return [keys.encapsulationKey, keys.decapsulationKey];
  }
}

class CipherlibEncapsBenchmark extends SyncBenchmark {
  late Uint8List ek;

  CipherlibEncapsBenchmark() : super('cipherlib');

  @override
  void setup() {
    ek = _kem.keygen(seed: _seed).encapsulationKey;
  }

  @override
  Object? run() {
    final secret = $mlkem1024p384EncapsDerand(ek, _randomness);
    return [secret.cipherText, secret.sharedSecret.bytes];
  }
}

/// Each run derives the ML-KEM-1024 and P-384 keys from the seed again, as
/// [MLKEM1024P384.decaps] does on every call.
class CipherlibDecapsBenchmark extends SyncBenchmark {
  late Uint8List ct;

  CipherlibDecapsBenchmark() : super('cipherlib');

  @override
  void setup() {
    final ek = _kem.keygen(seed: _seed).encapsulationKey;
    ct = $mlkem1024p384EncapsDerand(ek, _randomness).cipherText;
  }

  @override
  Object? run() {
    return _kem.decaps(_seed, ct).bytes;
  }
}

/// The MLKEM1024-P384 suite, with its rows for one operation: an index into
/// the ML-KEM table's operations, whose table it joins. No other Dart
/// package has MLKEM1024-P384, so cipherlib is the only row.
final Map<String, List<Benchmark> Function(int op)> kemSuites = {
  'MLKEM1024-P384': (op) => switch (op) {
        0 => [CipherlibKeygenBenchmark()],
        1 => [CipherlibEncapsBenchmark()],
        _ => [CipherlibDecapsBenchmark()],
      },
};

Future<void> main(List<String> args) => microbench(args, () async {
      await measureTable<int>(
        'Key Encapsulation',
        [0, 1, 2],
        (op) => const ['Key Generation', 'Encapsulation', 'Decapsulation'][op],
        kemSuites,
        metric: Metric.rate,
      );
    });
