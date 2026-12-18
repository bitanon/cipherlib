// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/src/hybrid.dart' show $xwingEncapsDerand;
import 'package:microbench/microbench.dart';

import '_common.dart';

/// The 32-byte seed, which is the decapsulation key.
final Uint8List _seed = Uint8List.fromList(List.filled(32, 0x9f));

/// The 64-byte encapsulation seed `eseed`, so that encapsulation skips the
/// random generator, as the ML-KEM rows do.
final Uint8List _eseed = Uint8List.fromList(List.filled(64, 0x2f));

const _xwing = XWing();

class CipherlibKeygenBenchmark extends SyncBenchmark {
  CipherlibKeygenBenchmark() : super('cipherlib');

  @override
  Object? run() {
    final keys = _xwing.keygen(seed: _seed);
    return [keys.encapsulationKey, keys.decapsulationKey];
  }
}

class CipherlibEncapsBenchmark extends SyncBenchmark {
  late Uint8List ek;

  CipherlibEncapsBenchmark() : super('cipherlib');

  @override
  void setup() {
    ek = _xwing.keygen(seed: _seed).encapsulationKey;
  }

  @override
  Object? run() {
    final secret = $xwingEncapsDerand(ek, _eseed);
    return [secret.cipherText, secret.sharedSecret.bytes];
  }
}

/// Each run derives the ML-KEM-768 and X25519 keys from the seed again, as
/// [XWing.decaps] does on every call.
class CipherlibDecapsBenchmark extends SyncBenchmark {
  late Uint8List ct;

  CipherlibDecapsBenchmark() : super('cipherlib');

  @override
  void setup() {
    final ek = _xwing.keygen(seed: _seed).encapsulationKey;
    ct = $xwingEncapsDerand(ek, _eseed).cipherText;
  }

  @override
  Object? run() {
    return _xwing.decaps(_seed, ct).bytes;
  }
}

/// The X-Wing suite, with its rows for one operation: an index into the
/// ML-KEM table's operations, whose table it joins. No other Dart package
/// has X-Wing, so cipherlib is the only row.
final Map<String, List<Benchmark> Function(int op)> kemSuites = {
  'X-Wing': (op) => switch (op) {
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
