// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/src/frodokem.dart' show $frodoEncaps;
import 'package:microbench/microbench.dart';

import '_common.dart';

/// The key generation seed `s || seedSE || z` of [kem].
Uint8List _seed(KEMBase kem) =>
    Uint8List.fromList(List.filled(kem.seedSize, 0x9f));

/// The random bytes of an encapsulation, `mu` and the salt of FrodoKEM, so
/// that it skips the random generator, as the ML-KEM rows do.
Uint8List _random(KEMBase kem) => Uint8List.fromList(List.filled(
    kem is FrodoKEM ? 3 * kem.sharedSecretSize : kem.sharedSecretSize, 0x2f));

class CipherlibKeygenBenchmark extends SyncBenchmark {
  final KEMBase kem;
  late Uint8List seed;

  CipherlibKeygenBenchmark(this.kem) : super('cipherlib');

  @override
  void setup() {
    seed = _seed(kem);
  }

  @override
  Object? run() {
    final keys = kem.keygen(seed: seed);
    return [keys.encapsulationKey, keys.decapsulationKey];
  }
}

class CipherlibEncapsBenchmark extends SyncBenchmark {
  final KEMBase kem;
  late Uint8List ek;
  late Uint8List random;

  CipherlibEncapsBenchmark(this.kem) : super('cipherlib');

  @override
  void setup() {
    ek = kem.keygen(seed: _seed(kem)).encapsulationKey;
    random = _random(kem);
  }

  @override
  Object? run() {
    final secret = $frodoEncaps(kem, ek, random);
    return [secret.cipherText, secret.sharedSecret.bytes];
  }
}

class CipherlibDecapsBenchmark extends SyncBenchmark {
  final KEMBase kem;
  late Uint8List dk;
  late Uint8List ct;

  CipherlibDecapsBenchmark(this.kem) : super('cipherlib');

  @override
  void setup() {
    final keys = kem.keygen(seed: _seed(kem));
    dk = keys.decapsulationKey;
    ct = $frodoEncaps(kem, keys.encapsulationKey, _random(kem)).cipherText;
  }

  @override
  Object? run() {
    return kem.decaps(dk, ct).bytes;
  }
}

Map<String, List<Benchmark> Function(int op)> _suites(List<KEMBase> sets) => {
      for (final kem in sets)
        kem.name: (op) => switch (op) {
              0 => [CipherlibKeygenBenchmark(kem)],
              1 => [CipherlibEncapsBenchmark(kem)],
              _ => [CipherlibDecapsBenchmark(kem)],
            },
    };

/// One suite per FrodoKEM parameter set, with its rows for one operation:
/// an index into the ML-KEM table's operations, whose table they join. No
/// other Dart package has FrodoKEM, so cipherlib is the only row.
final Map<String, List<Benchmark> Function(int op)> kemSuites = _suites([
  FrodoKEM.aes640(),
  FrodoKEM.shake640(),
  FrodoKEM.aes976(),
  FrodoKEM.shake976(),
  FrodoKEM.aes1344(),
  FrodoKEM.shake1344(),
]);

/// The eFrodoKEM sets, measured by this file alone: each runs the matrix
/// arithmetic of its FrodoKEM set and hashes a few bytes less.
final Map<String, List<Benchmark> Function(int op)> ephemeralSuites = _suites([
  EFrodoKEM.aes640(),
  EFrodoKEM.shake640(),
  EFrodoKEM.aes976(),
  EFrodoKEM.shake976(),
  EFrodoKEM.aes1344(),
  EFrodoKEM.shake1344(),
]);

Future<void> main(List<String> args) => microbench(args, () async {
      await measureTable<int>(
        'Key Encapsulation',
        [0, 1, 2],
        (op) => const ['Key Generation', 'Encapsulation', 'Decapsulation'][op],
        {...kemSuites, ...ephemeralSuites},
        metric: Metric.rate,
      );
    });
