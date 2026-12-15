// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/src/mlkem.dart' show $encapsInternal;
import 'package:microbench/microbench.dart';
import 'package:pqcrypto/pqcrypto.dart' as pqc;

import '_common.dart';

/// The 64-byte key generation seed `d || z`, the same for every library.
final Uint8List _seed = Uint8List.fromList(List.filled(64, 0x9f));

/// The 32-byte encapsulation message `m`, the same for every library, so both
/// encapsulate deterministically and skip their random generators alike.
final Uint8List _message = Uint8List.fromList(List.filled(32, 0x2f));

class CipherlibKeygenBenchmark extends SyncBenchmark {
  final MLKEM kem;

  CipherlibKeygenBenchmark(this.kem) : super('cipherlib');

  @override
  Object? run() {
    final keys = kem.keygen(seed: _seed);
    return [keys.encapsulationKey, keys.decapsulationKey];
  }
}

class PqcryptoKeygenBenchmark extends SyncBenchmark {
  final pqc.KyberKem kem;

  PqcryptoKeygenBenchmark(this.kem) : super('pqcrypto');

  @override
  Object? run() {
    final (ek, dk) = kem.generateKeyPair(_seed);
    return [ek, dk];
  }
}

class CipherlibEncapsBenchmark extends SyncBenchmark {
  final MLKEM kem;
  late Uint8List ek;

  CipherlibEncapsBenchmark(this.kem) : super('cipherlib');

  @override
  void setup() {
    ek = kem.keygen(seed: _seed).encapsulationKey;
  }

  @override
  Object? run() {
    final secret = $encapsInternal(kem, ek, _message);
    return [secret.cipherText, secret.sharedSecret.bytes];
  }
}

class PqcryptoEncapsBenchmark extends SyncBenchmark {
  final MLKEM other;
  final pqc.KyberKem kem;
  late Uint8List ek;

  PqcryptoEncapsBenchmark(this.other, this.kem) : super('pqcrypto');

  @override
  void setup() {
    ek = other.keygen(seed: _seed).encapsulationKey;
  }

  @override
  Object? run() {
    final (ct, ss) = kem.encapsulate(ek, _message);
    return [ct, ss];
  }
}

class CipherlibDecapsBenchmark extends SyncBenchmark {
  final MLKEM kem;
  late Uint8List dk;
  late Uint8List ct;

  CipherlibDecapsBenchmark(this.kem) : super('cipherlib');

  @override
  void setup() {
    final keys = kem.keygen(seed: _seed);
    dk = keys.decapsulationKey;
    ct = $encapsInternal(kem, keys.encapsulationKey, _message).cipherText;
  }

  @override
  Object? run() {
    return kem.decaps(dk, ct).bytes;
  }
}

class PqcryptoDecapsBenchmark extends SyncBenchmark {
  final MLKEM other;
  final pqc.KyberKem kem;
  late Uint8List dk;
  late Uint8List ct;

  PqcryptoDecapsBenchmark(this.other, this.kem) : super('pqcrypto');

  @override
  void setup() {
    final keys = other.keygen(seed: _seed);
    dk = keys.decapsulationKey;
    ct = $encapsInternal(other, keys.encapsulationKey, _message).cipherText;
  }

  @override
  Object? run() {
    return kem.decapsulate(dk, ct);
  }
}

/// The table columns, one per KEM operation.
const operations = ['Key Generation', 'Encapsulation', 'Decapsulation'];

/// One suite per ML-KEM parameter set, with its rows for one operation (an
/// index into [operations]). cipherlib comes first, the baseline.
final Map<String, List<Benchmark> Function(int op)> kemSuites = {
  for (final entry in {
    MLKEM.kem512(): pqc.PqcKem.kyber512,
    MLKEM.kem768(): pqc.PqcKem.kyber768,
    MLKEM.kem1024(): pqc.PqcKem.kyber1024,
  }.entries)
    entry.key.name: (op) {
      final kem = entry.key;
      final other = entry.value;
      switch (op) {
        case 0:
          return [
            CipherlibKeygenBenchmark(kem),
            PqcryptoKeygenBenchmark(other)
          ];
        case 1:
          return [
            CipherlibEncapsBenchmark(kem),
            PqcryptoEncapsBenchmark(kem, other),
          ];
        default:
          return [
            CipherlibDecapsBenchmark(kem),
            PqcryptoDecapsBenchmark(kem, other),
          ];
      }
    },
};

Future<void> main(List<String> args) => microbench(args, () async {
      await measureTable<int>(
        'Key Encapsulation',
        [0, 1, 2],
        (op) => operations[op],
        kemSuites,
        metric: Metric.rate,
      );
    });
