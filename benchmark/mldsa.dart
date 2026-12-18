// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:microbench/microbench.dart';
import 'package:pqcrypto/pqcrypto.dart' as pqc;

import '_common.dart';
import 'ecdsa.dart' show operations;

/// The seed of the key pair, the same for every library.
final Uint8List _seed = Uint8List.fromList(List.filled(32, 0x9f));

/// The message, the same for every library.
final Uint8List _message = Uint8List.fromList(List.filled(64, 0x3f));

/// Deterministic signatures in both libraries, so that --verify can compare
/// them. The default hedged form adds 32 random bytes per signature.
MLDSA _dsa(int level) => switch (level) {
      44 => const MLDSA.dsa44(deterministic: true),
      65 => const MLDSA.dsa65(deterministic: true),
      _ => const MLDSA.dsa87(deterministic: true),
    };

pqc.DilithiumParams _params(int level) => switch (level) {
      44 => pqc.DilithiumParams.mlDsa44,
      65 => pqc.DilithiumParams.mlDsa65,
      _ => pqc.DilithiumParams.mlDsa87,
    };

class CipherlibKeygenBenchmark extends SyncBenchmark {
  final MLDSA dsa;

  CipherlibKeygenBenchmark(int level)
      : dsa = _dsa(level),
        super('cipherlib');

  @override
  Object? run() => dsa.keygen(seed: _seed).publicKey;
}

class PQCryptoKeygenBenchmark extends SyncBenchmark {
  final pqc.DilithiumParams params;

  PQCryptoKeygenBenchmark(int level)
      : params = _params(level),
        super('pqcrypto');

  @override
  Object? run() => pqc.MlDsa.generateKeyPairSeeded(params, _seed).$1;
}

class CipherlibSignBenchmark extends SyncBenchmark {
  final MLDSA dsa;
  late Uint8List privateKey;

  CipherlibSignBenchmark(int level)
      : dsa = _dsa(level),
        super('cipherlib');

  @override
  void setup() => privateKey = dsa.keygen(seed: _seed).privateKey;

  @override
  Object? run() => dsa.sign(privateKey, _message);
}

class PQCryptoSignBenchmark extends SyncBenchmark {
  final MLDSA dsa;
  final pqc.DilithiumParams params;
  late Uint8List privateKey;

  PQCryptoSignBenchmark(int level)
      : dsa = _dsa(level),
        params = _params(level),
        super('pqcrypto');

  @override
  void setup() => privateKey = dsa.keygen(seed: _seed).privateKey;

  @override
  Object? run() => pqc.MlDsa.signDeterministic(privateKey, _message, params);
}

class CipherlibVerifyBenchmark extends SyncBenchmark {
  final MLDSA dsa;
  late Uint8List publicKey, signature;

  CipherlibVerifyBenchmark(int level)
      : dsa = _dsa(level),
        super('cipherlib');

  @override
  void setup() {
    final pair = dsa.keygen(seed: _seed);
    publicKey = pair.publicKey;
    signature = dsa.sign(pair.privateKey, _message);
  }

  @override
  Object? run() => dsa.verify(publicKey, _message, signature);
}

class PQCryptoVerifyBenchmark extends SyncBenchmark {
  final MLDSA dsa;
  final pqc.DilithiumParams params;
  late Uint8List publicKey, signature;

  PQCryptoVerifyBenchmark(int level)
      : dsa = _dsa(level),
        params = _params(level),
        super('pqcrypto');

  @override
  void setup() {
    final pair = dsa.keygen(seed: _seed);
    publicKey = pair.publicKey;
    signature = dsa.sign(pair.privateKey, _message);
  }

  @override
  Object? run() => pqc.MlDsa.verify(publicKey, _message, signature, params);
}

/// The rows of one ML-DSA level for one operation (an index into
/// [operations]). cipherlib comes first, the baseline.
List<Benchmark> _rows(int level, int op) => switch (op) {
      0 => [CipherlibKeygenBenchmark(level), PQCryptoKeygenBenchmark(level)],
      1 => [CipherlibSignBenchmark(level), PQCryptoSignBenchmark(level)],
      _ => [CipherlibVerifyBenchmark(level), PQCryptoVerifyBenchmark(level)],
    };

/// The ML-DSA suites, one per level.
final Map<String, List<Benchmark> Function(int op)> signatureSuites = {
  'ML-DSA-44': (op) => _rows(44, op),
  'ML-DSA-65': (op) => _rows(65, op),
  'ML-DSA-87': (op) => _rows(87, op),
};

Future<void> main(List<String> args) => microbench(args, () async {
      await measureTable<int>(
        'Signatures',
        [0, 1, 2],
        (op) => operations[op],
        signatureSuites,
        metric: Metric.rate,
      );
    });
