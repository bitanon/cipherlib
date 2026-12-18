// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/hashlib.dart' show sha256, sha384, sha512;
import 'package:microbench/microbench.dart';
import 'package:pqcrypto/pqcrypto.dart' as pqc;

import '_common.dart';
import 'ecdsa.dart' show operations;

/// The seed of the key pair, the same for every library.
final Uint8List _seed = Uint8List.fromList(List.filled(32, 0x9f));

/// The message, the same for every library.
final Uint8List _message = Uint8List.fromList(List.filled(64, 0x3f));

/// The 32 zero bytes of a deterministic HashML-DSA signature in pqcrypto.
final Uint8List _zeros = Uint8List(32);

/// Deterministic signatures in both libraries, so that --verify can compare
/// them. The default hedged form adds 32 random bytes per signature.
/// HashML-DSA ([hashed]) takes the hash pqcrypto has for each set: SHA-256
/// for ML-DSA-44, SHA-384 for ML-DSA-65 and SHA-512 for ML-DSA-87.
MLDSA _dsa(int level, bool hashed) => switch (level) {
      44 => hashed
          ? const HashMLDSA.dsa44(sha256, deterministic: true)
          : const MLDSA.dsa44(deterministic: true),
      65 => hashed
          ? const HashMLDSA.dsa65(sha384, deterministic: true)
          : const MLDSA.dsa65(deterministic: true),
      _ => hashed
          ? const HashMLDSA.dsa87(sha512, deterministic: true)
          : const MLDSA.dsa87(deterministic: true),
    };

pqc.DilithiumParams _params(int level) => switch (level) {
      44 => pqc.DilithiumParams.mlDsa44,
      65 => pqc.DilithiumParams.mlDsa65,
      _ => pqc.DilithiumParams.mlDsa87,
    };

class CipherlibKeygenBenchmark extends SyncBenchmark {
  final MLDSA dsa;

  CipherlibKeygenBenchmark(int level, bool hashed)
      : dsa = _dsa(level, hashed),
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

  CipherlibSignBenchmark(int level, bool hashed)
      : dsa = _dsa(level, hashed),
        super('cipherlib');

  @override
  void setup() => privateKey = dsa.keygen(seed: _seed).privateKey;

  @override
  Object? run() => dsa.sign(privateKey, _message);
}

class PQCryptoSignBenchmark extends SyncBenchmark {
  final MLDSA dsa;
  final pqc.DilithiumParams params;
  final bool hashed;
  late Uint8List privateKey;

  PQCryptoSignBenchmark(int level, this.hashed)
      : dsa = _dsa(level, hashed),
        params = _params(level),
        super('pqcrypto');

  @override
  void setup() => privateKey = dsa.keygen(seed: _seed).privateKey;

  @override
  Object? run() => hashed
      ? pqc.MlDsa.hashSign(privateKey, _message, params, rnd: _zeros)
      : pqc.MlDsa.signDeterministic(privateKey, _message, params);
}

class CipherlibVerifyBenchmark extends SyncBenchmark {
  final MLDSA dsa;
  late Uint8List publicKey, signature;

  CipherlibVerifyBenchmark(int level, bool hashed)
      : dsa = _dsa(level, hashed),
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
  final bool hashed;
  late Uint8List publicKey, signature;

  PQCryptoVerifyBenchmark(int level, this.hashed)
      : dsa = _dsa(level, hashed),
        params = _params(level),
        super('pqcrypto');

  @override
  void setup() {
    final pair = dsa.keygen(seed: _seed);
    publicKey = pair.publicKey;
    signature = dsa.sign(pair.privateKey, _message);
  }

  @override
  Object? run() => hashed
      ? pqc.MlDsa.hashVerify(publicKey, _message, signature, params)
      : pqc.MlDsa.verify(publicKey, _message, signature, params);
}

/// The rows of one ML-DSA level, pure or [hashed], for one operation (an
/// index into [operations]). cipherlib comes first, the baseline.
List<Benchmark> _rows(int level, int op, [bool hashed = false]) => switch (op) {
      0 => [
          CipherlibKeygenBenchmark(level, hashed),
          PQCryptoKeygenBenchmark(level),
        ],
      1 => [
          CipherlibSignBenchmark(level, hashed),
          PQCryptoSignBenchmark(level, hashed),
        ],
      _ => [
          CipherlibVerifyBenchmark(level, hashed),
          PQCryptoVerifyBenchmark(level, hashed),
        ],
    };

/// The ML-DSA suites, one per level, then the HashML-DSA ones, with the hash
/// pqcrypto has for each level. A HashML-DSA key pair is ML-DSA's.
final Map<String, List<Benchmark> Function(int op)> signatureSuites = {
  'ML-DSA-44': (op) => _rows(44, op),
  'ML-DSA-65': (op) => _rows(65, op),
  'ML-DSA-87': (op) => _rows(87, op),
  'HashML-DSA-44-with-SHA-256': (op) => _rows(44, op, true),
  'HashML-DSA-65-with-SHA-384': (op) => _rows(65, op, true),
  'HashML-DSA-87-with-SHA-512': (op) => _rows(87, op, true),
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
