// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:microbench/microbench.dart';
import 'package:pqcrypto/pqcrypto.dart' as pqc;

import '_common.dart';
import 'ecdsa.dart' show operations;

/// The message, the same for every library.
final Uint8List _message = Uint8List.fromList(List.filled(64, 0x3f));

/// Deterministic signatures in both libraries, so that --verify can compare
/// them. The default hedged form adds n random bytes per signature.
const _sets = {
  'SLH-DSA-SHA2-128s': SLHDSA.sha2_128s(deterministic: true),
  'SLH-DSA-SHA2-128f': SLHDSA.sha2_128f(deterministic: true),
  'SLH-DSA-SHAKE-128s': SLHDSA.shake_128s(deterministic: true),
  'SLH-DSA-SHAKE-128f': SLHDSA.shake_128f(deterministic: true),
};

final _params = {
  'SLH-DSA-SHA2-128s': pqc.SlhDsaParams.sha2128s,
  'SLH-DSA-SHA2-128f': pqc.SlhDsaParams.sha2128f,
  'SLH-DSA-SHAKE-128s': pqc.SlhDsaParams.shake128s,
  'SLH-DSA-SHAKE-128f': pqc.SlhDsaParams.shake128f,
};

/// The seed of the key pair, the same for every library: SK.seed, SK.prf
/// and PK.seed, n bytes each.
Uint8List _seed(SLHDSA dsa) =>
    Uint8List.fromList(List.filled(dsa.seedSize, 0x9f));

class CipherlibKeygenBenchmark extends SyncBenchmark {
  final SLHDSA dsa;
  final Uint8List seed;

  CipherlibKeygenBenchmark(String set)
      : dsa = _sets[set]!,
        seed = _seed(_sets[set]!),
        super('cipherlib');

  @override
  Object? run() => dsa.keygen(seed: seed).publicKey;
}

class PQCryptoKeygenBenchmark extends SyncBenchmark {
  final pqc.SlhDsaParams params;
  final Uint8List skSeed, skPrf, pkSeed;

  PQCryptoKeygenBenchmark._(this.params, Uint8List seed, int n)
      : skSeed = seed.sublist(0, n),
        skPrf = seed.sublist(n, n + n),
        pkSeed = seed.sublist(n + n),
        super('pqcrypto');

  factory PQCryptoKeygenBenchmark(String set) {
    final dsa = _sets[set]!;
    return PQCryptoKeygenBenchmark._(
        _params[set]!, _seed(dsa), dsa.seedSize ~/ 3);
  }

  @override
  Object? run() =>
      pqc.SlhDsa.generateKeyPairSeeded(params, skSeed, skPrf, pkSeed).$1;
}

class CipherlibSignBenchmark extends SyncBenchmark {
  final SLHDSA dsa;
  late Uint8List privateKey;

  CipherlibSignBenchmark(String set)
      : dsa = _sets[set]!,
        super('cipherlib');

  @override
  void setup() => privateKey = dsa.keygen(seed: _seed(dsa)).privateKey;

  @override
  Object? run() => dsa.sign(privateKey, _message);
}

class PQCryptoSignBenchmark extends SyncBenchmark {
  final SLHDSA dsa;
  final pqc.SlhDsaParams params;
  late Uint8List privateKey;

  PQCryptoSignBenchmark(String set)
      : dsa = _sets[set]!,
        params = _params[set]!,
        super('pqcrypto');

  @override
  void setup() => privateKey = dsa.keygen(seed: _seed(dsa)).privateKey;

  // pqcrypto refuses to sign with a small set unless asked
  @override
  Object? run() => pqc.SlhDsa.signDeterministic(privateKey, _message, params,
      allowSlowSigning: true);
}

class CipherlibVerifyBenchmark extends SyncBenchmark {
  final SLHDSA dsa;
  late Uint8List publicKey, signature;

  CipherlibVerifyBenchmark(String set)
      : dsa = _sets[set]!,
        super('cipherlib');

  @override
  void setup() {
    final pair = dsa.keygen(seed: _seed(dsa));
    publicKey = pair.publicKey;
    signature = dsa.sign(pair.privateKey, _message);
  }

  @override
  Object? run() => dsa.verify(publicKey, _message, signature);
}

class PQCryptoVerifyBenchmark extends SyncBenchmark {
  final SLHDSA dsa;
  final pqc.SlhDsaParams params;
  late Uint8List publicKey, signature;

  PQCryptoVerifyBenchmark(String set)
      : dsa = _sets[set]!,
        params = _params[set]!,
        super('pqcrypto');

  @override
  void setup() {
    final pair = dsa.keygen(seed: _seed(dsa));
    publicKey = pair.publicKey;
    signature = dsa.sign(pair.privateKey, _message);
  }

  @override
  Object? run() => pqc.SlhDsa.verify(publicKey, _message, signature, params);
}

/// The rows of one SLH-DSA set for one operation (an index into
/// [operations]). cipherlib comes first, the baseline.
List<Benchmark> _rows(String set, int op) => switch (op) {
      0 => [CipherlibKeygenBenchmark(set), PQCryptoKeygenBenchmark(set)],
      1 => [CipherlibSignBenchmark(set), PQCryptoSignBenchmark(set)],
      _ => [CipherlibVerifyBenchmark(set), PQCryptoVerifyBenchmark(set)],
    };

/// The SLH-DSA suites: the small and the fast set of each hash family at
/// category 1. The other eight sets differ in the length of a hash value and
/// the shape of the trees, not in the code that runs.
final Map<String, List<Benchmark> Function(int op)> signatureSuites = {
  for (final set in _sets.keys) set: (op) => _rows(set, op),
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
