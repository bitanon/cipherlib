// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cryptography/cryptography.dart' as crypto;
import 'package:microbench/microbench.dart';

import '_common.dart';

/// The private key, the same for every library.
final Uint8List _privateKey = Uint8List.fromList(List.filled(32, 0x9f));

/// The other party's private key, whose public key each run takes.
final Uint8List _otherKey = Uint8List.fromList(List.filled(32, 0x2f));

const _x25519 = X25519();

class CipherlibKeygenBenchmark extends AsyncBenchmark {
  CipherlibKeygenBenchmark() : super('cipherlib');

  @override
  Future<Object?> run() async {
    return _x25519.keygen(seed: _privateKey).publicKey;
  }
}

class CryptographyKeygenBenchmark extends AsyncBenchmark {
  CryptographyKeygenBenchmark() : super('cryptography');

  @override
  Future<Object?> run() async {
    final keys = await crypto.X25519().newKeyPairFromSeed(_privateKey);
    return (await keys.extractPublicKey()).bytes;
  }
}

class CipherlibSharedSecretBenchmark extends AsyncBenchmark {
  late Uint8List publicKey;

  CipherlibSharedSecretBenchmark() : super('cipherlib');

  @override
  Future<void> setup() async {
    publicKey = _x25519.publicKey(_otherKey);
  }

  @override
  Future<Object?> run() async {
    return _x25519.sharedSecret(_privateKey, publicKey).bytes;
  }
}

class CryptographySharedSecretBenchmark extends AsyncBenchmark {
  final algorithm = crypto.X25519();
  late crypto.SimpleKeyPair keyPair;
  late crypto.SimplePublicKey publicKey;

  CryptographySharedSecretBenchmark() : super('cryptography');

  /// The key pair is made here: making it computes its public key, a
  /// second scalar multiplication that cipherlib's row does not do.
  @override
  Future<void> setup() async {
    keyPair = await algorithm.newKeyPairFromSeed(_privateKey);
    publicKey = crypto.SimplePublicKey(
      _x25519.publicKey(_otherKey),
      type: crypto.KeyPairType.x25519,
    );
  }

  @override
  Future<Object?> run() async {
    final secret = await algorithm.sharedSecretKey(
      keyPair: keyPair,
      remotePublicKey: publicKey,
    );
    return Uint8List.fromList(await secret.extractBytes());
  }
}

/// The table columns, one per operation.
const operations = ['Key Generation', 'Shared Secret'];

/// The X25519 suite, with its rows for one operation (an index into
/// [operations]). cipherlib comes first, the baseline.
final Map<String, List<Benchmark> Function(int op)> agreementSuites = {
  'X25519': (op) => op == 0
      ? [CipherlibKeygenBenchmark(), CryptographyKeygenBenchmark()]
      : [CipherlibSharedSecretBenchmark(), CryptographySharedSecretBenchmark()],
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
