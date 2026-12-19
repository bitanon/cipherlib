// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cryptography/cryptography.dart' as crypto;
import 'package:microbench/microbench.dart';

import '_common.dart';

/// The private key, the 32-byte seed of RFC 8032, the same for every
/// library.
final Uint8List _privateKey = Uint8List.fromList(List.filled(32, 0x9f));

/// The message, the same for every library.
final Uint8List _message = Uint8List.fromList(List.filled(64, 0x3f));

const _ed25519 = Ed25519();

class CipherlibKeygenBenchmark extends AsyncBenchmark {
  CipherlibKeygenBenchmark() : super('cipherlib');

  @override
  Future<Object?> run() async {
    return _ed25519.keygen(seed: _privateKey).publicKey;
  }
}

class CryptographyKeygenBenchmark extends AsyncBenchmark {
  CryptographyKeygenBenchmark() : super('cryptography');

  @override
  Future<Object?> run() async {
    final keys = await crypto.Ed25519().newKeyPairFromSeed(_privateKey);
    return (await keys.extractPublicKey()).bytes;
  }
}

class CipherlibSignBenchmark extends AsyncBenchmark {
  CipherlibSignBenchmark() : super('cipherlib');

  /// The private key is the seed, so each run derives its public key too.
  @override
  Future<Object?> run() async {
    return _ed25519.sign(_privateKey, _message);
  }
}

class CryptographySignBenchmark extends AsyncBenchmark {
  final algorithm = crypto.Ed25519();
  late crypto.SimpleKeyPair keyPair;

  CryptographySignBenchmark() : super('cryptography');

  /// The key pair is made here, with its public key, as its users keep it.
  @override
  Future<void> setup() async {
    keyPair = await algorithm.newKeyPairFromSeed(_privateKey);
    await keyPair.extractPublicKey();
  }

  @override
  Future<Object?> run() async {
    final signature = await algorithm.sign(_message, keyPair: keyPair);
    return Uint8List.fromList(signature.bytes);
  }
}

class CipherlibVerifyBenchmark extends AsyncBenchmark {
  late Uint8List publicKey, signature;

  CipherlibVerifyBenchmark() : super('cipherlib');

  @override
  Future<void> setup() async {
    publicKey = _ed25519.publicKey(_privateKey);
    signature = _ed25519.sign(_privateKey, _message);
  }

  @override
  Future<Object?> run() async {
    return _ed25519.verify(publicKey, _message, signature);
  }
}

class CryptographyVerifyBenchmark extends AsyncBenchmark {
  final algorithm = crypto.Ed25519();
  late crypto.Signature signature;

  CryptographyVerifyBenchmark() : super('cryptography');

  @override
  Future<void> setup() async {
    signature = crypto.Signature(
      _ed25519.sign(_privateKey, _message),
      publicKey: crypto.SimplePublicKey(
        _ed25519.publicKey(_privateKey),
        type: crypto.KeyPairType.ed25519,
      ),
    );
  }

  @override
  Future<Object?> run() async {
    return algorithm.verify(_message, signature: signature);
  }
}

/// The table columns, one per operation.
const operations = ['Key Generation', 'Sign', 'Verify'];

/// The Ed25519 suite, with its rows for one operation (an index into
/// [operations]). cipherlib comes first, the baseline.
final Map<String, List<Benchmark> Function(int op)> signatureSuites = {
  'Ed25519': (op) => switch (op) {
        0 => [CipherlibKeygenBenchmark(), CryptographyKeygenBenchmark()],
        1 => [CipherlibSignBenchmark(), CryptographySignBenchmark()],
        _ => [CipherlibVerifyBenchmark(), CryptographyVerifyBenchmark()],
      },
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
