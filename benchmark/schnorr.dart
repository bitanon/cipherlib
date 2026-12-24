// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:microbench/microbench.dart';

import '_common.dart';

/// The message: a 32-byte hash, as Bitcoin signs.
final Uint8List _message = Uint8List.fromList(List.filled(32, 0x3f));

/// The seed of the key pair: 8 bytes more than a private key.
final Uint8List _seed = Uint8List.fromList(List.filled(40, 0x9f));

/// The private key: below n, as its first byte is 0.
final Uint8List _privateKey = Uint8List.fromList([0, ...List.filled(31, 0x9f)]);

/// Auxiliary bytes of zeros, so that every run signs the same.
const _schnorr = Schnorr(deterministic: true);

class CipherlibKeygenBenchmark extends SyncBenchmark {
  CipherlibKeygenBenchmark() : super('cipherlib');

  @override
  Object? run() => _schnorr.keygen(seed: _seed).publicKey;
}

class CipherlibSignBenchmark extends SyncBenchmark {
  CipherlibSignBenchmark() : super('cipherlib');

  @override
  Object? run() => _schnorr.sign(_privateKey, _message);
}

class CipherlibVerifyBenchmark extends SyncBenchmark {
  late Uint8List publicKey, signature;

  CipherlibVerifyBenchmark() : super('cipherlib');

  @override
  void setup() {
    publicKey = _schnorr.publicKey(_privateKey);
    signature = _schnorr.sign(_privateKey, _message);
  }

  @override
  Object? run() => _schnorr.verify(publicKey, _message, signature);
}

/// The table columns, one per operation.
const operations = ['Key Generation', 'Sign', 'Verify'];

/// The Schnorr suite, with its rows for one operation (an index into
/// [operations]). No other package here has BIP 340.
final Map<String, List<Benchmark> Function(int op)> signatureSuites = {
  'Schnorr secp256k1': (op) => switch (op) {
        0 => [CipherlibKeygenBenchmark()],
        1 => [CipherlibSignBenchmark()],
        _ => [CipherlibVerifyBenchmark()],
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
