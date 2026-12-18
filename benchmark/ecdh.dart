// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:microbench/microbench.dart';
import 'package:pointycastle/export.dart' as pc;

import '_common.dart';

/// The seed of the key pair, the same for every library: 56 bytes, as
/// FIPS 186-5, appendix A.2.1, takes for P-384.
final Uint8List _seed = Uint8List.fromList(List.filled(56, 0x9f));

/// The private key, the same for every library.
final Uint8List _privateKey = Uint8List.fromList(List.filled(48, 0x9f));

/// The other party's private key, whose public key each run takes.
final Uint8List _otherKey = Uint8List.fromList(List.filled(48, 0x2f));

const _ecdh = ECDH.p384();

final _params = pc.ECCurve_secp384r1();

BigInt _number(List<int> bytes) {
  var v = BigInt.zero;
  for (final b in bytes) {
    v = (v << 8) | BigInt.from(b);
  }
  return v;
}

Uint8List _bytes(BigInt v, int size) {
  final out = Uint8List(size);
  for (int i = size - 1; i >= 0; i--) {
    out[i] = (v & BigInt.from(0xFF)).toInt();
    v >>= 8;
  }
  return out;
}

class CipherlibKeygenBenchmark extends SyncBenchmark {
  CipherlibKeygenBenchmark() : super('cipherlib');

  @override
  Object? run() => _ecdh.keygen(seed: _seed).publicKey;
}

class PointyCastleKeygenBenchmark extends SyncBenchmark {
  PointyCastleKeygenBenchmark() : super('PointyCastle');

  /// d = (c mod (n - 1)) + 1 of the same seed, then d G
  @override
  Object? run() {
    final d = _number(_seed) % (_params.n - BigInt.one) + BigInt.one;
    return (_params.G * d)!.getEncoded(false);
  }
}

class CipherlibSharedSecretBenchmark extends SyncBenchmark {
  late Uint8List publicKey;

  CipherlibSharedSecretBenchmark() : super('cipherlib');

  @override
  void setup() {
    publicKey = _ecdh.publicKey(_otherKey);
  }

  @override
  Object? run() => _ecdh.sharedSecret(_privateKey, publicKey).bytes;
}

class PointyCastleSharedSecretBenchmark extends SyncBenchmark {
  late Uint8List publicKey;

  PointyCastleSharedSecretBenchmark() : super('PointyCastle');

  @override
  void setup() {
    publicKey = _ecdh.publicKey(_otherKey);
  }

  /// The public key is decoded and checked on the curve in each run, as
  /// cipherlib's is.
  @override
  Object? run() {
    final q = _params.curve.decodePoint(publicKey);
    final agreement = pc.ECDHBasicAgreement()
      ..init(pc.ECPrivateKey(_number(_privateKey), _params));
    final z = agreement.calculateAgreement(pc.ECPublicKey(q, _params));
    return _bytes(z, 48);
  }
}

/// The table columns, one per operation.
const operations = ['Key Generation', 'Shared Secret'];

/// The ECDH suite, with its rows for one operation (an index into
/// [operations]). cipherlib comes first, the baseline.
final Map<String, List<Benchmark> Function(int op)> agreementSuites = {
  'ECDH P-384': (op) => op == 0
      ? [CipherlibKeygenBenchmark(), PointyCastleKeygenBenchmark()]
      : [
          CipherlibSharedSecretBenchmark(),
          PointyCastleSharedSecretBenchmark(),
        ],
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
