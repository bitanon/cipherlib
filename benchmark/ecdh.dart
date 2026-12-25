// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:microbench/microbench.dart';
import 'package:pointycastle/export.dart' as pc;

import '_common.dart';

/// One curve, with the same keys for every library.
class Curve {
  Curve(this.size, this.ecdh, this.params)
      : seed = Uint8List.fromList(List.filled(size + 8, 0x9f)),
        privateKey = Uint8List.fromList([0, ...List.filled(size - 1, 0x9f)]),
        otherKey = Uint8List.fromList([0, ...List.filled(size - 1, 0x2f)]);

  /// The bytes of a private key
  final int size;
  final ECDH ecdh;
  final pc.ECDomainParameters params;

  /// The seed of the key pair: 8 bytes more than a private key, as FIPS
  /// 186-5, appendix A.2.1, takes.
  final Uint8List seed;

  /// The private key: below n on every curve, as its first byte is 0.
  final Uint8List privateKey;

  /// The other party's private key, whose public key each run takes.
  final Uint8List otherKey;
}

final _p256 = Curve(32, const ECDH.p256(), pc.ECCurve_secp256r1());

final _p384 = Curve(48, const ECDH.p384(), pc.ECCurve_secp384r1());

final _p521 = Curve(66, const ECDH.p521(), pc.ECCurve_secp521r1());

final _secp256k1 = Curve(32, const ECDH.secp256k1(), pc.ECCurve_secp256k1());

final _bp256 =
    Curve(32, const ECDH.brainpoolP256r1(), pc.ECCurve_brainpoolp256r1());

final _bp384 =
    Curve(48, const ECDH.brainpoolP384r1(), pc.ECCurve_brainpoolp384r1());

final _bp512 =
    Curve(64, const ECDH.brainpoolP512r1(), pc.ECCurve_brainpoolp512r1());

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
  final Curve c;

  CipherlibKeygenBenchmark(this.c) : super('cipherlib');

  @override
  Object? run() => c.ecdh.keygen(seed: c.seed).publicKey;
}

class PointyCastleKeygenBenchmark extends SyncBenchmark {
  final Curve c;

  PointyCastleKeygenBenchmark(this.c) : super('PointyCastle');

  /// d = (c mod (n - 1)) + 1 of the same seed, then d G
  @override
  Object? run() {
    final d = _number(c.seed) % (c.params.n - BigInt.one) + BigInt.one;
    return (c.params.G * d)!.getEncoded(false);
  }
}

class CipherlibSharedSecretBenchmark extends SyncBenchmark {
  final Curve c;
  late Uint8List publicKey;

  CipherlibSharedSecretBenchmark(this.c) : super('cipherlib');

  @override
  void setup() {
    publicKey = c.ecdh.publicKey(c.otherKey);
  }

  @override
  Object? run() => c.ecdh.sharedSecret(c.privateKey, publicKey).bytes;
}

class PointyCastleSharedSecretBenchmark extends SyncBenchmark {
  final Curve c;
  late Uint8List publicKey;

  PointyCastleSharedSecretBenchmark(this.c) : super('PointyCastle');

  @override
  void setup() {
    publicKey = c.ecdh.publicKey(c.otherKey);
  }

  /// The public key is decoded and checked on the curve in each run, as
  /// cipherlib's is.
  @override
  Object? run() {
    final q = c.params.curve.decodePoint(publicKey);
    final agreement = pc.ECDHBasicAgreement()
      ..init(pc.ECPrivateKey(_number(c.privateKey), c.params));
    final z = agreement.calculateAgreement(pc.ECPublicKey(q, c.params));
    return _bytes(z, c.size);
  }
}

/// The table columns, one per operation.
const operations = ['Key Generation', 'Shared Secret'];

/// The rows of one curve for one operation (an index into [operations]).
/// cipherlib comes first, the baseline.
List<Benchmark> _rows(Curve c, int op) => op == 0
    ? [CipherlibKeygenBenchmark(c), PointyCastleKeygenBenchmark(c)]
    : [
        CipherlibSharedSecretBenchmark(c),
        PointyCastleSharedSecretBenchmark(c),
      ];

/// The ECDH suites, one per curve.
final Map<String, List<Benchmark> Function(int op)> agreementSuites = {
  'ECDH P-256': (op) => _rows(_p256, op),
  'ECDH P-384': (op) => _rows(_p384, op),
  'ECDH P-521': (op) => _rows(_p521, op),
  'ECDH secp256k1': (op) => _rows(_secp256k1, op),
  'ECDH brainpoolP256r1': (op) => _rows(_bp256, op),
  'ECDH brainpoolP384r1': (op) => _rows(_bp384, op),
  'ECDH brainpoolP512r1': (op) => _rows(_bp512, op),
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
