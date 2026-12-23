// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/src/rsa.dart' show $rsaPrivate, $rsaPublic;
import 'package:microbench/microbench.dart';
import 'package:pointycastle/asn1.dart' as asn1;
import 'package:pointycastle/export.dart' as pc;

import '_common.dart';
import '_rsa_keys.dart';

/// One key, the same for every library, and the number both work on: the
/// bytes 0x3f after a first byte of 0, which keeps it below the modulus.
class Key {
  Key(this.pem);

  final String pem;

  late final RSAPrivateKey key = RSAPrivateKey.fromPem(pem);

  late final Uint8List input = Uint8List(key.publicKey.size)
    ..fillRange(1, key.publicKey.size, 0x3f);

  /// n, e, d, p and q, read by PointyCastle from the PKCS #1 form
  late final List<BigInt> numbers = [
    for (final v
        in (asn1.ASN1Parser(key.toPkcs1()).nextObject() as asn1.ASN1Sequence)
            .elements!
            .sublist(1, 6))
      (v as asn1.ASN1Integer).integer!,
  ];
}

final _rsa2048 = Key(rsa2048Pem);
final _rsa3072 = Key(rsa3072Pem);
final _rsa4096 = Key(rsa4096Pem);

/// [bytes] at the length of [like], with zeros in front
Uint8List _padded(Uint8List bytes, Uint8List like) {
  if (bytes.length == like.length) return bytes;
  return Uint8List(like.length)
    ..setRange(like.length - bytes.length, like.length, bytes);
}

/// The private-key operation, RSADP and RSASP1 of RFC 8017: the cost of a
/// signature or a decryption without its padding. The key is read once,
/// as a server keeps its key.
class CipherlibPrivateBenchmark extends SyncBenchmark {
  final Key k;

  CipherlibPrivateBenchmark(this.k) : super('cipherlib');

  @override
  void setup() => k.key;

  @override
  Object? run() => $rsaPrivate(k.key, k.input);
}

class PointyCastlePrivateBenchmark extends SyncBenchmark {
  final Key k;
  late pc.RSAEngine engine;

  PointyCastlePrivateBenchmark(this.k) : super('PointyCastle');

  @override
  void setup() {
    final v = k.numbers;
    engine = pc.RSAEngine()
      ..init(
        false,
        pc.PrivateKeyParameter<pc.RSAPrivateKey>(
            pc.RSAPrivateKey(v[0], v[2], v[3], v[4])),
      );
  }

  @override
  Object? run() => _padded(engine.process(k.input), k.input);
}

/// The public-key operation, RSAEP and RSAVP1: the cost of a verification
/// or an encryption without its padding.
class CipherlibPublicBenchmark extends SyncBenchmark {
  final Key k;

  CipherlibPublicBenchmark(this.k) : super('cipherlib');

  @override
  void setup() => k.key;

  @override
  Object? run() => $rsaPublic(k.key.publicKey, k.input);
}

class PointyCastlePublicBenchmark extends SyncBenchmark {
  final Key k;
  late pc.RSAEngine engine;

  PointyCastlePublicBenchmark(this.k) : super('PointyCastle');

  @override
  void setup() {
    final v = k.numbers;
    engine = pc.RSAEngine()
      ..init(
        true,
        pc.PublicKeyParameter<pc.RSAPublicKey>(pc.RSAPublicKey(v[0], v[1])),
      );
  }

  @override
  Object? run() => _padded(engine.process(k.input), k.input);
}

/// The table columns, one per operation.
const operations = ['Private Key', 'Public Key'];

/// The rows of one key for one operation (an index into [operations]).
/// cipherlib comes first, the baseline.
List<Benchmark> _rows(Key k, int op) => switch (op) {
      0 => [CipherlibPrivateBenchmark(k), PointyCastlePrivateBenchmark(k)],
      _ => [CipherlibPublicBenchmark(k), PointyCastlePublicBenchmark(k)],
    };

/// The RSA suites, one per key size.
final Map<String, List<Benchmark> Function(int op)> rsaSuites = {
  'RSA-2048': (op) => _rows(_rsa2048, op),
  'RSA-3072': (op) => _rows(_rsa3072, op),
  'RSA-4096': (op) => _rows(_rsa4096, op),
};

Future<void> main(List<String> args) => microbench(args, () async {
      await measureTable<int>(
        'RSA',
        [0, 1],
        (op) => operations[op],
        rsaSuites,
        metric: Metric.rate,
      );
    });
