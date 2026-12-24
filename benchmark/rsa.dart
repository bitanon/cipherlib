// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/hashlib.dart' show sha256;
import 'package:cipherlib/src/rsa.dart' show $rsaOaepEncrypt, $rsaPssSign;
import 'package:microbench/microbench.dart';
import 'package:pointycastle/asn1.dart' as asn1;
import 'package:pointycastle/export.dart' as pc;

import '_common.dart';
import '_rsa_keys.dart';

/// The message, the same for every library.
final Uint8List _message = Uint8List.fromList(List.filled(64, 0x3f));

/// The salt of RSASSA-PSS, as long as a digest, the same for every library
/// so that --verify can compare the signatures. `RSAPSS.sign` draws it at
/// random, which adds only the draw.
final Uint8List _salt = Uint8List.fromList(List.filled(32, 0x5f));

/// The DER of the OID of SHA-256, which PointyCastle's RSASigner takes
const _sha256Oid = '0609608648016503040201';

const _pss = RSAPSS(sha256);
const _pkcs1 = RSAPKCS1(sha256);
const _oaep = RSAOAEP(sha256);
const _kem = RSAKEM(sha256);

/// The key that RSAES-OAEP carries, and its seed, the same for every library
/// so that --verify can compare the ciphertexts. `RSAOAEP.encrypt` draws
/// the seed at random, which adds only the draw.
final Uint8List _secret = Uint8List.fromList(List.filled(32, 0x9f));
final Uint8List _seed = Uint8List.fromList(List.filled(32, 0x5f));

/// A random source that gives [_seed], for PointyCastle's OAEP
class _FixedRandom implements pc.SecureRandom {
  @override
  String get algorithmName => 'fixed';

  @override
  Uint8List nextBytes(int count) => Uint8List.fromList(_seed);

  @override
  void seed(pc.CipherParameters params) {}

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

/// One key, the same for every library, read once, as a server keeps its
/// key.
class Key {
  Key(this.pem);

  final String pem;

  late final RSAPrivateKey key = RSAPrivateKey.fromPem(pem);

  /// n, e, d, p and q, read by PointyCastle from the PKCS #1 form
  late final List<BigInt> numbers = [
    for (final v
        in (asn1.ASN1Parser(key.toPkcs1()).nextObject() as asn1.ASN1Sequence)
            .elements!
            .sublist(1, 6))
      (v as asn1.ASN1Integer).integer!,
  ];

  late final private = pc.PrivateKeyParameter<pc.RSAPrivateKey>(
      pc.RSAPrivateKey(numbers[0], numbers[2], numbers[3], numbers[4]));

  late final public = pc.PublicKeyParameter<pc.RSAPublicKey>(
      pc.RSAPublicKey(numbers[0], numbers[1]));

  /// The signatures every verification reads
  late final Uint8List pss =
      $rsaPssSign(_pss, key, sha256.convert(_message).bytes, _salt);
  late final Uint8List pkcs1 = _pkcs1.sign(key, _message);

  /// The ciphertexts every decryption reads
  late final Uint8List oaep =
      $rsaOaepEncrypt(_oaep, key.publicKey, _secret, _seed);
  late final Uint8List kem = _kem.encaps(key.publicKey).cipherText;
}

final _rsa2048 = Key(rsa2048Pem);
final _rsa3072 = Key(rsa3072Pem);
final _rsa4096 = Key(rsa4096Pem);

/// RSASSA-PSS with SHA-256, MGF1 and a salt of 32 bytes.
class CipherlibPssSignBenchmark extends SyncBenchmark {
  final Key k;

  CipherlibPssSignBenchmark(this.k) : super('cipherlib');

  @override
  void setup() => k.key;

  @override
  Object? run() =>
      $rsaPssSign(_pss, k.key, sha256.convert(_message).bytes, _salt);
}

class PointyCastlePssSignBenchmark extends SyncBenchmark {
  final Key k;
  late pc.PSSSigner signer;

  PointyCastlePssSignBenchmark(this.k) : super('PointyCastle');

  @override
  void setup() {
    signer = pc.PSSSigner(pc.RSAEngine(), pc.SHA256Digest(), pc.SHA256Digest())
      ..init(true, pc.ParametersWithSalt(k.private, _salt));
  }

  @override
  Object? run() => signer.generateSignature(_message).bytes;
}

class CipherlibPssVerifyBenchmark extends SyncBenchmark {
  final Key k;

  CipherlibPssVerifyBenchmark(this.k) : super('cipherlib');

  @override
  void setup() => k.pss;

  @override
  Object? run() => _pss.verify(k.key.publicKey, _message, k.pss);
}

class PointyCastlePssVerifyBenchmark extends SyncBenchmark {
  final Key k;
  late pc.PSSSigner signer;

  PointyCastlePssVerifyBenchmark(this.k) : super('PointyCastle');

  @override
  void setup() {
    k.pss;
    signer = pc.PSSSigner(pc.RSAEngine(), pc.SHA256Digest(), pc.SHA256Digest())
      ..init(false, pc.ParametersWithSalt(k.public, _salt));
  }

  @override
  Object? run() => signer.verifySignature(_message, pc.PSSSignature(k.pss));
}

/// RSASSA-PKCS1-v1_5 with SHA-256.
class CipherlibPkcs1SignBenchmark extends SyncBenchmark {
  final Key k;

  CipherlibPkcs1SignBenchmark(this.k) : super('cipherlib');

  @override
  void setup() => k.key;

  @override
  Object? run() => _pkcs1.sign(k.key, _message);
}

class PointyCastlePkcs1SignBenchmark extends SyncBenchmark {
  final Key k;
  late pc.RSASigner signer;

  PointyCastlePkcs1SignBenchmark(this.k) : super('PointyCastle');

  @override
  void setup() {
    signer = pc.RSASigner(pc.SHA256Digest(), _sha256Oid)..init(true, k.private);
  }

  @override
  Object? run() => signer.generateSignature(_message).bytes;
}

class CipherlibPkcs1VerifyBenchmark extends SyncBenchmark {
  final Key k;

  CipherlibPkcs1VerifyBenchmark(this.k) : super('cipherlib');

  @override
  void setup() => k.pkcs1;

  @override
  Object? run() => _pkcs1.verify(k.key.publicKey, _message, k.pkcs1);
}

class PointyCastlePkcs1VerifyBenchmark extends SyncBenchmark {
  final Key k;
  late pc.RSASigner signer;

  PointyCastlePkcs1VerifyBenchmark(this.k) : super('PointyCastle');

  @override
  void setup() {
    k.pkcs1;
    signer = pc.RSASigner(pc.SHA256Digest(), _sha256Oid)..init(false, k.public);
  }

  @override
  Object? run() => signer.verifySignature(_message, pc.RSASignature(k.pkcs1));
}

/// RSAES-OAEP with SHA-256 and MGF1, on a key of 32 bytes.
class CipherlibOaepEncryptBenchmark extends SyncBenchmark {
  final Key k;

  CipherlibOaepEncryptBenchmark(this.k) : super('cipherlib');

  @override
  void setup() => k.key;

  @override
  Object? run() => $rsaOaepEncrypt(_oaep, k.key.publicKey, _secret, _seed);
}

class PointyCastleOaepEncryptBenchmark extends SyncBenchmark {
  final Key k;
  late pc.OAEPEncoding cipher;

  PointyCastleOaepEncryptBenchmark(this.k) : super('PointyCastle');

  @override
  void setup() {
    cipher = pc.OAEPEncoding.withSHA256(pc.RSAEngine())
      ..init(true, pc.ParametersWithRandom(k.public, _FixedRandom()));
  }

  @override
  Object? run() => cipher.process(_secret);
}

class CipherlibOaepDecryptBenchmark extends SyncBenchmark {
  final Key k;

  CipherlibOaepDecryptBenchmark(this.k) : super('cipherlib');

  @override
  void setup() => k.oaep;

  @override
  Object? run() => _oaep.decrypt(k.key, k.oaep);
}

class PointyCastleOaepDecryptBenchmark extends SyncBenchmark {
  final Key k;
  late pc.OAEPEncoding cipher;

  PointyCastleOaepDecryptBenchmark(this.k) : super('PointyCastle');

  @override
  void setup() {
    k.oaep;
    cipher = pc.OAEPEncoding.withSHA256(pc.RSAEngine())..init(false, k.private);
  }

  @override
  Object? run() => cipher.process(k.oaep);
}

/// RSA-KEM with KDF3 over SHA-256 and a secret of 32 bytes. No other
/// package here has it.
class CipherlibKemEncapsBenchmark extends SyncBenchmark {
  final Key k;

  CipherlibKemEncapsBenchmark(this.k) : super('cipherlib');

  @override
  void setup() => k.key;

  @override
  Object? run() => _kem.encaps(k.key.publicKey).cipherText;
}

class CipherlibKemDecapsBenchmark extends SyncBenchmark {
  final Key k;

  CipherlibKemDecapsBenchmark(this.k) : super('cipherlib');

  @override
  void setup() => k.kem;

  @override
  Object? run() => _kem.decaps(k.key, k.kem).bytes;
}

/// The table columns, one per operation.
const operations = ['Sign', 'Verify'];

/// The columns of the encryption table. RSA-KEM encapsulates under the
/// first and decapsulates under the second.
const encryptionOperations = ['Encrypt', 'Decrypt'];

/// The rows of one key and one scheme for one operation (an index into
/// [operations]). cipherlib comes first, the baseline.
List<Benchmark> _pssRows(Key k, int op) => switch (op) {
      0 => [CipherlibPssSignBenchmark(k), PointyCastlePssSignBenchmark(k)],
      _ => [CipherlibPssVerifyBenchmark(k), PointyCastlePssVerifyBenchmark(k)],
    };

List<Benchmark> _pkcs1Rows(Key k, int op) => switch (op) {
      0 => [CipherlibPkcs1SignBenchmark(k), PointyCastlePkcs1SignBenchmark(k)],
      _ => [
          CipherlibPkcs1VerifyBenchmark(k),
          PointyCastlePkcs1VerifyBenchmark(k)
        ],
    };

/// The RSA suites, one per key size and scheme, with SHA-256.
final Map<String, List<Benchmark> Function(int op)> rsaSuites = {
  'RSA-2048 / PSS': (op) => _pssRows(_rsa2048, op),
  'RSA-2048 / PKCS1-v1_5': (op) => _pkcs1Rows(_rsa2048, op),
  'RSA-3072 / PSS': (op) => _pssRows(_rsa3072, op),
  'RSA-3072 / PKCS1-v1_5': (op) => _pkcs1Rows(_rsa3072, op),
  'RSA-4096 / PSS': (op) => _pssRows(_rsa4096, op),
  'RSA-4096 / PKCS1-v1_5': (op) => _pkcs1Rows(_rsa4096, op),
};

List<Benchmark> _oaepRows(Key k, int op) => switch (op) {
      0 => [
          CipherlibOaepEncryptBenchmark(k),
          PointyCastleOaepEncryptBenchmark(k)
        ],
      _ => [
          CipherlibOaepDecryptBenchmark(k),
          PointyCastleOaepDecryptBenchmark(k)
        ],
    };

List<Benchmark> _kemRows(Key k, int op) => switch (op) {
      0 => [CipherlibKemEncapsBenchmark(k)],
      _ => [CipherlibKemDecapsBenchmark(k)],
    };

/// The RSA encryption suites, one per key size and scheme, with SHA-256.
final Map<String, List<Benchmark> Function(int op)> rsaEncryptionSuites = {
  'RSA-2048 / OAEP': (op) => _oaepRows(_rsa2048, op),
  'RSA-2048 / KEM': (op) => _kemRows(_rsa2048, op),
  'RSA-3072 / OAEP': (op) => _oaepRows(_rsa3072, op),
  'RSA-3072 / KEM': (op) => _kemRows(_rsa3072, op),
  'RSA-4096 / OAEP': (op) => _oaepRows(_rsa4096, op),
  'RSA-4096 / KEM': (op) => _kemRows(_rsa4096, op),
};

Future<void> main(List<String> args) => microbench(args, () async {
      await measureTable<int>(
        'RSA',
        [0, 1],
        (op) => operations[op],
        rsaSuites,
        metric: Metric.rate,
      );
      await measureTable<int>(
        'RSA Encryption',
        [0, 1],
        (op) => encryptionOperations[op],
        rsaEncryptionSuites,
        metric: Metric.rate,
      );
    });
