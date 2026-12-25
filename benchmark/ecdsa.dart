// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:microbench/microbench.dart';
import 'package:pointycastle/export.dart' as pc;

import '_common.dart';

/// The message, the same for every library.
final Uint8List _message = Uint8List.fromList(List.filled(64, 0x3f));

/// One curve, with the same keys for every library.
class Curve {
  Curve(this.size, this.ecdsa, this.ecdh, this.params, this.digest, this.block,
      {this.lowS = false})
      : seed = Uint8List.fromList(List.filled(size + 8, 0x9f)),
        privateKey = Uint8List.fromList([0, ...List.filled(size - 1, 0x9f)]);

  /// The bytes of a private key
  final int size;

  /// Deterministic nonces (RFC 6979) in both libraries, so that --verify can
  /// compare the signatures. The default hedged nonce adds random bytes and
  /// two blocks of HMAC.
  final ECDSA ecdsa;
  final ECDH ecdh;
  final pc.ECDomainParameters params;

  /// The hash of the signatures, and the bytes of its block
  final pc.Digest Function() digest;
  final int block;

  /// Whether a signature has the lower of s and n - s
  final bool lowS;

  /// The seed of the key pair: 8 bytes more than a private key, as FIPS
  /// 186-5, appendix A.2.1, takes.
  final Uint8List seed;

  /// The private key: below n on every curve, as its first byte is 0.
  final Uint8List privateKey;
}

final _p256 = Curve(32, const ECDSA.p256(deterministic: true),
    const ECDH.p256(), pc.ECCurve_secp256r1(), pc.SHA256Digest.new, 64);

final _p384 = Curve(48, const ECDSA.p384(deterministic: true),
    const ECDH.p384(), pc.ECCurve_secp384r1(), pc.SHA384Digest.new, 128);

final _p521 = Curve(66, const ECDSA.p521(deterministic: true),
    const ECDH.p521(), pc.ECCurve_secp521r1(), pc.SHA512Digest.new, 128);

/// cipherlib signs with the lower s on this curve, so PointyCastle does too,
/// through its `NormalizedECDSASigner`.
final _secp256k1 = Curve(32, const ECDSA.secp256k1(deterministic: true),
    const ECDH.secp256k1(), pc.ECCurve_secp256k1(), pc.SHA256Digest.new, 64,
    lowS: true);

final _bp256 = Curve(
    32,
    const ECDSA.brainpoolP256r1(deterministic: true),
    const ECDH.brainpoolP256r1(),
    pc.ECCurve_brainpoolp256r1(),
    pc.SHA256Digest.new,
    64);

final _bp384 = Curve(
    48,
    const ECDSA.brainpoolP384r1(deterministic: true),
    const ECDH.brainpoolP384r1(),
    pc.ECCurve_brainpoolp384r1(),
    pc.SHA384Digest.new,
    128);

final _bp512 = Curve(
    64,
    const ECDSA.brainpoolP512r1(deterministic: true),
    const ECDH.brainpoolP512r1(),
    pc.ECCurve_brainpoolp512r1(),
    pc.SHA512Digest.new,
    128);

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
  Object? run() => c.ecdsa.keygen(seed: c.seed).publicKey;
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

class CipherlibSignBenchmark extends SyncBenchmark {
  final Curve c;

  CipherlibSignBenchmark(this.c) : super('cipherlib');

  @override
  Object? run() => c.ecdsa.sign(c.privateKey, _message);
}

class PointyCastleSignBenchmark extends SyncBenchmark {
  final Curve c;

  PointyCastleSignBenchmark(this.c) : super('PointyCastle');

  @override
  Object? run() {
    final plain = pc.ECDSASigner(c.digest(), pc.HMac(c.digest(), c.block));
    final pc.Signer signer = c.lowS ? pc.NormalizedECDSASigner(plain) : plain;
    signer.init(
        true,
        pc.PrivateKeyParameter(
            pc.ECPrivateKey(_number(c.privateKey), c.params)));
    final sig = signer.generateSignature(_message) as pc.ECSignature;
    return Uint8List.fromList(
        [..._bytes(sig.r, c.size), ..._bytes(sig.s, c.size)]);
  }
}

class CipherlibVerifyBenchmark extends SyncBenchmark {
  final Curve c;
  late Uint8List publicKey, signature;

  CipherlibVerifyBenchmark(this.c) : super('cipherlib');

  @override
  void setup() {
    publicKey = c.ecdh.publicKey(c.privateKey);
    signature = c.ecdsa.sign(c.privateKey, _message);
  }

  @override
  Object? run() => c.ecdsa.verify(publicKey, _message, signature);
}

class PointyCastleVerifyBenchmark extends SyncBenchmark {
  final Curve c;
  late Uint8List publicKey, signature;

  PointyCastleVerifyBenchmark(this.c) : super('PointyCastle');

  @override
  void setup() {
    publicKey = c.ecdh.publicKey(c.privateKey);
    signature = c.ecdsa.sign(c.privateKey, _message);
  }

  /// The public key is decoded and checked on the curve in each run, as
  /// cipherlib's is.
  @override
  Object? run() {
    final q = c.params.curve.decodePoint(publicKey);
    final verifier = pc.ECDSASigner(c.digest())
      ..init(false, pc.PublicKeyParameter(pc.ECPublicKey(q, c.params)));
    return verifier.verifySignature(
      _message,
      pc.ECSignature(
        _number(signature.sublist(0, c.size)),
        _number(signature.sublist(c.size)),
      ),
    );
  }
}

/// The table columns, one per operation.
const operations = ['Key Generation', 'Sign', 'Verify'];

/// The rows of one curve for one operation (an index into [operations]).
/// cipherlib comes first, the baseline.
List<Benchmark> _rows(Curve c, int op) => switch (op) {
      0 => [CipherlibKeygenBenchmark(c), PointyCastleKeygenBenchmark(c)],
      1 => [CipherlibSignBenchmark(c), PointyCastleSignBenchmark(c)],
      _ => [CipherlibVerifyBenchmark(c), PointyCastleVerifyBenchmark(c)],
    };

/// The ECDSA suites, one per curve.
final Map<String, List<Benchmark> Function(int op)> signatureSuites = {
  'ECDSA P-256': (op) => _rows(_p256, op),
  'ECDSA P-384': (op) => _rows(_p384, op),
  'ECDSA P-521': (op) => _rows(_p521, op),
  'ECDSA secp256k1': (op) => _rows(_secp256k1, op),
  'ECDSA brainpoolP256r1': (op) => _rows(_bp256, op),
  'ECDSA brainpoolP384r1': (op) => _rows(_bp384, op),
  'ECDSA brainpoolP512r1': (op) => _rows(_bp512, op),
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
