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

/// The message, the same for every library.
final Uint8List _message = Uint8List.fromList(List.filled(64, 0x3f));

/// Deterministic nonces (RFC 6979) in both libraries, so that --verify can
/// compare the signatures. The default hedged nonce adds 48 random bytes
/// and two blocks of HMAC.
const _ecdsa = ECDSA.p384(deterministic: true);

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
  Object? run() => _ecdsa.keygen(seed: _seed).publicKey;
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

class CipherlibSignBenchmark extends SyncBenchmark {
  CipherlibSignBenchmark() : super('cipherlib');

  @override
  Object? run() => _ecdsa.sign(_privateKey, _message);
}

class PointyCastleSignBenchmark extends SyncBenchmark {
  PointyCastleSignBenchmark() : super('PointyCastle');

  @override
  Object? run() {
    final signer =
        pc.ECDSASigner(pc.SHA384Digest(), pc.HMac(pc.SHA384Digest(), 128))
          ..init(
              true,
              pc.PrivateKeyParameter(
                  pc.ECPrivateKey(_number(_privateKey), _params)));
    final sig = signer.generateSignature(_message) as pc.ECSignature;
    return Uint8List.fromList([..._bytes(sig.r, 48), ..._bytes(sig.s, 48)]);
  }
}

class CipherlibVerifyBenchmark extends SyncBenchmark {
  late Uint8List publicKey, signature;

  CipherlibVerifyBenchmark() : super('cipherlib');

  @override
  void setup() {
    publicKey = const ECDH.p384().publicKey(_privateKey);
    signature = _ecdsa.sign(_privateKey, _message);
  }

  @override
  Object? run() => _ecdsa.verify(publicKey, _message, signature);
}

class PointyCastleVerifyBenchmark extends SyncBenchmark {
  late Uint8List publicKey, signature;

  PointyCastleVerifyBenchmark() : super('PointyCastle');

  @override
  void setup() {
    publicKey = const ECDH.p384().publicKey(_privateKey);
    signature = _ecdsa.sign(_privateKey, _message);
  }

  /// The public key is decoded and checked on the curve in each run, as
  /// cipherlib's is.
  @override
  Object? run() {
    final q = _params.curve.decodePoint(publicKey);
    final verifier = pc.ECDSASigner(pc.SHA384Digest())
      ..init(false, pc.PublicKeyParameter(pc.ECPublicKey(q, _params)));
    return verifier.verifySignature(
      _message,
      pc.ECSignature(
        _number(signature.sublist(0, 48)),
        _number(signature.sublist(48)),
      ),
    );
  }
}

/// The table columns, one per operation.
const operations = ['Key Generation', 'Sign', 'Verify'];

/// The ECDSA suite, with its rows for one operation (an index into
/// [operations]). cipherlib comes first, the baseline.
final Map<String, List<Benchmark> Function(int op)> signatureSuites = {
  'ECDSA P-384': (op) => switch (op) {
        0 => [CipherlibKeygenBenchmark(), PointyCastleKeygenBenchmark()],
        1 => [CipherlibSignBenchmark(), PointyCastleSignBenchmark()],
        _ => [CipherlibVerifyBenchmark(), PointyCastleVerifyBenchmark()],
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
