// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/src/hpke.dart' show $hpkeSender;
import 'package:microbench/microbench.dart';

import '_common.dart';

/// The message of every row: 1 KiB
final Uint8List _message = Uint8List.fromList(List.filled(1024, 0x3f));

/// The info of every context
final Uint8List _info = Uint8List.fromList(List.filled(16, 0x87));

/// One suite, with the same keys in every row.
class Suite {
  Suite(this.hpke)
      : seed = Uint8List.fromList(List.filled(hpke.privateKeySize, 0x9f)),
        ephemeralSeed =
            Uint8List.fromList(List.filled(hpke.privateKeySize, 0x2f));

  final HPKE hpke;

  /// The seed of the recipient's key pair
  final Uint8List seed;

  /// The seed of the sender's ephemeral key pair, so that sealing skips
  /// the random generator, as the encapsulation of the KEM rows does.
  final Uint8List ephemeralSeed;
}

class CipherlibKeygenBenchmark extends SyncBenchmark {
  final Suite s;

  CipherlibKeygenBenchmark(this.s) : super('cipherlib');

  @override
  Object? run() => s.hpke.keygen(seed: s.seed).publicKey;
}

/// One message sealed, as [HPKE.seal] does it: the sender's context, one
/// message, and its dispose.
class CipherlibSealBenchmark extends SyncBenchmark {
  final Suite s;
  late Uint8List publicKey;

  CipherlibSealBenchmark(this.s) : super('cipherlib');

  @override
  void setup() {
    publicKey = s.hpke.keygen(seed: s.seed).publicKey;
  }

  @override
  Object? run() {
    final sender = $hpkeSender(s.hpke, publicKey, s.ephemeralSeed, info: _info);
    final cipherText = sender.seal(_message);
    sender.dispose();
    return [sender.enc, cipherText];
  }
}

class CipherlibOpenBenchmark extends SyncBenchmark {
  final Suite s;
  late Uint8List privateKey;
  late Uint8List enc;
  late Uint8List cipherText;

  CipherlibOpenBenchmark(this.s) : super('cipherlib');

  @override
  void setup() {
    final keys = s.hpke.keygen(seed: s.seed);
    privateKey = keys.privateKey;
    final sender =
        $hpkeSender(s.hpke, keys.publicKey, s.ephemeralSeed, info: _info);
    enc = sender.enc;
    cipherText = sender.seal(_message);
    sender.dispose();
  }

  @override
  Object? run() => s.hpke.open(enc, privateKey, cipherText, info: _info);
}

const operations = ['Key Generation', 'Seal 1 KiB', 'Open 1 KiB'];

List<Benchmark> _rows(Suite s, int op) => switch (op) {
      0 => [CipherlibKeygenBenchmark(s)],
      1 => [CipherlibSealBenchmark(s)],
      _ => [CipherlibOpenBenchmark(s)],
    };

final _x25519 = Suite(const HPKE(
  kem: HPKEKEM.x25519,
  kdf: HPKEKDF.sha256,
  aead: HPKEAEAD.chacha20poly1305,
));

final _p256 = Suite(const HPKE(
  kem: HPKEKEM.p256,
  kdf: HPKEKDF.sha256,
  aead: HPKEAEAD.aes128gcm,
));

final _p384 = Suite(const HPKE(
  kem: HPKEKEM.p384,
  kdf: HPKEKDF.sha384,
  aead: HPKEAEAD.aes256gcm,
));

final _p521 = Suite(const HPKE(
  kem: HPKEKEM.p521,
  kdf: HPKEKDF.sha512,
  aead: HPKEAEAD.aes256gcm,
));

/// A suite per KEM, each with the KDF of its KEM and a cipher of its
/// strength. No other Dart package here has HPKE, so cipherlib is the only
/// row.
final Map<String, List<Benchmark> Function(int op)> hpkeSuites = {
  'HPKE X25519 / SHA-256 / ChaCha20Poly1305': (op) => _rows(_x25519, op),
  'HPKE P-256 / SHA-256 / AES-128-GCM': (op) => _rows(_p256, op),
  'HPKE P-384 / SHA-384 / AES-256-GCM': (op) => _rows(_p384, op),
  'HPKE P-521 / SHA-512 / AES-256-GCM': (op) => _rows(_p521, op),
};

Future<void> main(List<String> args) => microbench(args, () async {
      await measureTable<int>(
        'HPKE',
        [0, 1, 2],
        (op) => operations[op],
        hpkeSuites,
        metric: Metric.rate,
      );
    });
