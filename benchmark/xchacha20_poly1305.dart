// Copyright (c) 2023, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cryptography/cryptography.dart' as crypto;
import 'package:microbench/microbench.dart';

import '_common.dart';

class CipherlibBenchmark extends AsyncBenchmark {
  final Uint8List input;
  final Uint8List key;
  final Uint8List nonce;

  CipherlibBenchmark(int size)
      : input = Uint8List.fromList(List.filled(size, 0x3f)),
        key = Uint8List.fromList(List.filled(32, 0x9f)),
        nonce = Uint8List.fromList(List.filled(24, 0x2f)),
        super('cipherlib', size);

  @override
  Future<Object?> run() async {
    return XChaCha20Poly1305(key).encrypt(input, nonce: nonce);
  }
}

class CryptographyBenchmark extends AsyncBenchmark {
  final Uint8List input;
  final Uint8List key;
  final Uint8List nonce;

  CryptographyBenchmark(int size)
      : input = Uint8List.fromList(List.filled(size, 0x3f)),
        key = Uint8List.fromList(List.filled(32, 0x9f)),
        nonce = Uint8List.fromList(List.filled(24, 0x2f)),
        super('cryptography', size);

  @override
  Future<Object?> run() async {
    final box = await crypto.Xchacha20.poly1305Aead().encrypt(
      input,
      secretKey: crypto.SecretKeyData(key),
      nonce: nonce,
    );
    // read lazily as ciphertext‖tag, so `--verify` matches without a copy
    return box.cipherText.followedBy(box.mac.bytes);
  }
}

Future<void> main(List<String> args) => microbench(args, () async {
      await measureSizes('XChaCha20 / Poly1305', {
        'XChaCha20 / Poly1305': (size) => [
              CipherlibBenchmark(size),
              CryptographyBenchmark(size),
            ],
      });
    });
