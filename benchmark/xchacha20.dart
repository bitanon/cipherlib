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
    // counter 0, where cryptography starts, so the outputs match
    return XChaCha20(key, nonce, Nonce64.zero()).convert(input);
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
    final algorithm = crypto.Xchacha20(
      macAlgorithm: crypto.MacAlgorithm.empty,
    );
    final box = await algorithm.encrypt(
      input,
      secretKey: crypto.SecretKeyData(key),
      nonce: nonce,
    );
    return box.cipherText;
  }
}

Future<void> main(List<String> args) => microbench(args, () async {
      await measureSizes('XChaCha20', {
        'XChaCha20': (size) => [
              CipherlibBenchmark(size),
              CryptographyBenchmark(size),
            ],
      });
    });
