// Copyright (c) 2023, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cryptography/cryptography.dart' as crypto;
import 'package:microbench/microbench.dart';
import 'package:pointycastle/pointycastle.dart' as pc;

import '_common.dart';

class CipherlibBenchmark extends AsyncBenchmark {
  final Uint8List input;
  final Uint8List key;
  final Uint8List nonce;

  CipherlibBenchmark(int size)
      : input = Uint8List.fromList(List.filled(size, 0x3f)),
        key = Uint8List.fromList(List.filled(32, 0x9f)),
        nonce = Uint8List.fromList(List.filled(12, 0x2f)),
        super('cipherlib', size);

  @override
  Future<Object?> run() async {
    final result = ChaCha20(key, nonce).poly1305().sign(input);
    return [result.data, result.mac.bytes];
  }
}

class CryptographyBenchmark extends AsyncBenchmark {
  final Uint8List input;
  final Uint8List key;
  final Uint8List nonce;

  CryptographyBenchmark(int size)
      : input = Uint8List.fromList(List.filled(size, 0x3f)),
        key = Uint8List.fromList(List.filled(32, 0x9f)),
        nonce = Uint8List.fromList(List.filled(12, 0x2f)),
        super('cryptography', size);

  @override
  Future<Object?> run() async {
    final box = await crypto.Chacha20.poly1305Aead().encrypt(
      input,
      secretKey: crypto.SecretKeyData(key),
      nonce: nonce,
    );
    return [box.cipherText, box.mac.bytes];
  }
}

class PointyCastleBenchmark extends AsyncBenchmark {
  final Uint8List input;
  final Uint8List key;
  final Uint8List nonce;

  PointyCastleBenchmark(int size)
      : input = Uint8List.fromList(List.filled(size, 0x3f)),
        key = Uint8List.fromList(List.filled(32, 0x9f)),
        nonce = Uint8List.fromList(List.filled(12, 0x2f)),
        super('PointyCastle', size);

  @override
  Future<Object?> run() async {
    final instance = pc.AEADCipher('ChaCha20-Poly1305');
    final parameters = pc.ParametersWithIV(pc.KeyParameter(key), nonce);
    instance.init(true, parameters);
    final output = Uint8List(instance.getOutputSize(input.length));
    final n = instance.processBytes(input, 0, input.length, output, 0);
    instance.doFinal(output, n);
    final tag = output.length - 16;
    return [
      Uint8List.sublistView(output, 0, tag),
      Uint8List.sublistView(output, tag),
    ];
  }
}

Future<void> main(List<String> args) => microbench(args, () async {
      await measureSizes('ChaCha20 / Poly1305', {
        'ChaCha20 / Poly1305': (size) => [
              CipherlibBenchmark(size),
              CryptographyBenchmark(size),
              PointyCastleBenchmark(size),
            ],
      });
    });
