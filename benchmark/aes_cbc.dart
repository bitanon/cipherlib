// Copyright (c) 2023, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// ignore_for_file: unused_local_variable

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cryptography/cryptography.dart' as crypto;
import 'package:microbench/microbench.dart';
import 'package:pointycastle/pointycastle.dart' as pc;

import '_common.dart';

class CipherlibBenchmark extends AsyncBenchmark {
  final Uint8List input;
  final Uint8List key;
  final Uint8List iv;

  CipherlibBenchmark(int size, int keySize)
      : input = Uint8List.fromList(List.filled(size >> 1, 0x3f)),
        key = Uint8List.fromList(List.filled(keySize, 0x9f)),
        iv = Uint8List.fromList(List.filled(16, 0x87)),
        super('cipherlib', size);

  @override
  Future<Object?> run() async {
    final cbc = AES(key).cbc();
    final encrypted = cbc.encrypt(input, iv: iv);
    return cbc.decrypt(encrypted, iv: iv);
  }
}

class PointyCastleBenchmark extends AsyncBenchmark {
  final Uint8List input;
  final Uint8List key;
  final Uint8List iv;

  PointyCastleBenchmark(int size, int keySize)
      : input = Uint8List.fromList(List.filled(size >> 1, 0x3f)),
        key = Uint8List.fromList(List.filled(keySize, 0x9f)),
        iv = Uint8List.fromList(List.filled(16, 0x87)),
        super('PointyCastle', size);

  @override
  Future<Object?> run() async {
    final instance = pc.PaddedBlockCipher('AES/CBC/PKCS7');
    final params = pc.PaddedBlockCipherParameters(
      pc.ParametersWithIV(pc.KeyParameter(key), iv),
      null,
    );

    // encrypt
    instance.init(true, params);
    final encrypted = instance.process(input);

    // decrypt
    instance.init(false, params);
    return instance.process(encrypted);
  }
}

class CryptographyBenchmark extends AsyncBenchmark {
  final Uint8List input;
  final Uint8List key;
  final Uint8List iv;

  CryptographyBenchmark(int size, int keySize)
      : input = Uint8List.fromList(List.filled(size >> 1, 0x3f)),
        key = Uint8List.fromList(List.filled(keySize, 0x9f)),
        iv = Uint8List.fromList(List.filled(16, 0x87)),
        super('cryptography', size);

  @override
  Future<Object?> run() async {
    final instance = crypto.Cryptography.instance.aesCbc(
      macAlgorithm: crypto.MacAlgorithm.empty,
      paddingAlgorithm: crypto.PaddingAlgorithm.pkcs7,
      secretKeyLength: key.length,
    );
    final encrypted = await instance.encrypt(
      input,
      secretKey: crypto.SecretKey(key),
      nonce: iv,
    );
    return await instance.decrypt(
      encrypted,
      secretKey: crypto.SecretKey(key),
    );
  }
}

Future<void> main(List<String> args) => microbench(args, () async {
      await measureSizes('AES / CBC', {
        for (final keySize in [16, 24, 32])
          'AES-${keySize * 8} / CBC': (size) => [
                CipherlibBenchmark(size, keySize),
                CryptographyBenchmark(size, keySize),
                PointyCastleBenchmark(size, keySize),
              ],
      });
    });
