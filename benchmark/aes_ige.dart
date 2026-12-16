// Copyright (c) 2023, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// ignore_for_file: unused_local_variable

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:microbench/microbench.dart';
import 'package:pointycastle/pointycastle.dart' as pc;

import '_common.dart';

class CipherlibBenchmark extends SyncBenchmark {
  final Uint8List input;
  final Uint8List key;
  final Uint8List iv;

  CipherlibBenchmark(int size, int keySize)
      : input = Uint8List.fromList(List.filled(size >> 1, 0x3f)),
        key = Uint8List.fromList(List.filled(keySize, 0x9f)),
        iv = Uint8List.fromList(List.filled(32, 0x87)),
        super('cipherlib', size);

  @override
  Object? run() {
    final aes = AES(key).ige();
    final encrypted = aes.encrypt(input, iv: iv);
    return aes.decrypt(encrypted, iv: iv);
  }
}

class PointyCastleBenchmark extends SyncBenchmark {
  final Uint8List input;
  final Uint8List key;
  final Uint8List iv;

  PointyCastleBenchmark(int size, int keySize)
      : input = Uint8List.fromList(List.filled(size >> 1, 0x3f)),
        key = Uint8List.fromList(List.filled(keySize, 0x9f)),
        iv = Uint8List.fromList(List.filled(32, 0x87)),
        super('PointyCastle', size);

  @override
  Object? run() {
    final instance = pc.PaddedBlockCipher('AES/IGE/PKCS7');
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

Future<void> main(List<String> args) => microbench(args, () async {
      await measureSizes('AES / IGE', {
        for (final keySize in [16, 24, 32])
          'AES-${keySize * 8} / IGE': (size) => [
                CipherlibBenchmark(size, keySize),
                PointyCastleBenchmark(size, keySize),
              ],
      });
    });
