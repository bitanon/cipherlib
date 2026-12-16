// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// ignore_for_file: unused_local_variable

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:microbench/microbench.dart';
import 'package:pointycastle/block/aes.dart';
import 'package:pointycastle/block/modes/ccm.dart';
import 'package:pointycastle/pointycastle.dart' as pc;

import '_common.dart';

class CipherlibBenchmark extends AsyncBenchmark {
  final Uint8List input;
  final Uint8List key;
  final Uint8List iv;

  CipherlibBenchmark(int size, int keySize)
      : input = Uint8List.fromList(List.filled(size >> 1, 0x3f)),
        key = Uint8List.fromList(List.filled(keySize, 0x9f)),
        iv = Uint8List.fromList(List.filled(12, 0x87)),
        super('cipherlib', size);

  @override
  Future<Object?> run() async {
    final ccm = AES(key).ccm();
    final encrypted = ccm.encrypt(input, nonce: iv);
    return ccm.decrypt(encrypted, nonce: iv);
  }
}

class PointyCastleBenchmark extends AsyncBenchmark {
  final Uint8List input;
  final Uint8List key;
  final Uint8List iv;

  PointyCastleBenchmark(int size, int keySize)
      : input = Uint8List.fromList(List.filled(size >> 1, 0x3f)),
        key = Uint8List.fromList(List.filled(keySize, 0x9f)),
        iv = Uint8List.fromList(List.filled(12, 0x87)),
        super('PointyCastle', size);

  @override
  Future<Object?> run() async {
    final params = pc.AEADParameters(
      pc.KeyParameter(key),
      128,
      iv,
      Uint8List(0),
    );

    // encrypt
    final encrypter = CCMBlockCipher(AESEngine())..init(true, params);
    final encrypted = encrypter.process(input);

    // decrypt
    final decrypter = CCMBlockCipher(AESEngine())..init(false, params);
    return decrypter.process(encrypted);
  }
}

Future<void> main(List<String> args) => microbench(args, () async {
      await measureSizes('AES / CCM', {
        for (final keySize in [16, 24, 32])
          'AES-${keySize * 8} / CCM': (size) => [
                CipherlibBenchmark(size, keySize),
                PointyCastleBenchmark(size, keySize),
              ],
      });
    });
