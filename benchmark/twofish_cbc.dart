// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// ignore_for_file: unused_local_variable

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:microbench/microbench.dart';
import 'package:pointycastle/block/modes/cbc.dart';
import 'package:pointycastle/block/twofish.dart';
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
    final cbc = Twofish(key).cbc(padding: Padding.none);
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
    final params = pc.ParametersWithIV(pc.KeyParameter(key), iv);

    // encrypt
    final encrypter = CBCBlockCipher(TwofishEngine())..init(true, params);
    final encrypted = Uint8List(input.length);
    for (int i = 0; i < input.length; i += 16) {
      encrypter.processBlock(input, i, encrypted, i);
    }

    // decrypt
    final decrypter = CBCBlockCipher(TwofishEngine())..init(false, params);
    final decrypted = Uint8List(encrypted.length);
    for (int i = 0; i < encrypted.length; i += 16) {
      decrypter.processBlock(encrypted, i, decrypted, i);
    }
    return decrypted;
  }
}

Future<void> main(List<String> args) => microbench(args, () async {
      await measureSizes('Twofish / CBC', {
        for (final keySize in [16, 24, 32])
          'Twofish-${keySize * 8} / CBC': (size) => [
                CipherlibBenchmark(size, keySize),
                PointyCastleBenchmark(size, keySize),
              ],
      });
    });
