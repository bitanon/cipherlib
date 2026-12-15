// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// ignore_for_file: unused_local_variable

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:microbench/microbench.dart';
import 'package:pointycastle/block/blowfish.dart';
import 'package:pointycastle/pointycastle.dart' as pc;
import 'package:pointycastle/stream/ctr.dart';

import '_common.dart';

class CipherlibBenchmark extends AsyncBenchmark {
  final Uint8List input;
  final Uint8List key;
  final Uint8List iv;

  CipherlibBenchmark(int size, int keySize)
      : input = Uint8List.fromList(List.filled(size >> 1, 0x3f)),
        key = Uint8List.fromList(List.filled(keySize, 0x9f)),
        iv = Uint8List.fromList(List.filled(8, 0x87)),
        super('cipherlib', size);

  @override
  Future<Object?> run() async {
    final ctr = Blowfish(key).ctr();
    final encrypted = ctr.encrypt(input, iv: iv);
    return ctr.decrypt(encrypted, iv: iv);
  }
}

class PointyCastleBenchmark extends AsyncBenchmark {
  final Uint8List input;
  final Uint8List key;
  final Uint8List iv;

  PointyCastleBenchmark(int size, int keySize)
      : input = Uint8List.fromList(List.filled(size >> 1, 0x3f)),
        key = Uint8List.fromList(List.filled(keySize, 0x9f)),
        iv = Uint8List.fromList(List.filled(8, 0x87)),
        super('PointyCastle', size);

  @override
  Future<Object?> run() async {
    final params = pc.ParametersWithIV(pc.KeyParameter(key), iv);

    // encrypt
    final encrypter = CTRStreamCipher(BlowfishEngine())..init(true, params);
    final encrypted = encrypter.process(input);

    // decrypt
    final decrypter = CTRStreamCipher(BlowfishEngine())..init(false, params);
    return decrypter.process(encrypted);
  }
}

Future<void> main(List<String> args) => microbench(args, () async {
      await measureSizes('Blowfish / CTR', {
        for (final keySize in [16, 32, 56])
          'Blowfish-${keySize * 8} / CTR': (size) => [
                CipherlibBenchmark(size, keySize),
                PointyCastleBenchmark(size, keySize),
              ],
      });
    });
