// Copyright (c) 2023, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:microbench/microbench.dart';
import 'package:pointycastle/pointycastle.dart' as pc;

import '_common.dart';

class CipherlibBenchmark extends SyncBenchmark {
  final Uint8List input;
  final Uint8List key;
  final Uint8List nonce;

  CipherlibBenchmark(int size)
      : input = Uint8List.fromList(List.filled(size, 0x3f)),
        key = Uint8List.fromList(List.filled(32, 0x9f)),
        nonce = Uint8List.fromList(List.filled(8, 0x2f)),
        super('cipherlib', size);

  @override
  Object? run() {
    return Salsa20(key).encrypt(input, nonce: nonce);
  }
}

class PointyCastleBenchmark extends SyncBenchmark {
  final Uint8List input;
  final Uint8List key;
  final Uint8List nonce;

  PointyCastleBenchmark(int size)
      : input = Uint8List.fromList(List.filled(size, 0x3f)),
        key = Uint8List.fromList(List.filled(32, 0x9f)),
        nonce = Uint8List.fromList(List.filled(8, 0x2f)),
        super('PointyCastle', size);

  @override
  Object? run() {
    final instance = pc.StreamCipher('Salsa20');
    final parameters = pc.ParametersWithIV(pc.KeyParameter(key), nonce);
    instance.init(true, parameters);
    return instance.process(input);
  }
}

Future<void> main(List<String> args) => microbench(args, () async {
      await measureSizes('Salsa20', {
        'Salsa20': (size) => [
              CipherlibBenchmark(size),
              PointyCastleBenchmark(size),
            ],
      });
    });
