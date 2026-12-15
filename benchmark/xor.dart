// Copyright (c) 2023, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:microbench/microbench.dart';

import '_common.dart';

class CipherlibBenchmark extends SyncBenchmark {
  final Uint8List input;
  final Uint8List key;

  CipherlibBenchmark(int size)
      : input = Uint8List.fromList(List.filled(size, 0x3f)),
        key = Uint8List.fromList(List.filled(100, 0x9f)),
        super('cipherlib', size);

  @override
  Object? run() {
    return XOR(key).encrypt(input);
  }
}

Future<void> main(List<String> args) => microbench(args, () async {
      await measureSizes('XOR', {
        'XOR': (size) => [
              CipherlibBenchmark(size),
            ],
      });
    });
