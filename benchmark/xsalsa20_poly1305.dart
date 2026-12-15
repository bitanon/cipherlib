// Copyright (c) 2023, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:microbench/microbench.dart';

import '_common.dart';

class CipherlibBenchmark extends SyncBenchmark {
  final Uint8List input;
  final Uint8List key;
  final Uint8List nonce;

  CipherlibBenchmark(int size)
      : input = Uint8List.fromList(List.filled(size, 0x3f)),
        key = Uint8List.fromList(List.filled(32, 0x9f)),
        nonce = Uint8List.fromList(List.filled(24, 0x2f)),
        super('cipherlib', size);

  @override
  Object? run() {
    final result = XSalsa20(key, nonce).poly1305().sign(input);
    return [result.data, result.mac.bytes];
  }
}

Future<void> main(List<String> args) => microbench(args, () async {
      await measureSizes('XSalsa20 / Poly1305', {
        'XSalsa20 / Poly1305': (size) => [
              CipherlibBenchmark(size),
            ],
      });
    });
