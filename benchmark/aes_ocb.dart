// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:microbench/microbench.dart';

import '_common.dart';

// Neither PointyCastle nor cryptography has OCB.
class CipherlibBenchmark extends SyncBenchmark {
  final Uint8List input;
  final Uint8List key;
  final Uint8List iv;

  CipherlibBenchmark(int size, int keySize)
      : input = Uint8List.fromList(List.filled(size >> 1, 0x3f)),
        key = Uint8List.fromList(List.filled(keySize, 0x9f)),
        iv = Uint8List.fromList(List.filled(15, 0x87)),
        super('cipherlib', size);

  @override
  Object? run() {
    final ocb = AES(key).ocb();
    final encrypted = ocb.encrypt(input, nonce: iv);
    return ocb.decrypt(encrypted, nonce: iv);
  }
}

Future<void> main(List<String> args) => microbench(args, () async {
      await measureSizes('AES / OCB', {
        'AES-128 / OCB': (size) => [
              CipherlibBenchmark(size, 16),
            ],
        'AES-256 / OCB': (size) => [
              CipherlibBenchmark(size, 32),
            ],
      });
    });
