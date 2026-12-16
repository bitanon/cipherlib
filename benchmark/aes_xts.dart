// Copyright (c) 2023, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// ignore_for_file: unused_local_variable

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:microbench/microbench.dart';

import '_common.dart';

class CipherlibBenchmark extends SyncBenchmark {
  final Uint8List input;
  final Uint8List key;
  final Uint8List iv;

  CipherlibBenchmark(int size, int keySize)
      : input = Uint8List.fromList(List.filled(size >> 1, 0x3f)),
        // XTS rejects a key whose two halves are equal.
        key = Uint8List.fromList(List.generate(keySize << 1, (i) => 0x9f ^ i)),
        iv = Uint8List.fromList(List.filled(16, 0x87)),
        super('cipherlib', size);

  @override
  Object? run() {
    final aes = AES.xts(key);
    final encrypted = aes.encrypt(input, tweak: iv);
    return aes.decrypt(encrypted, tweak: iv);
  }
}

Future<void> main(List<String> args) => microbench(args, () async {
      await measureSizes('AES / XTS', {
        for (final keySize in [16, 32])
          'AES-${keySize * 8} / XTS': (size) => [
                CipherlibBenchmark(size, keySize),
              ],
      });
    });
