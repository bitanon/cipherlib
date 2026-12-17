// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// ignore_for_file: unused_local_variable

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:microbench/microbench.dart';

import '_common.dart';

// Neither PointyCastle nor cryptography has AES-SIV. The key holds two AES
// keys: 32 bytes for AES-128, 64 for AES-256.
class CipherlibBenchmark extends SyncBenchmark {
  final Uint8List input;
  final Uint8List key;
  final Uint8List iv;

  CipherlibBenchmark(int size, int keySize)
      : input = Uint8List.fromList(List.filled(size >> 1, 0x3f)),
        key = Uint8List.fromList(List.filled(keySize, 0x9f)),
        iv = Uint8List.fromList(List.filled(16, 0x87)),
        super('cipherlib', size);

  @override
  Object? run() {
    final siv = AES.siv(key);
    final encrypted = siv.encrypt(input, nonce: iv);
    return siv.decrypt(encrypted, nonce: iv);
  }
}

Future<void> main(List<String> args) => microbench(args, () async {
      await measureSizes('AES / SIV', {
        for (final keySize in [32, 64])
          'AES-${keySize * 4} / SIV': (size) => [
                CipherlibBenchmark(size, keySize),
              ],
      });
    });
