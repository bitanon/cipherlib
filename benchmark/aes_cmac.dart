// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:microbench/microbench.dart';
import 'package:pointycastle/block/aes.dart';
import 'package:pointycastle/macs/cmac.dart';
import 'package:pointycastle/pointycastle.dart' as pc;

import '_common.dart';

class CipherlibBenchmark extends SyncBenchmark {
  final Uint8List input;
  final Uint8List key;

  CipherlibBenchmark(int size, int keySize)
      : input = Uint8List.fromList(List.filled(size, 0x3f)),
        key = Uint8List.fromList(List.filled(keySize, 0x9f)),
        super('cipherlib', size);

  @override
  Object? run() => AES(key).cmac().sign(input).bytes;
}

// cryptography has no CMAC. PointyCastle 4.0.0's CMac.init makes its zero
// IV as long as the key, so it refuses a 24- or 32-byte key.
class PointyCastleBenchmark extends SyncBenchmark {
  final Uint8List input;
  final Uint8List key;

  PointyCastleBenchmark(int size, int keySize)
      : input = Uint8List.fromList(List.filled(size, 0x3f)),
        key = Uint8List.fromList(List.filled(keySize, 0x9f)),
        super('PointyCastle', size);

  @override
  Object? run() {
    final mac = CMac(AESEngine(), 128)..init(pc.KeyParameter(key));
    final tag = Uint8List(16);
    mac.update(input, 0, input.length);
    mac.doFinal(tag, 0);
    return tag;
  }
}

Future<void> main(List<String> args) => microbench(args, () async {
      await measureSizes('AES / CMAC', {
        'AES-128 / CMAC': (size) => [
              CipherlibBenchmark(size, 16),
              PointyCastleBenchmark(size, 16),
            ],
        'AES-256 / CMAC': (size) => [
              CipherlibBenchmark(size, 32),
            ],
      });
    });
