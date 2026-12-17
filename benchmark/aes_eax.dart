// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:microbench/microbench.dart';
import 'package:pointycastle/block/aes.dart';
import 'package:pointycastle/pointycastle.dart' as pc;
import 'package:pointycastle/stream/eax.dart';

import '_common.dart';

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
    final eax = AES(key).eax();
    final encrypted = eax.encrypt(input, nonce: iv);
    return eax.decrypt(encrypted, nonce: iv);
  }
}

// cryptography has no EAX. PointyCastle's EAX runs on its CMac, which
// refuses a 24- or 32-byte key; its process leaves out the tag, which
// doFinal writes, and checks.
class PointyCastleBenchmark extends SyncBenchmark {
  final Uint8List input;
  final Uint8List key;
  final Uint8List iv;

  PointyCastleBenchmark(int size, int keySize)
      : input = Uint8List.fromList(List.filled(size >> 1, 0x3f)),
        key = Uint8List.fromList(List.filled(keySize, 0x9f)),
        iv = Uint8List.fromList(List.filled(16, 0x87)),
        super('PointyCastle', size);

  @override
  Object? run() {
    final params =
        pc.AEADParameters(pc.KeyParameter(key), 128, iv, Uint8List(0));
    final eax = EAX(AESEngine());

    // encrypt
    eax.init(true, params);
    final n = input.length;
    final encrypted = Uint8List(n + 16);
    eax.doFinal(encrypted, eax.processBytes(input, 0, n, encrypted, 0));

    // decrypt
    eax.init(false, params);
    final decrypted = Uint8List(n);
    eax.doFinal(
        decrypted, eax.processBytes(encrypted, 0, n + 16, decrypted, 0));
    return decrypted;
  }
}

Future<void> main(List<String> args) => microbench(args, () async {
      await measureSizes('AES / EAX', {
        'AES-128 / EAX': (size) => [
              CipherlibBenchmark(size, 16),
              PointyCastleBenchmark(size, 16),
            ],
        'AES-256 / EAX': (size) => [
              CipherlibBenchmark(size, 32),
            ],
      });
    });
