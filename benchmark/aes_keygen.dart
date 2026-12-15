// Copyright (c) 2023, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart' as cipher;
import 'package:cryptography/cryptography.dart' as crypto;
import 'package:cryptography/src/dart/aes_impl.dart';
import 'package:microbench/microbench.dart';
import 'package:pointycastle/block/aes.dart' as aes;
import 'package:pointycastle/pointycastle.dart' as pc;

import '_common.dart';

class CipherlibBenchmark extends SyncBenchmark {
  final Uint8List key;
  CipherlibBenchmark(int size)
      : key = Uint8List.fromList(List.filled(size, 0x9f)),
        super('cipherlib', size);

  @override
  Object? run() {
    final key32 = Uint32List.view(key.buffer);
    return cipher.AESCore.$expandDecryptionKey(key32);
  }
}

class PointyCastleBenchmark extends SyncBenchmark {
  final Uint8List key;
  PointyCastleBenchmark(int size)
      : key = Uint8List.fromList(List.filled(size, 0x9f)),
        super('PointyCastle', size);

  @override
  Object? run() {
    var instance = aes.AESEngine();
    return instance.generateWorkingKey(false, pc.KeyParameter(key));
  }
}

class CryptographyBenchmark extends SyncBenchmark {
  final Uint8List key;
  CryptographyBenchmark(int size)
      : key = Uint8List.fromList(List.filled(size, 0x9f)),
        super('cryptography', size);

  @override
  Object? run() {
    return aesExpandKeyForDecrypting(crypto.SecretKeyData(key));
  }
}

/// AES decryption key expansion, per key size.
Future<void> main(List<String> args) => microbench(args, () async {
      await measureTable<int>(
        'AES key expansion',
        [16, 24, 32],
        (keySize) => 'AES-${keySize * 8}',
        {
          'decryption key': (keySize) => [
                CipherlibBenchmark(keySize),
                CryptographyBenchmark(keySize),
                PointyCastleBenchmark(keySize),
              ],
        },
        metric: Metric.rate,
      );
    });
