// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:microbench/microbench.dart';

import '_common.dart';

/// The key data: a 32-byte key, what a key wrap mostly carries.
final Uint8List _keyData = Uint8List.fromList(List.filled(32, 0x5a));

// Neither PointyCastle nor cryptography has a key wrap.
class CipherlibWrapBenchmark extends SyncBenchmark {
  final Uint8List kek;
  final bool padded;

  CipherlibWrapBenchmark(int keySize, this.padded)
      : kek = Uint8List.fromList(List.filled(keySize, 0x9f)),
        super('cipherlib');

  @override
  Object? run() {
    final aes = AES(kek);
    return padded ? aes.kwp().wrap(_keyData) : aes.kw().wrap(_keyData);
  }
}

class CipherlibUnwrapBenchmark extends SyncBenchmark {
  final Uint8List kek;
  final bool padded;
  late Uint8List wrapped;

  CipherlibUnwrapBenchmark(int keySize, this.padded)
      : kek = Uint8List.fromList(List.filled(keySize, 0x9f)),
        super('cipherlib');

  @override
  void setup() {
    final aes = AES(kek);
    wrapped = padded ? aes.kwp().wrap(_keyData) : aes.kw().wrap(_keyData);
  }

  @override
  Object? run() {
    final aes = AES(kek);
    return padded ? aes.kwp().unwrap(wrapped) : aes.kw().unwrap(wrapped);
  }
}

/// The table columns, one per operation.
const operations = ['Wrap', 'Unwrap'];

/// The key wrap suites, each with its rows for one operation (an index
/// into [operations]). Each run makes the AES object too, as a caller with
/// a key-encryption key in bytes does.
final Map<String, List<Benchmark> Function(int op)> wrapSuites = {
  for (final keySize in [16, 32])
    for (final padded in [false, true])
      'AES-${keySize * 8} / ${padded ? 'KWP' : 'KW'}': (op) => [
            op == 0
                ? CipherlibWrapBenchmark(keySize, padded)
                : CipherlibUnwrapBenchmark(keySize, padded),
          ],
};

Future<void> main(List<String> args) => microbench(args, () async {
      await measureTable<int>(
        'Key Wrap',
        [0, 1],
        (op) => operations[op],
        wrapSuites,
        metric: Metric.rate,
      );
    });
