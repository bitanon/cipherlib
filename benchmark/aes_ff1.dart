// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:microbench/microbench.dart';

import '_common.dart';

/// The tweak of every call: 10 bytes, such as the clear digits of a card.
final Uint8List _tweak = Uint8List.fromList(List.filled(10, 0x2f));

// Neither PointyCastle nor cryptography has FF1.
class CipherlibBenchmark extends SyncBenchmark {
  final AESFF1 ff1;
  final bool back;
  late Uint8List input;

  /// Encrypts, or if [back] decrypts, [length] numerals of the [radix]
  /// under a key of [keySize] bytes, kept between runs as a tokenizing
  /// service keeps its key.
  CipherlibBenchmark(int keySize, int radix, int length, this.back)
      : ff1 = AES(Uint8List.fromList(List.filled(keySize, 0x9f)))
            .ff1(radix: radix),
        super('cipherlib') {
    input = Uint8List.fromList(List.generate(length, (i) => (i * 7) % radix));
  }

  @override
  void setup() {
    if (back) {
      input = ff1.encrypt(input, tweak: _tweak);
    }
  }

  @override
  Object? run() => back
      ? ff1.decrypt(input, tweak: _tweak)
      : ff1.encrypt(input, tweak: _tweak);
}

/// The table columns, one per operation.
const operations = ['Encrypt', 'Decrypt'];

/// The FF1 suites, each with its rows for one operation (an index into
/// [operations]): 6 digits, the middle of a card number; 16 digits, a whole
/// one; and 256 numerals of radix 256, a long input.
final Map<String, List<Benchmark> Function(int op)> ff1Suites = {
  for (final keySize in [16, 32])
    for (final (radix, length, label) in const [
      (10, 6, '6 digits'),
      (10, 16, '16 digits'),
      (256, 256, '256 bytes'),
    ])
      'AES-${keySize * 8} / FF1 / $label': (op) => [
            CipherlibBenchmark(keySize, radix, length, op == 1),
          ],
};

Future<void> main(List<String> args) => microbench(args, () async {
      await measureTable<int>(
        'Format-Preserving Encryption',
        [0, 1],
        (op) => operations[op],
        ff1Suites,
        metric: Metric.rate,
      );
    });
