// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// Both twins of the FrodoKEM products with the matrix A, against the
// definitions of the draft (sections 6.7.1 and 6.7.2 for A, computed here
// with AES-128 and SHAKE128 through the public API, and the products one
// number at a time) and against each other. The web twin is exact on the VM
// too, so both run here; the rest of FrodoKEM runs on the VM twin in the VM
// tests and on the web twin on node and wasm.
//
// https://datatracker.ietf.org/doc/draft-longa-cfrg-frodokem/
@TestOn('vm')
library;

import 'dart:math' show Random;
import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart' show AES, Padding;
import 'package:cipherlib/hashlib.dart' show Shake128;
import 'package:cipherlib/src/algorithms/frodokem/matrix_32bit.dart' as web;
import 'package:cipherlib/src/algorithms/frodokem/matrix_64bit.dart' as vm;
import 'package:test/test.dart';

/// The rows of A = Gen(seedA), each of [n] numbers.
List<Uint16List> matrix(int n, bool aes, List<int> seedA) {
  final rows = <Uint16List>[];
  final cipher = aes ? AES(seedA).ecb(padding: Padding.none) : null;
  for (int i = 0; i < n; ++i) {
    final Uint8List bytes;
    if (cipher != null) {
      // one block for each 8 columns: i || j || 0..., 16 bits each
      final blocks = Uint8List(n << 1);
      for (int j = 0; j < n; j += 8) {
        blocks[j << 1] = i;
        blocks[(j << 1) + 1] = i >>> 8;
        blocks[(j << 1) + 2] = j;
        blocks[(j << 1) + 3] = j >>> 8;
      }
      bytes = cipher.encrypt(blocks);
    } else {
      bytes = Shake128(n << 1).convert([i & 0xFF, i >>> 8, ...seedA]).bytes;
    }
    final row = Uint16List(n);
    for (int j = 0; j < n; ++j) {
      row[j] = bytes[j << 1] | (bytes[(j << 1) + 1] << 8);
    }
    rows.add(row);
  }
  return rows;
}

/// A S + E mod 2^16: n rows of 8, with S as 8 rows of n and E as n rows of 8
Uint16List mulAS(List<Uint16List> a, Int16List s, Int16List e, int n) {
  final out = Uint16List(n << 3);
  for (int i = 0; i < n; ++i) {
    for (int k = 0; k < 8; ++k) {
      int sum = e[(i << 3) + k];
      for (int j = 0; j < n; ++j) {
        sum += a[i][j] * s[k * n + j];
      }
      out[(i << 3) + k] = sum & 0xFFFF;
    }
  }
  return out;
}

/// S' A + E' mod 2^16: 8 rows of n, with S' and E' as 8 rows of n
Uint16List mulSA(List<Uint16List> a, Int16List s, Int16List e, int n) {
  final out = Uint16List(n << 3);
  for (int k = 0; k < 8; ++k) {
    for (int i = 0; i < n; ++i) {
      int sum = e[k * n + i];
      for (int j = 0; j < n; ++j) {
        sum += s[k * n + j] * a[j][i];
      }
      out[k * n + i] = sum & 0xFFFF;
    }
  }
  return out;
}

/// The samples to try: the name of each, and its number at an index. A
/// sample of the scheme is at most 12 either way.
Map<String, int Function(int i, int n)> patterns(Random random) => {
      'random': (i, n) => random.nextInt(25) - 12,
      'all 12': (i, n) => 12,
      'all -12': (i, n) => -12,
      // the two rows of a pair of the VM twin at opposite ends
      'rows 12 and -12': (i, n) => (i ~/ n).isEven ? 12 : -12,
      'rows -12 and 12': (i, n) => (i ~/ n).isEven ? -12 : 12,
      'columns 12 and -12': (i, n) => (i % n).isEven ? 12 : -12,
    };

void main() {
  final random = Random(0x46726f646f);

  /// Checks both products of both twins for one matrix and every pattern.
  void check(int n, bool aes, {int start = 0, List<String>? only}) {
    final seedA = Uint8List(start + 16 + 3);
    for (int i = 0; i < seedA.length; ++i) {
      seedA[i] = random.nextInt(256);
    }
    final a = matrix(n, aes, seedA.sublist(start, start + 16));
    final seedCopy = Uint8List.fromList(seedA);
    final all = patterns(random);
    for (final name in only ?? all.keys) {
      final pattern = all[name]!;
      final reason = '$n, ${aes ? 'AES' : 'SHAKE'}, $name';
      final s = Int16List(n << 3), e = Int16List(n << 3);
      for (int i = 0; i < s.length; ++i) {
        s[i] = pattern(i, n);
        e[i] = pattern(i + n, n);
      }
      final sCopy = Int16List.fromList(s), eCopy = Int16List.fromList(e);

      var expected = mulAS(a, s, e, n);
      var out = Uint16List(n << 3)..fillRange(0, n << 3, 0xA5A5);
      vm.$frodoMulAS(out, s, e, n, aes, seedA, start);
      expect(out, equals(expected), reason: 'A S + E on the VM, $reason');
      out = Uint16List(n << 3)..fillRange(0, n << 3, 0xA5A5);
      web.$frodoMulAS(out, s, e, n, aes, seedA, start);
      expect(out, equals(expected), reason: 'A S + E on the web, $reason');

      expected = mulSA(a, s, e, n);
      out = Uint16List(n << 3)..fillRange(0, n << 3, 0xA5A5);
      vm.$frodoMulSA(out, s, e, n, aes, seedA, start);
      expect(out, equals(expected), reason: "S' A + E' on the VM, $reason");
      out = Uint16List(n << 3)..fillRange(0, n << 3, 0xA5A5);
      web.$frodoMulSA(out, s, e, n, aes, seedA, start);
      expect(out, equals(expected), reason: "S' A + E' on the web, $reason");

      expect(s, equals(sCopy), reason: 'the samples stay, $reason');
      expect(e, equals(eCopy), reason: 'the errors stay, $reason');
    }
    expect(seedA, equals(seedCopy), reason: 'seedA stays');
  }

  group('FrodoKEM products match the draft', () {
    for (final n in [640, 976, 1344]) {
      test('n = $n with AES-128', () => check(n, true));
      test('n = $n with SHAKE128', () => check(n, false));
    }

    // The sizes around a block of SHAKE128, 84 numbers, and around the
    // high byte of an AES column, 256 numbers
    test('small sizes', () {
      for (final n in [8, 16, 80, 88, 168, 176, 248, 256, 264, 512, 520]) {
        check(n, true, only: ['random', 'rows 12 and -12']);
        check(n, false, only: ['random', 'rows -12 and 12']);
      }
    });

    test('seedA at an offset', () {
      for (final start in [1, 2, 3, 5, 8]) {
        check(48, true, start: start, only: ['random']);
        check(48, false, start: start, only: ['random']);
      }
    });
  });

  // The VM twin reads and writes without bounds checks, so each product
  // checks its sizes once
  group('FrodoKEM products rejection', () {
    final seedA = Uint8List(16);
    final products = <String,
        void Function(
            Uint16List, Int16List, Int16List, int, bool, Uint8List, int)>{
      'A S + E on the VM': vm.$frodoMulAS,
      'A S + E on the web': web.$frodoMulAS,
      "S' A + E' on the VM": vm.$frodoMulSA,
      "S' A + E' on the web": web.$frodoMulSA,
    };

    for (final entry in products.entries) {
      test(entry.key, () {
        final product = entry.value;
        void refuses(int n, int out, int s, int e) {
          for (final aes in [true, false]) {
            expect(
              () => product(Uint16List(out), Int16List(s), Int16List(e), n, aes,
                  seedA, 0),
              throwsA(isA<ArgumentError>().having(
                (error) => error.toString(),
                'text',
                'Invalid argument (n): '
                    'the matrices must have 8 n numbers: $n',
              )),
              reason: '$n, $out, $s, $e',
            );
          }
        }

        refuses(0, 0, 0, 0);
        refuses(-8, 64, 64, 64);
        refuses(12, 96, 96, 96);
        refuses(4, 32, 32, 32);
        refuses(16, 127, 128, 128);
        refuses(16, 129, 128, 128);
        refuses(16, 128, 127, 128);
        refuses(16, 128, 136, 128);
        refuses(16, 128, 128, 120);
        refuses(16, 128, 128, 129);
        // a row index is 16 bits of a block
        refuses(0x10000, 0x80000, 0x80000, 0x80000);
        // the sizes of n = 8 pass
        product(
            Uint16List(64), Int16List(64), Int16List(64), 8, true, seedA, 0);
      });
    }
  });
}
