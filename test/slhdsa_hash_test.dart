// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// Both twins of the SHAKE family of SLH-DSA, against the definitions of
// FIPS 205, section 11.1, computed here with hashlib's SHAKE256 over
// PK.seed, the 32-byte address and the input, and against each other. The
// web twin is exact on the VM too, so both run here; the rest of SLH-DSA
// runs on the VM twin in the VM tests and on the web twin on node and wasm.
@TestOn('vm')
library;

import 'dart:math' show Random;
import 'dart:typed_data';

import 'package:cipherlib/codecs.dart' show toHex;
import 'package:cipherlib/hashlib.dart' show Shake256;
import 'package:cipherlib/src/algorithms/slhdsa/hash.dart';
import 'package:cipherlib/src/algorithms/slhdsa/shake_32bit.dart' as web;
import 'package:cipherlib/src/algorithms/slhdsa/shake_64bit.dart' as vm;
import 'package:test/test.dart';

final random = Random(205);

Uint8List bytes(int n) =>
    Uint8List.fromList(List.generate(n, (_) => random.nextInt(256)));

int word() => random.nextInt(1 << 16) << 16 | random.nextInt(1 << 16);

/// `SHAKE256(parts, 8 * size)`
Uint8List shake(int size, List<List<int>> parts) =>
    Shake256(size).convert([for (final p in parts) ...p]).bytes;

/// An address (FIPS 205, section 4.2), field by field
class Address {
  final int layer = random.nextInt(256);
  final int treeHi = word();
  final int treeLo = word();
  final int type = random.nextInt(7);
  final int keyPair = word();
  final int word1 = word();
  int word2 = word();

  void apply($SlhHash hs) {
    hs.layer(layer);
    hs.tree(treeHi, treeLo);
    hs.type(type);
    hs.keyPair(keyPair);
    hs.word1(word1);
    hs.word2(word2);
  }

  /// The 32 bytes FIPS 205 hashes: the layer in 4 bytes, the tree in 12,
  /// then the type, the key pair and the two last words in 4 each
  Uint8List get encoded {
    final b = ByteData(32);
    b.setUint32(0, layer);
    b.setUint32(8, treeHi);
    b.setUint32(12, treeLo);
    b.setUint32(16, type);
    b.setUint32(20, keyPair);
    b.setUint32(24, word1);
    b.setUint32(28, word2);
    return b.buffer.asUint8List();
  }
}

void main() {
  for (final n in [16, 24, 32]) {
    group('SLH-DSA SHAKE twins, n = $n', () {
      late Uint8List seed;
      late List<$SlhHash> twins;

      setUp(() {
        seed = bytes(n);
        // PK.seed is read at an offset, as from a private key
        final key = Uint8List.fromList([...bytes(5), ...seed, ...bytes(3)]);
        twins = [vm.$SlhShake(n), web.$SlhShake(n)];
        for (final hs in twins) {
          hs.seed(key, 5);
        }
      });

      test('F is SHAKE256 of PK.seed, the address and the input', () {
        for (int round = 0; round < 50; round++) {
          final adrs = Address();
          final input = bytes(n + 9);
          final want = shake(n, [seed, adrs.encoded, input.sublist(4, 4 + n)]);
          for (final hs in twins) {
            final out = Uint8List(n + 6);
            adrs.apply(hs);
            hs.f(out, 3, input, 4);
            expect(toHex(out), toHex([0, 0, 0, ...want, 0, 0, 0]),
                reason: '${hs.runtimeType} [round: $round]');
          }
        }
      });

      test('F in place, as a chain step runs it', () {
        final adrs = Address();
        final input = bytes(n);
        final want = shake(n, [seed, adrs.encoded, input]);
        for (final hs in twins) {
          final buf = Uint8List.fromList(input);
          adrs.apply(hs);
          hs.f(buf, 0, buf, 0);
          expect(toHex(buf), toHex(want));
        }
      });

      test('a setter changes its field only', () {
        // every field set again, one at a time, in another order
        final a = Address();
        final b = Address();
        final input = bytes(n);
        final want = shake(n, [seed, b.encoded, input]);
        for (final hs in twins) {
          final out = Uint8List(n);
          a.apply(hs);
          hs.word2(b.word2);
          hs.keyPair(b.keyPair);
          hs.layer(b.layer);
          hs.word1(b.word1);
          hs.type(b.type);
          hs.tree(b.treeHi, b.treeLo);
          hs.f(out, 0, input, 0);
          expect(toHex(out), toHex(want), reason: '${hs.runtimeType}');
        }
      });

      test('chain applies F with the hash address counting up', () {
        for (int start = 0; start < 16; start++) {
          for (int steps = 0; start + steps < 16; steps += 1 + steps ~/ 3) {
            final adrs = Address();
            final input = bytes(n);
            var want = input;
            for (int i = start; i < start + steps; i++) {
              adrs.word2 = i;
              want = shake(n, [seed, adrs.encoded, want]);
            }
            for (final hs in twins) {
              final buf = Uint8List.fromList([7, 7, ...input, 9]);
              adrs.apply(hs);
              hs.chain(buf, 2, start, steps);
              expect(toHex(buf), toHex([7, 7, ...want, 9]),
                  reason: '${hs.runtimeType}, $steps steps from $start');
            }
          }
        }
      });

      test('H is SHAKE256 of PK.seed, the address and two values', () {
        for (int round = 0; round < 50; round++) {
          final adrs = Address();
          final l = bytes(n + 2);
          final r = bytes(n + 11);
          final want = shake(n, [
            seed,
            adrs.encoded,
            l.sublist(2),
            r.sublist(11),
          ]);
          for (final hs in twins) {
            final out = Uint8List(n + 1);
            adrs.apply(hs);
            hs.h(out, 1, l, 2, r, 11);
            expect(toHex(out), toHex([0, ...want]),
                reason: '${hs.runtimeType} [round: $round]');
          }
        }
      });

      test('H in place, over its left or its right input', () {
        final adrs = Address();
        final pair = bytes(n + n);
        final want = shake(n, [seed, adrs.encoded, pair]);
        for (final hs in twins) {
          adrs.apply(hs);
          final left = Uint8List.fromList(pair);
          hs.h(left, 0, left, 0, left, n);
          expect(toHex(left.sublist(0, n)), toHex(want));
          final right = Uint8List.fromList(pair);
          hs.h(right, n, right, 0, right, n);
          expect(toHex(right.sublist(n)), toHex(want));
        }
      });

      test('T_l is SHAKE256 of PK.seed, the address and l values', () {
        // 1 to 67 values: a WOTS+ key has 2 n + 3 and FORS up to 35 roots,
        // and the input passes one and many blocks of 136 bytes
        for (int l = 1; l <= 67; l++) {
          final adrs = Address();
          final input = bytes(l * n + 3);
          final want = shake(n, [seed, adrs.encoded, input.sublist(3)]);
          for (final hs in twins) {
            final out = Uint8List(n + 2);
            adrs.apply(hs);
            hs.t(out, 2, input, 3, l * n);
            expect(toHex(out), toHex([0, 0, ...want]),
                reason: '${hs.runtimeType}, $l values');
          }
        }
      });

      test('a hash after T_l starts from a clean state', () {
        final adrs = Address();
        final input = bytes(40 * n);
        final want = shake(n, [seed, adrs.encoded, input.sublist(0, n)]);
        for (final hs in twins) {
          final out = Uint8List(n);
          adrs.apply(hs);
          hs.t(out, 0, input, 0, 40 * n);
          hs.f(out, 0, input, 0);
          expect(toHex(out), toHex(want), reason: '${hs.runtimeType}');
        }
      });

      test('PRF_msg is SHAKE256 of SK.prf, opt_rand and the message', () {
        for (final size in [0, 1, 135, 136, 137, 500]) {
          final sk = bytes(4 * n);
          final optRand = bytes(n);
          final prefix = bytes(size % 7);
          final message = bytes(size);
          final want = shake(n, [
            sk.sublist(n, n + n),
            optRand,
            prefix,
            message,
          ]);
          for (final hs in twins) {
            final before = toHex(sk);
            expect(
                toHex(hs.prfMsg(sk, n, optRand, prefix, message)), toHex(want),
                reason: '${hs.runtimeType}, $size bytes');
            expect(toHex(hs.prfMsg(sk, n, optRand, prefix, message.toList())),
                toHex(want),
                reason: '${hs.runtimeType}, a plain list of $size bytes');
            expect(toHex(sk), before);
          }
        }
      });

      test('H_msg is SHAKE256 of R, the public key and the message', () {
        for (final size in [0, 1, 135, 136, 137, 500]) {
          for (final m in [30, 34, 39, 42, 47, 49]) {
            final sig = bytes(3 * n);
            final key = bytes(4 * n);
            final prefix = bytes(size % 5);
            final message = bytes(size);
            final want = shake(m, [
              sig.sublist(0, n),
              key.sublist(n + n),
              prefix,
              message,
            ]);
            for (final hs in twins) {
              expect(toHex(hs.hMsg(sig, key, n + n, prefix, message, m)),
                  toHex(want),
                  reason: '${hs.runtimeType}, $size bytes, m = $m');
              expect(
                  toHex(hs.hMsg(sig, key, n + n, prefix, message.toList(), m)),
                  toHex(want),
                  reason: '${hs.runtimeType}, a plain list, m = $m');
            }
          }
        }
      });

      test('F after PRF_msg and H_msg still hashes with PK.seed', () {
        final adrs = Address();
        final input = bytes(n);
        final want = shake(n, [seed, adrs.encoded, input]);
        for (final hs in twins) {
          final out = Uint8List(n);
          adrs.apply(hs);
          hs.prfMsg(bytes(4 * n), n, bytes(n), bytes(2), bytes(300));
          hs.hMsg(bytes(n), bytes(2 * n), 0, bytes(2), bytes(300), 47);
          hs.f(out, 0, input, 0);
          expect(toHex(out), toHex(want), reason: '${hs.runtimeType}');
        }
      });

      test('erase zeroes PK.seed and the address', () {
        // what F then hashes shows what the hasher still holds
        final input = bytes(n);
        final want = shake(n, [Uint8List(n + 32), input]);
        for (final hs in twins) {
          final out = Uint8List(n);
          Address().apply(hs);
          hs.f(out, 0, input, 0);
          hs.erase();
          hs.f(out, 0, input, 0);
          expect(toHex(out), toHex(want), reason: '${hs.runtimeType}');
        }
      });
    });
  }
}
