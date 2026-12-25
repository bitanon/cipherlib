// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The hash kernels of XMSS against the definitions of RFC 8391 (section
// 5.1, Algorithms 2, 7 and 14) and NIST SP 800-208 (section 5), computed
// here with SHA-256 and SHAKE256 of hashlib over the whole input, for both
// twins of each family. A web twin is exact on the VM too, so both run
// here; the rest of XMSS runs on the VM twin in the VM tests and on the web
// twin on node and wasm.
//
// https://www.rfc-editor.org/rfc/rfc8391
// https://csrc.nist.gov/pubs/sp/800/208/final
@TestOn('vm')
library;

import 'dart:math' show Random;
import 'dart:typed_data';

import 'package:cipherlib/hashlib.dart' show Shake256, sha256;
import 'package:cipherlib/src/algorithms/xmss/hash.dart';
import 'package:cipherlib/src/algorithms/xmss/sha256_32bit.dart' as web;
import 'package:cipherlib/src/algorithms/xmss/sha256_64bit.dart' as vm;
import 'package:cipherlib/src/algorithms/xmss/shake_32bit.dart' as web;
import 'package:cipherlib/src/algorithms/xmss/shake_64bit.dart' as vm;
import 'package:test/test.dart';

final random = Random(8391);

Uint8List bytes(int n) {
  final out = Uint8List(n);
  for (int i = 0; i < n; ++i) {
    out[i] = random.nextInt(256);
  }
  return out;
}

/// A word of 32 bits, with the top bit set in half of them.
int word() => random.nextInt(1 << 32);

List<int> u32(int v) => [v >>> 24, (v >>> 16) & 255, (v >>> 8) & 255, v & 255];

/// The functions of one family by their definitions, over the whole input.
class Family {
  const Family(this.shake, this.n);

  final bool shake;
  final int n;

  String get name => '${shake ? 'SHAKE256' : 'SHA-256'}/${n << 3}';

  /// The first [n] bytes of SHA-256, or SHAKE256 with an output of [n].
  Uint8List hash(List<int> input) => shake
      ? Shake256(n).convert(input).bytes
      : sha256.convert(input).bytes.sublist(0, n);

  /// `toByte(x, 32)` with hash values of 32 bytes and `toByte(x, 4)` with 24.
  List<int> domain(int x) => [...List.filled(n == 32 ? 31 : 3, 0), x];

  /// PRF of [seed] and the 8 words of an address.
  Uint8List prf(List<int> seed, List<int> address) => hash([
        ...domain(3),
        ...seed,
        for (final w in address) ...u32(w),
      ]);

  /// One step of a chain: F of a key and the [value] under a mask, where
  /// [address] is the first 7 words of both.
  Uint8List f(List<int> seed, List<int> address, List<int> value) {
    final mask = prf(seed, [...address, 1]);
    return hash([
      ...domain(0),
      ...prf(seed, [...address, 0]),
      for (int i = 0; i < n; ++i) value[i] ^ mask[i],
    ]);
  }

  /// The randomized hash of two nodes: H of a key and each under a mask.
  Uint8List h(
    List<int> seed,
    List<int> address,
    List<int> left,
    List<int> right,
  ) {
    final m0 = prf(seed, [...address, 1]);
    final m1 = prf(seed, [...address, 2]);
    return hash([
      ...domain(1),
      ...prf(seed, [...address, 0]),
      for (int i = 0; i < n; ++i) left[i] ^ m0[i],
      for (int i = 0; i < n; ++i) right[i] ^ m1[i],
    ]);
  }

  /// The two kernels, by name.
  Map<String, $XmssHash Function()> get kernels => shake
      ? {
          'the VM twin': () => vm.$XmssShake(n),
          'the web twin': () => web.$XmssShake(n),
        }
      : {
          'the VM twin': () => vm.$XmssSha256(n),
          'the web twin': () => web.$XmssSha256(n),
        };
}

void main() {
  for (final family in const [
    Family(false, 32),
    Family(false, 24),
    Family(true, 32),
    Family(true, 24),
  ]) {
    final n = family.n;
    family.kernels.forEach((name, create) {
      group('XMSS hash of ${family.name}, $name,', () {
        test('a chain is its steps, one F each', () {
          for (final range in const [
            [0, 1],
            [0, 15],
            [3, 15],
            [14, 15],
            [7, 7],
            [15, 15],
          ]) {
            final key = bytes(n + 9);
            final seed = key.sublist(9);
            final tree = [word() & 15, word(), word()];
            final leaf = word();
            final i = random.nextInt(67);
            final offset = random.nextInt(9);
            final buf = bytes(n + 16);
            final before = Uint8List.fromList(buf);
            var want = buf.sublist(offset, offset + n);
            for (int j = range[0]; j < range[1]; ++j) {
              want = family.f(seed, [...tree, 0, leaf, i, j], want);
            }
            final h = create()
              ..start(key, 9)
              ..tree(tree[0], tree[1], tree[2]);
            // from one list to another, which leaves the first as it was
            final at = random.nextInt(9);
            final out = bytes(n + 16);
            final outBefore = Uint8List.fromList(out);
            h.chain(out, at, buf, offset, leaf, i, range[0], range[1]);
            expect(out.sublist(at, at + n), want,
                reason: 'steps ${range[0]} to ${range[1]} of value $i');
            expect(buf, before);
            expect(out.sublist(0, at), outBefore.sublist(0, at));
            expect(out.sublist(at + n), outBefore.sublist(at + n));
            // and in place: nothing else of the buffer changes
            h.chain(buf, offset, buf, offset, leaf, i, range[0], range[1]);
            expect(buf.sublist(offset, offset + n), want,
                reason: 'steps ${range[0]} to ${range[1]} of value $i');
            expect(buf.sublist(0, offset), before.sublist(0, offset));
            expect(buf.sublist(offset + n), before.sublist(offset + n));
          }
        });

        test('a node is H of the two, of either type', () {
          for (final type in const [1, 2]) {
            final key = bytes(n);
            final tree = [word() & 15, word(), word()];
            final address = [...tree, type, word(), word() & 31, word()];
            final a = bytes(n + 12);
            final b = bytes(n + 12);
            final l = random.nextInt(13);
            final r = random.nextInt(13);
            final want = family.h(
              key,
              address,
              a.sublist(l, l + n),
              b.sublist(r, r + n),
            );
            final h = create()
              ..start(key, 0)
              ..tree(tree[0], tree[1], tree[2]);
            void node(Uint8List out, int o, Uint8List left, Uint8List right) {
              h.node(out, o, left, l, right, r, type, address[4], address[5],
                  address[6]);
            }

            // into a third list, which leaves the two as they were
            final out = bytes(n + 9);
            final outBefore = Uint8List.fromList(out);
            final aBefore = Uint8List.fromList(a);
            final bBefore = Uint8List.fromList(b);
            node(out, 4, a, b);
            expect(out.sublist(4, 4 + n), want, reason: 'type $type');
            expect(out.sublist(0, 4), outBefore.sublist(0, 4));
            expect(out.sublist(4 + n), outBefore.sublist(4 + n));
            expect(a, aBefore);
            expect(b, bBefore);
            // over the left node, then over the right one
            final left = Uint8List.fromList(a);
            node(left, l, left, b);
            expect(left.sublist(l, l + n), want, reason: 'type $type');
            expect(left.sublist(0, l), a.sublist(0, l));
            expect(left.sublist(l + n), a.sublist(l + n));
            final right = Uint8List.fromList(b);
            node(right, r, a, right);
            expect(right.sublist(r, r + n), want, reason: 'type $type');
            expect(right.sublist(0, r), b.sublist(0, r));
            expect(right.sublist(r + n), b.sublist(r + n));
          }
        });

        test('two nodes of one list give the first of them', () {
          // the step of an L-tree: nodes 2i and 2i + 1 make node i
          final key = bytes(n);
          final t = bytes(4 * n);
          final want = [
            ...family.h(key, [3, 0, 9, 1, 5, 0, 0], t.sublist(0, n),
                t.sublist(n, 2 * n)),
            ...family.h(key, [3, 0, 9, 1, 5, 0, 1], t.sublist(2 * n, 3 * n),
                t.sublist(3 * n)),
          ];
          final h = create()
            ..start(key, 0)
            ..tree(3, 0, 9);
          h.node(t, 0, t, 0, t, n, 1, 5, 0, 0);
          h.node(t, n, t, 2 * n, t, 3 * n, 1, 5, 0, 1);
          expect(t.sublist(0, 2 * n), want);
        });

        test('the hash of a message, of every list type', () {
          final seed = bytes(n);
          final h = create()..start(seed, 0);
          for (final len in [0, 1, 7, 8, 31, 32, 39, 40, 64, 136, 137, 1000]) {
            final idxLen = const [4, 3, 5, 8][len & 3];
            final sig = bytes(idxLen + n + 5);
            final key = bytes(4 + 2 * n);
            final message = bytes(len + 6);
            final start = random.nextInt(4);
            final want = family.hash([
              ...family.domain(2),
              ...sig.sublist(idxLen, idxLen + n),
              ...key.sublist(4, 4 + n),
              ...List.filled(n - idxLen, 0),
              ...sig.sublist(0, idxLen),
              ...message.sublist(start, start + len),
            ]);
            for (final input in <List<int>>[
              message,
              List<int>.of(message),
              List<int>.unmodifiable(message),
            ]) {
              final out = Uint8List(n + 2);
              h.message(out, sig, idxLen, key, input, start, start + len);
              expect(out.sublist(0, n), want,
                  reason: '$len bytes of ${input.runtimeType}');
              expect(out.sublist(n), [0, 0]);
            }
          }
        });

        test('every kind of hash in turn, under each new SEED and tree', () {
          final h = create();
          for (int round = 0; round < 2; ++round) {
            final key = bytes(n);
            h.start(key, 0);
            for (int turn = 0; turn < 2; ++turn) {
              final tree = [turn, word(), word()];
              h.tree(tree[0], tree[1], tree[2]);
              final sig = bytes(4 + n);
              final pk = bytes(4 + n);
              final value = bytes(n);
              final other = bytes(n);
              final out = Uint8List(n);
              h.message(out, sig, 4, pk, value, 0, n);
              expect(
                out,
                family.hash([
                  ...family.domain(2),
                  ...sig.sublist(4),
                  ...pk.sublist(4),
                  ...List.filled(n - 4, 0),
                  ...sig.sublist(0, 4),
                  ...value,
                ]),
              );
              h.chain(out, 0, value, 0, 77, turn, 14, 15);
              expect(out, family.f(key, [...tree, 0, 77, turn, 14], value));
              h.node(out, 0, value, 0, other, 0, 2, 0, turn, 6);
              expect(
                  out, family.h(key, [...tree, 2, 0, turn, 6], value, other));
              h.chain(out, 0, value, 0, 78, 66, 0, 2);
              expect(
                out,
                family.f(key, [...tree, 0, 78, 66, 1],
                    family.f(key, [...tree, 0, 78, 66, 0], value)),
              );
            }
          }
        });
      });
    });
  }
}
