// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The hash kernels of LMS against the definitions of RFC 8554 (Algorithms
// 4b and 6a), computed here with SHA-256 and SHAKE256 of hashlib over the
// whole input, for both twins of each family. A web twin is exact on the VM
// too, so both run here; the rest of LMS runs on the VM twin
// in the VM tests and on the web twin on node and wasm.
//
// https://www.rfc-editor.org/rfc/rfc8554
// https://www.rfc-editor.org/rfc/rfc9858
@TestOn('vm')
library;

import 'dart:math' show Random;
import 'dart:typed_data';

import 'package:cipherlib/hashlib.dart' show Shake256, sha256;
import 'package:cipherlib/src/algorithms/lms/hash.dart';
import 'package:cipherlib/src/algorithms/lms/sha256_32bit.dart' as web;
import 'package:cipherlib/src/algorithms/lms/sha256_64bit.dart' as vm;
import 'package:cipherlib/src/algorithms/lms/shake_32bit.dart' as web;
import 'package:cipherlib/src/algorithms/lms/shake_64bit.dart' as vm;
import 'package:test/test.dart';

final random = Random(8554);

Uint8List bytes(int n) {
  final out = Uint8List(n);
  for (int i = 0; i < n; ++i) {
    out[i] = random.nextInt(256);
  }
  return out;
}

/// H of a family over the whole [input]: the first [n] bytes of SHA-256, or
/// SHAKE256 with an output of [n] bytes.
Uint8List hash(bool shake, int n, List<int> input) => shake
    ? Shake256(n).convert(input).bytes
    : sha256.convert(input).bytes.sublist(0, n);

List<int> u32(int v) => [v >>> 24, (v >>> 16) & 255, (v >>> 8) & 255, v & 255];

List<int> u16(int v) => [(v >>> 8) & 255, v & 255];

/// The two kernels of each family, by name.
Map<String, $LmsHash Function()> kernels(bool shake, int n) => shake
    ? {
        'the VM twin': () => vm.$LmsShake(n),
        'the web twin': () => web.$LmsShake(n),
      }
    : {
        'the VM twin': () => vm.$LmsSha256(n),
        'the web twin': () => web.$LmsSha256(n),
      };

void main() {
  for (final shake in [false, true]) {
    for (final n in [32, 24]) {
      final family = '${shake ? 'SHAKE256' : 'SHA-256'}/${n << 3}';
      kernels(shake, n).forEach((name, create) {
        group('LMS hash of $family, $name,', () {
          test('a chain is its steps, one hash each', () {
            for (final range in const [
              [0, 1],
              [0, 3],
              [1, 3],
              [2, 15],
              [7, 15],
              [0, 255],
              [128, 255],
              [254, 255],
              [3, 3],
              [255, 255],
            ]) {
              final key = bytes(40);
              final q = random.nextInt(1 << 25);
              final i = random.nextInt(265);
              final offset = random.nextInt(9);
              final buf = bytes(n + 16);
              final value = buf.sublist(offset, offset + n);
              final before = Uint8List.fromList(buf);
              final id = key.sublist(5, 21);
              var want = value;
              for (int j = range[0]; j < range[1]; ++j) {
                want =
                    hash(shake, n, [...id, ...u32(q), ...u16(i), j, ...want]);
              }
              final h = create()..start(key, 5, q);
              // from one list to another, which leaves the first as it was
              final at = random.nextInt(9);
              final out = bytes(n + 16);
              final outBefore = Uint8List.fromList(out);
              h.chain(out, at, buf, offset, i, range[0], range[1]);
              expect(out.sublist(at, at + n), want,
                  reason: 'steps ${range[0]} to ${range[1]} of element $i');
              expect(buf, before);
              expect(out.sublist(0, at), outBefore.sublist(0, at));
              expect(out.sublist(at + n), outBefore.sublist(at + n));
              // and in place: nothing else of the buffer changes
              h.chain(buf, offset, buf, offset, i, range[0], range[1]);
              expect(buf.sublist(offset, offset + n), want,
                  reason: 'steps ${range[0]} to ${range[1]} of element $i');
              expect(buf.sublist(0, offset), before.sublist(0, offset));
              expect(buf.sublist(offset + n), before.sublist(offset + n));
            }
          });

          test('chains follow one another on one kernel', () {
            final key = bytes(16);
            final h = create()..start(key, 0, 0xFFFFFFFF);
            final buf = bytes(3 * n);
            final want = <int>[];
            for (int i = 0; i < 3; ++i) {
              var v = buf.sublist(i * n, i * n + n);
              for (int j = 250 + i; j < 255; ++j) {
                v = hash(shake, n,
                    [...key, ...u32(0xFFFFFFFF), ...u16(256 + i), j, ...v]);
              }
              want.addAll(v);
            }
            for (int i = 0; i < 3; ++i) {
              h.chain(buf, i * n, buf, i * n, 256 + i, 250 + i, 255);
            }
            expect(buf, want);
          });

          test('a tagged hash, at every length around a block', () {
            final key = bytes(16);
            final h = create()..start(key, 0, 77);
            for (final len in [
              0, 1, 24, 32, 41, 42, 43, 48, 64, 105, 106, 107, 113, 114, //
              115, 136, 249, 250, 251, 272, 640, 1088, 5000, 8480,
            ]) {
              for (final d in const [0x8080, 0x8282, 0x8383]) {
                final r = random.nextInt(1 << 26);
                final offset = random.nextInt(9);
                final inp = bytes(len + 16);
                final out = bytes(n + 9);
                final before = Uint8List.fromList(out);
                h.tagged(out, 5, r, d, inp, offset, len);
                expect(
                  out.sublist(5, 5 + n),
                  hash(shake, n, [
                    ...key,
                    ...u32(r),
                    ...u16(d),
                    ...inp.sublist(offset, offset + len),
                  ]),
                  reason: '$len bytes',
                );
                expect(out.sublist(0, 5), before.sublist(0, 5));
                expect(out.sublist(5 + n), before.sublist(5 + n));
              }
            }
          });

          test('a tagged hash may write over its input', () {
            final key = bytes(16);
            final h = create()..start(key, 0, 3);
            final t = bytes(n);
            final want =
                hash(shake, n, [...key, ...u32(35), ...u16(0x8282), ...t]);
            h.tagged(t, 0, 35, 0x8282, t, 0, n);
            expect(t, want);
          });

          test('the hash of a message, of every list type', () {
            final key = bytes(30);
            final q = random.nextInt(1 << 25);
            final h = create()..start(key, 14, q);
            final id = key.sublist(14, 30);
            for (final len in [0, 1, 9, 10, 41, 42, 55, 64, 113, 200, 1000]) {
              final sig = bytes(n + 20);
              final c = random.nextInt(20);
              final message = bytes(len + 6);
              final start = random.nextInt(4);
              final want = hash(shake, n, [
                ...id,
                ...u32(q),
                0x81,
                0x81,
                ...sig.sublist(c, c + n),
                ...message.sublist(start, start + len),
              ]);
              for (final input in <List<int>>[
                message,
                List<int>.of(message),
                List<int>.unmodifiable(message),
              ]) {
                final out = Uint8List(n + 2);
                h.message(out, sig, c, input, start, start + len);
                expect(out.sublist(0, n), want,
                    reason: '$len bytes of ${input.runtimeType}');
                expect(out.sublist(n), [0, 0]);
              }
            }
          });

          test('every kind of hash in turn on one kernel', () {
            final key = bytes(16);
            final h = create()..start(key, 0, 9);
            final sig = bytes(n);
            final value = bytes(n);
            final qc = Uint8List(n + 2);
            for (int round = 0; round < 3; ++round) {
              h.message(qc, sig, 0, value, 0, n);
              expect(
                qc.sublist(0, n),
                hash(shake, n,
                    [...key, ...u32(9), 0x81, 0x81, ...sig, ...value]),
              );
              final v = Uint8List.fromList(value);
              h.chain(v, 0, v, 0, round, 254, 255);
              expect(
                v,
                hash(shake, n,
                    [...key, ...u32(9), ...u16(round), 254, ...value]),
              );
              final t = Uint8List(n);
              h.tagged(t, 0, 9, 0x8080, value, 0, n);
              expect(
                t,
                hash(shake, n, [...key, ...u32(9), ...u16(0x8080), ...value]),
              );
            }
          });

          test('a new start replaces the identifier and the leaf', () {
            final h = create();
            for (int round = 0; round < 3; ++round) {
              final key = bytes(16);
              final q = random.nextInt(1 << 25);
              final value = bytes(n);
              h.start(key, 0, q);
              final v = Uint8List.fromList(value);
              h.chain(v, 0, v, 0, 1, 0, 1);
              expect(v,
                  hash(shake, n, [...key, ...u32(q), ...u16(1), 0, ...value]));
            }
          });
        });
      });
    }
  }
}
