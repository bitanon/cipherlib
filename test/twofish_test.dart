// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:async';
import 'dart:convert' show ChunkedConversionSink, Converter;
import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';
import 'package:test/test.dart';

import 'utils.dart';

import 'fixtures/twofish_vectors.dart';

/// [message] cut into chunks of the [sizes], used in turn
List<List<int>> chunked(List<int> message, List<int> sizes) {
  final chunks = <List<int>>[];
  for (int i = 0, k = 0; i < message.length; ++k) {
    final end = i + sizes[k % sizes.length];
    final stop = end < message.length ? end : message.length;
    chunks.add(message.sublist(i, stop));
    i = stop;
  }
  return chunks;
}

/// [chunks] through [converter] as a stream, one list per output chunk
Future<List<Uint8List>> transform(
  Converter<List<int>, Uint8List> converter,
  List<List<int>> chunks,
) =>
    Stream<List<int>>.fromIterable(chunks).transform(converter).toList();

/// [chunks] through [converter] as a stream, joined
Future<List<int>> joined(
  Converter<List<int>, Uint8List> converter,
  List<List<int>> chunks,
) async =>
    (await transform(converter, chunks)).expand<int>((c) => c).toList();

void main() {
  final key = Uint8List(32);
  final iv = Uint8List(16);
  final input = Uint8List(64);

  group('Twofish parameters', () {
    test('name', () {
      final tf = Twofish(key);
      expect(tf.ecb(padding: Padding.none).name, 'Twofish/ECB/NoPadding');
      expect(tf.ecb(padding: Padding.ansi).name, 'Twofish/ECB/ANSI');
      expect(tf.ecb(padding: Padding.byte).name, 'Twofish/ECB/Byte');
      expect(tf.ecb().name, 'Twofish/ECB/PKCS7');
      expect(tf.cbc().name, 'Twofish/CBC/PKCS7');
      expect(tf.cbc(padding: Padding.zero).name, 'Twofish/CBC/Zero');
      expect(tf.ctr().name, 'Twofish/CTR/NoPadding');
    });

    test('padding and counterBits', () {
      final tf = Twofish(key);
      expect(tf.ecb().padding, Padding.pkcs7);
      expect(tf.ecb(padding: Padding.none).padding, Padding.none);
      expect(tf.cbc().padding, Padding.pkcs7);
      expect(tf.cbc(padding: Padding.byte).padding, Padding.byte);
      expect(tf.ctr().counterBits, 64);
      expect(tf.ctr(counterBits: 100).counterBits, 100);
    });

    test('accepts empty message', () {
      final tf = Twofish(key);
      expect(tf.ecb(padding: Padding.none).encrypt([]), isEmpty);
      expect(tf.cbc(padding: Padding.none).encrypt([], iv: iv), isEmpty);
      expect(tf.ctr().encrypt([], iv: iv), isEmpty);
      expect(tf.ecb(padding: Padding.none).decrypt([]), isEmpty);
      expect(tf.cbc(padding: Padding.none).decrypt([], iv: iv), isEmpty);
      expect(tf.ctr().decrypt([], iv: iv), isEmpty);
    });

    test('pads an empty message to one block', () {
      final ecb = Twofish(key).ecb();
      final cipherText = ecb.encrypt([]);
      expect(cipherText, hasLength(16));
      expect(ecb.decrypt(cipherText), isEmpty);
      expect(
        () => ecb.decrypt([]),
        throwsWith<StateError>('Bad state: Invalid padding'),
      );
    });
  });

  // https://www.schneier.com/code/ecb_ival.txt
  group('Twofish known answers: Twofish ECB known-answer tables', () {
    for (final (bits, vectors) in [
      (128, twofishEcb128Vectors),
      (192, twofishEcb192Vectors),
      (256, twofishEcb256Vectors),
    ]) {
      test('$bits-bit keys', () {
        for (final item in vectors) {
          final tf = Twofish(fromHex(item["key"]!)).ecb(padding: Padding.none);
          final plain = fromHex(item["plain"]!);
          final cipher = fromHex(item["cipher"]!);
          expect(toHex(tf.encrypt(plain), upper: true), equals(item["cipher"]),
              reason: '[key: ${item["key"]}]');
          expect(toHex(tf.decrypt(cipher), upper: true), equals(item["plain"]),
              reason: '[key: ${item["key"]}]');
        }
      });
    }
  });

  group('Twofish round trip', () {
    test('encrypt <-> decrypt (ECB)', () {
      for (int j = 0; j < 100; ++j) {
        final tf = Twofish(randomBytes([16, 24, 32][j % 3])).ecb();
        final inp = randomBytes(j);
        expect(toHex(tf.decrypt(tf.encrypt(inp))), equals(toHex(inp)),
            reason: '[size: $j]');
      }
    });
    test('encrypt <-> decrypt (CBC)', () {
      for (int j = 0; j < 100; ++j) {
        final tf = Twofish(randomBytes([16, 24, 32][j % 3])).cbc();
        final iv = randomBytes(16);
        final inp = randomBytes(j);
        expect(toHex(tf.decrypt(tf.encrypt(inp, iv: iv), iv: iv)),
            equals(toHex(inp)),
            reason: '[size: $j]');
      }
    });
    test('encrypt <-> decrypt (CTR)', () {
      for (int j = 0; j < 100; ++j) {
        final tf = Twofish(randomBytes([16, 24, 32][j % 3])).ctr();
        final iv = randomBytes(16);
        final inp = randomBytes(j);
        expect(toHex(tf.decrypt(tf.encrypt(inp, iv: iv), iv: iv)),
            equals(toHex(inp)),
            reason: '[size: $j]');
      }
    });
    test('every padding (ECB and CBC)', () {
      final tf = Twofish(randomBytes(16));
      final iv = randomBytes(16);
      // PKCS#5 is defined for 8-byte blocks only
      for (final padding in [Padding.byte, Padding.ansi, Padding.pkcs7]) {
        for (int j = 0; j < 40; ++j) {
          final inp = randomBytes(j);
          final ecb = tf.ecb(padding: padding);
          final cbc = tf.cbc(padding: padding);
          expect(ecb.decrypt(ecb.encrypt(inp)), equals(inp),
              reason: '[${padding.name}, size: $j]');
          expect(cbc.decrypt(cbc.encrypt(inp, iv: iv), iv: iv), equals(inp),
              reason: '[${padding.name}, size: $j]');
        }
      }
    });
  });

  group('Twofish counter', () {
    // CTR keystream blocks must match the ECB encryption of counter blocks
    test('carry crosses the 32, 64, and 96-bit boundaries', () {
      final tf = Twofish(randomBytes(16));
      final iv = fromHex('00000000FFFFFFFFFFFFFFFFFFFFFFFF');
      final ecb = tf.ecb(padding: Padding.none);
      final k0 = ecb.encrypt(fromHex('00000000FFFFFFFFFFFFFFFFFFFFFFFF'));
      final k1 = ecb.encrypt(fromHex('00000001000000000000000000000000'));
      final out = tf.ctr(counterBits: 128).encrypt(Uint8List(32), iv: iv);
      expect(toHex(out), equals(toHex([...k0, ...k1])));
    });

    test('carry is discarded beyond 72 counter bits', () {
      final tf = Twofish(randomBytes(16));
      final iv = fromHex('FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF');
      final ecb = tf.ecb(padding: Padding.none);
      final k0 = ecb.encrypt(fromHex('FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF'));
      final k1 = ecb.encrypt(fromHex('FFFFFFFFFFFFFF000000000000000000'));
      final out = tf.ctr(counterBits: 72).encrypt(Uint8List(32), iv: iv);
      expect(toHex(out), equals(toHex([...k0, ...k1])));
    });

    test('takes up to 2^counterBits blocks, wherever the counter starts', () {
      final tf = Twofish(randomBytes(16));
      final ecb = tf.ecb(padding: Padding.none);
      for (final bits in [1, 2, 3, 5]) {
        final ctr = tf.ctr(counterBits: bits);
        final blocks = 1 << bits;
        for (final start in [0, blocks - 1]) {
          final iv = Uint8List(16)..[15] = 0xA0 | start;
          final out = ctr.encrypt(Uint8List(16 * blocks), iv: iv);
          // every counter value once: the keystream never repeats
          final expected = [
            for (int j = 0; j < blocks; ++j)
              ...ecb.encrypt(
                Uint8List(16)..[15] = (0xA0 | ((start + j) % blocks)),
              ),
          ];
          expect(out, equals(expected), reason: '[bits: $bits]');
          final message = 'longer than 2^$bits blocks of the counter';
          expect(
            () => ctr.encrypt(Uint8List(16 * blocks + 1), iv: iv),
            throwsWith<ArgumentError>(
              'Invalid argument (message): $message: ${16 * blocks + 1}',
            ),
          );
        }
      }
    });

    test('a stream stops at the limit, before any of the chunk', () async {
      final ctr = Twofish(randomBytes(16)).ctr(counterBits: 2);
      final out = <int>[];
      final sink = ctr.encryptor(iv: Uint8List(16)).startChunkedConversion(
            ChunkedConversionSink<Uint8List>.withCallback(
              (chunks) => out.addAll(chunks.expand((c) => c)),
            ),
          );
      sink.add(Uint8List(40));
      sink.add(Uint8List(24));
      expect(
        () => sink.add(Uint8List(1)),
        throwsWith<ArgumentError>(
          'Invalid argument (message): '
          'longer than 2^2 blocks of the counter: 65',
        ),
      );
      sink.close();
      expect(out, hasLength(64));
    });
  });

  group('Twofish paths agree', () {
    final tf = Twofish(randomBytes(16));
    final iv = randomBytes(16);
    final message = randomBytes(337);
    final whole = message.sublist(0, 336);
    final sizes = [1, 2, 3, 5, 17, 40, 64, 100];

    for (final padding in [Padding.pkcs7, Padding.none]) {
      final m = padding == Padding.none ? whole : message;
      test('stream == encrypt (ECB, ${padding.name})', () async {
        final ecb = tf.ecb(padding: padding);
        final cipherText = ecb.encrypt(m);
        expect(await joined(ecb.encryptor(), chunked(m, sizes)),
            equals(cipherText));
        expect(await joined(ecb.decryptor(), chunked(cipherText, sizes)),
            equals(m));
      });

      test('stream == encrypt (CBC, ${padding.name})', () async {
        final cbc = tf.cbc(padding: padding);
        final cipherText = cbc.encrypt(m, iv: iv);
        expect(await joined(cbc.encryptor(iv: iv), chunked(m, sizes)),
            equals(cipherText));
        expect(await joined(cbc.decryptor(iv: iv), chunked(cipherText, sizes)),
            equals(m));
      });
    }

    test('stream == encrypt (CTR)', () async {
      final ctr = tf.ctr();
      final cipherText = ctr.encrypt(message, iv: iv);
      for (final sizes in [
        sizes,
        [16, 32, 64],
        [4, 12, 20],
        [7],
      ]) {
        expect(await joined(ctr.encryptor(iv: iv), chunked(message, sizes)),
            equals(cipherText),
            reason: '$sizes');
        expect(await joined(ctr.decryptor(iv: iv), chunked(cipherText, sizes)),
            equals(message),
            reason: '$sizes');
      }
    });

    test('one output chunk per input chunk that completes a block', () async {
      final ecb = tf.ecb();
      final m = randomBytes(96);
      final cipherText = ecb.encrypt(m);
      // 32 | 5 + 11 | 48 | the pad
      final out = await transform(ecb.encryptor(), chunked(m, [32, 5, 11, 48]));
      expect(out.map((c) => c.length), equals([32, 16, 48, 16]));
      // the last block waits for the end, and is all pad here
      final back = await transform(
          ecb.decryptor(), chunked(cipherText, [32, 5, 11, 64]));
      expect(back.map((c) => c.length), equals([16, 16, 64]));
      final ctr = tf.ctr();
      final ks = await transform(ctr.encryptor(iv: iv), chunked(m, [3, 29]));
      expect(ks.map((c) => c.length), equals([3, 29, 3, 29, 3, 29]));
    });

    test('output chunks are independent lists', () async {
      final ecb = tf.ecb(padding: Padding.none);
      final m = randomBytes(64);
      final chunks = await transform(ecb.encryptor(), chunked(m, [7]));
      final again = ecb.encrypt(m);
      expect(chunks.expand((x) => x).toList(), equals(again));
      chunks[0][0] ^= 0xFF;
      expect(chunks.expand((x) => x).toList(), isNot(equals(again)));
    });

    test('converter.convert == encrypt and decrypt', () {
      final ecb = tf.ecb();
      final cbc = tf.cbc();
      final ctr = tf.ctr();
      final e = ecb.encrypt(message);
      final c = cbc.encrypt(message, iv: iv);
      final t = ctr.encrypt(message, iv: iv);
      expect(ecb.encryptor().convert(message), equals(e));
      expect(ecb.decryptor().convert(e), equals(message));
      expect(cbc.encryptor(iv: iv).convert(message), equals(c));
      expect(cbc.decryptor(iv: iv).convert(c), equals(message));
      expect(ctr.encryptor(iv: iv).convert(message), equals(t));
      expect(ctr.decryptor(iv: iv).convert(t), equals(message));
    });

    test('decryptors and the ECB encryptor can be used again', () async {
      final ecb = tf.ecb();
      final cbc = tf.cbc();
      final ctr = tf.ctr();
      final e = ecb.encrypt(message);
      final c = cbc.encrypt(message, iv: iv);
      final t = ctr.encrypt(message, iv: iv);
      final ecbEnc = ecb.encryptor();
      final ecbDec = ecb.decryptor();
      final cbcDec = cbc.decryptor(iv: iv);
      final ctrDec = ctr.decryptor(iv: iv);
      for (int round = 0; round < 2; ++round) {
        expect(ecbEnc.convert(message), equals(e));
        expect(await joined(ecbEnc, chunked(message, sizes)), equals(e));
        expect(ecbDec.convert(e), equals(message));
        expect(await joined(ecbDec, chunked(e, sizes)), equals(message));
        expect(cbcDec.convert(c), equals(message));
        expect(await joined(cbcDec, chunked(c, sizes)), equals(message));
        expect(ctrDec.convert(t), equals(message));
        expect(await joined(ctrDec, chunked(t, sizes)), equals(message));
      }
    });

    test('an encryptor with an IV encrypts one message', () async {
      const used = 'Bad state: The IV of this encryptor was already used';
      for (final make in [
        () => tf.cbc().encryptor(iv: iv),
        () => tf.ctr().encryptor(iv: iv),
      ]) {
        final converted = make();
        converted.convert(message);
        expect(() => converted.convert(message), throwsWith<StateError>(used));
        expect(
          () => converted.startChunkedConversion(
            ChunkedConversionSink<Uint8List>.withCallback((_) {}),
          ),
          throwsWith<StateError>(used),
        );

        final streamed = make();
        await joined(streamed, chunked(message, sizes));
        expect(() => streamed.convert(message), throwsWith<StateError>(used));
        await expectLater(
          joined(streamed, chunked(message, sizes)),
          throwsWith<StateError>(used),
        );
      }
    });

    test('keeps its own copy of the key and the IV', () {
      final key = randomBytes(16);
      final iv = randomBytes(16);
      final tf = Twofish(key);
      final cbc = tf.cbc();
      final ctr = tf.ctr();
      final c = cbc.encrypt(message, iv: iv);
      final t = ctr.encrypt(message, iv: iv);
      final cbcEnc = cbc.encryptor(iv: iv);
      final ctrEnc = ctr.encryptor(iv: iv);
      key[0] ^= 0xFF;
      iv[0] ^= 0xFF;
      expect(cbcEnc.convert(message), equals(c));
      expect(ctrEnc.convert(message), equals(t));
      iv[0] ^= 0xFF;
      expect(cbc.encrypt(message, iv: iv), equals(c));
      expect(ctr.encrypt(message, iv: iv), equals(t));
    });

    test('does not change the input', () {
      final m = Uint8List.fromList(message);
      final c = tf.cbc().encrypt(m, iv: iv);
      final copy = Uint8List.fromList(c);
      tf.ecb().encrypt(m);
      tf.ctr().encrypt(m, iv: iv);
      tf.cbc().decrypt(c, iv: iv);
      expect(m, equals(message));
      expect(c, equals(copy));
    });

    test('input types agree: ECB encrypt', () {
      expectInputTypesAgree((b) => tf.ecb().encrypt(b));
    });

    test('input types agree: CBC encrypt', () {
      expectInputTypesAgree((b) => tf.cbc().encrypt(b, iv: iv));
    });

    test('input types agree: CTR encrypt', () {
      expectInputTypesAgree((b) => tf.ctr().encrypt(b, iv: iv));
    });

    test('input types agree: CBC decrypt', () {
      final cbc = tf.cbc(padding: Padding.none);
      expectInputTypesAgree(
        (b) => (b.length & 15) == 0 ? cbc.decrypt(b, iv: iv) : null,
      );
    });

    test('input types agree: key and IV', () {
      final key = randomBytes(32);
      final expected = Twofish(key).cbc().encrypt(message, iv: iv);
      inputTypes(key).forEach((type, value) {
        expect(Twofish(value).cbc().encrypt(message, iv: iv), equals(expected),
            reason: type);
      });
      final cbc = Twofish(key).cbc();
      inputTypes(iv).forEach((type, value) {
        expect(cbc.encrypt(message, iv: value), equals(expected), reason: type);
      });
    });
  });

  group('Twofish text', () {
    const text = 'Twofish: déjà vu, 世界 🐟';

    test('encrypts UTF-8 by default', () {
      final tf = Twofish(key);
      final bytes = Codecs.utf8.encode(text);
      expect(tf.ecb().encryptString(text), equals(tf.ecb().encrypt(bytes)));
      expect(tf.cbc().encryptString(text, iv: iv),
          equals(tf.cbc().encrypt(bytes, iv: iv)));
      expect(tf.ctr().encryptString(text, iv: iv),
          equals(tf.ctr().encrypt(bytes, iv: iv)));
    });

    test('decryptString returns the text', () {
      final tf = Twofish(key);
      final ecb = tf.ecb();
      final cbc = tf.cbc();
      final ctr = tf.ctr();
      expect(ecb.decryptString(ecb.encryptString(text)), equals(text));
      expect(cbc.decryptString(cbc.encryptString(text, iv: iv), iv: iv),
          equals(text));
      expect(ctr.decryptString(ctr.encryptString(text, iv: iv), iv: iv),
          equals(text));
    });

    test('takes another encoding', () {
      final cbc = Twofish(key).cbc();
      const latin = 'déjà vu';
      final cipherText =
          cbc.encryptString(latin, iv: iv, encoding: Codecs.latin1);
      expect(cipherText, equals(cbc.encrypt(latin.codeUnits, iv: iv)));
      expect(cbc.decryptString(cipherText, iv: iv, encoding: Codecs.latin1),
          equals(latin));
    });
  });

  group('Twofish dispose', () {
    const disposed = 'Bad state: The cipher is disposed';

    test('every call throws after dispose', () {
      final tf = Twofish(key);
      final ecb = tf.ecb();
      final cbc = tf.cbc();
      final ctr = tf.ctr();
      final converters = [
        ecb.encryptor(),
        ecb.decryptor(),
        cbc.encryptor(iv: iv),
        cbc.decryptor(iv: iv),
        ctr.encryptor(iv: iv),
        ctr.decryptor(iv: iv),
      ];
      tf.dispose();
      final calls = <String, Object? Function()>{
        'ecb()': () => tf.ecb(),
        'cbc()': () => tf.cbc(),
        'ctr()': () => tf.ctr(),
        'ecb.encrypt': () => ecb.encrypt(input),
        'ecb.decrypt': () => ecb.decrypt(input),
        'ecb.encryptString': () => ecb.encryptString('a'),
        'ecb.encryptor': () => ecb.encryptor(),
        'ecb.decryptor': () => ecb.decryptor(),
        'cbc.encrypt': () => cbc.encrypt(input, iv: iv),
        'cbc.decrypt': () => cbc.decrypt(input, iv: iv),
        'cbc.encryptor': () => cbc.encryptor(iv: iv),
        'cbc.decryptor': () => cbc.decryptor(iv: iv),
        'ctr.encrypt': () => ctr.encrypt(input, iv: iv),
        'ctr.decrypt': () => ctr.decrypt(input, iv: iv),
        'ctr.encryptor': () => ctr.encryptor(iv: iv),
        'ctr.decryptor': () => ctr.decryptor(iv: iv),
        for (int i = 0; i < converters.length; ++i)
          'converter $i': () => converters[i].convert(input),
      };
      calls.forEach((name, call) {
        expect(call, throwsWith<StateError>(disposed), reason: name);
      });
    });

    test('an empty message also throws after dispose', () {
      final tf = Twofish(key);
      final ctr = tf.ctr();
      tf.dispose();
      expect(() => ctr.encrypt([], iv: iv), throwsWith<StateError>(disposed));
    });

    test('a running conversion throws at its next chunk', () {
      final tf = Twofish(key);
      final sinks = [
        tf.ecb().encryptor(),
        tf.ecb().decryptor(),
        tf.cbc().encryptor(iv: iv),
        tf.cbc().decryptor(iv: iv),
        tf.ctr().encryptor(iv: iv),
      ]
          .map((c) => c.startChunkedConversion(
              ChunkedConversionSink<Uint8List>.withCallback((_) {})))
          .toList();
      for (final sink in sinks) {
        sink.add(Uint8List(32));
      }
      tf.dispose();
      for (final sink in sinks) {
        expect(() => sink.add([1]), throwsWith<StateError>(disposed));
      }
    });

    test('the last block of a padded mode throws too', () {
      final tf = Twofish(key);
      final sink = tf.ecb().encryptor().startChunkedConversion(
          ChunkedConversionSink<Uint8List>.withCallback((_) {}));
      sink.add([1, 2, 3]);
      tf.dispose();
      expect(sink.close, throwsWith<StateError>(disposed));
    });

    test('a running stream ends with the error', () async {
      final tf = Twofish(key);
      final controller = StreamController<List<int>>();
      final result = expectLater(
        controller.stream.transform(tf.cbc().encryptor(iv: iv)).toList(),
        throwsWith<StateError>(disposed),
      );
      controller.add(Uint8List(32));
      await Future<void>.delayed(Duration.zero);
      tf.dispose();
      controller.add(Uint8List(32));
      await controller.close();
      await result;
    });

    test('dispose can be called again', () {
      final tf = Twofish(key)..dispose();
      tf.dispose();
      expect(() => tf.ecb(), throwsWith<StateError>(disposed));
    });

    test('other Twofish objects keep working', () {
      final a = Twofish(key);
      final b = Twofish(key);
      final expected = a.ecb().encrypt(input);
      a.dispose();
      expect(b.ecb().encrypt(input), equals(expected));
    });
  });

  group('Twofish rejection', () {
    test('key must be 16, 24, or 32 bytes', () {
      for (int i = 0; i < 100; ++i) {
        final k = Uint8List(i);
        if (i == 16 || i == 24 || i == 32) {
          expect(() => Twofish(k).ecb().encrypt(input), returnsNormally,
              reason: 'length: $i');
        } else {
          expect(
              () => Twofish(k),
              throwsWith<ArgumentError>('Invalid argument (key): '
                  'length must be one of [16, 24, 32] bytes: $i'),
              reason: 'length: $i');
        }
      }
    });

    test('IV must be exactly 16 bytes', () {
      final tf = Twofish(key);
      // no padding, so that blocks of zeros decrypt
      final cbc = tf.cbc(padding: Padding.none);
      final ctr = tf.ctr();
      for (int i = 0; i < 40; ++i) {
        final iv = Uint8List(i);
        final calls = <String, Object? Function()>{
          'cbc.encrypt': () => cbc.encrypt(input, iv: iv),
          'cbc.decrypt': () => cbc.decrypt(input, iv: iv),
          'cbc.encryptor': () => cbc.encryptor(iv: iv),
          'cbc.decryptor': () => cbc.decryptor(iv: iv),
          'ctr.encrypt': () => ctr.encrypt(input, iv: iv),
          'ctr.decrypt': () => ctr.decrypt(input, iv: iv),
          'ctr.encryptor': () => ctr.encryptor(iv: iv),
          'ctr.decryptor': () => ctr.decryptor(iv: iv),
        };
        calls.forEach((name, call) {
          if (i == 16) {
            expect(call, returnsNormally, reason: '$name, length: $i');
          } else {
            expect(
                call,
                throwsWith<ArgumentError>(
                    'Invalid argument (iv): length must be 16 bytes: $i'),
                reason: '$name, length: $i');
          }
        });
      }
    });

    test('counter bits must be 1 to 128', () {
      final tf = Twofish(key);
      for (final bits in [0, 129, -1]) {
        expect(
            () => tf.ctr(counterBits: bits),
            throwsWith<RangeError>('RangeError (counterBits): Invalid value: '
                'Not in inclusive range 1..128: $bits'));
      }
      expect(() => tf.ctr(counterBits: 1), returnsNormally);
      expect(() => tf.ctr(counterBits: 128), returnsNormally);
    });

    test('throws error on invalid input size', () {
      final tf = Twofish(key);
      final ecb = tf.ecb(padding: Padding.none);
      final cbc = tf.cbc(padding: Padding.none);
      const size = 'Bad state: Invalid input size';
      expect(() => ecb.encrypt(Uint8List(15)), throwsWith<StateError>(size));
      expect(() => ecb.decrypt(Uint8List(15)), throwsWith<StateError>(size));
      expect(() => cbc.encrypt(Uint8List(17), iv: iv),
          throwsWith<StateError>(size));
      expect(() => cbc.decrypt(Uint8List(17), iv: iv),
          throwsWith<StateError>(size));
      // with a pad, only decrypt needs whole blocks
      expect(
          () => tf.ecb().decrypt(Uint8List(17)), throwsWith<StateError>(size));
    });

    test('a stream throws on invalid input size', () async {
      final tf = Twofish(key);
      final inp = chunked(randomBytes(17), [7]);
      const size = 'Bad state: Invalid input size';
      for (final converter in [
        tf.ecb(padding: Padding.none).encryptor(),
        tf.ecb(padding: Padding.none).decryptor(),
        tf.cbc(padding: Padding.none).encryptor(iv: iv),
        tf.cbc(padding: Padding.none).decryptor(iv: iv),
        tf.ecb().decryptor(),
        tf.cbc().decryptor(iv: iv),
      ]) {
        await expectLater(joined(converter, inp), throwsWith<StateError>(size));
      }
    });

    test('a wrong pad is rejected in a stream as in one call', () async {
      final tf = Twofish(key);
      final raw = tf.cbc(padding: Padding.none);
      final cbc = tf.cbc();
      // the last block decrypts to ...05 05 05 05 04
      final plain = [...Uint8List(27), 5, 5, 5, 5, 4];
      final cipherText = raw.encrypt(plain, iv: iv);
      const bad = 'Bad state: Invalid padding';
      expect(
          () => cbc.decrypt(cipherText, iv: iv), throwsWith<StateError>(bad));
      await expectLater(
        joined(cbc.decryptor(iv: iv), chunked(cipherText, [5])),
        throwsWith<StateError>(bad),
      );
      // no message at all has no pad either
      await expectLater(
        joined(cbc.decryptor(iv: iv), []),
        throwsWith<StateError>(bad),
      );
    });
  });
}
