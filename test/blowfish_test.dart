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

import 'fixtures/blowfish_vectors.dart';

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
  final key = Uint8List(16);
  final iv = Uint8List(8);
  final input = Uint8List(64);

  group('Blowfish parameters', () {
    test('name', () {
      final bf = Blowfish(key);
      expect(bf.ecb(padding: Padding.none).name, 'Blowfish/ECB/NoPadding');
      expect(bf.ecb(padding: Padding.ansi).name, 'Blowfish/ECB/ANSI');
      expect(bf.ecb(padding: Padding.byte).name, 'Blowfish/ECB/Byte');
      expect(bf.ecb().name, 'Blowfish/ECB/PKCS7');
      expect(bf.cbc().name, 'Blowfish/CBC/PKCS7');
      expect(bf.cbc(padding: Padding.zero).name, 'Blowfish/CBC/Zero');
      expect(bf.ctr().name, 'Blowfish/CTR/NoPadding');
    });

    test('padding and counterBits', () {
      final bf = Blowfish(key);
      expect(bf.ecb().padding, Padding.pkcs7);
      expect(bf.ecb(padding: Padding.none).padding, Padding.none);
      expect(bf.cbc().padding, Padding.pkcs7);
      expect(bf.cbc(padding: Padding.pkcs5).padding, Padding.pkcs5);
      expect(bf.ctr().counterBits, 64);
      expect(bf.ctr(counterBits: 13).counterBits, 13);
    });

    test('accepts empty message', () {
      final bf = Blowfish(key);
      expect(bf.ecb(padding: Padding.none).encrypt([]), isEmpty);
      expect(bf.cbc(padding: Padding.none).encrypt([], iv: iv), isEmpty);
      expect(bf.ctr().encrypt([], iv: iv), isEmpty);
      expect(bf.ecb(padding: Padding.none).decrypt([]), isEmpty);
      expect(bf.cbc(padding: Padding.none).decrypt([], iv: iv), isEmpty);
      expect(bf.ctr().decrypt([], iv: iv), isEmpty);
    });

    test('pads an empty message to one block', () {
      final ecb = Blowfish(key).ecb();
      final cipherText = ecb.encrypt([]);
      expect(cipherText, hasLength(8));
      expect(ecb.decrypt(cipherText), isEmpty);
      expect(
        () => ecb.decrypt([]),
        throwsWith<StateError>('Bad state: Invalid padding'),
      );
    });
  });

  // Test vectors by Eric Young, from the Blowfish page by Bruce Schneier:
  // https://www.schneier.com/wp-content/uploads/2015/12/vectors-2.txt
  group('Blowfish known answers: Eric Young ECB test vectors', () {
    test('encrypt and decrypt', () {
      for (final item in blowfishEcbVectors) {
        final key = fromHex(item["key"]!);
        final plain = fromHex(item["plain"]!);
        final cipher = fromHex(item["cipher"]!);
        final bf = Blowfish(key).ecb(padding: Padding.none);
        expect(toHex(bf.encrypt(plain), upper: true), equals(item["cipher"]),
            reason: '[key: ${item["key"]}]');
        expect(toHex(bf.decrypt(cipher), upper: true), equals(item["plain"]),
            reason: '[key: ${item["key"]}]');
      }
    });
  });

  group('Blowfish known answers: Eric Young set_key test vectors', () {
    test('variable key lengths of 4 to 24 bytes', () {
      final plain = fromHex(blowfishSetkeyPlain);
      for (final item in blowfishSetkeyVectors) {
        final key = fromHex(item["key"]!);
        if (key.length < 4) continue;
        final bf = Blowfish(key).ecb(padding: Padding.none);
        expect(toHex(bf.encrypt(plain), upper: true), equals(item["cipher"]),
            reason: '[key: ${item["key"]}]');
      }
    });

    // The specification defines keys of 32 to 448 bits, so the vectors for
    // 1- to 3-byte keys are rejected.
    test('keys of 1 to 3 bytes are rejected', () {
      final short = blowfishSetkeyVectors
          .map((item) => fromHex(item["key"]!))
          .where((key) => key.length < 4)
          .toList();
      expect(short, hasLength(3));
      for (final key in short) {
        expect(
            () => Blowfish(key),
            throwsWith<ArgumentError>('Invalid argument (key): '
                'length must be 4 to 56 bytes: ${key.length}'),
            reason: '[key: ${toHex(key)}]');
      }
    });
  });

  group('Blowfish known answers: Eric Young chaining mode test vectors', () {
    // data is zero-padded to the block boundary in the original test
    final key = fromHex('0123456789ABCDEFF0E1D2C3B4A59687');
    final iv = fromHex('FEDCBA9876543210');
    final data = fromHex(
      '37363534333231204E6F77206973207468652074696D6520666F722000',
    );
    final cbcOut =
        '6B77B4D63006DEE605B156E27403979358DEB9E7154616D959F1652BD5FF92CC';

    test('cbc encrypt', () {
      final cbc = Blowfish(key).cbc(padding: Padding.zero);
      final cipher = cbc.encrypt(data, iv: iv);
      expect(toHex(cipher, upper: true), equals(cbcOut));
    });
    test('cbc decrypt', () {
      final cbc = Blowfish(key).cbc(padding: Padding.none);
      final plain = cbc.decrypt(fromHex(cbcOut), iv: iv);
      expect(toHex(plain), equals(toHex([...data, 0, 0, 0])));
    });
  });

  group('Blowfish round trip', () {
    test('encrypt <-> decrypt (ECB)', () {
      for (int j = 0; j < 100; ++j) {
        final bf = Blowfish(randomBytes((j % 53) + 4)).ecb();
        final inp = randomBytes(j);
        expect(toHex(bf.decrypt(bf.encrypt(inp))), equals(toHex(inp)),
            reason: '[size: $j]');
      }
    });
    test('encrypt <-> decrypt (CBC)', () {
      for (int j = 0; j < 100; ++j) {
        final bf = Blowfish(randomBytes((j % 53) + 4)).cbc();
        final iv = randomBytes(8);
        final inp = randomBytes(j);
        expect(toHex(bf.decrypt(bf.encrypt(inp, iv: iv), iv: iv)),
            equals(toHex(inp)),
            reason: '[size: $j]');
      }
    });
    test('encrypt <-> decrypt (CTR)', () {
      for (int j = 0; j < 100; ++j) {
        final bf = Blowfish(randomBytes((j % 53) + 4)).ctr();
        final iv = randomBytes(8);
        final inp = randomBytes(j);
        expect(toHex(bf.decrypt(bf.encrypt(inp, iv: iv), iv: iv)),
            equals(toHex(inp)),
            reason: '[size: $j]');
      }
    });
    test('every padding (ECB and CBC)', () {
      final bf = Blowfish(randomBytes(16));
      final iv = randomBytes(8);
      for (final padding in [
        Padding.byte,
        Padding.ansi,
        Padding.pkcs7,
        Padding.pkcs5,
      ]) {
        for (int j = 0; j < 20; ++j) {
          final inp = randomBytes(j);
          final ecb = bf.ecb(padding: padding);
          final cbc = bf.cbc(padding: padding);
          expect(ecb.decrypt(ecb.encrypt(inp)), equals(inp),
              reason: '[${padding.name}, size: $j]');
          expect(cbc.decrypt(cbc.encrypt(inp, iv: iv), iv: iv), equals(inp),
              reason: '[${padding.name}, size: $j]');
        }
      }
    });
  });

  group('Blowfish counter', () {
    // CTR keystream blocks must match the ECB encryption of counter blocks
    test('carry crosses the 32-bit boundary', () {
      final bf = Blowfish(randomBytes(16));
      final iv = fromHex('00000001FFFFFFFF');
      final ecb = bf.ecb(padding: Padding.none);
      final k0 = ecb.encrypt(fromHex('00000001FFFFFFFF'));
      final k1 = ecb.encrypt(fromHex('0000000200000000'));
      final out = bf.ctr().encrypt(Uint8List(16), iv: iv);
      expect(toHex(out), equals(toHex([...k0, ...k1])));
    });

    test('carry is discarded beyond the counter bits', () {
      final bf = Blowfish(randomBytes(16));
      final iv = fromHex('00000001FFFFFFFF');
      final ecb = bf.ecb(padding: Padding.none);
      final k0 = ecb.encrypt(fromHex('00000001FFFFFFFF'));
      final k1 = ecb.encrypt(fromHex('00000001FFFFE000'));
      final out = bf.ctr(counterBits: 13).encrypt(Uint8List(16), iv: iv);
      expect(toHex(out), equals(toHex([...k0, ...k1])));
    });

    test('takes up to 2^counterBits blocks, wherever the counter starts', () {
      final bf = Blowfish(randomBytes(16));
      final ecb = bf.ecb(padding: Padding.none);
      for (final bits in [1, 2, 3, 5]) {
        final ctr = bf.ctr(counterBits: bits);
        final blocks = 1 << bits;
        for (final start in [0, blocks - 1]) {
          final iv = Uint8List(8)..[7] = 0xA0 | start;
          final out = ctr.encrypt(Uint8List(8 * blocks), iv: iv);
          // every counter value once: the keystream never repeats
          final expected = [
            for (int j = 0; j < blocks; ++j)
              ...ecb.encrypt(
                Uint8List(8)..[7] = (0xA0 | ((start + j) % blocks)),
              ),
          ];
          expect(out, equals(expected), reason: '[bits: $bits]');
          final message = 'longer than 2^$bits blocks of the counter';
          expect(
            () => ctr.encrypt(Uint8List(8 * blocks + 1), iv: iv),
            throwsWith<ArgumentError>(
              'Invalid argument (message): $message: ${8 * blocks + 1}',
            ),
          );
        }
      }
    });

    test('a stream stops at the limit, before any of the chunk', () async {
      final ctr = Blowfish(randomBytes(16)).ctr(counterBits: 2);
      final out = <int>[];
      final sink = ctr.encryptor(iv: Uint8List(8)).startChunkedConversion(
            ChunkedConversionSink<Uint8List>.withCallback(
              (chunks) => out.addAll(chunks.expand((c) => c)),
            ),
          );
      sink.add(Uint8List(20));
      sink.add(Uint8List(12));
      expect(
        () => sink.add(Uint8List(1)),
        throwsWith<ArgumentError>(
          'Invalid argument (message): '
          'longer than 2^2 blocks of the counter: 33',
        ),
      );
      sink.close();
      expect(out, hasLength(32));
    });
  });

  group('Blowfish paths agree', () {
    final bf = Blowfish(randomBytes(16));
    final iv = randomBytes(8);
    final message = randomBytes(337);
    final whole = message.sublist(0, 336);
    final sizes = [1, 2, 3, 5, 17, 40, 64, 100];

    for (final padding in [Padding.pkcs7, Padding.none]) {
      final m = padding == Padding.none ? whole : message;
      test('stream == encrypt (ECB, ${padding.name})', () async {
        final ecb = bf.ecb(padding: padding);
        final cipherText = ecb.encrypt(m);
        expect(await joined(ecb.encryptor(), chunked(m, sizes)),
            equals(cipherText));
        expect(await joined(ecb.decryptor(), chunked(cipherText, sizes)),
            equals(m));
      });

      test('stream == encrypt (CBC, ${padding.name})', () async {
        final cbc = bf.cbc(padding: padding);
        final cipherText = cbc.encrypt(m, iv: iv);
        expect(await joined(cbc.encryptor(iv: iv), chunked(m, sizes)),
            equals(cipherText));
        expect(await joined(cbc.decryptor(iv: iv), chunked(cipherText, sizes)),
            equals(m));
      });
    }

    test('stream == encrypt (CTR)', () async {
      final ctr = bf.ctr();
      final cipherText = ctr.encrypt(message, iv: iv);
      for (final sizes in [
        sizes,
        [8, 16, 64],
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
      final ecb = bf.ecb();
      final m = randomBytes(48);
      final cipherText = ecb.encrypt(m);
      // 16 | 3 + 5 | 24 | the pad
      final out = await transform(ecb.encryptor(), chunked(m, [16, 3, 5, 24]));
      expect(out.map((c) => c.length), equals([16, 8, 24, 8]));
      // the last block waits for the end, and is all pad here
      final back =
          await transform(ecb.decryptor(), chunked(cipherText, [16, 3, 5, 32]));
      expect(back.map((c) => c.length), equals([8, 8, 32]));
      final ctr = bf.ctr();
      final ks = await transform(ctr.encryptor(iv: iv), chunked(m, [3, 13]));
      expect(ks.map((c) => c.length), equals([3, 13, 3, 13, 3, 13]));
    });

    test('output chunks are independent lists', () async {
      final ecb = bf.ecb(padding: Padding.none);
      final m = randomBytes(64);
      final chunks = await transform(ecb.encryptor(), chunked(m, [7]));
      final again = ecb.encrypt(m);
      expect(chunks.expand((x) => x).toList(), equals(again));
      chunks[0][0] ^= 0xFF;
      expect(chunks.expand((x) => x).toList(), isNot(equals(again)));
    });

    test('converter.convert == encrypt and decrypt', () {
      final ecb = bf.ecb();
      final cbc = bf.cbc();
      final ctr = bf.ctr();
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
      final ecb = bf.ecb();
      final cbc = bf.cbc();
      final ctr = bf.ctr();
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
        () => bf.cbc().encryptor(iv: iv),
        () => bf.ctr().encryptor(iv: iv),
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
      final iv = randomBytes(8);
      final bf = Blowfish(key);
      final cbc = bf.cbc();
      final ctr = bf.ctr();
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
      final c = bf.cbc().encrypt(m, iv: iv);
      final copy = Uint8List.fromList(c);
      bf.ecb().encrypt(m);
      bf.ctr().encrypt(m, iv: iv);
      bf.cbc().decrypt(c, iv: iv);
      expect(m, equals(message));
      expect(c, equals(copy));
    });

    test('input types agree: ECB encrypt', () {
      expectInputTypesAgree((b) => bf.ecb().encrypt(b));
    });

    test('input types agree: CBC encrypt', () {
      expectInputTypesAgree((b) => bf.cbc().encrypt(b, iv: iv));
    });

    test('input types agree: CTR encrypt', () {
      expectInputTypesAgree((b) => bf.ctr().encrypt(b, iv: iv));
    });

    test('input types agree: CBC decrypt', () {
      final cbc = bf.cbc(padding: Padding.none);
      expectInputTypesAgree(
        (b) => (b.length & 7) == 0 ? cbc.decrypt(b, iv: iv) : null,
      );
    });

    test('input types agree: IV', () {
      final cbc = bf.cbc();
      final expected = cbc.encrypt(message, iv: iv);
      inputTypes(iv).forEach((type, value) {
        expect(cbc.encrypt(message, iv: value), equals(expected), reason: type);
      });
    });
  });

  group('Blowfish text', () {
    const text = 'Blowfish: déjà vu, 世界 🐡';

    test('encrypts UTF-8 by default', () {
      final bf = Blowfish(key);
      final bytes = Codecs.utf8.encode(text);
      expect(bf.ecb().encryptString(text), equals(bf.ecb().encrypt(bytes)));
      expect(bf.cbc().encryptString(text, iv: iv),
          equals(bf.cbc().encrypt(bytes, iv: iv)));
      expect(bf.ctr().encryptString(text, iv: iv),
          equals(bf.ctr().encrypt(bytes, iv: iv)));
    });

    test('decryptString returns the text', () {
      final bf = Blowfish(key);
      final ecb = bf.ecb();
      final cbc = bf.cbc();
      final ctr = bf.ctr();
      expect(ecb.decryptString(ecb.encryptString(text)), equals(text));
      expect(cbc.decryptString(cbc.encryptString(text, iv: iv), iv: iv),
          equals(text));
      expect(ctr.decryptString(ctr.encryptString(text, iv: iv), iv: iv),
          equals(text));
    });

    test('takes another encoding', () {
      final cbc = Blowfish(key).cbc();
      const latin = 'déjà vu';
      final cipherText =
          cbc.encryptString(latin, iv: iv, encoding: Codecs.latin1);
      expect(cipherText, equals(cbc.encrypt(latin.codeUnits, iv: iv)));
      expect(cbc.decryptString(cipherText, iv: iv, encoding: Codecs.latin1),
          equals(latin));
    });
  });

  group('Blowfish dispose', () {
    const disposed = 'Bad state: The cipher is disposed';

    test('every call throws after dispose', () {
      final bf = Blowfish(key);
      final ecb = bf.ecb();
      final cbc = bf.cbc();
      final ctr = bf.ctr();
      final converters = [
        ecb.encryptor(),
        ecb.decryptor(),
        cbc.encryptor(iv: iv),
        cbc.decryptor(iv: iv),
        ctr.encryptor(iv: iv),
        ctr.decryptor(iv: iv),
      ];
      bf.dispose();
      final calls = <String, Object? Function()>{
        'ecb()': () => bf.ecb(),
        'cbc()': () => bf.cbc(),
        'ctr()': () => bf.ctr(),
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
      final bf = Blowfish(key);
      final ctr = bf.ctr();
      bf.dispose();
      expect(() => ctr.encrypt([], iv: iv), throwsWith<StateError>(disposed));
    });

    test('a running conversion throws at its next chunk', () {
      final bf = Blowfish(key);
      final sinks = [
        bf.ecb().encryptor(),
        bf.ecb().decryptor(),
        bf.cbc().encryptor(iv: iv),
        bf.cbc().decryptor(iv: iv),
        bf.ctr().encryptor(iv: iv),
      ]
          .map((c) => c.startChunkedConversion(
              ChunkedConversionSink<Uint8List>.withCallback((_) {})))
          .toList();
      for (final sink in sinks) {
        sink.add(Uint8List(16));
      }
      bf.dispose();
      for (final sink in sinks) {
        expect(() => sink.add([1]), throwsWith<StateError>(disposed));
      }
    });

    test('the last block of a padded mode throws too', () {
      final bf = Blowfish(key);
      final sink = bf.ecb().encryptor().startChunkedConversion(
          ChunkedConversionSink<Uint8List>.withCallback((_) {}));
      sink.add([1, 2, 3]);
      bf.dispose();
      expect(sink.close, throwsWith<StateError>(disposed));
    });

    test('a running stream ends with the error', () async {
      final bf = Blowfish(key);
      final controller = StreamController<List<int>>();
      final result = expectLater(
        controller.stream.transform(bf.cbc().encryptor(iv: iv)).toList(),
        throwsWith<StateError>(disposed),
      );
      controller.add(Uint8List(16));
      await Future<void>.delayed(Duration.zero);
      bf.dispose();
      controller.add(Uint8List(16));
      await controller.close();
      await result;
    });

    test('dispose can be called again', () {
      final bf = Blowfish(key)..dispose();
      bf.dispose();
      expect(() => bf.ecb(), throwsWith<StateError>(disposed));
    });

    test('other Blowfish objects keep working', () {
      final a = Blowfish(key);
      final b = Blowfish(key);
      final expected = a.ecb().encrypt(input);
      a.dispose();
      expect(b.ecb().encrypt(input), equals(expected));
    });
  });

  group('Blowfish rejection', () {
    test('key must be 4 to 56 bytes', () {
      for (int i = 0; i < 100; ++i) {
        final k = Uint8List(i);
        if (i >= 4 && i <= 56) {
          expect(() => Blowfish(k).ecb().encrypt(input), returnsNormally,
              reason: 'length: $i');
        } else {
          expect(
              () => Blowfish(k),
              throwsWith<ArgumentError>(
                  'Invalid argument (key): length must be 4 to 56 bytes: $i'),
              reason: 'length: $i');
        }
      }
    });

    test('IV must be exactly 8 bytes', () {
      final bf = Blowfish(key);
      // no padding, so that blocks of zeros decrypt
      final cbc = bf.cbc(padding: Padding.none);
      final ctr = bf.ctr();
      for (int i = 0; i < 20; ++i) {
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
          if (i == 8) {
            expect(call, returnsNormally, reason: '$name, length: $i');
          } else {
            expect(
                call,
                throwsWith<ArgumentError>(
                    'Invalid argument (iv): length must be 8 bytes: $i'),
                reason: '$name, length: $i');
          }
        });
      }
    });

    test('counter bits must be 1 to 64', () {
      final bf = Blowfish(key);
      for (final bits in [0, 65, -1]) {
        expect(
            () => bf.ctr(counterBits: bits),
            throwsWith<RangeError>('RangeError (counterBits): Invalid value: '
                'Not in inclusive range 1..64: $bits'));
      }
      expect(() => bf.ctr(counterBits: 1), returnsNormally);
      expect(() => bf.ctr(counterBits: 64), returnsNormally);
    });

    test('throws error on invalid input size', () {
      final bf = Blowfish(key);
      final ecb = bf.ecb(padding: Padding.none);
      final cbc = bf.cbc(padding: Padding.none);
      const size = 'Bad state: Invalid input size';
      expect(() => ecb.encrypt(Uint8List(7)), throwsWith<StateError>(size));
      expect(() => ecb.decrypt(Uint8List(7)), throwsWith<StateError>(size));
      expect(() => cbc.encrypt(Uint8List(9), iv: iv),
          throwsWith<StateError>(size));
      expect(() => cbc.decrypt(Uint8List(9), iv: iv),
          throwsWith<StateError>(size));
      // with a pad, only decrypt needs whole blocks
      expect(
          () => bf.ecb().decrypt(Uint8List(9)), throwsWith<StateError>(size));
    });

    test('a stream throws on invalid input size', () async {
      final bf = Blowfish(key);
      final inp = chunked(randomBytes(9), [7]);
      const size = 'Bad state: Invalid input size';
      for (final converter in [
        bf.ecb(padding: Padding.none).encryptor(),
        bf.ecb(padding: Padding.none).decryptor(),
        bf.cbc(padding: Padding.none).encryptor(iv: iv),
        bf.cbc(padding: Padding.none).decryptor(iv: iv),
        bf.ecb().decryptor(),
        bf.cbc().decryptor(iv: iv),
      ]) {
        await expectLater(joined(converter, inp), throwsWith<StateError>(size));
      }
    });

    test('a wrong pad is rejected in a stream as in one call', () async {
      final bf = Blowfish(key);
      final raw = bf.cbc(padding: Padding.none);
      final cbc = bf.cbc();
      // the last block decrypts to ...05 05 05 05 04
      final plain = [...Uint8List(11), 5, 5, 5, 5, 4];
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
