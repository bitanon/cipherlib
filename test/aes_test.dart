// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:async';
import 'dart:convert' show ChunkedConversionSink, Converter;
import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';
import 'package:test/test.dart';

import 'utils.dart';

/// One block mode of an [AES] object with its IV bound, so that the tests
/// every mode shares can run over all four.
typedef Mode = ({
  String name,
  Uint8List Function(List<int> message) encrypt,
  Uint8List Function(List<int> cipherText) decrypt,
  Converter<List<int>, List<int>> Function() encryptor,
  Converter<List<int>, List<int>> Function() decryptor,
  Uint8List Function(String text) encryptString,
  String Function(List<int> cipherText) decryptString,
});

/// ECB, CBC, PCBC and IGE of [aes] with the [padding], chained from [iv]
/// (IGE from [iv] and the IV reversed).
List<Mode> modesOf(AES aes, List<int> iv, [Padding padding = Padding.pkcs7]) {
  final ecb = aes.ecb(padding: padding);
  final cbc = aes.cbc(padding: padding);
  final pcbc = aes.pcbc(padding: padding);
  final ige = aes.ige(padding: padding);
  final iv32 = [...iv, ...iv.reversed];
  return [
    (
      name: 'ECB',
      encrypt: ecb.encrypt,
      decrypt: ecb.decrypt,
      encryptor: ecb.encryptor,
      decryptor: ecb.decryptor,
      encryptString: ecb.encryptString,
      decryptString: ecb.decryptString,
    ),
    (
      name: 'CBC',
      encrypt: (m) => cbc.encrypt(m, iv: iv),
      decrypt: (c) => cbc.decrypt(c, iv: iv),
      encryptor: () => cbc.encryptor(iv: iv),
      decryptor: () => cbc.decryptor(iv: iv),
      encryptString: (s) => cbc.encryptString(s, iv: iv),
      decryptString: (c) => cbc.decryptString(c, iv: iv),
    ),
    (
      name: 'PCBC',
      encrypt: (m) => pcbc.encrypt(m, iv: iv),
      decrypt: (c) => pcbc.decrypt(c, iv: iv),
      encryptor: () => pcbc.encryptor(iv: iv),
      decryptor: () => pcbc.decryptor(iv: iv),
      encryptString: (s) => pcbc.encryptString(s, iv: iv),
      decryptString: (c) => pcbc.decryptString(c, iv: iv),
    ),
    (
      name: 'IGE',
      encrypt: (m) => ige.encrypt(m, iv: iv32),
      decrypt: (c) => ige.decrypt(c, iv: iv32),
      encryptor: () => ige.encryptor(iv: iv32),
      decryptor: () => ige.decryptor(iv: iv32),
      encryptString: (s) => ige.encryptString(s, iv: iv32),
      decryptString: (c) => ige.decryptString(c, iv: iv32),
    ),
  ];
}

/// CTR, and CFB and OFB with segments of 1, 3, 8 and 16 bytes, of [aes]
/// from [iv]: the modes that need no padding.
List<Mode> streamModesOf(AES aes, List<int> iv) {
  final ctr = aes.ctr();
  return [
    (
      name: 'CTR',
      encrypt: (m) => ctr.encrypt(m, iv: iv),
      decrypt: (c) => ctr.decrypt(c, iv: iv),
      encryptor: () => ctr.encryptor(iv: iv),
      decryptor: () => ctr.decryptor(iv: iv),
      encryptString: (s) => ctr.encryptString(s, iv: iv),
      decryptString: (c) => ctr.decryptString(c, iv: iv),
    ),
    for (final s in [1, 3, 8, 16]) ...[
      _cfb(aes.cfb(sbyte: s), iv),
      _ofb(aes.ofb(sbyte: s), iv),
    ],
  ];
}

Mode _cfb(AESCFB cfb, List<int> iv) => (
      name: 'CFB-${cfb.sbyte * 8}',
      encrypt: (m) => cfb.encrypt(m, iv: iv),
      decrypt: (c) => cfb.decrypt(c, iv: iv),
      encryptor: () => cfb.encryptor(iv: iv),
      decryptor: () => cfb.decryptor(iv: iv),
      encryptString: (s) => cfb.encryptString(s, iv: iv),
      decryptString: (c) => cfb.decryptString(c, iv: iv),
    );

Mode _ofb(AESOFB ofb, List<int> iv) => (
      name: 'OFB-${ofb.sbyte * 8}',
      encrypt: (m) => ofb.encrypt(m, iv: iv),
      decrypt: (c) => ofb.decrypt(c, iv: iv),
      encryptor: () => ofb.encryptor(iv: iv),
      decryptor: () => ofb.decryptor(iv: iv),
      encryptString: (s) => ofb.encryptString(s, iv: iv),
      decryptString: (c) => ofb.decryptString(c, iv: iv),
    );

/// Every mode of [aes] that takes an IV of 16 bytes or none, from [iv].
List<Mode> allModesOf(AES aes, List<int> iv) =>
    [...modesOf(aes, iv), ...streamModesOf(aes, iv)];

void main() {
  final key = Uint8List(32);
  final iv = Uint8List(16);
  final input = Uint8List(64);

  group('AES parameters', () {
    test('accepts empty message', () {
      for (final mode in [
        ...modesOf(AES(key), iv, Padding.none),
        ...streamModesOf(AES(key), iv),
      ]) {
        expect(mode.encrypt([]), isEmpty, reason: mode.name);
        expect(mode.decrypt([]), isEmpty, reason: mode.name);
      }
    });

    test('pads an empty message to one block', () {
      for (final mode in modesOf(AES(key), iv)) {
        final cipherText = mode.encrypt([]);
        expect(cipherText, hasLength(16), reason: mode.name);
        expect(mode.decrypt(cipherText), isEmpty, reason: mode.name);
        expect(() => mode.decrypt([]),
            throwsWith<StateError>('Bad state: Invalid padding'),
            reason: mode.name);
      }
    });
  });

  group('AES round trip', () {
    test('every mode, key size and length', () {
      for (int j = 0; j < 100; ++j) {
        final aes = AES(randomBytes([16, 24, 32][j % 3]));
        final inp = randomBytes(j);
        for (final mode in allModesOf(aes, randomBytes(16))) {
          expect(toHex(mode.decrypt(mode.encrypt(inp))), equals(toHex(inp)),
              reason: '[${mode.name}, size: $j]');
        }
      }
    });

    test('every padding', () {
      final aes = AES(randomBytes(16));
      final iv = randomBytes(16);
      // PKCS#5 is defined for 8-byte blocks only
      for (final padding in [Padding.byte, Padding.ansi, Padding.pkcs7]) {
        for (final mode in modesOf(aes, iv, padding)) {
          for (int j = 0; j < 40; ++j) {
            final inp = randomBytes(j);
            expect(mode.decrypt(mode.encrypt(inp)), equals(inp),
                reason: '[${mode.name}, ${padding.name}, size: $j]');
          }
        }
      }
    });
  });

  group('AES decryption keys', () {
    test('a new object decrypts before it ever encrypts', () async {
      for (final n in [16, 24, 32]) {
        final key = randomBytes(n);
        final iv = randomBytes(16);
        final message = randomBytes(100);
        final expected = [
          for (final mode in modesOf(AES(key), iv)) mode.encrypt(message),
        ];
        final oneShot = modesOf(AES(key), iv);
        final streamed = modesOf(AES(key), iv);
        for (int i = 0; i < 4; ++i) {
          expect(oneShot[i].decrypt(expected[i]), equals(message),
              reason: '[${oneShot[i].name}, $n]');
          expect(
              await joined(streamed[i].decryptor(), chunked(expected[i], [7])),
              equals(message),
              reason: '[${streamed[i].name}, $n]');
        }
      }
    });

    test('one object encrypts and decrypts in any order', () {
      final aes = AES(randomBytes(32));
      final iv = randomBytes(16);
      for (final mode in modesOf(aes, iv)) {
        for (int j = 0; j < 20; ++j) {
          final inp = randomBytes(j * 5);
          final c = mode.encrypt(inp);
          expect(mode.decrypt(c), equals(inp), reason: mode.name);
          expect(mode.encrypt(inp), equals(c), reason: mode.name);
        }
      }
    });
  });

  group('AES paths agree', () {
    final aes = AES(randomBytes(16));
    final iv = randomBytes(16);
    final message = randomBytes(337);
    final whole = message.sublist(0, 336);
    final sizes = [1, 2, 3, 5, 17, 40, 64, 100];

    for (final padding in [Padding.pkcs7, Padding.none]) {
      final m = padding == Padding.none ? whole : message;
      test('stream == encrypt (${padding.name})', () async {
        for (final mode in modesOf(aes, iv, padding)) {
          final cipherText = mode.encrypt(m);
          expect(await joined(mode.encryptor(), chunked(m, sizes)),
              equals(cipherText),
              reason: mode.name);
          expect(await joined(mode.decryptor(), chunked(cipherText, sizes)),
              equals(m),
              reason: mode.name);
        }
      });
    }

    test('stream == encrypt (modes without padding)', () async {
      for (final mode in streamModesOf(aes, iv)) {
        final cipherText = mode.encrypt(message);
        expect(await joined(mode.encryptor(), chunked(message, sizes)),
            equals(cipherText),
            reason: mode.name);
        expect(await joined(mode.decryptor(), chunked(cipherText, sizes)),
            equals(message),
            reason: mode.name);
      }
    });

    test('one output chunk per input chunk without padding', () async {
      final m = randomBytes(96);
      for (final mode in streamModesOf(aes, iv)) {
        final cipherText = mode.encrypt(m);
        final out =
            await transform(mode.encryptor(), chunked(m, [32, 5, 11, 48]));
        expect(out.map((c) => c.length), equals([32, 5, 11, 48]),
            reason: mode.name);
        final back = await transform(
            mode.decryptor(), chunked(cipherText, [3, 0, 61, 32]));
        expect(back.map((c) => c.length), equals([3, 61, 32]),
            reason: mode.name);
      }
    });

    test('one output chunk per input chunk that completes a block', () async {
      final m = randomBytes(96);
      for (final mode in modesOf(aes, iv)) {
        final cipherText = mode.encrypt(m);
        // 32 | 5 + 11 | 48 | the pad
        final out =
            await transform(mode.encryptor(), chunked(m, [32, 5, 11, 48]));
        expect(out.map((c) => c.length), equals([32, 16, 48, 16]),
            reason: mode.name);
        // the last block waits for the end, and is all pad here
        final back = await transform(
            mode.decryptor(), chunked(cipherText, [32, 5, 11, 64]));
        expect(back.map((c) => c.length), equals([16, 16, 64]),
            reason: mode.name);
      }
    });

    test('output chunks are independent lists', () async {
      final m = randomBytes(64);
      for (final mode in [
        ...modesOf(aes, iv, Padding.none),
        ...streamModesOf(aes, iv),
      ]) {
        final chunks = await transform(mode.encryptor(), chunked(m, [7]));
        final again = mode.encrypt(m);
        expect(chunks.expand((x) => x).toList(), equals(again),
            reason: mode.name);
        chunks[0][0] ^= 0xFF;
        expect(chunks.expand((x) => x).toList(), isNot(equals(again)),
            reason: mode.name);
      }
    });

    test('converter.convert == encrypt and decrypt', () {
      for (final mode in allModesOf(aes, iv)) {
        final c = mode.encrypt(message);
        expect(mode.encryptor().convert(message), equals(c), reason: mode.name);
        expect(mode.decryptor().convert(c), equals(message), reason: mode.name);
      }
    });

    test('decryptors and the ECB encryptor can be used again', () async {
      for (final mode in allModesOf(aes, iv)) {
        final c = mode.encrypt(message);
        final dec = mode.decryptor();
        for (int round = 0; round < 2; ++round) {
          expect(dec.convert(c), equals(message), reason: mode.name);
          expect(await joined(dec, chunked(c, sizes)), equals(message),
              reason: mode.name);
        }
      }
      final ecb = aes.ecb();
      final e = ecb.encrypt(message);
      final enc = ecb.encryptor();
      for (int round = 0; round < 2; ++round) {
        expect(enc.convert(message), equals(e));
        expect(await joined(enc, chunked(message, sizes)), equals(e));
      }
    });

    test('an encryptor with an IV encrypts one message', () async {
      const used = 'Bad state: The IV of this encryptor was already used';
      for (final mode in allModesOf(aes, iv).skip(1)) {
        final converted = mode.encryptor();
        converted.convert(message);
        expect(() => converted.convert(message), throwsWith<StateError>(used),
            reason: mode.name);
        expect(
          () => converted.startChunkedConversion(
            ChunkedConversionSink<Uint8List>.withCallback((_) {}),
          ),
          throwsWith<StateError>(used),
          reason: mode.name,
        );

        final streamed = mode.encryptor();
        await joined(streamed, chunked(message, sizes));
        expect(() => streamed.convert(message), throwsWith<StateError>(used),
            reason: mode.name);
        await expectLater(
          joined(streamed, chunked(message, sizes)),
          throwsWith<StateError>(used),
          reason: mode.name,
        );
      }
    });

    test('keeps its own copy of the key and the IV', () {
      final key = randomBytes(16);
      final iv = randomBytes(16);
      final modes = allModesOf(AES(key), iv);
      final expected = [for (final mode in modes) mode.encrypt(message)];
      final encryptors = [for (final mode in modes) mode.encryptor()];
      key[0] ^= 0xFF;
      iv[0] ^= 0xFF;
      for (int i = 0; i < modes.length; ++i) {
        expect(encryptors[i].convert(message), equals(expected[i]),
            reason: modes[i].name);
      }
      iv[0] ^= 0xFF;
      for (int i = 0; i < modes.length; ++i) {
        expect(modes[i].encrypt(message), equals(expected[i]),
            reason: modes[i].name);
      }
    });

    test('does not change the input', () {
      for (final mode in allModesOf(aes, iv)) {
        final m = Uint8List.fromList(message);
        final c = mode.encrypt(m);
        final copy = Uint8List.fromList(c);
        mode.decrypt(c);
        expect(m, equals(message), reason: mode.name);
        expect(c, equals(copy), reason: mode.name);
      }
    });

    test('input types agree: decrypt', () {
      for (final mode in modesOf(aes, iv, Padding.none)) {
        expectInputTypesAgree(
          (b) => (b.length & 15) == 0 ? mode.decrypt(b) : null,
        );
      }
      for (final mode in streamModesOf(aes, iv)) {
        expectInputTypesAgree(mode.decrypt);
      }
    });

    test('input types agree: key and IV', () {
      final key = randomBytes(32);
      final expected = AES(key).cbc().encrypt(message, iv: iv);
      inputTypes(key).forEach((type, value) {
        expect(AES(value).cbc().encrypt(message, iv: iv), equals(expected),
            reason: type);
      });
      final aes = AES(key);
      inputTypes(iv).forEach((type, value) {
        expect(aes.cbc().encrypt(message, iv: value), equals(expected),
            reason: type);
        expect(aes.pcbc().encrypt(message, iv: value),
            equals(aes.pcbc().encrypt(message, iv: iv)),
            reason: type);
        expect(aes.ige().encrypt(message, iv: value),
            equals(aes.ige().encrypt(message, iv: iv)),
            reason: type);
        expect(aes.ctr().encrypt(message, iv: value),
            equals(aes.ctr().encrypt(message, iv: iv)),
            reason: type);
        expect(aes.cfb8().encrypt(message, iv: value),
            equals(aes.cfb8().encrypt(message, iv: iv)),
            reason: type);
        expect(aes.ofb(sbyte: 3).encrypt(message, iv: value),
            equals(aes.ofb(sbyte: 3).encrypt(message, iv: iv)),
            reason: type);
      });
    });
  });

  group('AES text', () {
    const text = 'AES: déjà vu, 世界 🔐';

    test('encrypts UTF-8 by default', () {
      final bytes = Charset.utf8.encode(text);
      for (final mode in allModesOf(AES(key), iv)) {
        expect(mode.encryptString(text), equals(mode.encrypt(bytes)),
            reason: mode.name);
      }
    });

    test('decryptString returns the text', () {
      for (final mode in allModesOf(AES(key), iv)) {
        expect(mode.decryptString(mode.encryptString(text)), equals(text),
            reason: mode.name);
      }
    });

    test('takes another encoding', () {
      final cbc = AES(key).cbc();
      const latin = 'déjà vu';
      final cipherText =
          cbc.encryptString(latin, iv: iv, encoding: Charset.latin1);
      expect(cipherText, equals(cbc.encrypt(latin.codeUnits, iv: iv)));
      expect(cbc.decryptString(cipherText, iv: iv, encoding: Charset.latin1),
          equals(latin));
    });
  });

  group('AES dispose', () {
    const disposed = 'Bad state: The cipher is disposed';

    test('every call throws after dispose', () {
      final aes = AES(key);
      final modes = allModesOf(aes, iv);
      final converters = [
        for (final mode in modes) ...[mode.encryptor(), mode.decryptor()],
      ];
      aes.dispose();
      final calls = <String, Object? Function()>{
        'ecb()': () => aes.ecb(),
        'cbc()': () => aes.cbc(),
        'pcbc()': () => aes.pcbc(),
        'ige()': () => aes.ige(),
        'ctr()': () => aes.ctr(),
        'cfb()': () => aes.cfb(),
        'cfb8()': () => aes.cfb8(),
        'cfb64()': () => aes.cfb64(),
        'cfb128()': () => aes.cfb128(),
        'ofb()': () => aes.ofb(),
        'ofb8()': () => aes.ofb8(),
        'ofb64()': () => aes.ofb64(),
        'ofb128()': () => aes.ofb128(),
        'gcm()': () => aes.gcm(),
        'ccm()': () => aes.ccm(),
        'gcmSiv()': () => aes.gcmSiv(),
        'eax()': () => aes.eax(),
        'ocb()': () => aes.ocb(),
        for (final mode in modes) ...{
          '${mode.name}.encrypt': () => mode.encrypt(input),
          '${mode.name}.decrypt': () => mode.decrypt(input),
          '${mode.name}.encryptString': () => mode.encryptString('a'),
          '${mode.name}.decryptString': () => mode.decryptString(input),
          '${mode.name}.encryptor': () => mode.encryptor(),
          '${mode.name}.decryptor': () => mode.decryptor(),
        },
        for (int i = 0; i < converters.length; ++i)
          'converter $i': () => converters[i].convert(input),
      };
      calls.forEach((name, call) {
        expect(call, throwsWith<StateError>(disposed), reason: name);
      });
    });

    test('an empty message also throws after dispose', () {
      final aes = AES(key);
      final modes = [
        ...modesOf(aes, iv, Padding.none),
        ...streamModesOf(aes, iv),
      ];
      aes.dispose();
      for (final mode in modes) {
        expect(() => mode.encrypt([]), throwsWith<StateError>(disposed),
            reason: mode.name);
        expect(() => mode.decrypt([]), throwsWith<StateError>(disposed),
            reason: mode.name);
      }
    });

    test('a running conversion throws at its next chunk', () {
      final aes = AES(key);
      List<Sink<List<int>>> start(List<Mode> modes) => [
            for (final mode in modes) ...[
              mode.encryptor(),
              mode.decryptor(),
            ],
          ]
              .map((c) => c.startChunkedConversion(
                  ChunkedConversionSink<Uint8List>.withCallback((_) {})))
              .toList();
      final padded = start(modesOf(aes, iv));
      final unpadded = start(streamModesOf(aes, iv));
      for (final sink in [...padded, ...unpadded]) {
        sink.add(Uint8List(32));
      }
      aes.dispose();
      for (final sink in [...padded, ...unpadded]) {
        expect(() => sink.add([1]), throwsWith<StateError>(disposed));
      }
      // the last block of a padded mode throws too
      for (final sink in padded) {
        expect(sink.close, throwsWith<StateError>(disposed));
      }
    });

    test('a running stream ends with the error', () async {
      final aes = AES(key);
      final controller = StreamController<List<int>>();
      final result = expectLater(
        controller.stream.transform(aes.cbc().encryptor(iv: iv)).toList(),
        throwsWith<StateError>(disposed),
      );
      controller.add(Uint8List(32));
      await Future<void>.delayed(Duration.zero);
      aes.dispose();
      controller.add(Uint8List(32));
      await controller.close();
      await result;
    });

    test('dispose can be called again', () {
      final aes = AES(key)..dispose();
      aes.dispose();
      expect(() => aes.ecb(), throwsWith<StateError>(disposed));
    });

    test('other AES objects keep working', () {
      final a = AES(key);
      final b = AES(key);
      final expected = a.ecb().encrypt(input);
      a.dispose();
      expect(b.ecb().encrypt(input), equals(expected));
    });

    test('GCM, CCM, GCM-SIV, EAX and OCB made before dispose stop with it', () {
      final aes = AES(key);
      final nonce = iv.sublist(0, 12);
      final aeads = <AEAD>[
        aes.gcm(),
        aes.ccm(),
        aes.gcmSiv(),
        aes.eax(nonceSize: 12),
        aes.ocb(nonceSize: 12),
      ];
      final boxes = [for (final aead in aeads) aead.seal(input)];
      aes.dispose();
      for (int i = 0; i < aeads.length; ++i) {
        final aead = aeads[i];
        final calls = <String, Object? Function()>{
          'encrypt': () => aead.encrypt(input, nonce: nonce),
          'decrypt': () => aead.decrypt(boxes[i].sublist(12), nonce: nonce),
          'seal': () => aead.seal(input),
          'open': () => aead.open(boxes[i]),
        };
        calls.forEach((name, call) {
          expect(call, throwsWith<StateError>(disposed),
              reason: '${aead.name} $name');
        });
      }
    });
  });

  group('AES rejection', () {
    test('key must be 16, 24, or 32 bytes', () {
      for (int i = 0; i < 100; ++i) {
        final k = Uint8List(i);
        if (i == 16 || i == 24 || i == 32) {
          expect(() => AES(k).ecb().encrypt(input), returnsNormally,
              reason: 'length: $i');
        } else {
          expect(
              () => AES(k),
              throwsWith<ArgumentError>('Invalid argument (key): '
                  'length must be one of [16, 24, 32] bytes: $i'),
              reason: 'length: $i');
        }
      }
    });

    test('IV must be exactly 16 bytes (CBC and PCBC)', () {
      final aes = AES(key);
      // no padding, so that blocks of zeros decrypt
      final cbc = aes.cbc(padding: Padding.none);
      final pcbc = aes.pcbc(padding: Padding.none);
      for (int i = 0; i < 40; ++i) {
        final iv = Uint8List(i);
        final calls = <String, Object? Function()>{
          'cbc.encrypt': () => cbc.encrypt(input, iv: iv),
          'cbc.decrypt': () => cbc.decrypt(input, iv: iv),
          'cbc.encryptor': () => cbc.encryptor(iv: iv),
          'cbc.decryptor': () => cbc.decryptor(iv: iv),
          'pcbc.encrypt': () => pcbc.encrypt(input, iv: iv),
          'pcbc.decrypt': () => pcbc.decrypt(input, iv: iv),
          'pcbc.encryptor': () => pcbc.encryptor(iv: iv),
          'pcbc.decryptor': () => pcbc.decryptor(iv: iv),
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

    test('IV must be 16 or 32 bytes (IGE)', () {
      final ige = AES(key).ige(padding: Padding.none);
      for (int i = 0; i < 40; ++i) {
        final iv = Uint8List(i);
        final calls = <String, Object? Function()>{
          'encrypt': () => ige.encrypt(input, iv: iv),
          'decrypt': () => ige.decrypt(input, iv: iv),
          'encryptor': () => ige.encryptor(iv: iv),
          'decryptor': () => ige.decryptor(iv: iv),
        };
        calls.forEach((name, call) {
          if (i == 16 || i == 32) {
            expect(call, returnsNormally, reason: '$name, length: $i');
          } else {
            expect(
                call,
                throwsWith<ArgumentError>('Invalid argument (iv): '
                    'length must be one of [16, 32] bytes: $i'),
                reason: '$name, length: $i');
          }
        });
      }
    });

    test('a stream throws on invalid input size', () async {
      final aes = AES(key);
      final inp = chunked(randomBytes(17), [7]);
      const size = 'Bad state: Invalid input size';
      for (final mode in [
        ...modesOf(aes, iv, Padding.none),
        ...modesOf(aes, iv),
      ]) {
        await expectLater(
            joined(mode.decryptor(), inp), throwsWith<StateError>(size),
            reason: mode.name);
      }
      for (final mode in modesOf(aes, iv, Padding.none)) {
        await expectLater(
            joined(mode.encryptor(), inp), throwsWith<StateError>(size),
            reason: mode.name);
      }
    });

    test('a wrong pad is rejected in a stream as in one call', () async {
      final aes = AES(key);
      final raw = modesOf(aes, iv, Padding.none);
      final padded = modesOf(aes, iv);
      // the last block decrypts to ...05 05 05 05 04
      final plain = [...Uint8List(27), 5, 5, 5, 5, 4];
      const bad = 'Bad state: Invalid padding';
      for (int i = 0; i < 4; ++i) {
        final cipherText = raw[i].encrypt(plain);
        expect(() => padded[i].decrypt(cipherText), throwsWith<StateError>(bad),
            reason: padded[i].name);
        await expectLater(
          joined(padded[i].decryptor(), chunked(cipherText, [5])),
          throwsWith<StateError>(bad),
          reason: padded[i].name,
        );
        // no message at all has no pad either
        await expectLater(
          joined(padded[i].decryptor(), []),
          throwsWith<StateError>(bad),
          reason: padded[i].name,
        );
      }
    });
  });

  group('AES other modes', () {
    final key = List<int>.generate(32, (i) => i);
    final iv = List<int>.generate(16, (i) => i + 1);
    final plaintext = List<int>.generate(23, (i) => i + 2);

    test('AES CTR Mode', () {
      final ctr = AES(key).ctr();
      expect(ctr.decrypt(ctr.encrypt(plaintext, iv: iv), iv: iv),
          equals(plaintext));
    });

    test('AES CFB Mode', () {
      final cfb = AES(key).cfb();
      expect(cfb.decrypt(cfb.encrypt(plaintext, iv: iv), iv: iv),
          equals(plaintext));
    });

    test('AES CFB-8 Mode', () {
      final cfb = AES(key).cfb8();
      expect(cfb.decrypt(cfb.encrypt(plaintext, iv: iv), iv: iv),
          equals(plaintext));
    });

    test('AES CFB-64 Mode', () {
      final cfb = AES(key).cfb64();
      expect(cfb.decrypt(cfb.encrypt(plaintext, iv: iv), iv: iv),
          equals(plaintext));
    });

    test('AES CFB-128 Mode', () {
      final cfb = AES(key).cfb128();
      expect(cfb.decrypt(cfb.encrypt(plaintext, iv: iv), iv: iv),
          equals(plaintext));
    });

    test('AES OFB Mode', () {
      final ofb = AES(key).ofb();
      expect(ofb.decrypt(ofb.encrypt(plaintext, iv: iv), iv: iv),
          equals(plaintext));
    });

    test('AES OFB-8 Mode', () {
      final ofb = AES(key).ofb8();
      expect(ofb.decrypt(ofb.encrypt(plaintext, iv: iv), iv: iv),
          equals(plaintext));
    });

    test('AES OFB-64 Mode', () {
      final ofb = AES(key).ofb64();
      expect(ofb.decrypt(ofb.encrypt(plaintext, iv: iv), iv: iv),
          equals(plaintext));
    });

    test('AES OFB-128 Mode', () {
      final ofb = AES(key).ofb128();
      expect(ofb.decrypt(ofb.encrypt(plaintext, iv: iv), iv: iv),
          equals(plaintext));
    });

    test('AES GCM Mode', () {
      final gcm = AES(key).gcm();
      expect(gcm.open(gcm.seal(plaintext)), equals(plaintext));
    });

    test('AES CCM Mode', () {
      final ccm = AES(key).ccm();
      expect(ccm.open(ccm.seal(plaintext)), equals(plaintext));
    });

    test('AES GCM-SIV Mode', () {
      final siv = AES(key).gcmSiv();
      expect(siv.open(siv.seal(plaintext)), equals(plaintext));
    });
  });
}
