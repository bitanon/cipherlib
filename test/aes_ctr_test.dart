// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:convert' show ChunkedConversionSink;
import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';
import 'package:test/test.dart';

import 'utils.dart';

void main() {
  final key = Uint8List(32);
  final iv = Uint8List(16);
  final input = Uint8List(64);
  group('AES-CTR parameters', () {
    test("name is correct", () {
      expect(AES(key).ctr().name, "AES/CTR/NoPadding");
    });

    test("counterBits is correct", () {
      expect(AES(key).ctr().counterBits, 64);
      expect(AES(key).ctr(counterBits: 100).counterBits, 100);
    });

    test("takes the IV in each call", () {
      expect(() => AES(key).ctr().encrypt(input, iv: iv), returnsNormally);
    });

    test('an IV from a 64-bit nonce and a 64-bit counter', () {
      // 0x0102030405060708 and 0x1112131415161718, in 32-bit halves that
      // dart2js can represent
      final nonce = Nonce64.int32(0x05060708, 0x01020304);
      final counter = Nonce64.int32(0x15161718, 0x11121314);
      final ctr = AES(key).ctr();
      final expected = ctr.encrypt(input,
          iv: fromHex('0102030405060708' '1112131415161718'));
      expect(
        ctr.encrypt(input,
            iv: [...nonce.reverse().bytes, ...counter.reverse().bytes]),
        equals(expected),
      );
    });
  });

  // https://csrc.nist.gov/pubs/sp/800/38/a/final
  group('AES-CTR known answers: NIST SP 800-38A', () {
    group('F5.1 CTR-AES128.Encrypt', () {
      var key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
      var iv = fromHex('f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff');
      var plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51'
        '30c81c46a35ce411e5fbc1191a0a52ef'
        'f69f2445df4f9b17ad2b417be66c3710',
      );
      var cipher = fromHex(
        '874d6191b620e3261bef6864990db6ce'
        '9806f66b7970fdff8617187bb9fffdff'
        '5ae4df3edbd5d35e5b4f09020db03eab'
        '1e031dda2fbe03d1792170a0f3009cee',
      );
      var aes = AES(key).ctr();
      test('encrypt', () {
        var actual = aes.encrypt(plain, iv: iv);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher, iv: iv);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('F5.3 CTR-AES192.Encrypt', () {
      var key = fromHex('8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b');
      var iv = fromHex('f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff');
      var plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51'
        '30c81c46a35ce411e5fbc1191a0a52ef'
        'f69f2445df4f9b17ad2b417be66c3710',
      );
      var cipher = fromHex(
        '1abc932417521ca24f2b0459fe7e6e0b'
        '090339ec0aa6faefd5ccc2c6f4ce8e94'
        '1e36b26bd1ebc670d1bd1d665620abf7'
        '4f78a7f6d29809585a97daec58c6b050',
      );
      var aes = AES(key).ctr();
      test('encrypt', () {
        var actual = aes.encrypt(plain, iv: iv);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher, iv: iv);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('F5.5 CTR-AES256.Encrypt', () {
      var key = fromHex(
        '603deb1015ca71be2b73aef0857d7781'
        '1f352c073b6108d72d9810a30914dff4',
      );
      var iv = fromHex('f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff');
      var plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51'
        '30c81c46a35ce411e5fbc1191a0a52ef'
        'f69f2445df4f9b17ad2b417be66c3710',
      );
      var cipher = fromHex(
        '601ec313775789a5b7a7f504bbf3d228'
        'f443e3ca4d62b59aca84e990cacaf5c5'
        '2b0930daa23de94ce87017ba2d84988d'
        'dfc9c58db67aada613c2dd08457941a6',
      );
      var aes = AES(key).ctr();
      test('encrypt', () {
        var actual = aes.encrypt(plain, iv: iv);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher, iv: iv);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
  });

  group('AES-CTR empty message', () {
    var key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
    var iv = fromHex('000102030405060708090a0b0c0d0e0f');
    var plain = Uint8List(0);
    var cipher = Uint8List(0);
    var aes = AES(key).ctr();
    test('encrypt', () {
      var actual = aes.encrypt(plain, iv: iv);
      expect(toHex(actual), equals(toHex(cipher)));
    });
    test('decrypt', () {
      var reverse = aes.decrypt(cipher, iv: iv);
      expect(toHex(reverse), equals(toHex(plain)));
    });
  });

  group('AES-CTR non block', () {
    var key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
    var iv = fromHex('000102030405060708090a0b0c0d0e0f');
    var plain = fromHex('6bc1');
    var cipher = fromHex('3b3f');
    var aes = AES(key).ctr();
    test('encrypt', () {
      var actual = aes.encrypt(plain, iv: iv);
      expect(toHex(actual), equals(toHex(cipher)));
    });
    test('decrypt', () {
      var reverse = aes.decrypt(cipher, iv: iv);
      expect(toHex(reverse), equals(toHex(plain)));
    });
  });

  group('AES-CTR text message', () {
    group('AES128', () {
      var key = 'abcdefghijklmnop'.codeUnits;
      var iv = 'lka9JLKasljkdPsd'.codeUnits;
      var plain = 'A not very secret message'.codeUnits;
      var cipher =
          fromHex('047B37EBDE11A491CB3F7842E48E54F8326E293619E69BE24B');
      var aes = AES(key).ctr();
      test('encrypt', () {
        var actual = aes.encrypt(plain, iv: iv);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher, iv: iv);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('AES192', () {
      var key = 'abcdefghijklmnopqrstuvwx'.codeUnits;
      var iv = 'lka9JLKasljkdPsd'.codeUnits;
      var plain = 'A not very secret message'.codeUnits;
      var cipher =
          fromHex('A85734374F88C90877C39D7A4C78177F5F80290F7E2F4B4B15');
      var aes = AES(key).ctr();
      test('encrypt', () {
        var actual = aes.encrypt(plain, iv: iv);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher, iv: iv);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('AES256', () {
      var key = 'abcdefghijklmnopqrstuvwxyz012345'.codeUnits;
      var iv = 'lka9JLKasljkdPsd'.codeUnits;
      var plain = 'A not very secret message'.codeUnits;
      var cipher =
          fromHex('05A2F1FF79461F903C9E9DE82FF710244D36E35AF3AA8B6695');
      var aes = AES(key).ctr();
      test('encrypt', () {
        var actual = aes.encrypt(plain, iv: iv);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher, iv: iv);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
  });

  group('AES-CTR counter', () {
    // CTR keystream blocks must match the ECB encryption of counter blocks
    test('carry paths for 33, 65, and 97 bits', () {
      final aes = AES(randomBytes(16));
      final ecb = aes.ecb(padding: Padding.none);
      // the IV, then the counter block after it
      final cases = {
        33: [
          '000000000000000000000000ffffffff',
          '00000000000000000000000100000000',
        ],
        65: [
          '0000000000000000ffffffffffffffff',
          '00000000000000010000000000000000',
        ],
        97: [
          '00000000ffffffffffffffffffffffff',
          '00000001000000000000000000000000',
        ],
      };
      cases.forEach((bits, blocks) {
        final iv = fromHex(blocks[0]);
        final next = fromHex(blocks[1]);
        final out = aes.ctr(counterBits: bits).encrypt(Uint8List(32), iv: iv);
        expect(toHex(out),
            equals(toHex([...ecb.encrypt(iv), ...ecb.encrypt(next)])),
            reason: '[bits: $bits]');
      });
    });

    test('merge path for 32-bit counter', () {
      final aes = AES(randomBytes(16));
      final ecb = aes.ecb(padding: Padding.none);
      final iv = fromHex('0102030405060708090a0b0cffffffff');
      final next = fromHex('0102030405060708090a0b0c00000000');
      final out = aes.ctr(counterBits: 32).encrypt(Uint8List(32), iv: iv);
      expect(toHex(out),
          equals(toHex([...ecb.encrypt(iv), ...ecb.encrypt(next)])));
    });

    test('carry is discarded beyond 72 counter bits', () {
      final aes = AES(randomBytes(16));
      final ecb = aes.ecb(padding: Padding.none);
      final iv = fromHex('FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF');
      final k0 = ecb.encrypt(fromHex('FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF'));
      final k1 = ecb.encrypt(fromHex('FFFFFFFFFFFFFF000000000000000000'));
      final out = aes.ctr(counterBits: 72).encrypt(Uint8List(32), iv: iv);
      expect(toHex(out), equals(toHex([...k0, ...k1])));
    });

    test('takes up to 2^counterBits blocks, wherever the counter starts', () {
      final aes = AES(randomBytes(16));
      final ecb = aes.ecb(padding: Padding.none);
      for (final bits in [1, 2, 3, 5]) {
        final ctr = aes.ctr(counterBits: bits);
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
          expect(
            () => ctr.encryptor(iv: iv).convert(Uint8List(16 * blocks + 1)),
            throwsWith<ArgumentError>(
              'Invalid argument (message): $message: ${16 * blocks + 1}',
            ),
          );
        }
      }
    });

    test('a stream stops at the limit, before any of the chunk', () async {
      final ctr = AES(randomBytes(16)).ctr(counterBits: 2);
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

  group('AES-CTR paths agree', () {
    test('a new IV for each message', () {
      var key = randomBytes(24);
      var aes = AES(key).ctr();
      for (int j = 0; j < 100; j++) {
        var iv = randomBytes(16);
        var inp = randomBytes(j);
        var cipher = aes.encrypt(inp, iv: iv);
        var plain = aes.decrypt(cipher, iv: iv);
        expect(toHex(plain), equals(toHex(inp)), reason: '[size: $j]');
      }
    });

    test('stream matches encrypt with chunked input', () async {
      final key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
      final iv = fromHex('000102030405060708090a0b0c0d0e0f');
      final plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51'
        '30c81c46a35ce411e5fbc1191a0a52ef'
        'f69f2445df4f9b17ad2b417be66c3710',
      );
      final aes = AES(key).ctr();
      final actual =
          await joined(aes.encryptor(iv: iv), chunked(plain, [5, 14, 20, 25]));

      expect(actual, equals(aes.encrypt(plain, iv: iv)));
      expect(aes.decrypt(actual, iv: iv), equals(plain));
    });

    test('stream matches decrypt with chunked input', () async {
      final key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
      final iv = fromHex('000102030405060708090a0b0c0d0e0f');
      final plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51'
        '30c81c46a35ce411e5fbc1191a0a52ef'
        'f69f2445df4f9b17ad2b417be66c3710',
      );
      final aes = AES(key).ctr();
      final cipher = aes.encrypt(plain, iv: iv);
      final actual =
          await joined(aes.decryptor(iv: iv), chunked(cipher, [3, 18, 25, 34]));

      expect(actual, equals(aes.decrypt(cipher, iv: iv)));
      expect(actual, equals(plain));
    });

    test('input types agree: AES(Uint8List(16)).ctr().encrypt(b, iv: iv)', () {
      expectInputTypesAgree(
          (b) => AES(Uint8List(16)).ctr().encrypt(b, iv: Uint8List(16)));
    });
  });

  group('AES-CTR rejection', () {
    test('a key that is a view into a larger buffer is accepted', () {
      final backing = Uint8List.fromList(List<int>.generate(64, (i) => i));
      final view = Uint8List.sublistView(backing, 2, 34);
      final copy = Uint8List.fromList(view);
      expect(
        toHex(AES(view).ctr().encrypt(input, iv: iv)),
        equals(toHex(AES(copy).ctr().encrypt(input, iv: iv))),
      );
    });

    test('IV must be exactly 16 bytes', () {
      final ctr = AES(Uint8List(16)).ctr();
      for (int i = 0; i < 40; ++i) {
        final iv = Uint8List(i);
        final calls = <String, Object? Function()>{
          'encrypt': () => ctr.encrypt([0], iv: iv),
          'decrypt': () => ctr.decrypt([0], iv: iv),
          'encryptor': () => ctr.encryptor(iv: iv),
          'decryptor': () => ctr.decryptor(iv: iv),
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
      final aes = AES(key);
      for (final bits in [0, 129, -1]) {
        expect(
            () => aes.ctr(counterBits: bits),
            throwsWith<RangeError>('RangeError (counterBits): Invalid value: '
                'Not in inclusive range 1..128: $bits'));
      }
      expect(() => aes.ctr(counterBits: 1), returnsNormally);
      expect(() => aes.ctr(counterBits: 128), returnsNormally);
    });
  });
}
