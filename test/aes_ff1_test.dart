// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';
import 'package:cipherlib/src/aes.dart' show $ff1AnyLength;
import 'package:test/test.dart';

import 'aead_contract.dart' show HugeList;
import 'fixtures/aes_ff1_vectors.dart';
import 'utils.dart';

const _disposed = 'Bad state: The cipher is disposed';
const _digits36 = '0123456789abcdefghijklmnopqrstuvwxyz';

/// The numerals of [text] in [alphabet].
List<int> _numerals(String text, String alphabet) =>
    [for (final c in text.codeUnits) alphabet.codeUnits.indexOf(c)];

/// The text of [numerals] in [alphabet].
String _text(List<int> numerals, String alphabet) =>
    String.fromCharCodes([for (final d in numerals) alphabet.codeUnitAt(d)]);

void main() {
  final key = Uint8List.fromList(List.generate(32, (i) => i * 7 + 3));

  group('AES-FF1 known answers', () {
    // NIST, FF1 samples 1 to 9
    for (final v in aesFf1NistVectors) {
      final radix = int.parse(v['radix']!);
      test('NIST sample ${v['sample']}, radix $radix', () {
        final aes = AES(fromHex(v['key']!));
        final tweak = fromHex(v['tweak']!);
        final ff1 = aes.ff1(alphabet: _digits36.substring(0, radix));
        expect(ff1.encryptString(v['pt']!, tweak: tweak), v['ct']);
        expect(ff1.decryptString(v['ct']!, tweak: tweak), v['pt']);
        // the same as numerals
        final numeral = aes.ff1(radix: radix);
        final pt = _numerals(v['pt']!, _digits36);
        final ct = _numerals(v['ct']!, _digits36);
        expect(numeral.encrypt(pt, tweak: tweak), ct);
        expect(numeral.decrypt(ct, tweak: tweak), pt);
      });
    }

    // Project Wycheproof, aes_ff1_*_test.json
    test('Wycheproof, ${aesFf1WycheproofVectors.length} cases', () {
      for (final v in aesFf1WycheproofVectors) {
        final reason = '${v['file']} tcId ${v['tcId']}: ${v['comment']}';
        final radix = int.parse(v['radix']!);
        final alphabet = v['alphabet'];
        final tweak = fromHex(v['tweak']!);
        final keyBytes = fromHex(v['key']!);
        final flags = v['flags']!;
        if (flags == 'InvalidKeySize') {
          expect(() => AES(keyBytes), throwsArgumentError, reason: reason);
          continue;
        }
        final aes = AES(keyBytes);
        final ff1 = alphabet == null
            ? aes.ff1(radix: radix)
            : aes.ff1(alphabet: alphabet);
        if (alphabet != null) {
          final msg = v['msg']!;
          if (v['result'] == 'invalid') {
            expect(
                () => ff1.encryptString(msg, tweak: tweak), throwsArgumentError,
                reason: reason);
            continue;
          }
          if (flags == 'SmallMessageSize') {
            // Below the floor of SP 800-38G Rev. 1, which Wycheproof keeps
            // as valid: refused, and right through the hook
            expect(
                () => ff1.encryptString(msg, tweak: tweak), throwsArgumentError,
                reason: reason);
            final hook = $ff1AnyLength(aes, radix);
            final ct = hook.encrypt(_numerals(msg, alphabet), tweak: tweak);
            expect(_text(ct, alphabet), v['ct'], reason: reason);
            continue;
          }
          expect(ff1.encryptString(msg, tweak: tweak), v['ct'], reason: reason);
          expect(ff1.decryptString(v['ct']!, tweak: tweak), msg,
              reason: reason);
          continue;
        }
        final numerals = v['numerals'];
        final msg = numerals == null
            ? fromHex(v['msg']!)
            : [for (final d in numerals.split(' ')) int.parse(d)];
        if (v['result'] == 'invalid') {
          expect(() => ff1.encrypt(msg, tweak: tweak), throwsArgumentError,
              reason: reason);
          continue;
        }
        if (flags == 'SmallMessageSize') {
          expect(() => ff1.encrypt(msg, tweak: tweak), throwsArgumentError,
              reason: reason);
          final hook = $ff1AnyLength(aes, radix);
          expect(toHex(hook.encrypt(msg, tweak: tweak)), v['ct'],
              reason: reason);
          expect(toHex(hook.decrypt(fromHex(v['ct']!), tweak: tweak)), v['msg'],
              reason: reason);
          continue;
        }
        expect(toHex(ff1.encrypt(msg, tweak: tweak)), v['ct'], reason: reason);
        expect(toHex(ff1.decrypt(fromHex(v['ct']!), tweak: tweak)), v['msg'],
            reason: reason);
      }
    });

    // NIST ACVP, ACVP-AES-FF1-1.0: text in each group's alphabet
    test('ACVP, ${aesFf1AcvpVectors.length} cases', () {
      for (final v in aesFf1AcvpVectors) {
        final reason = 'tgId ${v['tgId']} tcId ${v['tcId']}';
        final ff1 = AES(fromHex(v['key']!)).ff1(alphabet: v['alphabet']);
        final tweak = fromHex(v['tweak']!);
        expect(ff1.encryptString(v['pt']!, tweak: tweak), v['ct'],
            reason: reason);
        expect(ff1.decryptString(v['ct']!, tweak: tweak), v['pt'],
            reason: reason);
      }
    });

    // FF1 in Python with big integers, for radixes no source above has: a
    // half that wraps through the sign bit, and numerals that need the exact
    // multiply-shift constant
    test('a second implementation, ${aesFf1ReferenceVectors.length} cases', () {
      for (final v in aesFf1ReferenceVectors) {
        final radix = int.parse(v['radix']!);
        final reason = 'radix $radix, ${v['pt']!.length ~/ 2} numerals';
        final ff1 = AES(fromHex(v['key']!)).ff1(radix: radix);
        final tweak = fromHex(v['tweak']!);
        expect(toHex(ff1.encrypt(fromHex(v['pt']!), tweak: tweak)), v['ct'],
            reason: reason);
        expect(toHex(ff1.decrypt(fromHex(v['ct']!), tweak: tweak)), v['pt'],
            reason: reason);
      }
    });

    // NIST sample 1, its digits mapped to Greek letters: an alphabet of
    // code units above 255 gives the same numerals
    test('NIST sample 1 in another alphabet', () {
      const greek = 'αβγδεζηθικ';
      final v = aesFf1NistVectors[0];
      final ff1 = AES(fromHex(v['key']!)).ff1(alphabet: greek);
      final pt = _text(_numerals(v['pt']!, _digits36), greek);
      final ct = _text(_numerals(v['ct']!, _digits36), greek);
      expect(ff1.encryptString(pt), ct);
      expect(ff1.decryptString(ct), pt);
    });
  });

  group('AES-FF1', () {
    test('name and limits', () {
      final aes = AES(key);
      expect(aes.ff1().name, 'AES/FF1');
      final floors = {2: 20, 3: 13, 10: 6, 16: 5, 36: 4, 62: 4, 100: 3, 256: 3};
      floors.forEach((radix, min) {
        final ff1 = aes.ff1(radix: radix);
        expect(ff1.radix, radix);
        expect(ff1.minLength, min, reason: 'radix $radix');
        expect(ff1.maxLength, 4096);
      });
      expect(aes.ff1().radix, 10);
      expect(aes.ff1(alphabet: 'ABCDEFGHIJKLMNOP').radix, 16);
      expect($ff1AnyLength(aes, 10).minLength, 2);
    });

    test('round trips every radix, from the shortest to the longest', () {
      final aes = AES(key);
      for (final radix in [2, 3, 10, 26, 36, 62, 85, 100, 255, 256]) {
        final ff1 = aes.ff1(radix: radix);
        for (final n in [ff1.minLength, ff1.minLength + 1, 33, 200, 4096]) {
          final message = [for (final b in randomBytes(n)) b % radix];
          final tweak = randomBytes(n % 23);
          final ct = ff1.encrypt(message, tweak: tweak);
          expect(ct.length, n);
          expect(ct.every((d) => d < radix), isTrue);
          expect(ff1.encrypt(message, tweak: tweak), ct,
              reason: 'the same every time');
          expect(ff1.decrypt(ct, tweak: tweak), message,
              reason: 'radix $radix, $n numerals');
        }
      }
    });

    test('changes with the key and the tweak', () {
      final message = [for (int i = 0; i < 16; ++i) i % 10];
      final ct = AES(key).ff1().encrypt(message);
      expect(AES(key).ff1().encrypt(message, tweak: []), ct,
          reason: 'none is an empty tweak');
      expect(AES(key).ff1().encrypt(message, tweak: [0]), isNot(ct));
      expect(AES(key.sublist(0, 16)).ff1().encrypt(message), isNot(ct));
    });

    // NIST sample 2, with its message and tweak in every list type, and the
    // tweak's bytes plus multiples of 256
    test('takes every list type, each tweak element as its low 8 bits', () {
      final v = aesFf1NistVectors[1];
      final ff1 = AES(fromHex(v['key']!)).ff1();
      final tweak = fromHex(v['tweak']!);
      final pt = _numerals(v['pt']!, _digits36);
      final ct = _numerals(v['ct']!, _digits36);
      inputTypes(pt).forEach((type, input) {
        expect(ff1.encrypt(input, tweak: tweak), ct, reason: type);
      });
      inputTypes(tweak).forEach((type, input) {
        expect(ff1.encrypt(pt, tweak: input), ct, reason: type);
        expect(ff1.decrypt(ct, tweak: input), pt, reason: type);
      });
      final wide = [for (final b in tweak) b + 256 * (b & 3) - 512];
      expect(ff1.encrypt(pt, tweak: wide), ct);
      expect(ff1.encrypt(pt, tweak: Int8List.fromList(tweak)), ct);
    });

    test('leaves its input as it was', () {
      final ff1 = AES(key).ff1(radix: 36);
      final message = [for (final b in randomBytes(20)) b % 36];
      final copy = List<int>.of(message);
      final tweak = randomBytes(9);
      final tweakCopy = Uint8List.fromList(tweak);
      final ct = ff1.encrypt(message, tweak: tweak);
      final ctCopy = Uint8List.fromList(ct);
      ff1.decrypt(ct, tweak: tweak);
      expect(message, copy);
      expect(tweak, tweakCopy);
      expect(ct, ctCopy);
    });

    test('maps text through its alphabet', () {
      const base62 =
          '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
      final aes = AES(key);
      final ff1 = aes.ff1(alphabet: base62);
      const text = 'Ab3xZ9q2Kk';
      final ct = ff1.encryptString(text, tweak: [1, 2]);
      expect(ct.length, text.length);
      expect(ct.codeUnits.every((c) => base62.codeUnits.contains(c)), isTrue);
      expect(ff1.decryptString(ct, tweak: [1, 2]), text);
      final numerals =
          aes.ff1(radix: 62).encrypt(_numerals(text, base62), tweak: [1, 2]);
      expect(_text(numerals, base62), ct);
    });

    test('takes the first digits as the alphabet of a radix up to 10', () {
      final aes = AES(key);
      final octal = aes.ff1(radix: 8);
      final ct = octal.encryptString('0123456701234567');
      expect(ct, matches(RegExp(r'^[0-7]{16}$')));
      expect(octal.decryptString(ct), '0123456701234567');
      expect(aes.ff1().encryptString('4111111111111111'),
          aes.ff1(radix: 10).encryptString('4111111111111111'));
      expect(
          () => aes.ff1(radix: 36).encryptString('0123456789'),
          throwsWith<StateError>(
              'Bad state: A radix above 10 needs an alphabet for text'));
      expect(
          () => aes.ff1(radix: 11).decryptString('0123456789'),
          throwsWith<StateError>(
              'Bad state: A radix above 10 needs an alphabet for text'));
    });

    test('refuses a length outside its limits', () {
      final aes = AES(key);
      final ff1 = aes.ff1();
      for (final n in [0, 1, 5, 4097]) {
        final msg = 'length must be from 6 to 4096 numerals: $n';
        expect(() => ff1.encrypt(Uint8List(n)),
            throwsWith<ArgumentError>('Invalid argument (message): $msg'));
        expect(() => ff1.decrypt(Uint8List(n)),
            throwsWith<ArgumentError>('Invalid argument (cipherText): $msg'));
        expect(() => ff1.encryptString('0' * n),
            throwsWith<ArgumentError>('Invalid argument (text): $msg'));
        expect(() => ff1.decryptString('0' * n),
            throwsWith<ArgumentError>('Invalid argument (cipherText): $msg'));
      }
      expect(
          () => aes.ff1(radix: 256).encrypt(Uint8List(2)),
          throwsWith<ArgumentError>('Invalid argument (message): '
              'length must be from 3 to 4096 numerals: 2'));
    });

    test('refuses a numeral not below the radix', () {
      final ff1 = AES(key).ff1();
      const refused = 'holds a numeral not below the radix 10';
      for (final bad in [10, 255, 256, -1, -256]) {
        final input = [1, 2, 3, bad, 5, 6, 7];
        expect(
            () => ff1.encrypt(input),
            throwsWith<ArgumentError>(
                'Invalid argument(s) (message): $refused'),
            reason: '$bad');
        expect(
            () => ff1.decrypt(input),
            throwsWith<ArgumentError>(
                'Invalid argument(s) (cipherText): $refused'),
            reason: '$bad');
      }
    });

    test('refuses a character not in its alphabet', () {
      final ff1 = AES(key).ff1();
      const refused = 'holds a character not in the alphabet';
      for (final text in [
        '12345a',
        '12345\u0660',
        '1234 5',
        '12345\u{1F600}'
      ]) {
        expect(() => ff1.encryptString(text),
            throwsWith<ArgumentError>('Invalid argument(s) (text): $refused'),
            reason: text);
        expect(
            () => ff1.decryptString(text),
            throwsWith<ArgumentError>(
                'Invalid argument(s) (cipherText): $refused'),
            reason: text);
      }
    });

    test('refuses a tweak of 2^32 bytes or more', () {
      final ff1 = AES(key).ff1();
      const n = 4294967296;
      expect(
          () => ff1.encrypt(Uint8List(6), tweak: HugeList(n)),
          isJS
              ? throwsWebTooLong(n, 'tweak')
              : throwsWith<ArgumentError>('Invalid argument (tweak): '
                  'length must be below 4294967296 bytes: $n'));
    });

    test('refuses a radix or alphabet it cannot take', () {
      final aes = AES(key);
      expect(
          () => aes.ff1(radix: 10, alphabet: '0123456789'),
          throwsWith<ArgumentError>(
              'Invalid argument(s): Pass either a radix or an alphabet'));
      for (final radix in [-1, 0, 1, 257]) {
        expect(
            () => aes.ff1(radix: radix),
            throwsWith<RangeError>('RangeError (radix): Invalid value: '
                'Not in inclusive range 2..256: $radix'));
      }
      for (final n in [0, 1, 257]) {
        expect(
            () => aes.ff1(
                alphabet:
                    String.fromCharCodes(List.generate(n, (i) => 0x100 + i))),
            throwsWith<ArgumentError>('Invalid argument (alphabet): '
                'length must be from 2 to 256 characters: $n'));
      }
      expect(
          () => aes.ff1(alphabet: '0123456780'),
          throwsWith<ArgumentError>(
              'Invalid argument(s) (alphabet): holds a character twice'));
      for (final alphabet in ['01\u{1F600}', '01\uD800', '\uDC0001']) {
        expect(
            () => aes.ff1(alphabet: alphabet),
            throwsWith<ArgumentError>('Invalid argument(s) (alphabet): '
                'holds half of a surrogate pair'),
            reason: alphabet);
      }
    });

    test('dispose stops FF1 and ff1', () {
      final aes = AES(key);
      final ff1 = aes.ff1();
      final ct = ff1.encrypt(Uint8List(16));
      aes.dispose();
      final disposed = throwsWith<StateError>(_disposed);
      expect(() => ff1.encrypt(Uint8List(16)), disposed);
      expect(() => ff1.decrypt(ct), disposed);
      expect(() => ff1.encryptString('0123456789'), disposed);
      expect(() => ff1.decryptString('0123456789'), disposed);
      expect(aes.ff1, disposed);
      expect(() => $ff1AnyLength(aes, 10), disposed);
    });
  });
}
