// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:async';
import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:test/test.dart';

import '../utils.dart';

/// One mode, called the same way whatever its API.
class _Mode {
  const _Mode(this.encrypt, this.decrypt, this.decryptor);

  final Uint8List Function(List<int> message) encrypt;
  final Uint8List Function(List<int> cipherText) decrypt;
  final StreamTransformer<List<int>, List<int>> decryptor;
}

/// Records the size of the block it is asked to read a pad from.
class _RecordingPadding extends Padding {
  int? seen;

  @override
  String get name => 'Recording';

  @override
  bool pad(Uint8List block, int pos, [int? size]) => false;

  @override
  int getPadLength(Uint8List block, [int? size]) {
    seen = size ?? block.length;
    return 0;
  }
}

void main() {
  final key16 = Uint8List.fromList(List.generate(16, (i) => i + 1));
  final iv8 = Uint8List.fromList(List.generate(8, (i) => i + 40));
  final iv16 = Uint8List.fromList(List.generate(16, (i) => i + 40));
  final iv32 = Uint8List.fromList(List.generate(32, (i) => i + 40));

  // Each one-shot decrypt must read the pad from the last block only, as the
  // stream decryptors do, so a pad is 1 to one block long.
  final aes = AES(key16);
  final blowfish = Blowfish(key16);
  final twofish = Twofish(key16);

  final modes = <String, (int, _Mode Function(Padding))>{
    'AES/ECB': (
      16,
      (p) {
        final ecb = aes.ecb(padding: p);
        return _Mode(ecb.encrypt, ecb.decrypt, ecb.decryptor());
      }
    ),
    'AES/CBC': (
      16,
      (p) {
        final cbc = aes.cbc(padding: p);
        return _Mode(
          (m) => cbc.encrypt(m, iv: iv16),
          (c) => cbc.decrypt(c, iv: iv16),
          cbc.decryptor(iv: iv16),
        );
      }
    ),
    'AES/PCBC': (
      16,
      (p) {
        final pcbc = aes.pcbc(padding: p);
        return _Mode(
          (m) => pcbc.encrypt(m, iv: iv16),
          (c) => pcbc.decrypt(c, iv: iv16),
          pcbc.decryptor(iv: iv16),
        );
      }
    ),
    'AES/IGE': (
      16,
      (p) {
        final ige = aes.ige(padding: p);
        return _Mode(
          (m) => ige.encrypt(m, iv: iv32),
          (c) => ige.decrypt(c, iv: iv32),
          ige.decryptor(iv: iv32),
        );
      }
    ),
    'Blowfish/ECB': (
      8,
      (p) {
        final ecb = blowfish.ecb(padding: p);
        return _Mode(ecb.encrypt, ecb.decrypt, ecb.decryptor());
      }
    ),
    'Blowfish/CBC': (
      8,
      (p) {
        final cbc = blowfish.cbc(padding: p);
        return _Mode(
          (m) => cbc.encrypt(m, iv: iv8),
          (c) => cbc.decrypt(c, iv: iv8),
          cbc.decryptor(iv: iv8),
        );
      }
    ),
    'Twofish/ECB': (
      16,
      (p) {
        final ecb = twofish.ecb(padding: p);
        return _Mode(ecb.encrypt, ecb.decrypt, ecb.decryptor());
      }
    ),
    'Twofish/CBC': (
      16,
      (p) {
        final cbc = twofish.cbc(padding: p);
        return _Mode(
          (m) => cbc.encrypt(m, iv: iv16),
          (c) => cbc.decrypt(c, iv: iv16),
          cbc.decryptor(iv: iv16),
        );
      }
    ),
  };

  for (final MapEntry(key: name, value: (b, make)) in modes.entries) {
    group('$name unpad', () {
      // Encrypts [plain] as is, then decrypts it with [padding].
      Uint8List seal(List<int> plain) => make(Padding.none).encrypt(plain);

      Future<List<int>> streamed(Padding padding, Uint8List cipher) => make(
            padding,
          ).decryptor.bind(Stream.value(cipher)).expand((x) => x).toList();

      final longPads = {
        Padding.pkcs7: List.filled(2 * b, 2 * b),
        Padding.ansi: [...List.filled(2 * b - 1, 0), 2 * b],
        Padding.byte: [0x80, ...List.filled(2 * b - 1, 0)],
      };
      for (final MapEntry(key: padding, value: plain) in longPads.entries) {
        test('rejects a ${padding.name} pad longer than a block', () async {
          final cipher = seal(plain);
          expect(
            () => make(padding).decrypt(cipher),
            throwsWith<StateError>('Bad state: Invalid padding'),
          );
          await expectLater(
            streamed(padding, cipher),
            throwsWith<StateError>('Bad state: Invalid padding'),
          );
        });
      }

      test('accepts a ${Padding.pkcs7.name} pad of one whole block', () async {
        final data = List.generate(b, (i) => i + 1);
        final cipher = seal([...data, ...List.filled(b, b)]);
        expect(make(Padding.pkcs7).decrypt(cipher), equals(data));
        expect(await streamed(Padding.pkcs7, cipher), equals(data));
      });

      test('strips at most one block of zero padding', () async {
        final cipher = seal(Uint8List(2 * b));
        expect(make(Padding.zero).decrypt(cipher), equals(Uint8List(b)));
        expect(await streamed(Padding.zero, cipher), equals(Uint8List(b)));
      });

      test('gives a custom padding only the last block', () {
        final padding = _RecordingPadding();
        final cipher = seal(Uint8List(3 * b));
        expect(make(padding).decrypt(cipher), equals(Uint8List(3 * b)));
        expect(padding.seen, equals(b));
      });

      test('streams give a custom padding only the last block', () async {
        final padding = _RecordingPadding();
        final cipher = seal(Uint8List(3 * b));
        expect(await streamed(padding, cipher), equals(Uint8List(3 * b)));
        expect(padding.seen, equals(b));
      });
    });
  }
}
