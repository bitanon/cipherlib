// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:test/test.dart';

/// Every value of a `List<int>` message is read as its low byte, and the
/// list type or view offset does not change the output. Whole blocks once
/// shifted raw values into 32-bit words, so 0x100 spilled into the next
/// byte; the expected output comes from the plain byte input, which the
/// known-answer tests of each mode pin down.
void main() {
  final key16 = fromHex('000102030405060708090a0b0c0d0e0f');
  final key32 = fromHex(
    '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
  );
  final iv8 = fromHex('f0f1f2f3f4f5f6f7');
  final iv16 = fromHex('f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff');
  final iv32 = Uint8List.fromList([...iv16, ...iv16.reversed]);

  final modes = <String, CipherBase>{
    'AES/ECB': AES.noPadding(key16).ecb(),
    'AES/CBC': AES.noPadding(key16).cbc(iv16),
    'AES/PCBC': AES.noPadding(key16).pcbc(iv16),
    'AES/IGE': AES.noPadding(key16).ige(iv32),
    'AES/CTR': AES.noPadding(key16).ctr(iv16),
    'AES/XTS': AES.noPadding(key32).xts(iv16),
    'AES/GCM': AES.noPadding(key16).gcm(iv16.sublist(0, 12)),
    'Blowfish/ECB': Blowfish.noPadding(key16).ecb(),
    'Blowfish/CBC': Blowfish.noPadding(key16).cbc(iv8),
    'Blowfish/CTR': Blowfish.noPadding(key16).ctr(iv8),
    'Twofish/ECB': Twofish.noPadding(key16).ecb(),
    'Twofish/CBC': Twofish.noPadding(key16).cbc(iv16),
    'Twofish/CTR': Twofish.noPadding(key16).ctr(iv16),
  };

  // 64 bytes: whole blocks for every mode and block size
  final bytes = Uint8List.fromList(List.generate(64, (i) => (i * 37 + 11)));
  // the same bytes, with 0x100 added and 0x200 taken away here and there
  final wide = [
    for (int i = 0; i < bytes.length; i++)
      bytes[i] + (i.isOdd ? 0x100 : 0) - (i % 3 == 0 ? 0x200 : 0),
  ];
  Uint8List viewAt(Uint8List data, int offset) {
    final buffer = Uint8List(data.length + offset)..setAll(offset, data);
    return Uint8List.sublistView(buffer, offset);
  }

  for (final entry in modes.entries) {
    final cipher = entry.value as CipherPair;
    group(entry.key, () {
      test('encrypt: values outside 0..255 (0x100)', () {
        expect(
          toHex(cipher.encrypt(wide)),
          equals(toHex(cipher.encrypt(bytes))),
        );
      });
      test('encrypt: Uint8List views at offsets 1 and 4', () {
        final expected = toHex(cipher.encrypt(bytes));
        expect(toHex(cipher.encrypt(viewAt(bytes, 1))), equals(expected));
        expect(toHex(cipher.encrypt(viewAt(bytes, 4))), equals(expected));
      });
      test('decrypt: values outside 0..255 and views', () {
        final encrypted = cipher.encrypt(bytes);
        // a GCM tag is compared as given, so only the ciphertext is widened
        final body = entry.key == 'AES/GCM' ? 64 : encrypted.length;
        final input = [
          for (int i = 0; i < encrypted.length; i++)
            encrypted[i] + (i < body && i.isEven ? 0x100 : 0),
        ];
        expect(toHex(cipher.decrypt(input)), equals(toHex(bytes)));
        expect(
          toHex(cipher.decrypt(viewAt(encrypted, 1))),
          equals(toHex(bytes)),
        );
      });
    });
  }
}
