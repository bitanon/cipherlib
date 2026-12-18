// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:async';
import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:test/test.dart';

/// One mode, called the same way whatever its API: a whole message through
/// [encrypt] and [decrypt], and chunks through a new [encryptor] and
/// [decryptor] if it has them.
class Mode {
  const Mode(this.encrypt, this.decrypt, [this.encryptor, this.decryptor]);

  final Uint8List Function(List<int> message) encrypt;
  final Uint8List Function(List<int> cipherText) decrypt;
  final StreamTransformer<List<int>, List<int>> Function()? encryptor;
  final StreamTransformer<List<int>, List<int>> Function()? decryptor;
}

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

  final aes = AES(key16);
  final aesEcb = aes.ecb(padding: Padding.none);
  final aesCbc = aes.cbc(padding: Padding.none);
  final aesPcbc = aes.pcbc(padding: Padding.none);
  final aesIge = aes.ige(padding: Padding.none);
  final aesCtr = aes.ctr();
  final aesCfb8 = aes.cfb8();
  final aesOfb8 = aes.ofb8();
  final aesGcm = aes.gcm();
  final aesCcm = aes.ccm();
  final aesGcmSiv = aes.gcmSiv();
  final aesEax = aes.eax();
  final aesOcb = aes.ocb();
  final nonce = iv16.sublist(0, 12);
  final nonce15 = iv16.sublist(0, 15);
  final xts = AES.xts(key32);

  final blowfish = Blowfish(key16);
  final bfEcb = blowfish.ecb(padding: Padding.none);
  final bfCbc = blowfish.cbc(padding: Padding.none);
  final bfCtr = blowfish.ctr();

  final twofish = Twofish(key16);
  final tfEcb = twofish.ecb(padding: Padding.none);
  final tfCbc = twofish.cbc(padding: Padding.none);
  final tfCtr = twofish.ctr();

  final modes = <String, Mode>{
    'AES/ECB': Mode(aesEcb.encrypt, aesEcb.decrypt),
    'AES/CBC': Mode(
      (m) => aesCbc.encrypt(m, iv: iv16),
      (c) => aesCbc.decrypt(c, iv: iv16),
    ),
    'AES/PCBC': Mode(
      (m) => aesPcbc.encrypt(m, iv: iv16),
      (c) => aesPcbc.decrypt(c, iv: iv16),
    ),
    'AES/IGE': Mode(
      (m) => aesIge.encrypt(m, iv: iv32),
      (c) => aesIge.decrypt(c, iv: iv32),
    ),
    'AES/CTR': Mode(
      (m) => aesCtr.encrypt(m, iv: iv16),
      (c) => aesCtr.decrypt(c, iv: iv16),
    ),
    'AES/XTS': Mode(
      (m) => xts.encrypt(m, tweak: iv16),
      (c) => xts.decrypt(c, tweak: iv16),
    ),
    'AES/GCM': Mode(
      (m) => aesGcm.encrypt(m, nonce: nonce),
      (c) => aesGcm.decrypt(c, nonce: nonce),
    ),
    'AES/CCM': Mode(
      (m) => aesCcm.encrypt(m, nonce: nonce),
      (c) => aesCcm.decrypt(c, nonce: nonce),
    ),
    'AES/GCM-SIV': Mode(
      (m) => aesGcmSiv.encrypt(m, nonce: nonce),
      (c) => aesGcmSiv.decrypt(c, nonce: nonce),
    ),
    'AES/EAX': Mode(
      (m) => aesEax.encrypt(m, nonce: iv16),
      (c) => aesEax.decrypt(c, nonce: iv16),
    ),
    'AES/OCB': Mode(
      (m) => aesOcb.encrypt(m, nonce: nonce15),
      (c) => aesOcb.decrypt(c, nonce: nonce15),
    ),
    'Blowfish/ECB': Mode(bfEcb.encrypt, bfEcb.decrypt),
    'Blowfish/CBC': Mode(
      (m) => bfCbc.encrypt(m, iv: iv8),
      (c) => bfCbc.decrypt(c, iv: iv8),
    ),
    'Blowfish/CTR': Mode(
      (m) => bfCtr.encrypt(m, iv: iv8),
      (c) => bfCtr.decrypt(c, iv: iv8),
    ),
    'Twofish/ECB': Mode(tfEcb.encrypt, tfEcb.decrypt),
    'Twofish/CBC': Mode(
      (m) => tfCbc.encrypt(m, iv: iv16),
      (c) => tfCbc.decrypt(c, iv: iv16),
    ),
    'Twofish/CTR': Mode(
      (m) => tfCtr.encrypt(m, iv: iv16),
      (c) => tfCtr.decrypt(c, iv: iv16),
    ),
  };

  // 64 bytes: whole blocks for every mode and block size
  final bytes = Uint8List.fromList(List.generate(64, (i) => (i * 37 + 11)));
  // the same bytes, with 0x100 added and 0x200 taken away here and there
  final wide = [
    for (int i = 0; i < bytes.length; i++)
      bytes[i] + (i.isOdd ? 0x100 : 0) - (i % 3 == 0 ? 0x200 : 0),
  ];

  /// [data] through [cipher] in chunks of 5 elements, as hex.
  Future<String> streamed(
    StreamTransformer<List<int>, List<int>> cipher,
    List<int> data,
  ) async {
    final chunks = [
      for (int i = 0; i < data.length; i += 5)
        data.sublist(i, i + 5 < data.length ? i + 5 : data.length),
    ];
    final out = await Stream.fromIterable(chunks).transform(cipher).toList();
    return toHex([for (final part in out) ...part]);
  }

  Uint8List viewAt(Uint8List data, int offset) {
    final buffer = Uint8List(data.length + offset)..setAll(offset, data);
    return Uint8List.sublistView(buffer, offset);
  }

  for (final entry in modes.entries) {
    final cipher = entry.value;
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
        // a tag is read as its low bytes too
        final input = [
          for (int i = 0; i < encrypted.length; i++)
            encrypted[i] + (i.isEven ? 0x100 : 0),
        ];
        expect(toHex(cipher.decrypt(input)), equals(toHex(bytes)));
        expect(
          toHex(cipher.decrypt(viewAt(encrypted, 1))),
          equals(toHex(bytes)),
        );
      });
    });
  }

  // The last, partial block is written byte by byte into a view of the
  // 32-bit state, where dart2wasm once kept the bits above the low byte.
  final aesEcbPadded = aes.ecb();
  final aesCbcPadded = aes.cbc();
  final aesPcbcPadded = aes.pcbc();
  final aesIgePadded = aes.ige();
  final bfEcbPadded = blowfish.ecb();
  final bfCbcPadded = blowfish.cbc();
  final tfEcbPadded = twofish.ecb();
  final tfCbcPadded = twofish.cbc();

  final padded = <String, Mode>{
    'AES/ECB': Mode(
      aesEcbPadded.encrypt,
      aesEcbPadded.decrypt,
      aesEcbPadded.encryptor,
      aesEcbPadded.decryptor,
    ),
    'AES/CBC': Mode(
      (m) => aesCbcPadded.encrypt(m, iv: iv16),
      (c) => aesCbcPadded.decrypt(c, iv: iv16),
      () => aesCbcPadded.encryptor(iv: iv16),
      () => aesCbcPadded.decryptor(iv: iv16),
    ),
    'AES/PCBC': Mode(
      (m) => aesPcbcPadded.encrypt(m, iv: iv16),
      (c) => aesPcbcPadded.decrypt(c, iv: iv16),
      () => aesPcbcPadded.encryptor(iv: iv16),
      () => aesPcbcPadded.decryptor(iv: iv16),
    ),
    'AES/IGE': Mode(
      (m) => aesIgePadded.encrypt(m, iv: iv32),
      (c) => aesIgePadded.decrypt(c, iv: iv32),
      () => aesIgePadded.encryptor(iv: iv32),
      () => aesIgePadded.decryptor(iv: iv32),
    ),
    'AES/CTR': Mode(
      (m) => aesCtr.encrypt(m, iv: iv16),
      (c) => aesCtr.decrypt(c, iv: iv16),
      () => aesCtr.encryptor(iv: iv16),
      () => aesCtr.decryptor(iv: iv16),
    ),
    'AES/CFB8': Mode(
      (m) => aesCfb8.encrypt(m, iv: iv16),
      (c) => aesCfb8.decrypt(c, iv: iv16),
      () => aesCfb8.encryptor(iv: iv16),
      () => aesCfb8.decryptor(iv: iv16),
    ),
    'AES/OFB8': Mode(
      (m) => aesOfb8.encrypt(m, iv: iv16),
      (c) => aesOfb8.decrypt(c, iv: iv16),
      () => aesOfb8.encryptor(iv: iv16),
      () => aesOfb8.decryptor(iv: iv16),
    ),
    'AES/XTS': Mode(
      (m) => xts.encrypt(m, tweak: iv16),
      (c) => xts.decrypt(c, tweak: iv16),
      () => xts.encryptor(tweak: iv16),
      () => xts.decryptor(tweak: iv16),
    ),
    'AES/GCM': Mode(
      (m) => aesGcm.encrypt(m, nonce: nonce),
      (c) => aesGcm.decrypt(c, nonce: nonce),
      () => aesGcm.encryptor(nonce: nonce),
      () => aesGcm.unverifiedDecryptor(nonce: nonce),
    ),
    'AES/CCM': Mode(
      (m) => aesCcm.encrypt(m, nonce: nonce),
      (c) => aesCcm.decrypt(c, nonce: nonce),
    ),
    'AES/GCM-SIV': Mode(
      (m) => aesGcmSiv.encrypt(m, nonce: nonce),
      (c) => aesGcmSiv.decrypt(c, nonce: nonce),
    ),
    'AES/EAX': Mode(
      (m) => aesEax.encrypt(m, nonce: iv16),
      (c) => aesEax.decrypt(c, nonce: iv16),
      () => aesEax.encryptor(nonce: iv16),
      () => aesEax.unverifiedDecryptor(nonce: iv16),
    ),
    'AES/OCB': Mode(
      (m) => aesOcb.encrypt(m, nonce: nonce15),
      (c) => aesOcb.decrypt(c, nonce: nonce15),
    ),
    'Blowfish/ECB': Mode(
      bfEcbPadded.encrypt,
      bfEcbPadded.decrypt,
      bfEcbPadded.encryptor,
      bfEcbPadded.decryptor,
    ),
    'Blowfish/CBC': Mode(
      (m) => bfCbcPadded.encrypt(m, iv: iv8),
      (c) => bfCbcPadded.decrypt(c, iv: iv8),
      () => bfCbcPadded.encryptor(iv: iv8),
      () => bfCbcPadded.decryptor(iv: iv8),
    ),
    'Blowfish/CTR': Mode(
      (m) => bfCtr.encrypt(m, iv: iv8),
      (c) => bfCtr.decrypt(c, iv: iv8),
      () => bfCtr.encryptor(iv: iv8),
      () => bfCtr.decryptor(iv: iv8),
    ),
    'Twofish/ECB': Mode(
      tfEcbPadded.encrypt,
      tfEcbPadded.decrypt,
      tfEcbPadded.encryptor,
      tfEcbPadded.decryptor,
    ),
    'Twofish/CBC': Mode(
      (m) => tfCbcPadded.encrypt(m, iv: iv16),
      (c) => tfCbcPadded.decrypt(c, iv: iv16),
      () => tfCbcPadded.encryptor(iv: iv16),
      () => tfCbcPadded.decryptor(iv: iv16),
    ),
    'Twofish/CTR': Mode(
      (m) => tfCtr.encrypt(m, iv: iv16),
      (c) => tfCtr.decrypt(c, iv: iv16),
      () => tfCtr.encryptor(iv: iv16),
      () => tfCtr.decryptor(iv: iv16),
    ),
  };

  // A key, IV or tweak is copied into a view of 32-bit words, where
  // dart2wasm keeps the bits above the low byte unless they are cut first.
  List<int> widen(List<int> data) => [
        for (int i = 0; i < data.length; i++)
          data[i] + (i.isOdd ? 0x100 : 0) - (i % 3 == 0 ? 0x200 : 0),
      ];
  group('keys, IVs and tweaks: values outside 0..255', () {
    final message = Uint8List.fromList(List.generate(37, (i) => i * 7 + 3));
    final keys = <String, Uint8List Function(List<int> key, List<int> iv)>{
      'AES/ECB': (k, iv) => AES(k).ecb().encrypt(message),
      'AES/CBC': (k, iv) => AES(k).cbc().encrypt(message, iv: iv),
      'AES/PCBC': (k, iv) => AES(k).pcbc().encrypt(message, iv: iv),
      'AES/IGE': (k, iv) => AES(k).ige().encrypt(message, iv: [...iv, ...iv]),
      'AES/CTR': (k, iv) => AES(k).ctr().encrypt(message, iv: iv),
      'AES/CFB': (k, iv) => AES(k).cfb(sbyte: 3).encrypt(message, iv: iv),
      'AES/OFB': (k, iv) => AES(k).ofb(sbyte: 3).encrypt(message, iv: iv),
      'AES/XTS': (k, iv) => AES.xts([...k, ...k.reversed]).encrypt(
            message,
            tweak: iv,
          ),
      'AES/GCM': (k, iv) =>
          AES(k).gcm().encrypt(message, nonce: iv.sublist(0, 12)),
      'AES/CCM': (k, iv) =>
          AES(k).ccm().encrypt(message, nonce: iv.sublist(0, 12)),
      'AES/GCM-SIV': (k, iv) =>
          AES(k).gcmSiv().encrypt(message, nonce: iv.sublist(0, 12)),
      'AES/EAX': (k, iv) => AES(k).eax().encrypt(message, nonce: iv),
      'AES/OCB': (k, iv) =>
          AES(k).ocb().encrypt(message, nonce: iv.sublist(0, 15)),
      'Blowfish/CBC': (k, iv) =>
          Blowfish(k).cbc().encrypt(message, iv: iv.sublist(0, 8)),
      'Blowfish/CTR': (k, iv) =>
          Blowfish(k).ctr().encrypt(message, iv: iv.sublist(0, 8)),
      'Twofish/CBC': (k, iv) => Twofish(k).cbc().encrypt(message, iv: iv),
      'Twofish/CTR': (k, iv) => Twofish(k).ctr().encrypt(message, iv: iv),
    };
    keys.forEach((name, encrypt) {
      test(name, () {
        final expected = toHex(encrypt(key16, iv16));
        expect(toHex(encrypt(widen(key16), iv16)), equals(expected),
            reason: 'key');
        expect(toHex(encrypt(key16, widen(iv16))), equals(expected),
            reason: 'IV or tweak');
        expect(
          toHex(encrypt(Int8List.fromList(key16), Int8List.fromList(iv16))),
          equals(expected),
          reason: 'Int8List',
        );
      });
    });
  });

  for (final entry in padded.entries) {
    final cipher = entry.value;
    // XTS needs at least one whole block
    final lengths = entry.key == 'AES/XTS' ? [17, 63] : [1, 17, 63];
    group('${entry.key} partial block', () {
      for (final n in lengths) {
        // 0xFF first and last, so the signed copy holds -1
        final message = Uint8List.fromList([
          for (int i = 0; i < n; i++) i == 0 || i == n - 1 ? 0xFF : i * 37 + 11,
        ]);
        final wide = [
          for (int i = 0; i < n; i++)
            message[i] + (i.isOdd ? 0x100 : 0) - (i % 3 == 0 ? 0x200 : 0),
        ];
        final encrypted = cipher.encrypt(message);
        // a tag is read as its low bytes too
        final wideEncrypted = [
          for (int i = 0; i < encrypted.length; i++)
            encrypted[i] + (i.isEven ? 0x100 : 0),
        ];
        test('encrypt $n bytes: values outside 0..255', () {
          expect(toHex(cipher.encrypt(wide)), equals(toHex(encrypted)));
        });
        test('encrypt $n bytes: Int8List holding -1', () {
          final signed = Int8List.fromList(message);
          expect(signed.first, equals(-1));
          expect(toHex(cipher.encrypt(signed)), equals(toHex(encrypted)));
        });
        test('decrypt $n bytes: values outside 0..255', () {
          final signed = Int8List.fromList(encrypted);
          expect(toHex(cipher.decrypt(wideEncrypted)), equals(toHex(message)));
          expect(toHex(cipher.decrypt(signed)), equals(toHex(message)));
        });
        final encryptor = cipher.encryptor;
        final decryptor = cipher.decryptor;
        if (encryptor != null && decryptor != null) {
          test('stream $n bytes in 5-byte chunks: values outside 0..255',
              () async {
            expect(
              await streamed(encryptor(), wide),
              equals(toHex(encrypted)),
            );
            expect(
              await streamed(decryptor(), wideEncrypted),
              equals(toHex(message)),
            );
          });
        }
      }
    });
  }
}
