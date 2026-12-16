// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// A stream through `Stream.transform` ends its message unfinished when its
// source fails or its listener cancels: the error goes on, a later chunk
// is refused, and the converter's sink zeroes the keystream it held
// (`CipherSink.$abort`). Dart's own `Converter.bind` closed the sink after
// a source error, which gave a stream cut short its tag, and never told it
// of a cancel. Every cipher converter goes through the same `bind`; these
// are the ones whose sink holds a keystream between chunks. XOR's converter
// keeps Dart's `bind`: its sink holds only a position in the key.

import 'dart:async';
import 'dart:convert' show Converter;
import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:test/test.dart';

import '../utils.dart';

void main() {
  final key = Uint8List.fromList(List.generate(32, (i) => i + 1));
  final iv8 = Uint8List.fromList(List.generate(8, (i) => 0x80 + i));
  final iv16 = Uint8List.fromList(List.generate(16, (i) => 0x80 + i));
  final nonce = Uint8List.fromList(List.generate(12, (i) => 0x40 + i));
  final chunk = Uint8List.fromList(List.generate(40, (i) => i));
  final closed = isA<StateError>().having(
      (e) => '$e', 'toString()', 'Bad state: The message was already closed');
  final aes = AES(key);
  final blowfish = Blowfish(key.sublist(0, 16));
  final twofish = Twofish(key);

  // Each converter, and the one-shot call that gives the same bytes
  final converters = <String,
      (Converter<List<int>, List<int>> Function(), Uint8List Function())>{
    'AES CTR encryptor': (
      () => aes.ctr().encryptor(iv: iv16),
      () => aes.ctr().encrypt(chunk, iv: iv16),
    ),
    'AES CFB encryptor': (
      () => aes.cfb().encryptor(iv: iv16),
      () => aes.cfb().encrypt(chunk, iv: iv16),
    ),
    'AES CFB decryptor': (
      () => aes.cfb().decryptor(iv: iv16),
      () => aes.cfb().decrypt(chunk, iv: iv16),
    ),
    'AES OFB encryptor': (
      () => aes.ofb().encryptor(iv: iv16),
      () => aes.ofb().encrypt(chunk, iv: iv16),
    ),
    'Blowfish CTR encryptor': (
      () => blowfish.ctr().encryptor(iv: iv8),
      () => blowfish.ctr().encrypt(chunk, iv: iv8),
    ),
    'Twofish CTR encryptor': (
      () => twofish.ctr().encryptor(iv: iv16),
      () => twofish.ctr().encrypt(chunk, iv: iv16),
    ),
    'ChaCha20 encryptor': (
      () => ChaCha20(key).encryptor(nonce: nonce),
      () => ChaCha20(key).encrypt(chunk, nonce: nonce),
    ),
  };

  group('a source that fails ends the message unfinished', () {
    for (final MapEntry(key: name, value: (make, oneShot))
        in converters.entries) {
      test(name, () async {
        final (out, errors) = await afterSourceError(make(), [
          chunk,
        ], after: [
          [1],
        ]);
        expect(errors, [isA<FormatException>(), closed]);
        expect(out, oneShot());
      });
    }
  });

  group('a cancel ends the message unfinished', () {
    for (final MapEntry(key: name, value: (make, oneShot))
        in converters.entries) {
      test(name, () async {
        final source = StreamController<List<int>>();
        final out = <int>[];
        final sub = source.stream.transform(make()).listen(out.addAll);
        source.add(chunk);
        await pumpEventQueue();
        await sub.cancel();
        expect(source.hasListener, isFalse);
        expect(out, oneShot());
      });
    }
  });
}
