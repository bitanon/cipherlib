// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

@TestOn('vm')
library;

import 'dart:ffi';
import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:test/test.dart';

import 'utils.dart';

void main() {
  group('CCM limits', () {
    test('additional authenticated data must be less than 2^32 bytes', () {
      final ccm = AES(Uint8List(16)).ccm(nonceSize: 13);
      final nonce = Uint8List(13);
      // A typed data view reporting a length of 2^32 without any allocation.
      // The length guard throws before a single byte of it is ever read.
      final hugeAad = Pointer<Uint8>.fromAddress(8).asTypedList(0x100000000);
      final tooLong = throwsWith<ArgumentError>(
          'Invalid argument (aad): longer than 4294967295 bytes: 4294967296');
      final calls = <String, Object? Function()>{
        'encrypt': () => ccm.encrypt([1, 2, 3], nonce: nonce, aad: hugeAad),
        'encryptDetached': () =>
            ccm.encryptDetached([1, 2, 3], nonce: nonce, aad: hugeAad),
        'decrypt': () => ccm.decrypt(Uint8List(20), nonce: nonce, aad: hugeAad),
        'seal': () => ccm.seal([1, 2, 3], aad: hugeAad),
        'open': () => ccm.open(Uint8List(40), aad: hugeAad),
      };
      calls.forEach((label, call) {
        expect(call, tooLong, reason: label);
      });
    });
  });
}
