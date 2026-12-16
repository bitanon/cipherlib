// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:collection';
import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';
import 'package:test/test.dart';

import 'utils.dart';

class CountingTagReadList extends ListBase<int> {
  final List<int> _data;
  final int tagStart;
  int tagReads = 0;

  CountingTagReadList(this._data, this.tagStart);

  @override
  int get length => _data.length;

  @override
  set length(int newLength) {
    _data.length = newLength;
  }

  @override
  int operator [](int index) {
    if (index >= tagStart) {
      tagReads++;
    }
    return _data[index];
  }

  @override
  void operator []=(int index, int value) {
    _data[index] = value;
  }
}

void main() {
  final key = Uint8List(32);
  final iv = Uint8List(16);
  final input = Uint8List(64);
  group('AES-GCM parameters', () {
    test("name is correct", () {
      expect(AES(key).gcm(iv).name, "AES/GCM/NoPadding");
    });

    test("accepts null IV", () {
      expect(() => AESInGCMMode(key).encrypt(input), returnsNormally);
    });

    test("encryptor name is correct", () {
      expect(AES(key).gcm(iv).encryptor.name, "AES#encrypt/GCM/NoPadding");
    });

    test("decryptor name is correct", () {
      expect(AES(key).gcm(iv).decryptor.name, "AES#decrypt/GCM/NoPadding");
    });
  });

  // https://csrc.nist.rip/groups/ST/toolkit/BCM/documents/proposedmodes/gcm/gcm-spec.pdf
  group('AES-GCM known answers: NIST examples', () {
    group('AES-128/GCM', () {
      group('Test case 1', () {
        var key = fromHex('00000000000000000000000000000000');
        var iv = fromHex('000000000000000000000000');
        var plain = <int>[];
        var cipher = fromHex(
          '58e2fccefa7e3061367f1d57a4e7455a',
        );
        var aes = AES(key).gcm(iv);
        test('encrypt', () {
          var actual = aes.encrypt(plain);
          expect(toHex(actual), equals(toHex(cipher)));
        });
        test('decrypt', () {
          var reverse = aes.decrypt(cipher);
          expect(toHex(reverse), equals(toHex(plain)));
        });
      });
      group('Test case 2', () {
        var key = fromHex('00000000000000000000000000000000');
        var iv = fromHex('000000000000000000000000');
        var plain = fromHex(
          '00000000000000000000000000000000',
        );
        var cipher = fromHex(
          '0388dace60b6a392f328c2b971b2fe78'
          'ab6e47d42cec13bdf53a67b21257bddf',
        );
        var aes = AES(key).gcm(iv);
        test('encrypt', () {
          var actual = aes.encrypt(plain);
          expect(toHex(actual), equals(toHex(cipher)));
        });
        test('decrypt', () {
          var reverse = aes.decrypt(cipher);
          expect(toHex(reverse), equals(toHex(plain)));
        });
      });
      group('Test case 3', () {
        var key = fromHex('feffe9928665731c6d6a8f9467308308');
        var iv = fromHex('cafebabefacedbaddecaf888');
        var plain = fromHex(
          'd9313225f88406e5a55909c5aff5269a'
          '86a7a9531534f7da2e4c303d8a318a72'
          '1c3c0c95956809532fcf0e2449a6b525'
          'b16aedf5aa0de657ba637b391aafd255',
        );
        var cipher = fromHex(
          '42831ec2217774244b7221b784d0d49c'
          'e3aa212f2c02a4e035c17e2329aca12e'
          '21d514b25466931c7d8f6a5aac84aa05'
          '1ba30b396a0aac973d58e091473f5985'
          '4d5c2af327cd64a62cf35abd2ba6fab4',
        );
        var aes = AES(key).gcm(iv);
        test('encrypt', () {
          var actual = aes.encrypt(plain);
          expect(toHex(actual), equals(toHex(cipher)));
        });
        test('decrypt', () {
          var reverse = aes.decrypt(cipher);
          expect(toHex(reverse), equals(toHex(plain)));
        });
      });
      group('Test case 4', () {
        var key = fromHex('feffe9928665731c6d6a8f9467308308');
        var iv = fromHex('cafebabefacedbaddecaf888');
        var aad = fromHex(
          'feedfacedeadbeeffeedfacedeadbeef'
          'abaddad2',
        );
        var plain = fromHex(
          'd9313225f88406e5a55909c5aff5269a'
          '86a7a9531534f7da2e4c303d8a318a72'
          '1c3c0c95956809532fcf0e2449a6b525'
          'b16aedf5aa0de657ba637b39',
        );
        var cipher = fromHex(
          '42831ec2217774244b7221b784d0d49c'
          'e3aa212f2c02a4e035c17e2329aca12e'
          '21d514b25466931c7d8f6a5aac84aa05'
          '1ba30b396a0aac973d58e091'
          '5bc94fbc3221a5db94fae95ae7121a47',
        );
        var aes = AES(key).gcm(iv, aad: aad);
        test('encrypt', () {
          var actual = aes.encrypt(plain);
          expect(toHex(actual), equals(toHex(cipher)));
        });
        test('decrypt', () {
          var reverse = aes.decrypt(cipher);
          expect(toHex(reverse), equals(toHex(plain)));
        });
      });
      group('Test case 5', () {
        var key = fromHex('feffe9928665731c6d6a8f9467308308');
        var iv = fromHex('cafebabefacedbad');
        var aad = fromHex(
          'feedfacedeadbeeffeedfacedeadbeef'
          'abaddad2',
        );
        var plain = fromHex(
          'd9313225f88406e5a55909c5aff5269a'
          '86a7a9531534f7da2e4c303d8a318a72'
          '1c3c0c95956809532fcf0e2449a6b525'
          'b16aedf5aa0de657ba637b39',
        );
        var cipher = fromHex(
          '61353b4c2806934a777ff51fa22a4755'
          '699b2a714fcdc6f83766e5f97b6c7423'
          '73806900e49f24b22b097544d4896b42'
          '4989b5e1ebac0f07c23f4598'
          '3612d2e79e3b0785561be14aaca2fccb',
        );
        var aes = AES(key).gcm(iv, aad: aad);
        test('encrypt', () {
          var actual = aes.encrypt(plain);
          expect(toHex(actual), equals(toHex(cipher)));
        });
        test('decrypt', () {
          var reverse = aes.decrypt(cipher);
          expect(toHex(reverse), equals(toHex(plain)));
        });
      });
      group('Test case 6', () {
        var key = fromHex('feffe9928665731c6d6a8f9467308308');
        var iv = fromHex(
          '9313225df88406e555909c5aff5269aa'
          '6a7a9538534f7da1e4c303d2a318a728'
          'c3c0c95156809539fcf0e2429a6b5254'
          '16aedbf5a0de6a57a637b39b',
        );
        var aad = fromHex(
          'feedfacedeadbeeffeedfacedeadbeef'
          'abaddad2',
        );
        var plain = fromHex(
          'd9313225f88406e5a55909c5aff5269a'
          '86a7a9531534f7da2e4c303d8a318a72'
          '1c3c0c95956809532fcf0e2449a6b525'
          'b16aedf5aa0de657ba637b39',
        );
        var cipher = fromHex(
          '8ce24998625615b603a033aca13fb894'
          'be9112a5c3a211a8ba262a3cca7e2ca7'
          '01e4a9a4fba43c90ccdcb281d48c7c6f'
          'd62875d2aca417034c34aee5'
          '619cc5aefffe0bfa462af43c1699d050',
        );
        var aes = AES(key).gcm(iv, aad: aad);
        test('encrypt', () {
          var actual = aes.encrypt(plain);
          expect(toHex(actual), equals(toHex(cipher)));
        });
        test('decrypt', () {
          var reverse = aes.decrypt(cipher);
          expect(toHex(reverse), equals(toHex(plain)));
        });
      });
    });
    group('AES-192/GCM', () {
      group('Test case 7', () {
        var key = fromHex(
          '00000000000000000000000000000000'
          '0000000000000000',
        );
        var iv = fromHex(
          '000000000000000000000000',
        );
        var plain = <int>[];
        var cipher = fromHex(
          'cd33b28ac773f74ba00ed1f312572435',
        );
        var aes = AES(key).gcm(iv);
        test('encrypt', () {
          var actual = aes.encrypt(plain);
          expect(toHex(actual), equals(toHex(cipher)));
        });
        test('decrypt', () {
          var reverse = aes.decrypt(cipher);
          expect(toHex(reverse), equals(toHex(plain)));
        });
      });
      group('Test case 8', () {
        var key = fromHex(
          '00000000000000000000000000000000'
          '0000000000000000',
        );
        var iv = fromHex(
          '000000000000000000000000',
        );
        var plain = fromHex(
          '00000000000000000000000000000000',
        );
        var cipher = fromHex(
          '98e7247c07f0fe411c267e4384b0f600'
          '2ff58d80033927ab8ef4d4587514f0fb',
        );
        var aes = AES(key).gcm(iv);
        test('encrypt', () {
          var actual = aes.encrypt(plain);
          expect(toHex(actual), equals(toHex(cipher)));
        });
        test('decrypt', () {
          var reverse = aes.decrypt(cipher);
          expect(toHex(reverse), equals(toHex(plain)));
        });
      });
      group('Test case 9', () {
        var key = fromHex(
          'feffe9928665731c6d6a8f9467308308'
          'feffe9928665731c',
        );
        var iv = fromHex(
          'cafebabefacedbaddecaf888',
        );
        var plain = fromHex(
          'd9313225f88406e5a55909c5aff5269a'
          '86a7a9531534f7da2e4c303d8a318a72'
          '1c3c0c95956809532fcf0e2449a6b525'
          'b16aedf5aa0de657ba637b391aafd255',
        );
        var cipher = fromHex(
          '3980ca0b3c00e841eb06fac4872a2757'
          '859e1ceaa6efd984628593b40ca1e19c'
          '7d773d00c144c525ac619d18c84a3f47'
          '18e2448b2fe324d9ccda2710acade256'
          '9924a7c8587336bfb118024db8674a14',
        );
        var aes = AES(key).gcm(iv);
        test('encrypt', () {
          var actual = aes.encrypt(plain);
          expect(toHex(actual), equals(toHex(cipher)));
        });
        test('decrypt', () {
          var reverse = aes.decrypt(cipher);
          expect(toHex(reverse), equals(toHex(plain)));
        });
      });
      group('Test case 10', () {
        var key = fromHex(
          'feffe9928665731c6d6a8f9467308308'
          'feffe9928665731c',
        );
        var iv = fromHex('cafebabefacedbaddecaf888');
        var aad = fromHex(
          'feedfacedeadbeeffeedfacedeadbeef'
          'abaddad2',
        );
        var plain = fromHex(
          'd9313225f88406e5a55909c5aff5269a'
          '86a7a9531534f7da2e4c303d8a318a72'
          '1c3c0c95956809532fcf0e2449a6b525'
          'b16aedf5aa0de657ba637b39',
        );
        var cipher = fromHex(
          '3980ca0b3c00e841eb06fac4872a2757'
          '859e1ceaa6efd984628593b40ca1e19c'
          '7d773d00c144c525ac619d18c84a3f47'
          '18e2448b2fe324d9ccda2710'
          '2519498e80f1478f37ba55bd6d27618c',
        );
        var aes = AES(key).gcm(iv, aad: aad);
        test('encrypt', () {
          var actual = aes.encrypt(plain);
          expect(toHex(actual), equals(toHex(cipher)));
        });
        test('decrypt', () {
          var reverse = aes.decrypt(cipher);
          expect(toHex(reverse), equals(toHex(plain)));
        });
      });
      group('Test case 11', () {
        var key = fromHex(
          'feffe9928665731c6d6a8f9467308308'
          'feffe9928665731c',
        );
        var iv = fromHex('cafebabefacedbad');
        var aad = fromHex(
          'feedfacedeadbeeffeedfacedeadbeef'
          'abaddad2',
        );
        var plain = fromHex(
          'd9313225f88406e5a55909c5aff5269a'
          '86a7a9531534f7da2e4c303d8a318a72'
          '1c3c0c95956809532fcf0e2449a6b525'
          'b16aedf5aa0de657ba637b39',
        );
        var cipher = fromHex(
          '0f10f599ae14a154ed24b36e25324db8'
          'c566632ef2bbb34f8347280fc4507057'
          'fddc29df9a471f75c66541d4d4dad1c9'
          'e93a19a58e8b473fa0f062f7'
          '65dcc57fcf623a24094fcca40d3533f8',
        );
        var aes = AES(key).gcm(iv, aad: aad);
        test('encrypt', () {
          var actual = aes.encrypt(plain);
          expect(toHex(actual), equals(toHex(cipher)));
        });
        test('decrypt', () {
          var reverse = aes.decrypt(cipher);
          expect(toHex(reverse), equals(toHex(plain)));
        });
      });
      group('Test case 12', () {
        var key = fromHex(
          'feffe9928665731c6d6a8f9467308308'
          'feffe9928665731c',
        );
        var iv = fromHex(
          '9313225df88406e555909c5aff5269aa'
          '6a7a9538534f7da1e4c303d2a318a728'
          'c3c0c95156809539fcf0e2429a6b5254'
          '16aedbf5a0de6a57a637b39b',
        );
        var aad = fromHex(
          'feedfacedeadbeeffeedfacedeadbeef'
          'abaddad2',
        );
        var plain = fromHex(
          'd9313225f88406e5a55909c5aff5269a'
          '86a7a9531534f7da2e4c303d8a318a72'
          '1c3c0c95956809532fcf0e2449a6b525'
          'b16aedf5aa0de657ba637b39',
        );
        var cipher = fromHex(
          'd27e88681ce3243c4830165a8fdcf9ff'
          '1de9a1d8e6b447ef6ef7b79828666e45'
          '81e79012af34ddd9e2f037589b292db3'
          'e67c036745fa22e7e9b7373b'
          'dcf566ff291c25bbb8568fc3d376a6d9',
        );
        var aes = AES(key).gcm(iv, aad: aad);
        test('encrypt', () {
          var actual = aes.encrypt(plain);
          expect(toHex(actual), equals(toHex(cipher)));
        });
        test('decrypt', () {
          var reverse = aes.decrypt(cipher);
          expect(toHex(reverse), equals(toHex(plain)));
        });
      });
    });
    group('AES-256/GCM', () {
      group('Test case 13', () {
        var key = fromHex(
          '00000000000000000000000000000000'
          '00000000000000000000000000000000',
        );
        var iv = fromHex(
          '000000000000000000000000',
        );
        var plain = <int>[];
        var cipher = fromHex(
          '530f8afbc74536b9a963b4f1c4cb738b',
        );
        var aes = AES(key).gcm(iv);
        test('encrypt', () {
          var actual = aes.encrypt(plain);
          expect(toHex(actual), equals(toHex(cipher)));
        });
        test('decrypt', () {
          var reverse = aes.decrypt(cipher);
          expect(toHex(reverse), equals(toHex(plain)));
        });
      });
      group('Test case 14', () {
        var key = fromHex(
          '00000000000000000000000000000000'
          '00000000000000000000000000000000',
        );
        var iv = fromHex(
          '000000000000000000000000',
        );
        var plain = fromHex(
          '00000000000000000000000000000000',
        );
        var cipher = fromHex(
          'cea7403d4d606b6e074ec5d3baf39d18'
          'd0d1c8a799996bf0265b98b5d48ab919',
        );
        var aes = AES(key).gcm(iv);
        test('encrypt', () {
          var actual = aes.encrypt(plain);
          expect(toHex(actual), equals(toHex(cipher)));
        });
        test('decrypt', () {
          var reverse = aes.decrypt(cipher);
          expect(toHex(reverse), equals(toHex(plain)));
        });
      });
      group('Test case 15', () {
        var key = fromHex(
          'feffe9928665731c6d6a8f9467308308'
          'feffe9928665731c6d6a8f9467308308',
        );
        var iv = fromHex(
          'cafebabefacedbaddecaf888',
        );
        var plain = fromHex(
          'd9313225f88406e5a55909c5aff5269a'
          '86a7a9531534f7da2e4c303d8a318a72'
          '1c3c0c95956809532fcf0e2449a6b525'
          'b16aedf5aa0de657ba637b391aafd255',
        );
        var cipher = fromHex(
          '522dc1f099567d07f47f37a32a84427d'
          '643a8cdcbfe5c0c97598a2bd2555d1aa'
          '8cb08e48590dbb3da7b08b1056828838'
          'c5f61e6393ba7a0abcc9f662898015ad'
          'b094dac5d93471bdec1a502270e3cc6c',
        );
        var aes = AES(key).gcm(iv);
        test('encrypt', () {
          var actual = aes.encrypt(plain);
          expect(toHex(actual), equals(toHex(cipher)));
        });
        test('decrypt', () {
          var reverse = aes.decrypt(cipher);
          expect(toHex(reverse), equals(toHex(plain)));
        });
      });
      group('Test case 16', () {
        var key = fromHex(
          'feffe9928665731c6d6a8f9467308308'
          'feffe9928665731c6d6a8f9467308308',
        );
        var iv = fromHex('cafebabefacedbaddecaf888');
        var aad = fromHex(
          'feedfacedeadbeeffeedfacedeadbeef'
          'abaddad2',
        );
        var plain = fromHex(
          'd9313225f88406e5a55909c5aff5269a'
          '86a7a9531534f7da2e4c303d8a318a72'
          '1c3c0c95956809532fcf0e2449a6b525'
          'b16aedf5aa0de657ba637b39',
        );
        var cipher = fromHex(
          '522dc1f099567d07f47f37a32a84427d'
          '643a8cdcbfe5c0c97598a2bd2555d1aa'
          '8cb08e48590dbb3da7b08b1056828838'
          'c5f61e6393ba7a0abcc9f662'
          '76fc6ece0f4e1768cddf8853bb2d551b',
        );
        var aes = AES(key).gcm(iv, aad: aad);
        test('encrypt', () {
          var actual = aes.encrypt(plain);
          expect(toHex(actual), equals(toHex(cipher)));
        });
        test('decrypt', () {
          var reverse = aes.decrypt(cipher);
          expect(toHex(reverse), equals(toHex(plain)));
        });
      });
      group('Test case 17', () {
        var key = fromHex(
          'feffe9928665731c6d6a8f9467308308'
          'feffe9928665731c6d6a8f9467308308',
        );
        var iv = fromHex('cafebabefacedbad');
        var aad = fromHex(
          'feedfacedeadbeeffeedfacedeadbeef'
          'abaddad2',
        );
        var plain = fromHex(
          'd9313225f88406e5a55909c5aff5269a'
          '86a7a9531534f7da2e4c303d8a318a72'
          '1c3c0c95956809532fcf0e2449a6b525'
          'b16aedf5aa0de657ba637b39',
        );
        var cipher = fromHex(
          'c3762df1ca787d32ae47c13bf19844cb'
          'af1ae14d0b976afac52ff7d79bba9de0'
          'feb582d33934a4f0954cc2363bc73f78'
          '62ac430e64abe499f47c9b1f'
          '3a337dbf46a792c45e454913fe2ea8f2',
        );
        var aes = AES(key).gcm(iv, aad: aad);
        test('encrypt', () {
          var actual = aes.encrypt(plain);
          expect(toHex(actual), equals(toHex(cipher)));
        });
        test('decrypt', () {
          var reverse = aes.decrypt(cipher);
          expect(toHex(reverse), equals(toHex(plain)));
        });
      });
      group('Test case 18', () {
        var key = fromHex(
          'feffe9928665731c6d6a8f9467308308'
          'feffe9928665731c6d6a8f9467308308',
        );
        var iv = fromHex(
          '9313225df88406e555909c5aff5269aa'
          '6a7a9538534f7da1e4c303d2a318a728'
          'c3c0c95156809539fcf0e2429a6b5254'
          '16aedbf5a0de6a57a637b39b',
        );
        var aad = fromHex(
          'feedfacedeadbeeffeedfacedeadbeef'
          'abaddad2',
        );
        var plain = fromHex(
          'd9313225f88406e5a55909c5aff5269a'
          '86a7a9531534f7da2e4c303d8a318a72'
          '1c3c0c95956809532fcf0e2449a6b525'
          'b16aedf5aa0de657ba637b39',
        );
        var cipher = fromHex(
          '5a8def2f0c9e53f1f75d7853659e2a20'
          'eeb2b22aafde6419a058ab4f6f746bf4'
          '0fc0c3b780f244452da3ebf1c5d82cde'
          'a2418997200ef82e44ae7e3f'
          'a44a8266ee1c8eb0c8b5d4cf5ae9f19a',
        );
        var aes = AES(key).gcm(iv, aad: aad);
        test('encrypt', () {
          var actual = aes.encrypt(plain);
          expect(toHex(actual), equals(toHex(cipher)));
        });
        test('decrypt', () {
          var reverse = aes.decrypt(cipher);
          expect(toHex(reverse), equals(toHex(plain)));
        });
      });
    });
  });

  group('AES-GCM AESInGCMModeCipherCore', () {
    // NIST SP 800-38D section 6.2: GCM's counter uses inc32, which increments
    // only the rightmost 32 bits of the counter block modulo 2^32 and leaves
    // the leading 96 bits untouched.
    //
    // Each boundary is checked against a raw AES-ECB encryption of the counter
    // block that inc32 is required to produce, so this pins the counter value
    // itself rather than merely that some keystream came out. Regression for
    // https://github.com/bitanon/cipherlib/issues/28, where `counter[i]++` on a
    // Uint8List view skipped the modulo-256 truncation under dart2wasm and let
    // the carry bleed into the next byte, desynchronising the keystream from
    // the first 32-bit carry (~1 MiB) onward on that platform only.
    test('counter follows inc32 across every byte-carry boundary', () {
      // NIST SP 800-38D, Appendix B, Test Case 2 key/IV
      final key = fromHex('feffe9928665731c6d6a8f9467308308');
      final iv = fromHex('cafebabefacedbaddecaf888');
      final ecb = AES(key).ecb(padding: Padding.none);

      const boundaries = <String, String>{
        '000000fe': '000000ff', // no carry
        '000000ff': '00000100', // carry into byte 14
        '0000ffff': '00010000', // carry into byte 13
        '00ffffff': '01000000', // carry into byte 12
        'ffffffff': '00000000', // wrap around modulo 2^32
      };

      boundaries.forEach((before, after) {
        final core = AESInGCMModeCipherCore(key, iv, null, 16)..initialize();
        core.counter.setRange(12, 16, fromHex(before));

        // encrypting an all-zero block exposes the keystream block verbatim
        final keystream = core.encrypt(Uint8List(16)).sublist(0, 16);

        final expectedBlock = Uint8List(16);
        expectedBlock.setRange(0, 12, iv);
        expectedBlock.setRange(12, 16, fromHex(after));

        expect(
          toHex(keystream),
          equals(toHex(ecb.encrypt(expectedBlock))),
          reason: '[counter: $before -> $after]',
        );
        expect(
          toHex(core.counter.sublist(12)),
          equals(after),
          reason: '[counter: $before -> $after]',
        );
        expect(
          toHex(core.counter.sublist(0, 12)),
          equals(toHex(iv)),
          reason: 'inc32 must not touch the leading 96 bits',
        );
      });
    });
    // End-to-end guard at the message size reported in issue #28. Block k of
    // the ciphertext is keyed by counter k + 2 (the counter starts at 1 and is
    // incremented before each block), so the first carry out of the low 16 bits
    // lands on block 65534, at byte offset 1048544 of a 1 MiB message.
    test('keystream stays aligned past the 1 MiB counter carry', () {
      final key = fromHex('feffe9928665731c6d6a8f9467308308');
      final iv = fromHex('cafebabefacedbaddecaf888');
      final ecb = AES(key).ecb(padding: Padding.none);

      final cipher = AES(key).gcm(iv).encrypt(Uint8List(1048576));
      expect(cipher.length, equals(1048576 + 16));

      for (final k in [65532, 65533, 65534, 65535]) {
        final counter = k + 2;
        final block = Uint8List(16);
        block.setRange(0, 12, iv);
        block[12] = (counter >>> 24) & 0xFF;
        block[13] = (counter >>> 16) & 0xFF;
        block[14] = (counter >>> 8) & 0xFF;
        block[15] = counter & 0xFF;
        expect(
          toHex(cipher.sublist(k * 16, k * 16 + 16)),
          equals(toHex(ecb.encrypt(block))),
          reason: '[block: $k, counter: $counter]',
        );
      }
    });
    test('core counter increment propagates carry to highest byte', () {
      final core =
          AESInGCMModeCipherCore(Uint8List(16), Uint8List(12), null, 16);
      core.initialize();
      core.counter.setRange(12, 16, const [0xFF, 0xFF, 0xFF, 0xFF]);
      final out = core.encrypt(Uint8List(16));
      expect(out.length, equals(32));
    });
    test('core encryptStream matches encrypt', () async {
      final key = randomBytes(32);
      final iv = randomBytes(12);
      final aad = randomBytes(9);
      final plain = randomBytes(73);

      final oneShot = AESInGCMModeCipherCore(key, iv, aad, 16)..initialize();
      final expected = oneShot.encrypt(plain);

      final streaming = AESInGCMModeCipherCore(key, iv, aad, 16)..initialize();
      final actual = await streaming
          .encryptStream(Stream<List<int>>.fromIterable([
            plain.sublist(0, 5),
            plain.sublist(5, 18),
            plain.sublist(18, 44),
            plain.sublist(44),
          ]))
          .expand((x) => x)
          .toList();

      expect(actual, equals(expected));
    });
    test('core decryptStream matches decrypt', () async {
      final key = randomBytes(32);
      final iv = randomBytes(12);
      final aad = randomBytes(11);
      final plain = randomBytes(77);

      final encCore = AESInGCMModeCipherCore(key, iv, aad, 16)..initialize();
      final cipher = encCore.encrypt(plain);

      final oneShot = AESInGCMModeCipherCore(key, iv, aad, 16)..initialize();
      final expected = oneShot.decrypt(cipher);

      final streaming = AESInGCMModeCipherCore(key, iv, aad, 16)..initialize();
      final actual = await streaming
          .decryptStream(Stream<List<int>>.fromIterable([
            cipher.sublist(0, 3),
            cipher.sublist(3, 19),
            cipher.sublist(19, 52),
            cipher.sublist(52),
          ]))
          .expand((x) => x)
          .toList();

      expect(actual, equals(expected));
    });
    test('core decryptStream fails on invalid tag', () async {
      final key = randomBytes(16);
      final iv = randomBytes(12);
      final plain = randomBytes(33);

      final encCore = AESInGCMModeCipherCore(key, iv, null, 16)..initialize();
      final cipher = encCore.encrypt(plain);
      cipher[cipher.length - 1] ^= 1;

      final streaming = AESInGCMModeCipherCore(key, iv, null, 16)..initialize();
      expect(
        streaming
            .decryptStream(Stream<List<int>>.fromIterable([
              cipher.sublist(0, 7),
              cipher.sublist(7),
            ]))
            .drain<void>(),
        throwsWith<StateError>(
            'Bad state: Message authentication check failed'),
      );
    });
  });

  group('AES-GCM different tag length', () {
    group('with invalid tag length', () {
      var key = fromHex('00000000000000000000000000000000');
      var iv = fromHex('000000000000000000000000');
      var plain = <int>[];
      test('less than 1', () {
        expect(
            () => AES(key).gcm(iv, tagSize: 0).encrypt(plain),
            throwsWith<StateError>(
                'Bad state: Tag size must be between 1 and 16'));
        expect(
            () => AES(key).gcm(iv, tagSize: -10).encrypt(plain),
            throwsWith<StateError>(
                'Bad state: Tag size must be between 1 and 16'));
      });
      test('greater than 16', () {
        expect(
            () => AES(key).gcm(iv, tagSize: 17).encrypt(plain),
            throwsWith<StateError>(
                'Bad state: Tag size must be between 1 and 16'));
        expect(
            () => AES(key).gcm(iv, tagSize: 32).encrypt(plain),
            throwsWith<StateError>(
                'Bad state: Tag size must be between 1 and 16'));
      });
    });
    group('with empty message', () {
      var key = fromHex('00000000000000000000000000000000');
      var iv = fromHex('000000000000000000000000');
      var plain = <int>[];
      var cipher = fromHex(
        '58e2fccefa7e30',
      );
      var aes = AES(key).gcm(iv, tagSize: 7);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('with block message', () {
      var key = fromHex('00000000000000000000000000000000');
      var iv = fromHex('000000000000000000000000');
      var plain = fromHex(
        '00000000000000000000000000000000',
      );
      var cipher = fromHex(
        '0388dace60b6a392f328c2b971b2fe78'
        'ab6e47d42cec13bdf53a67',
      );
      var aes = AES(key).gcm(iv, tagSize: 11);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('with long message and aad', () {
      var key = fromHex(
        'feffe9928665731c6d6a8f9467308308'
        'feffe9928665731c6d6a8f9467308308',
      );
      var iv = fromHex('cafebabefacedbad');
      var aad = fromHex(
        'feedfacedeadbeeffeedfacedeadbeef'
        'abaddad2',
      );
      var plain = fromHex(
        'd9313225f88406e5a55909c5aff5269a'
        '86a7a9531534f7da2e4c303d8a318a72'
        '1c3c0c95956809532fcf0e2449a6b525'
        'b16aedf5aa0de657ba637b39',
      );
      var cipher = fromHex(
        'c3762df1ca787d32ae47c13bf19844cb'
        'af1ae14d0b976afac52ff7d79bba9de0'
        'feb582d33934a4f0954cc2363bc73f78'
        '62ac430e64abe499f47c9b1f'
        '3a337dbf46',
      );
      var aes = AES(key).gcm(iv, aad: aad, tagSize: 5);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
  });

  group('AES-GCM 96-bit nonce', () {
    group('AES-128', () {
      var key = 'abcdefghijklmnop'.codeUnits;
      var iv = 'lka9JLKasljk'.codeUnits;
      var plain = 'A not very secret message'.codeUnits;
      var cipher = fromHex(
        '6fa5eab56a6b6cc8a188e740fbc0f5de053709e77'
        'a56762da78c1c5dc2aacd78a6b324ee25307457ee',
      );
      var aes = AES(key).gcm(iv);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('AES-192', () {
      var key = 'abcdefghijklmnopqrstuvwx'.codeUnits;
      var iv = 'lka9JLKasljk'.codeUnits;
      var plain = 'A not very secret message'.codeUnits;
      var cipher = fromHex(
        'b3f547eb73570c251560f1764a5e542aa661af83e'
        'd1e1733f67cc382beb7b73f76867d8c9236ad505d',
      );
      var aes = AES(key).gcm(iv);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('AES-256', () {
      var key = 'abcdefghijklmnopqrstuvwxyz012345'.codeUnits;
      var iv = 'lka9JLKasljk'.codeUnits;
      var plain = 'A not very secret message'.codeUnits;
      var cipher = fromHex(
        '1a385320f4ae059f0ee2b784c8d715bd244e1415c'
        'f406bbcd44b2e8a59f23ba343e4957a10e73acb30',
      );
      var aes = AES(key).gcm(iv);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
  });

  group('AES-GCM 160-bit nonce', () {
    group('AES-128', () {
      var key = 'abcdefghijklmnop'.codeUnits;
      var iv = 'lka9JLKasljk1234kppe'.codeUnits;
      var plain = 'A not very secret message'.codeUnits;
      var cipher = fromHex(
        '42806b22cb59c04217e54c86b6d0f645b79488078'
        'eefe24686277af9486e7599f0a1f9f5c11d1f55c4',
      );
      var aes = AES(key).gcm(iv);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('AES-192', () {
      var key = 'abcdefghijklmnopqrstuvwx'.codeUnits;
      var iv = 'lka9JLKasljk1234kppe'.codeUnits;
      var plain = 'A not very secret message'.codeUnits;
      var cipher = fromHex(
        'a6082bc1a74b363dbd6028b87819f77f4c7384e32'
        'ed02803c27b37b2717d16bbe939af9f1777c6a1d9',
      );
      var aes = AES(key).gcm(iv);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('AES-256', () {
      var key = 'abcdefghijklmnopqrstuvwxyz012345'.codeUnits;
      var iv = 'lka9JLKasljk1234kppe'.codeUnits;
      var plain = 'A not very secret message'.codeUnits;
      var cipher = fromHex(
        '9ae339bfd7fa400ffd29d896c952baf20eaa1ee69'
        '462ee77e58435436dd5235440dc1947d26e37f956',
      );
      var aes = AES(key).gcm(iv);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
  });

  group('AES-GCM 64-bit nonce', () {
    group('AES-128', () {
      var key = 'abcdefghijklmnop'.codeUnits;
      var iv = 'lka9JLKa'.codeUnits;
      var plain = 'A not very secret message'.codeUnits;
      var cipher = fromHex(
        '7be8fb33e5d2e48b3b64890a68b9ba1b2b51157c3'
        '891b6d0b65c7ff455b046495be3e87fee9ed76f04',
      );
      var aes = AES(key).gcm(iv);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('AES-192', () {
      var key = 'abcdefghijklmnopqrstuvwx'.codeUnits;
      var iv = 'lka9JLKa'.codeUnits;
      var plain = 'A not very secret message'.codeUnits;
      var cipher = fromHex(
        'bcc265c938514d712c35707a6c499f2340ba9219e'
        '9136ef7c0d2657e292ea3c17fa1aa6b46711dd9ca',
      );
      var aes = AES(key).gcm(iv);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
    group('AES-256', () {
      var key = 'abcdefghijklmnopqrstuvwxyz012345'.codeUnits;
      var iv = 'lka9JLKa'.codeUnits;
      var plain = 'A not very secret message'.codeUnits;
      var cipher = fromHex(
        '900377cd2b6e0c99d6dfaf36bc6a9710e2bd3d200'
        '79d3f2f04b9d51be50ef51416fd69f9aeea1d2971',
      );
      var aes = AES(key).gcm(iv);
      test('encrypt', () {
        var actual = aes.encrypt(plain);
        expect(toHex(actual), equals(toHex(cipher)));
      });
      test('decrypt', () {
        var reverse = aes.decrypt(cipher);
        expect(toHex(reverse), equals(toHex(plain)));
      });
    });
  });

  // The IV is absorbed as whole 16-byte blocks, then a final partial block and
  // the length block. Lengths one to three bytes past a whole block (17..19,
  // 33..35, ...) used to crash, because the loop over the IV's whole 32-bit
  // words stopped one word short and the tail loop ran past the counter block.
  group('AES-GCM IV lengths', () {
    final key = fromHex('feffe9928665731c6d6a8f9467308308');
    final plain = fromHex(
      'd9313225f88406e5a55909c5aff5269a'
      '86a7a9531534f7da2e4c303d8a318a72',
    );

    test('every length from 1 to 70 seals and opens', () {
      for (int n = 1; n <= 70; ++n) {
        final iv = Uint8List.fromList(List<int>.generate(n, (i) => i + 7));
        final aes = AES(key).gcm(iv);
        final sealed = aes.encrypt(plain);
        expect(sealed, hasLength(plain.length + 16), reason: '[iv: $n]');
        expect(toHex(aes.decrypt(sealed)), equals(toHex(plain)),
            reason: '[iv: $n]');
      }
    });

    test('distinct IV lengths give distinct ciphertexts', () {
      final seen = <String>{};
      for (int n = 1; n <= 70; ++n) {
        final iv = Uint8List.fromList(List<int>.generate(n, (i) => i + 7));
        final sealed = AES(key).gcm(iv).encrypt(plain);
        expect(seen.add(toHex(sealed)), isTrue, reason: '[iv: $n]');
      }
    });
  });

  // NIST GCM test case 3, with list values outside 0..255. Each value is read
  // as its low byte, as in the final partial block and every other cipher;
  // whole blocks used to shift the raw values into their 32-bit words.
  group('AES-GCM List<int> values outside 0..255 (0x100)', () {
    final key = fromHex('feffe9928665731c6d6a8f9467308308');
    final iv = fromHex('cafebabefacedbaddecaf888');
    final plain = fromHex(
      'd9313225f88406e5a55909c5aff5269a'
      '86a7a9531534f7da2e4c303d8a318a72'
      '1c3c0c95956809532fcf0e2449a6b525'
      'b16aedf5aa0de657ba637b391aafd255',
    );
    final cipher = fromHex(
      '42831ec2217774244b7221b784d0d49c'
      'e3aa212f2c02a4e035c17e2329aca12e'
      '21d514b25466931c7d8f6a5aac84aa05'
      '1ba30b396a0aac973d58e091473f5985'
      '4d5c2af327cd64a62cf35abd2ba6fab4',
    );
    List<int> widen(List<int> bytes) => [
          for (int i = 0; i < bytes.length; i++)
            bytes[i] + (i.isOdd ? 0x100 : 0) - (i % 3 == 0 ? 0x200 : 0),
        ];
    test('encrypt', () {
      final actual = AES(key).gcm(iv).encrypt(widen(plain));
      expect(toHex(actual), equals(toHex(cipher)));
    });
    test('decrypt', () {
      // the tag is compared as given, so only the ciphertext is widened
      final body = cipher.length - 16;
      final input = widen(cipher.sublist(0, body)) + cipher.sublist(body);
      final actual = AES(key).gcm(iv).decrypt(input);
      expect(toHex(actual), equals(toHex(plain)));
    });
  });

  group('AES-GCM paths agree', () {
    test('reset iv', () {
      var iv = randomBytes(16);
      var key = randomBytes(24);
      var aes = AES(key).gcm(iv);
      for (int j = 0; j < 100; j++) {
        aes.resetIV();
        var inp = randomBytes(j);
        var cipher = aes.encrypt(inp);
        var plain = aes.decrypt(cipher);
        expect(toHex(plain), equals(toHex(inp)), reason: '[size: $j]');
      }
    });

    test('encryptor bind matches convert with chunked input', () async {
      final key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
      final iv = fromHex('000102030405060708090a0b0c0d0e0f');
      final aad = fromHex('feedfacedeadbeeffeedfacedeadbeefabaddad2');
      final plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51'
        '30c81c46a35ce411e5fbc1191a0a52ef',
      );
      final aes = AES(key).gcm(iv, aad: aad);
      final chunked = <List<int>>[
        plain.sublist(0, 7),
        plain.sublist(7, 23),
        plain.sublist(23, 44),
        plain.sublist(44),
      ];

      final actual = await aes.encryptor
          .bind(Stream<List<int>>.fromIterable(chunked))
          .expand((x) => x)
          .toList();

      expect(actual, equals(aes.encrypt(plain)));
    });

    test('decryptor bind matches convert with chunked input', () async {
      final key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
      final iv = fromHex('000102030405060708090a0b0c0d0e0f');
      final aad = fromHex('feedfacedeadbeeffeedfacedeadbeefabaddad2');
      final plain = fromHex(
        '6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51'
        '30c81c46a35ce411e5fbc1191a0a52ef',
      );
      final aes = AES(key).gcm(iv, aad: aad);
      final cipher = aes.encrypt(plain);
      final chunked = <List<int>>[
        cipher.sublist(0, 5),
        cipher.sublist(5, 19),
        cipher.sublist(19, 41),
        cipher.sublist(41),
      ];

      final actual = await aes.decryptor
          .bind(Stream<List<int>>.fromIterable(chunked))
          .expand((x) => x)
          .toList();

      expect(actual, equals(aes.decrypt(cipher)));
      expect(actual, equals(plain));
    });

    test('decryptor bind throws on invalid authentication tag', () async {
      final key = randomBytes(16);
      final iv = randomBytes(12);
      final aes = AES(key).gcm(iv);
      final sealed = aes.encrypt(randomBytes(37));
      sealed[sealed.length - 1] ^= 0x01;

      expect(
        aes.decryptor
            .bind(Stream<List<int>>.fromIterable([
              sealed.sublist(0, 8),
              sealed.sublist(8, 26),
              sealed.sublist(26),
            ]))
            .drain<void>(),
        throwsWith<StateError>(
            'Bad state: Message authentication check failed'),
      );
    });

    test('decryptor bind throws when input shorter than tag', () async {
      final aes = AES(Uint8List(16)).gcm(Uint8List(12));
      expect(
        aes.decryptor
            .bind(Stream<List<int>>.fromIterable([
              [1, 2, 3, 4, 5],
            ]))
            .drain<void>(),
        throwsWith<StateError>('Bad state: Invalid message size'),
      );
    });
  });

  group('AES-GCM rejection', () {
    test("key must be 16, 24, or 32 bytes", () {
      expect(
          () => AES(Uint8List(0)).gcm(iv),
          throwsWith<ArgumentError>(
              'Invalid argument (key): length must be one of [16, 24, 32] bytes: 0'));
      expect(
          () => AES(Uint8List(15)).gcm(iv),
          throwsWith<ArgumentError>(
              'Invalid argument (key): length must be one of [16, 24, 32] bytes: 15'));
      expect(() => AES(Uint8List(16)).gcm(iv), returnsNormally);
      expect(
          () => AES(Uint8List(17)).gcm(iv),
          throwsWith<ArgumentError>(
              'Invalid argument (key): length must be one of [16, 24, 32] bytes: 17'));
      expect(
          () => AES(Uint8List(23)).gcm(iv),
          throwsWith<ArgumentError>(
              'Invalid argument (key): length must be one of [16, 24, 32] bytes: 23'));
      expect(() => AES(Uint8List(24)).gcm(iv), returnsNormally);
      expect(
          () => AES(Uint8List(25)).gcm(iv),
          throwsWith<ArgumentError>(
              'Invalid argument (key): length must be one of [16, 24, 32] bytes: 25'));
      expect(
          () => AES(Uint8List(31)).gcm(iv),
          throwsWith<ArgumentError>(
              'Invalid argument (key): length must be one of [16, 24, 32] bytes: 31'));
      expect(() => AES(Uint8List(32)).gcm(iv), returnsNormally);
      expect(
          () => AES(Uint8List(33)).gcm(iv),
          throwsWith<ArgumentError>(
              'Invalid argument (key): length must be one of [16, 24, 32] bytes: 33'));
    });

    test("tagSize must be between 1 and 16", () {
      for (int i = -10; i < 20; ++i) {
        if (i >= 1 && i <= 16) {
          AES(key).gcm(iv, tagSize: i);
        } else {
          expect(
            () => AES(key).gcm(iv, tagSize: i),
            throwsWith<StateError>(
                'Bad state: Tag size must be between 1 and 16'),
          );
        }
      }
    });

    test("decrypt should read all tag bytes before failing", () {
      final cipher = AES(key).gcm(iv, tagSize: 16);
      final valid = cipher.encrypt(Uint8List(0));
      final tampered = Uint8List.fromList(valid);
      tampered[0] ^= 1;
      final wrapped = CountingTagReadList(tampered, 0);

      expect(
          () => cipher.decrypt(wrapped),
          throwsWith<StateError>(
              'Bad state: Message authentication check failed'));
      expect(wrapped.tagReads, equals(16));
    });

    test('throws error when decrypting from partial ciphertext', () {
      var key = fromHex(
        '00000000000000000000000000000000'
        '00000000000000000000000000000000',
      );
      var iv = fromHex(
        '000000000000000000000000',
      );
      var cipher = fromHex(
        'cea7403d4d606b6e074ec5d3baf39d18'
        'd0d1c8a799996bf0265b98b5d48ab919',
      );
      var aes = AES(key).gcm(iv);
      aes.decrypt(cipher.take(32).toList());
      expect(
          () => aes.decrypt(cipher.take(25).toList()),
          throwsWith<StateError>(
              'Bad state: Message authentication check failed'));
      expect(
          () => aes.decrypt(cipher.take(16).toList()),
          throwsWith<StateError>(
              'Bad state: Message authentication check failed'));
      expect(() => aes.decrypt(cipher.take(4).toList()),
          throwsWith<StateError>('Bad state: Invalid message size'));
      expect(() => aes.decrypt([]),
          throwsWith<StateError>('Bad state: Invalid message size'));
    });
  });
}
