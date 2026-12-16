// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:collection';
import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';
import 'package:test/test.dart';

import 'aead_chunked_contract.dart';
import 'aead_contract.dart';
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

/// One known answer, in hex: the key, the nonce, the additional data, the
/// message, and the ciphertext with its tag.
typedef GCMVector = (
  String key,
  String nonce,
  String aad,
  String plain,
  String sealed,
);

const _k128 = 'feffe9928665731c6d6a8f9467308308';
const _k192 = 'feffe9928665731c6d6a8f9467308308'
    'feffe9928665731c';
const _k256 = 'feffe9928665731c6d6a8f9467308308'
    'feffe9928665731c6d6a8f9467308308';
const _iv96 = 'cafebabefacedbaddecaf888';
const _iv64 = 'cafebabefacedbad';
const _iv480 = '9313225df88406e555909c5aff5269aa'
    '6a7a9538534f7da1e4c303d2a318a728'
    'c3c0c95156809539fcf0e2429a6b5254'
    '16aedbf5a0de6a57a637b39b';
const _aad = 'feedfacedeadbeeffeedfacedeadbeef'
    'abaddad2';
const _p64 = 'd9313225f88406e5a55909c5aff5269a'
    '86a7a9531534f7da2e4c303d8a318a72'
    '1c3c0c95956809532fcf0e2449a6b525'
    'b16aedf5aa0de657ba637b391aafd255';
const _p60 = 'd9313225f88406e5a55909c5aff5269a'
    '86a7a9531534f7da2e4c303d8a318a72'
    '1c3c0c95956809532fcf0e2449a6b525'
    'b16aedf5aa0de657ba637b39';
const _zero12 = '000000000000000000000000';
const _zero16 = '00000000000000000000000000000000';

// https://csrc.nist.rip/groups/ST/toolkit/BCM/documents/proposedmodes/gcm/gcm-spec.pdf
const nistVectors = <String, GCMVector>{
  // AES-128
  'Test case 1': (_zero16, _zero12, '', '', '58e2fccefa7e3061367f1d57a4e7455a'),
  'Test case 2': (
    _zero16,
    _zero12,
    '',
    _zero16,
    '0388dace60b6a392f328c2b971b2fe78'
        'ab6e47d42cec13bdf53a67b21257bddf',
  ),
  'Test case 3': (
    _k128,
    _iv96,
    '',
    _p64,
    '42831ec2217774244b7221b784d0d49c'
        'e3aa212f2c02a4e035c17e2329aca12e'
        '21d514b25466931c7d8f6a5aac84aa05'
        '1ba30b396a0aac973d58e091473f5985'
        '4d5c2af327cd64a62cf35abd2ba6fab4',
  ),
  'Test case 4': (
    _k128,
    _iv96,
    _aad,
    _p60,
    '42831ec2217774244b7221b784d0d49c'
        'e3aa212f2c02a4e035c17e2329aca12e'
        '21d514b25466931c7d8f6a5aac84aa05'
        '1ba30b396a0aac973d58e091'
        '5bc94fbc3221a5db94fae95ae7121a47',
  ),
  'Test case 5': (
    _k128,
    _iv64,
    _aad,
    _p60,
    '61353b4c2806934a777ff51fa22a4755'
        '699b2a714fcdc6f83766e5f97b6c7423'
        '73806900e49f24b22b097544d4896b42'
        '4989b5e1ebac0f07c23f4598'
        '3612d2e79e3b0785561be14aaca2fccb',
  ),
  'Test case 6': (
    _k128,
    _iv480,
    _aad,
    _p60,
    '8ce24998625615b603a033aca13fb894'
        'be9112a5c3a211a8ba262a3cca7e2ca7'
        '01e4a9a4fba43c90ccdcb281d48c7c6f'
        'd62875d2aca417034c34aee5'
        '619cc5aefffe0bfa462af43c1699d050',
  ),
  // AES-192
  'Test case 7': (
    '000000000000000000000000000000000000000000000000',
    _zero12,
    '',
    '',
    'cd33b28ac773f74ba00ed1f312572435',
  ),
  'Test case 8': (
    '000000000000000000000000000000000000000000000000',
    _zero12,
    '',
    _zero16,
    '98e7247c07f0fe411c267e4384b0f600'
        '2ff58d80033927ab8ef4d4587514f0fb',
  ),
  'Test case 9': (
    _k192,
    _iv96,
    '',
    _p64,
    '3980ca0b3c00e841eb06fac4872a2757'
        '859e1ceaa6efd984628593b40ca1e19c'
        '7d773d00c144c525ac619d18c84a3f47'
        '18e2448b2fe324d9ccda2710acade256'
        '9924a7c8587336bfb118024db8674a14',
  ),
  'Test case 10': (
    _k192,
    _iv96,
    _aad,
    _p60,
    '3980ca0b3c00e841eb06fac4872a2757'
        '859e1ceaa6efd984628593b40ca1e19c'
        '7d773d00c144c525ac619d18c84a3f47'
        '18e2448b2fe324d9ccda2710'
        '2519498e80f1478f37ba55bd6d27618c',
  ),
  'Test case 11': (
    _k192,
    _iv64,
    _aad,
    _p60,
    '0f10f599ae14a154ed24b36e25324db8'
        'c566632ef2bbb34f8347280fc4507057'
        'fddc29df9a471f75c66541d4d4dad1c9'
        'e93a19a58e8b473fa0f062f7'
        '65dcc57fcf623a24094fcca40d3533f8',
  ),
  'Test case 12': (
    _k192,
    _iv480,
    _aad,
    _p60,
    'd27e88681ce3243c4830165a8fdcf9ff'
        '1de9a1d8e6b447ef6ef7b79828666e45'
        '81e79012af34ddd9e2f037589b292db3'
        'e67c036745fa22e7e9b7373b'
        'dcf566ff291c25bbb8568fc3d376a6d9',
  ),
  // AES-256
  'Test case 13': (
    '$_zero16$_zero16',
    _zero12,
    '',
    '',
    '530f8afbc74536b9a963b4f1c4cb738b',
  ),
  'Test case 14': (
    '$_zero16$_zero16',
    _zero12,
    '',
    _zero16,
    'cea7403d4d606b6e074ec5d3baf39d18'
        'd0d1c8a799996bf0265b98b5d48ab919',
  ),
  'Test case 15': (
    _k256,
    _iv96,
    '',
    _p64,
    '522dc1f099567d07f47f37a32a84427d'
        '643a8cdcbfe5c0c97598a2bd2555d1aa'
        '8cb08e48590dbb3da7b08b1056828838'
        'c5f61e6393ba7a0abcc9f662898015ad'
        'b094dac5d93471bdec1a502270e3cc6c',
  ),
  'Test case 16': (
    _k256,
    _iv96,
    _aad,
    _p60,
    '522dc1f099567d07f47f37a32a84427d'
        '643a8cdcbfe5c0c97598a2bd2555d1aa'
        '8cb08e48590dbb3da7b08b1056828838'
        'c5f61e6393ba7a0abcc9f662'
        '76fc6ece0f4e1768cddf8853bb2d551b',
  ),
  'Test case 17': (
    _k256,
    _iv64,
    _aad,
    _p60,
    'c3762df1ca787d32ae47c13bf19844cb'
        'af1ae14d0b976afac52ff7d79bba9de0'
        'feb582d33934a4f0954cc2363bc73f78'
        '62ac430e64abe499f47c9b1f'
        '3a337dbf46a792c45e454913fe2ea8f2',
  ),
  'Test case 18': (
    _k256,
    _iv480,
    _aad,
    _p60,
    '5a8def2f0c9e53f1f75d7853659e2a20'
        'eeb2b22aafde6419a058ab4f6f746bf4'
        '0fc0c3b780f244452da3ebf1c5d82cde'
        'a2418997200ef82e44ae7e3f'
        'a44a8266ee1c8eb0c8b5d4cf5ae9f19a',
  ),
};

// The reference below works on a 128-bit block as one integer, the first
// byte the most significant, as NIST SP 800-38D writes it: bit 0 of the
// specification is the top bit of the integer.

final _mask128 = (BigInt.one << 128) - BigInt.one;

/// R of NIST SP 800-38D: 11100001 followed by 120 zeros
final _r = BigInt.from(0xE1) << 120;

/// The block of 16 [bytes] as an integer
BigInt _toBlock(List<int> bytes) =>
    bytes.fold(BigInt.zero, (x, b) => (x << 8) | BigInt.from(b));

/// The 16 bytes of the block [x]
Uint8List _fromBlock(BigInt x) => Uint8List.fromList([
      for (int i = 120; i >= 0; i -= 8) ((x >> i) & BigInt.from(0xFF)).toInt(),
    ]);

/// The product of [x] and [y] in GF(2^128): Algorithm 1 of NIST SP 800-38D
BigInt _multiply(BigInt x, BigInt y) {
  var z = BigInt.zero;
  var v = y;
  for (int i = 127; i >= 0; --i) {
    if ((x >> i) & BigInt.one == BigInt.one) z ^= v;
    v = (v & BigInt.one == BigInt.one) ? (v >> 1) ^ _r : v >> 1;
  }
  return z;
}

/// The inverse of [x] in GF(2^128): x^(2^128 - 2)
BigInt _inverse(BigInt x) {
  // the field's 1 is the top bit
  var result = BigInt.one << 127;
  // 2^128 - 2: 127 ones, then a zero
  for (int i = 127; i >= 0; --i) {
    result = _multiply(result, result);
    if (i > 0) result = _multiply(result, x);
  }
  return result;
}

/// GHASH under [h] of [aad] and [text], each padded to whole blocks, and a
/// block of their bit lengths
BigInt _ghash(BigInt h, List<int> aad, List<int> text) {
  var y = BigInt.zero;
  for (final data in [aad, text]) {
    for (int i = 0; i < data.length; i += 16) {
      final end = i + 16 < data.length ? i + 16 : data.length;
      final block = Uint8List(16)..setRange(0, end - i, data, i);
      y = _multiply(y ^ _toBlock(block), h);
    }
  }
  final lengths =
      (BigInt.from(aad.length * 8) << 64) | BigInt.from(text.length * 8);
  return _multiply(y ^ lengths, h);
}

/// AES-GCM written from NIST SP 800-38D, on top of AES in ECB mode: the
/// ciphertext, then the tag.
Uint8List referenceGCM(
  List<int> key,
  List<int> nonce,
  List<int> aad,
  List<int> message,
  int tagSize,
) {
  final ecb = AES(key).ecb(padding: Padding.none);
  BigInt cipher(BigInt x) => _toBlock(ecb.encrypt(_fromBlock(x)));
  final h = cipher(BigInt.zero);
  final j0 = nonce.length == 12
      ? (_toBlock([...nonce, 0, 0, 0, 0]) | BigInt.one)
      : _ghash(h, const [], nonce);
  final low = BigInt.from(0xFFFFFFFF);
  var counter = j0;
  final out = Uint8List(message.length);
  for (int i = 0; i < message.length; i += 16) {
    // inc32: the low 32 bits count, modulo 2^32
    counter = (counter & (_mask128 ^ low)) | ((counter + BigInt.one) & low);
    final keystream = _fromBlock(cipher(counter));
    for (int j = i; j < i + 16 && j < message.length; ++j) {
      out[j] = message[j] ^ keystream[j - i];
    }
  }
  final tag = _fromBlock(cipher(j0) ^ _ghash(h, aad, out));
  return Uint8List.fromList([...out, ...tag.sublist(0, tagSize)]);
}

void main() {
  final key = fromHex(_k256);
  // The AES object of each AESGCM the contracts make, to dispose it
  final owners = Expando<AES>();
  AESGCM make({int nonceSize = 12, int tagSize = 16}) {
    final aes = AES(key);
    final gcm = aes.gcm(nonceSize: nonceSize, tagSize: tagSize);
    owners[gcm] = aes;
    return gcm;
  }

  void dispose(AEAD aead) => owners[aead]!.dispose();

  expectAEADContract(
    name: 'AES/GCM/NoPadding',
    nonceSize: 12,
    tagSize: 16,
    create: make,
    dispose: dispose,
  );

  expectAEADStreamContract(
    name: 'AES/GCM/NoPadding',
    nonceSize: 12,
    maxLength: 68719476704,
    create: make,
    encryptor: (aead) => (aead as AESGCM).encryptor,
    unverifiedDecryptor: (aead) => (aead as AESGCM).unverifiedDecryptor,
    dispose: dispose,
  );

  // A short nonce and tag: no seal
  expectAEADContract(
    name: 'AES/GCM/NoPadding',
    nonceSize: 8,
    tagSize: 12,
    create: () => make(nonceSize: 8, tagSize: 12),
    dispose: dispose,
    canSeal: false,
  );

  expectAEADStreamContract(
    name: 'AES/GCM/NoPadding',
    nonceSize: 1,
    maxLength: 68719476704,
    tagSize: 12,
    create: () => make(nonceSize: 1, tagSize: 12),
    encryptor: (aead) => (aead as AESGCM).encryptor,
    unverifiedDecryptor: (aead) => (aead as AESGCM).unverifiedDecryptor,
    dispose: dispose,
  );

  // A long nonce, derived through GHASH
  expectAEADContract(
    name: 'AES/GCM/NoPadding',
    nonceSize: 20,
    tagSize: 14,
    create: () => make(nonceSize: 20, tagSize: 14),
    dispose: dispose,
  );

  expectAEADChunkedContract(
    name: 'AES-GCM',
    streamName: 'AES-GCM',
    key: key,
    create: make,
    chunkCipher: (key) => AES(key).gcm(),
    nonceSize: 12,
    dispose: dispose,
  );

  // The stream key comes from the round keys, for every key size
  final key192 = fromHex(_k192);
  expectAEADChunkedContract(
    name: 'AES-192-GCM',
    streamName: 'AES-GCM',
    key: key192,
    create: () {
      final aes = AES(key192);
      final gcm = aes.gcm();
      owners[gcm] = aes;
      return gcm;
    },
    chunkCipher: (key) => AES(key).gcm(),
    nonceSize: 12,
    dispose: dispose,
  );

  // The nonce and tag sizes of the object do not change the stream
  expectAEADChunkedContract(
    name: 'AES-GCM, 8-byte nonce and 12-byte tag',
    streamName: 'AES-GCM',
    key: key,
    create: () => make(nonceSize: 8, tagSize: 12),
    chunkCipher: (key) => AES(key).gcm(),
    nonceSize: 12,
    dispose: dispose,
  );

  group('AES-GCM known answers: NIST examples', () {
    nistVectors.forEach((name, vector) {
      final (key, nonce, aad, plain, sealed) = vector;
      final n = fromHex(nonce);
      final gcm = AES(fromHex(key)).gcm(nonceSize: n.length);
      group(name, () {
        test('encrypt', () {
          final actual =
              gcm.encrypt(fromHex(plain), nonce: n, aad: fromHex(aad));
          expect(toHex(actual), equals(sealed));
        });
        test('decrypt', () {
          final actual =
              gcm.decrypt(fromHex(sealed), nonce: n, aad: fromHex(aad));
          expect(toHex(actual), equals(plain));
        });
        test('the reference agrees', () {
          final actual =
              referenceGCM(fromHex(key), n, fromHex(aad), fromHex(plain), 16);
          expect(toHex(actual), equals(sealed));
        });
      });
    });

    test('the streams give the same as encrypt and decrypt', () async {
      final (key, nonce, aad, plain, sealed) = nistVectors['Test case 4']!;
      final gcm = AES(fromHex(key)).gcm();
      final n = fromHex(nonce);
      final a = fromHex(aad);
      final message = fromHex(plain);
      final encryptor = gcm.encryptor(nonce: n, aad: a);
      expect(toHex(await joined(encryptor, chunked(message, [7, 16, 21]))),
          equals(sealed));
      final decryptor = gcm.unverifiedDecryptor(nonce: n, aad: a);
      expect(toHex(await joined(decryptor, chunked(fromHex(sealed), [5, 33]))),
          equals(plain));
    });
  });

  // NIST SP 800-38D section 6.2: GCM's counter uses inc32, which increments
  // only the rightmost 32 bits of the counter block modulo 2^32 and leaves
  // the leading 96 bits untouched. Regression for
  // https://github.com/bitanon/cipherlib/issues/28, where `counter[i]++` on
  // a Uint8List view skipped the modulo-256 truncation under dart2wasm and
  // let the carry bleed into the next byte, desynchronising the keystream
  // from the first 32-bit carry (~1 MiB) onward on that platform only.
  group('AES-GCM counter', () {
    // A 16-byte nonce N gives J0 = (N·H ⊕ L)·H, where L holds its bit
    // length, so N = (J0·H⁻¹ ⊕ L)·H⁻¹ starts the counter anywhere. Each
    // boundary is checked against a raw AES-ECB encryption of the counter
    // blocks that inc32 is required to produce, so this pins the counter
    // value itself rather than merely that some keystream came out.
    test('follows inc32 across every byte-carry boundary', () {
      final key = fromHex(_k128);
      final aes = AES(key);
      final ecb = aes.ecb(padding: Padding.none);
      final gcm = aes.gcm(nonceSize: 16);
      final h = _toBlock(ecb.encrypt(Uint8List(16)));
      final hi = _inverse(h);
      expect(_multiply(h, hi), equals(BigInt.one << 127));
      final lengths = BigInt.from(128);

      const boundaries = <String, String>{
        '000000fe': '000000ff', // no carry
        '000000ff': '00000100', // carry into byte 14
        '0000ffff': '00010000', // carry into byte 13
        '00ffffff': '01000000', // carry into byte 12
        'ffffffff': '00000000', // wrap around modulo 2^32
      };

      boundaries.forEach((before, after) {
        // the first block takes the counter after J0
        final start = (int.parse(before, radix: 16) - 1) & 0xFFFFFFFF;
        final j0 = _toBlock(
            fromHex('$_iv96${start.toRadixString(16).padLeft(8, '0')}'));
        final nonce = _fromBlock(_multiply(_multiply(j0, hi) ^ lengths, hi));
        // encrypting zeros exposes the keystream blocks verbatim
        final keystream =
            gcm.encrypt(Uint8List(32), nonce: nonce).sublist(0, 32);
        final blocks = fromHex('$_iv96$before$_iv96$after');
        expect(toHex(keystream), equals(toHex(ecb.encrypt(blocks))),
            reason: '[counter: $before -> $after]');
      });
    });

    // End-to-end guard at the message size reported in issue #28. Block k
    // of the ciphertext is keyed by counter k + 2 (the counter starts at 1
    // and is incremented before each block), so the first carry out of the
    // low 16 bits lands on block 65534, at byte offset 1048544 of a 1 MiB
    // message.
    test('keystream stays aligned past the 1 MiB counter carry', () {
      final key = fromHex(_k128);
      final iv = fromHex(_iv96);
      final ecb = AES(key).ecb(padding: Padding.none);

      final cipher = AES(key).gcm().encrypt(Uint8List(1048576), nonce: iv);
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
  });

  group('AES-GCM agrees with the reference', () {
    test('for every nonce, tag, additional data and message length', () {
      for (final nonceSize in [1, 8, 11, 12, 13, 16, 17, 31, 64]) {
        for (final tagSize in [12, 13, 16]) {
          final key = randomBytes(16 + 8 * (nonceSize % 3));
          final gcm = AES(key).gcm(nonceSize: nonceSize, tagSize: tagSize);
          for (final (a, m) in [
            (0, 0),
            (1, 15),
            (16, 16),
            (17, 33),
            (40, 70)
          ]) {
            final nonce = randomBytes(nonceSize);
            final aad = randomBytes(a);
            final message = randomBytes(m);
            final reason = '[nonce: $nonceSize, tag: $tagSize, aad: $a, '
                'message: $m]';
            final expected = referenceGCM(key, nonce, aad, message, tagSize);
            expect(toHex(gcm.encrypt(message, nonce: nonce, aad: aad)),
                equals(toHex(expected)),
                reason: reason);
          }
        }
      }
    });
  });

  group('AES-GCM tag sizes', () {
    test('a shorter tag is the start of the 16-byte one', () {
      final (key, nonce, aad, plain, sealed) = nistVectors['Test case 17']!;
      final aes = AES(fromHex(key));
      final n = fromHex(nonce);
      final a = fromHex(aad);
      final message = fromHex(plain);
      for (int t = 12; t <= 16; ++t) {
        final gcm = aes.gcm(nonceSize: 8, tagSize: t);
        final expected = sealed.substring(0, (message.length + t) * 2);
        expect(toHex(gcm.encrypt(message, nonce: n, aad: a)), equals(expected),
            reason: '[tag: $t]');
        expect(toHex(gcm.decrypt(fromHex(expected), nonce: n, aad: a)),
            equals(plain),
            reason: '[tag: $t]');
      }
    });
  });

  group('AES-GCM 96-bit, 160-bit and 64-bit nonces', () {
    // 'A not very secret message' under ASCII keys and nonces
    const keys = {
      'AES-128': 'abcdefghijklmnop',
      'AES-192': 'abcdefghijklmnopqrstuvwx',
      'AES-256': 'abcdefghijklmnopqrstuvwxyz012345',
    };
    const vectors = <String, Map<String, String>>{
      'lka9JLKasljk': {
        'AES-128': '6fa5eab56a6b6cc8a188e740fbc0f5de053709e77'
            'a56762da78c1c5dc2aacd78a6b324ee25307457ee',
        'AES-192': 'b3f547eb73570c251560f1764a5e542aa661af83e'
            'd1e1733f67cc382beb7b73f76867d8c9236ad505d',
        'AES-256': '1a385320f4ae059f0ee2b784c8d715bd244e1415c'
            'f406bbcd44b2e8a59f23ba343e4957a10e73acb30',
      },
      'lka9JLKasljk1234kppe': {
        'AES-128': '42806b22cb59c04217e54c86b6d0f645b79488078'
            'eefe24686277af9486e7599f0a1f9f5c11d1f55c4',
        'AES-192': 'a6082bc1a74b363dbd6028b87819f77f4c7384e32'
            'ed02803c27b37b2717d16bbe939af9f1777c6a1d9',
        'AES-256': '9ae339bfd7fa400ffd29d896c952baf20eaa1ee69'
            '462ee77e58435436dd5235440dc1947d26e37f956',
      },
      'lka9JLKa': {
        'AES-128': '7be8fb33e5d2e48b3b64890a68b9ba1b2b51157c3'
            '891b6d0b65c7ff455b046495be3e87fee9ed76f04',
        'AES-192': 'bcc265c938514d712c35707a6c499f2340ba9219e'
            '9136ef7c0d2657e292ea3c17fa1aa6b46711dd9ca',
        'AES-256': '900377cd2b6e0c99d6dfaf36bc6a9710e2bd3d200'
            '79d3f2f04b9d51be50ef51416fd69f9aeea1d2971',
      },
    };
    final plain = 'A not very secret message'.codeUnits;
    vectors.forEach((nonce, ciphers) {
      final n = nonce.codeUnits;
      group('${n.length * 8}-bit nonce', () {
        ciphers.forEach((name, sealed) {
          final gcm = AES(keys[name]!.codeUnits).gcm(nonceSize: n.length);
          test('$name encrypt', () {
            expect(toHex(gcm.encrypt(plain, nonce: n)), equals(sealed));
          });
          test('$name decrypt', () {
            expect(gcm.decrypt(fromHex(sealed), nonce: n), equals(plain));
          });
        });
      });
    });
  });

  // The IV is absorbed as whole 16-byte blocks, then a final partial block
  // and the length block. Lengths one to three bytes past a whole block
  // (17..19, 33..35, ...) used to crash, because the loop over the IV's
  // whole 32-bit words stopped one word short and the tail loop ran past
  // the counter block.
  group('AES-GCM IV lengths', () {
    final aes = AES(fromHex(_k128));
    final plain = fromHex(_p64).sublist(0, 32);

    test('every length from 1 to 70 encrypts and decrypts', () {
      for (int n = 1; n <= 70; ++n) {
        final iv = Uint8List.fromList(List<int>.generate(n, (i) => i + 7));
        final gcm = aes.gcm(nonceSize: n);
        final sealed = gcm.encrypt(plain, nonce: iv);
        expect(sealed, hasLength(plain.length + 16), reason: '[iv: $n]');
        expect(toHex(gcm.decrypt(sealed, nonce: iv)), equals(toHex(plain)),
            reason: '[iv: $n]');
      }
    });

    test('distinct IV lengths give distinct ciphertexts', () {
      final seen = <String>{};
      for (int n = 1; n <= 70; ++n) {
        final iv = Uint8List.fromList(List<int>.generate(n, (i) => i + 7));
        final sealed = aes.gcm(nonceSize: n).encrypt(plain, nonce: iv);
        expect(seen.add(toHex(sealed)), isTrue, reason: '[iv: $n]');
      }
    });
  });

  // NIST GCM test case 3, with list values outside 0..255. Each value is
  // read as its low byte, as in the final partial block and every other
  // cipher; whole blocks used to shift the raw values into their 32-bit
  // words.
  group('AES-GCM List<int> values outside 0..255 (0x100)', () {
    final (key, nonce, _, plain, sealed) = nistVectors['Test case 3']!;
    final gcm = AES(fromHex(key)).gcm();
    final n = fromHex(nonce);
    List<int> widen(List<int> bytes) => [
          for (int i = 0; i < bytes.length; i++)
            bytes[i] + (i.isOdd ? 0x100 : 0) - (i % 3 == 0 ? 0x200 : 0),
        ];
    test('encrypt', () {
      final actual = gcm.encrypt(widen(fromHex(plain)), nonce: n);
      expect(toHex(actual), equals(sealed));
    });
    test('decrypt, the tag included', () {
      final actual = gcm.decrypt(widen(fromHex(sealed)), nonce: n);
      expect(toHex(actual), equals(plain));
    });
  });

  group('AES-GCM key', () {
    test('one AES object makes GCMs of every size from one table', () {
      final aes = AES(fromHex(_k256));
      final (_, nonce, aad, plain, sealed) = nistVectors['Test case 16']!;
      final n = fromHex(nonce);
      final a = fromHex(aad);
      final first = aes.gcm();
      final second = aes.gcm(tagSize: 12);
      expect(toHex(first.encrypt(fromHex(plain), nonce: n, aad: a)),
          equals(sealed));
      expect(toHex(second.encrypt(fromHex(plain), nonce: n, aad: a)),
          equals(sealed.substring(0, sealed.length - 8)));
    });

    test('dispose stops every GCM of the key, and gcm', () {
      const disposed = 'Bad state: The cipher is disposed';
      final aes = AES(fromHex(_k256));
      final gcm = aes.gcm();
      final nonce = Uint8List(12);
      final encryptor = gcm.encryptor(nonce: nonce);
      aes.dispose();
      expect(() => gcm.encrypt([1], nonce: nonce),
          throwsWith<StateError>(disposed));
      expect(() => encryptor.convert([1]), throwsWith<StateError>(disposed));
      expect(() => aes.gcm(), throwsWith<StateError>(disposed));
    });
  });

  group('AES-GCM rejection', () {
    final failed = throwsWith<AuthenticationException>(authFailed);

    test('key must be 16, 24, or 32 bytes', () {
      for (int n = 0; n <= 40; ++n) {
        if (n == 16 || n == 24 || n == 32) {
          expect(() => AES(Uint8List(n)).gcm(), returnsNormally);
        } else {
          expect(
              () => AES(Uint8List(n)).gcm(),
              throwsWith<ArgumentError>('Invalid argument (key): length must '
                  'be one of [16, 24, 32] bytes: $n'),
              reason: '[key: $n]');
        }
      }
    });

    test('tagSize must be between 12 and 16', () {
      final aes = AES(key);
      for (int i = -10; i < 20; ++i) {
        if (i >= 12 && i <= 16) {
          expect(aes.gcm(tagSize: i).tagSize, equals(i));
        } else {
          expect(
              () => aes.gcm(tagSize: i),
              throwsWith<RangeError>('RangeError (tagSize): Invalid value: '
                  'Not in inclusive range 12..16: $i'));
        }
      }
    });

    test('nonceSize must be 1 or more', () {
      final aes = AES(key);
      for (final i in [-1, 0]) {
        expect(
            () => aes.gcm(nonceSize: i),
            throwsWith<RangeError>('RangeError (nonceSize): Invalid value: '
                'Not greater than or equal to 1: $i'));
      }
      expect(aes.gcm(nonceSize: 1).nonceSize, equals(1));
      expect(aes.gcm(nonceSize: 1000).nonceSize, equals(1000));
    });

    test('decrypt reads all tag bytes before failing', () {
      final gcm = AES(key).gcm();
      final nonce = Uint8List(12);
      final tampered = gcm.encrypt(Uint8List(0), nonce: nonce);
      tampered[0] ^= 1;
      final wrapped = CountingTagReadList(tampered, 0);
      expect(() => gcm.decrypt(wrapped, nonce: nonce), failed);
      expect(wrapped.tagReads, equals(16));
    });

    test('a cut ciphertext fails', () {
      final (key, nonce, _, _, sealed) = nistVectors['Test case 14']!;
      final gcm = AES(fromHex(key)).gcm();
      final n = fromHex(nonce);
      final cipher = fromHex(sealed);
      expect(gcm.decrypt(cipher, nonce: n), hasLength(16));
      for (final length in [25, 16, 4, 0]) {
        expect(() => gcm.decrypt(cipher.sublist(0, length), nonce: n), failed,
            reason: '[length: $length]');
      }
    });
  });
}
