// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// On JavaScript, a list position past 2^32 - 1 fails, and a bitwise
// operator on a length keeps only its low 32 bits: a view of `n >>> 2`
// words over a message of 2^32 + 64 bytes holds 16 words. Code that XORed
// the keystream into such a view, and looped to the real length, left all
// but the first bytes unencrypted under dart2js -O4, outside the tag. So a
// call or chunk there takes at most 2^32 - 2^21 bytes, which leaves room
// for the nonce, the tags, the salt or the pad it adds, and is refused
// past that before it reads or makes any list.

import 'dart:collection' show ListBase;
import 'dart:convert' show Converter;
import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:test/test.dart';

import '../utils.dart';

/// A list that claims [length] bytes, and throws if one is read or
/// written: a call must refuse it from its length alone.
final class _Unreadable extends ListBase<int> {
  _Unreadable(this.length);

  @override
  int length;

  @override
  int operator [](int index) => throw StateError('read at $index');

  @override
  void operator []=(int index, int value) => throw StateError('written');
}

/// A sink that drops what it gets.
final class _Drop implements Sink<List<int>> {
  @override
  void add(List<int> data) {}

  @override
  void close() {}
}

void main() {
  final skip = isJS ? false : 'only JavaScript limits a call';
  final huge = _Unreadable(webMaxLength + 1);
  final refused = throwsWebTooLong(webMaxLength + 1);
  final key = Uint8List.fromList(List.generate(32, (i) => i + 1));
  final iv8 = Uint8List(8);
  final iv16 = Uint8List(16);
  final n12 = Uint8List(12);
  final n15 = Uint8List(15);
  final n24 = Uint8List(24);

  final aes = AES(key);
  final blowfish = Blowfish(key.sublist(0, 16));
  final twofish = Twofish(key);

  // Every AEAD, with each way in
  final aeads = <String, (AEAD, Uint8List)>{
    'AES-GCM': (aes.gcm(), n12),
    'AES-CCM with a 7-byte nonce': (aes.ccm(nonceSize: 7), Uint8List(7)),
    'AES-GCM-SIV': (aes.gcmSiv(), n12),
    'AES-SIV': (AES.siv(key), iv16),
    'AES-SIV, deterministic': (AES.siv(key, nonceSize: 0), Uint8List(0)),
    'AES-EAX': (aes.eax(), iv16),
    'AES-OCB': (aes.ocb(), n15),
    'ChaCha20Poly1305': (ChaCha20Poly1305(key), n12),
    'XChaCha20Poly1305': (XChaCha20Poly1305(key), n24),
    'XSalsa20Poly1305': (XSalsa20Poly1305(key), n24),
  };

  final calls = <String, Object? Function()>{
    'AES ECB encrypt': () => aes.ecb().encrypt(huge),
    'AES ECB decrypt': () => aes.ecb().decrypt(huge),
    'AES CBC encrypt': () => aes.cbc().encrypt(huge, iv: iv16),
    'AES CBC decrypt': () => aes.cbc().decrypt(huge, iv: iv16),
    'AES PCBC encrypt': () => aes.pcbc().encrypt(huge, iv: iv16),
    'AES PCBC decrypt': () => aes.pcbc().decrypt(huge, iv: iv16),
    'AES IGE encrypt': () => aes.ige().encrypt(huge, iv: Uint8List(32)),
    'AES IGE decrypt': () => aes.ige().decrypt(huge, iv: Uint8List(32)),
    'AES CTR encrypt': () => aes.ctr().encrypt(huge, iv: iv16),
    'AES CTR decrypt': () => aes.ctr().decrypt(huge, iv: iv16),
    'AES CFB encrypt': () => aes.cfb().encrypt(huge, iv: iv16),
    'AES CFB decrypt': () => aes.cfb().decrypt(huge, iv: iv16),
    'AES CFB8 encrypt': () => aes.cfb8().encrypt(huge, iv: iv16),
    'AES OFB encrypt': () => aes.ofb().encrypt(huge, iv: iv16),
    'AES OFB decrypt': () => aes.ofb().decrypt(huge, iv: iv16),
    'AES KW wrap': () => aes.kw().wrap(huge),
    'AES KW unwrap': () => aes.kw().unwrap(huge),
    'AES KWP wrap': () => aes.kwp().wrap(huge),
    'AES KWP unwrap': () => aes.kwp().unwrap(huge),
    'AES CMAC sign': () => aes.cmac().sign(huge),
    'AES CMAC verify': () => aes.cmac().verify(Uint8List(16), huge),
    'AES CMAC sink': () => aes.cmac().createSink().add(huge),
    'Blowfish ECB encrypt': () => blowfish.ecb().encrypt(huge),
    'Blowfish ECB decrypt': () => blowfish.ecb().decrypt(huge),
    'Blowfish CBC encrypt': () => blowfish.cbc().encrypt(huge, iv: iv8),
    'Blowfish CBC decrypt': () => blowfish.cbc().decrypt(huge, iv: iv8),
    'Blowfish CTR encrypt': () => blowfish.ctr().encrypt(huge, iv: iv8),
    'Twofish ECB encrypt': () => twofish.ecb().encrypt(huge),
    'Twofish ECB decrypt': () => twofish.ecb().decrypt(huge),
    'Twofish CBC encrypt': () => twofish.cbc().encrypt(huge, iv: iv16),
    'Twofish CBC decrypt': () => twofish.cbc().decrypt(huge, iv: iv16),
    'Twofish CTR encrypt': () => twofish.ctr().encrypt(huge, iv: iv16),
    'ChaCha20 encrypt': () => ChaCha20(key).encrypt(huge, nonce: n12),
    'ChaCha20 decrypt': () => ChaCha20(key).decrypt(huge, nonce: n12),
    'XChaCha20 encrypt': () => XChaCha20(key).encrypt(huge, nonce: n24),
    'Salsa20 encrypt': () => Salsa20(key).encrypt(huge, nonce: iv8),
    'Salsa20 decrypt': () => Salsa20(key).decrypt(huge, nonce: iv8),
    'XSalsa20 encrypt': () => XSalsa20(key).encrypt(huge, nonce: n24),
    'XOR encrypt': () => XOR(key).encrypt(huge),
    'XOR decrypt': () => XOR(key).decrypt(huge),
    for (final MapEntry(key: name, value: (aead, nonce)) in aeads.entries) ...{
      '$name encrypt': () => aead.encrypt(huge, nonce: nonce),
      '$name decrypt': () => aead.decrypt(huge, nonce: nonce),
      '$name decrypt with a tag': () =>
          aead.decrypt(huge, nonce: nonce, tag: Uint8List(aead.tagSize)),
      '$name encryptDetached': () => aead.encryptDetached(huge, nonce: nonce),
      '$name sealer': () => aead.sealer().convert(huge),
      '$name opener': () => aead.opener().convert(huge),
      if (aead.nonceSize >= 12) ...{
        '$name seal': () => aead.seal(huge),
        '$name open': () => aead.open(huge),
      },
    },
  };

  // Converters, whole and a chunk at a time
  final converters = <String, Converter<List<int>, List<int>> Function()>{
    'AES CBC encryptor': () => aes.cbc().encryptor(iv: iv16),
    'AES CBC decryptor': () => aes.cbc().decryptor(iv: iv16),
    'AES CTR encryptor': () => aes.ctr().encryptor(iv: iv16),
    'AES CFB decryptor': () => aes.cfb().decryptor(iv: iv16),
    'AES OFB encryptor': () => aes.ofb().encryptor(iv: iv16),
    'Twofish ECB encryptor': () => twofish.ecb().encryptor(),
    'ChaCha20 encryptor': () => ChaCha20(key).encryptor(nonce: n12),
    'Salsa20 decryptor': () => Salsa20(key).decryptor(nonce: iv8),
    'XOR encryptor': () => XOR(key).encryptor(),
    'AES-GCM encryptor': () => aes.gcm().encryptor(nonce: n12),
    'AES-GCM unverifiedDecryptor': () =>
        aes.gcm().unverifiedDecryptor(nonce: n12),
    'XChaCha20Poly1305 sealer': () => XChaCha20Poly1305(key).sealer(),
    'AES-GCM-SIV opener': () => aes.gcmSiv().opener(),
    'AES-EAX encryptor': () => aes.eax().encryptor(nonce: iv16),
    'AES-EAX unverifiedDecryptor': () =>
        aes.eax().unverifiedDecryptor(nonce: iv16),
  };

  group('on JavaScript, a call past the most it takes', () {
    test('is refused before any list is read or made', () {
      calls.forEach((label, call) {
        expect(call, refused, reason: label);
      });
    }, skip: skip);

    test('is refused by a converter, whole or as one chunk', () {
      converters.forEach((label, make) {
        expect(() => make().convert(huge), refused, reason: label);
        final sink = make().startChunkedConversion(_Drop());
        expect(() => sink.add(huge), refused, reason: '$label, a chunk');
      });
    }, skip: skip);

    // AES-SIV read its additional data, and a nonce of a nonceSize that
    // long, through a view of `n >>> 2` words: a change past the first
    // block of an aad of 2^32 + 17 bytes still opened under dart2js -O4.
    test('AES-SIV refuses a longer aad, and such a nonce size', () {
      final aad = throwsWebTooLong(webMaxLength + 1, 'aad');
      final siv = AES.siv(key);
      final box = Uint8List(32);
      expect(() => siv.encrypt([], nonce: iv16, aad: huge), aad);
      expect(() => siv.encryptDetached([], nonce: iv16, aad: huge), aad);
      expect(() => siv.decrypt(box, nonce: iv16, aad: huge), aad);
      expect(() => siv.seal([], aad: huge), aad);
      expect(() => siv.open(box, aad: huge), aad);
      expect(() => siv.sealer(aad: huge), aad);
      expect(() => siv.opener(aad: huge), aad);
      final det = AES.siv(key, nonceSize: 0);
      expect(() => det.encrypt([], nonce: [], aad: huge), aad);
      expect(() => AES.siv(key, nonceSize: webMaxLength + 1),
          throwsWebTooLong(webMaxLength + 1, 'nonceSize'));
    }, skip: skip);

    // OMAC reads the additional data and the nonce of AES-EAX the same way
    test('AES-EAX refuses a longer aad, and such a nonce size', () {
      final aad = throwsWebTooLong(webMaxLength + 1, 'aad');
      final eax = aes.eax();
      final box = Uint8List(32);
      expect(() => eax.encrypt([], nonce: iv16, aad: huge), aad);
      expect(() => eax.encryptDetached([], nonce: iv16, aad: huge), aad);
      expect(() => eax.decrypt(box, nonce: iv16, aad: huge), aad);
      expect(() => eax.seal([], aad: huge), aad);
      expect(() => eax.open(box, aad: huge), aad);
      expect(() => eax.encryptor(nonce: iv16, aad: huge), aad);
      expect(() => eax.unverifiedDecryptor(nonce: iv16, aad: huge), aad);
      expect(() => eax.sealer(aad: huge), aad);
      expect(() => eax.opener(aad: huge), aad);
      expect(() => aes.eax(nonceSize: webMaxLength + 1),
          throwsWebTooLong(webMaxLength + 1, 'nonceSize'));
    }, skip: skip);

    // HASH reads the additional data of AES-OCB through a view of words too
    test('AES-OCB refuses a longer aad', () {
      final aad = throwsWebTooLong(webMaxLength + 1, 'aad');
      final ocb = aes.ocb();
      final box = Uint8List(32);
      expect(() => ocb.encrypt([], nonce: n15, aad: huge), aad);
      expect(() => ocb.encryptDetached([], nonce: n15, aad: huge), aad);
      expect(() => ocb.decrypt(box, nonce: n15, aad: huge), aad);
      expect(() => ocb.seal([], aad: huge), aad);
      expect(() => ocb.open(box, aad: huge), aad);
      expect(() => ocb.sealer(aad: huge), aad);
      expect(() => ocb.opener(aad: huge), aad);
    }, skip: skip);

    test('one byte less is not refused for its length', () {
      final most = _Unreadable(webMaxLength);
      final read = throwsA(isA<StateError>());
      expect(() => aes.cbc().encrypt(most, iv: iv16), read);
      expect(() => ChaCha20(key).encrypt(most, nonce: n12), read);
    }, skip: skip);
  });
}
