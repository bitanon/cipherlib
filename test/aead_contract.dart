// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The behavior every authenticated cipher shares, through the AEAD
// interface.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart' show Charset, toHex;
import 'package:cipherlib/random.dart';
import 'package:test/test.dart';

import 'utils.dart';

const authFailed =
    'AuthenticationException: Message authentication check failed';

/// Checks what every [AEAD] does. [create] makes one under a fixed key, and
/// [dispose] disposes one. With [takesAAD] false the cipher refuses
/// additional data, and no check passes any. With [tagFirst] the tag comes
/// in front of the ciphertext.
void expectAEADContract({
  required String name,
  required int nonceSize,
  required int tagSize,
  required AEAD Function() create,
  required void Function(AEAD aead) dispose,
  bool takesAAD = true,
  bool tagFirst = false,
}) {
  const disposed = 'Bad state: The cipher is disposed';
  final nonce = randomBytes(nonceSize);
  final aad = takesAAD ? randomBytes(21) : null;
  final aads = [null, <int>[], if (takesAAD) aad];

  /// The ciphertext and the tag in what `encrypt` returns
  ({List<int> cipherText, List<int> tag}) split(Uint8List sealed) {
    final n = sealed.length - tagSize;
    return tagFirst
        ? (cipherText: sealed.sublist(tagSize), tag: sealed.sublist(0, tagSize))
        : (cipherText: sealed.sublist(0, n), tag: sealed.sublist(n));
  }

  group('$name AEAD', () {
    test('name and sizes', () {
      final aead = create();
      expect(aead.name, equals(name));
      expect(aead.nonceSize, equals(nonceSize));
      expect(aead.tagSize, equals(tagSize));
    });

    test('encrypt and decrypt round trip', () {
      final aead = create();
      for (final n in [0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 300]) {
        final message = randomBytes(n);
        for (final a in aads) {
          final reason = 'length $n, aad ${a?.length}';
          final sealed = aead.encrypt(message, nonce: nonce, aad: a);
          expect(sealed, hasLength(n + tagSize), reason: reason);
          expect(aead.decrypt(sealed, nonce: nonce, aad: a), equals(message),
              reason: reason);
        }
      }
    });

    test('no additional data is the same as empty', () {
      final aead = create();
      final message = randomBytes(40);
      expect(aead.encrypt(message, nonce: nonce),
          equals(aead.encrypt(message, nonce: nonce, aad: [])));
    });

    test('encryptDetached gives the ciphertext and the tag apart', () {
      final aead = create();
      final message = randomBytes(77);
      final parts = split(aead.encrypt(message, nonce: nonce, aad: aad));
      final (:cipherText, :tag) =
          aead.encryptDetached(message, nonce: nonce, aad: aad);
      expect(cipherText, equals(parts.cipherText));
      expect(tag, equals(parts.tag));
      expect(aead.decrypt(cipherText, nonce: nonce, aad: aad, tag: tag),
          equals(message));
    });

    test('seal puts a new nonce in front of what encrypt returns', () {
      final aead = create();
      for (final n in [0, 1, 64, 200]) {
        final message = randomBytes(n);
        final box = aead.seal(message, aad: aad);
        expect(box, hasLength(nonceSize + n + tagSize));
        final boxNonce = box.sublist(0, nonceSize);
        expect(box.sublist(nonceSize),
            equals(aead.encrypt(message, nonce: boxNonce, aad: aad)));
        expect(aead.open(box, aad: aad), equals(message));
      }
    });

    test('two seals never share a nonce', () {
      final aead = create();
      final nonces = {
        for (int i = 0; i < 500; ++i)
          toHex(aead.seal([1]).sublist(0, nonceSize)),
      };
      expect(nonces, hasLength(500));
    });

    test('sealString and openString use UTF-8 by default', () {
      const text = 'Grüße, 世界 🔐';
      final aead = create();
      final utf8 = Charset.utf8.encode(text);
      final box = aead.sealString(text, aad: aad);
      expect(box, hasLength(nonceSize + utf8.length + tagSize));
      expect(aead.open(box, aad: aad), equals(utf8));
      expect(aead.openString(box, aad: aad), equals(text));
    });

    test('sealString and openString take another Charset', () {
      const text = 'déjà vu';
      final aead = create();
      final box = aead.sealString(text, aad: aad, encoding: Charset.latin1);
      expect(aead.open(box, aad: aad), equals(text.codeUnits));
      expect(aead.openString(box, aad: aad, encoding: Charset.latin1),
          equals(text));
    });

    test('input types agree', () {
      final aead = create();
      expectInputTypesAgree((b) => aead.encrypt(b, nonce: nonce, aad: aad),
          maxLength: 140);
      if (takesAAD) {
        expectInputTypesAgree((b) => aead.encrypt([1, 2], nonce: nonce, aad: b),
            maxLength: 40);
      }
      final message = randomBytes(90);
      final sealed = aead.encrypt(message, nonce: nonce, aad: aad);
      final (:cipherText, :tag) =
          aead.encryptDetached(message, nonce: nonce, aad: aad);
      inputTypes(nonce).forEach((type, value) {
        expect(aead.encrypt(message, nonce: value, aad: aad), equals(sealed),
            reason: 'nonce as $type');
      });
      inputTypes(sealed).forEach((type, value) {
        expect(aead.decrypt(value, nonce: nonce, aad: aad), equals(message),
            reason: 'cipherText as $type');
      });
      inputTypes([...nonce, ...sealed]).forEach((type, value) {
        expect(aead.open(value, aad: aad), equals(message),
            reason: 'box as $type');
      });
      inputTypes(tag).forEach((type, value) {
        expect(aead.decrypt(cipherText, nonce: nonce, aad: aad, tag: value),
            equals(message),
            reason: 'tag as $type');
      });
    });

    test('elements are read as their low 8 bits', () {
      final aead = create();
      expect(aead.encrypt([0x141, -1, 0x2FF, 7], nonce: nonce),
          equals(aead.encrypt([0x41, 0xFF, 0xFF, 7], nonce: nonce)));
      expect(aead.encrypt([1], nonce: [for (final b in nonce) b + 256]),
          equals(aead.encrypt([1], nonce: nonce)));
      final sealed = aead.encrypt([1, 2, 3], nonce: nonce);
      expect(aead.decrypt([for (final b in sealed) b - 256], nonce: nonce),
          equals([1, 2, 3]));
      if (takesAAD) {
        expect(aead.encrypt([1], nonce: nonce, aad: [0x105, 0x1FF]),
            equals(aead.encrypt([1], nonce: nonce, aad: [5, 0xFF])));
      }
    });

    test('does not change the input', () {
      final aead = create();
      final message = randomBytes(50);
      final m = Uint8List.fromList(message);
      final sealed = aead.encrypt(m, nonce: nonce, aad: aad);
      final s = Uint8List.fromList(sealed);
      aead.decrypt(s, nonce: nonce, aad: aad);
      expect(m, equals(message));
      expect(s, equals(sealed));
    });
  });

  group('$name authentication', () {
    final failed = throwsWith<AuthenticationException>(authFailed);

    test('a change to any byte is caught', () {
      final aead = create();
      final sealed = aead.encrypt(randomBytes(40), nonce: nonce, aad: aad);
      for (int i = 0; i < sealed.length; ++i) {
        final bad = Uint8List.fromList(sealed)..[i] ^= 0x01;
        expect(() => aead.decrypt(bad, nonce: nonce, aad: aad), failed,
            reason: 'byte $i');
      }
    });

    test('a wrong nonce or additional data is caught', () {
      final aead = create();
      final sealed = aead.encrypt(randomBytes(40), nonce: nonce, aad: aad);
      final badNonce = Uint8List.fromList(nonce)..[0] ^= 0x80;
      expect(() => aead.decrypt(sealed, nonce: badNonce, aad: aad), failed);
      if (takesAAD) {
        final badAAD = Uint8List.fromList(aad!)..[20] ^= 0x01;
        expect(() => aead.decrypt(sealed, nonce: nonce, aad: badAAD), failed);
        expect(() => aead.decrypt(sealed, nonce: nonce), failed);
      }
    });

    test('a cut input is caught', () {
      final aead = create();
      final sealed = aead.encrypt([1, 2, 3], nonce: nonce, aad: aad);
      for (int n = 0; n < sealed.length; ++n) {
        expect(() => aead.decrypt(sealed.sublist(0, n), nonce: nonce, aad: aad),
            failed,
            reason: 'length $n');
      }
    });

    test('a wrong detached tag is caught', () {
      final aead = create();
      final (:cipherText, :tag) = aead.encryptDetached([1, 2, 3], nonce: nonce);
      final badTag = Uint8List.fromList(tag)..[tagSize - 1] ^= 0x01;
      expect(() => aead.decrypt(cipherText, nonce: nonce, tag: badTag), failed);
      final badText = Uint8List.fromList(cipherText)..[0] ^= 0x01;
      expect(() => aead.decrypt(badText, nonce: nonce, tag: tag), failed);
    });

    test('a detached tag of the wrong size is refused', () {
      final aead = create();
      final (:cipherText, :tag) = aead.encryptDetached([1, 2, 3], nonce: nonce);
      for (final n in [0, 1, tagSize - 1, tagSize + 1, 32]) {
        expect(
            () => aead.decrypt(cipherText, nonce: nonce, tag: Uint8List(n)),
            throwsWith<ArgumentError>(
                'Invalid argument (tag): length must be $tagSize bytes: $n'),
            reason: 'length $n');
      }
    });

    test('open catches a change or a cut', () {
      final aead = create();
      final box = aead.seal(randomBytes(30), aad: aad);
      for (int i = 0; i < box.length; ++i) {
        final bad = Uint8List.fromList(box)..[i] ^= 0x01;
        expect(() => aead.open(bad, aad: aad), failed, reason: 'byte $i');
      }
      for (int n = 0; n < box.length; ++n) {
        expect(() => aead.open(box.sublist(0, n), aad: aad), failed,
            reason: 'length $n');
      }
      expect(() => aead.openString(box.sublist(1), aad: aad), failed);
      if (takesAAD) {
        expect(() => aead.open(box), failed);
      }
    });
  });

  group('$name rejection', () {
    test('a nonce of the wrong length', () {
      final aead = create();
      for (int i = 0; i < 40; ++i) {
        if (i == nonceSize) continue;
        final n = Uint8List(i);
        final message =
            'Invalid argument (nonce): length must be $nonceSize bytes: $i';
        final calls = <String, Object? Function()>{
          'encrypt': () => aead.encrypt([1], nonce: n),
          'encryptDetached': () => aead.encryptDetached([1], nonce: n),
          'decrypt': () => aead.decrypt(Uint8List(20), nonce: n),
        };
        calls.forEach((label, call) {
          expect(call, throwsWith<ArgumentError>(message),
              reason: '$label, length $i');
        });
      }
    });
  });

  group('$name dispose', () {
    test('every call throws after dispose', () {
      final aead = create();
      final sealed = aead.encrypt([1, 2, 3], nonce: nonce);
      final box = aead.seal([1, 2, 3]);
      final (:cipherText, :tag) = aead.encryptDetached([1], nonce: nonce);
      dispose(aead);
      final calls = <String, Object? Function()>{
        'encrypt': () => aead.encrypt([1], nonce: nonce),
        'encrypt, empty': () => aead.encrypt([], nonce: nonce),
        'encryptDetached': () => aead.encryptDetached([1], nonce: nonce),
        'decrypt': () => aead.decrypt(sealed, nonce: nonce),
        'decrypt, detached': () =>
            aead.decrypt(cipherText, nonce: nonce, tag: tag),
        'seal': () => aead.seal([1]),
        'open': () => aead.open(box),
        'sealString': () => aead.sealString('a'),
        'openString': () => aead.openString(box),
      };
      calls.forEach((label, call) {
        expect(call, throwsWith<StateError>(disposed), reason: label);
      });
    });

    test('dispose can be called again', () {
      final aead = create();
      dispose(aead);
      dispose(aead);
      expect(() => aead.seal([1]), throwsWith<StateError>(disposed));
    });
  });
}
