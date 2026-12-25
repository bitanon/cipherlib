// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart'
    show BlockHashBase, HMAC, sha256, sha384, sha512;
import 'package:cipherlib/random.dart';
import 'package:cipherlib/src/hpke.dart'
    show $hpkeCandidates, $hpkeSender, $hpkeSequence;
import 'package:test/test.dart';

import 'fixtures/hpke_vectors.dart';
import 'utils.dart';

/// Whether this runs as JavaScript or WebAssembly
const onWeb = bool.fromEnvironment('dart.library.js_interop');

/// The [vectors] of a [kem], or of all: every one, but on the web each
/// third of P-384 and of P-521, whose arithmetic is slow there and has its
/// own tests.
List<Map<String, String>> vectorsOf(List<Map<String, String>> vectors,
    [HPKEKEM? kem]) {
  final out = <Map<String, String>>[];
  final counts = <int, int>{};
  for (final v in vectors) {
    final id = int.parse(v['kem']!);
    if (kem != null && id != kem.id) continue;
    final n = counts[id] = (counts[id] ?? 0) + 1;
    if (onWeb && (id == 0x11 || id == 0x12) && n % 3 != 1) continue;
    out.add(v);
  }
  return out;
}

/// Whether [vectorsOf] takes a part of the vectors of the [kem] here
bool sampled(HPKEKEM kem) =>
    onWeb && (kem == HPKEKEM.p384 || kem == HPKEKEM.p521);

const x25519Suite = HPKE(
  kem: HPKEKEM.x25519,
  kdf: HPKEKDF.sha256,
  aead: HPKEAEAD.chacha20poly1305,
);

const p256Suite = HPKE(
  kem: HPKEKEM.p256,
  kdf: HPKEKDF.sha256,
  aead: HPKEAEAD.aes128gcm,
);

/// The suite of a vector, by the ids of its three parts.
HPKE suiteOf(Map<String, String> v) => HPKE(
      kem: HPKEKEM.values.firstWhere((e) => e.id == int.parse(v['kem']!)),
      kdf: HPKEKDF.values.firstWhere((e) => e.id == int.parse(v['kdf']!)),
      aead: HPKEAEAD.values.firstWhere((e) => e.id == int.parse(v['aead']!)),
    );

Uint8List bytesOf(Map<String, String> v, String key) => fromHex(v[key]!);

/// The pre-shared key or its id of a vector, or `null` in the base mode.
Uint8List? pskOf(Map<String, String> v, String key) =>
    v['mode'] == '1' ? fromHex(v[key]!) : null;

/// Both contexts of a vector, the sender's with the ephemeral key of the
/// vector, after checking the key pairs and the encapsulated key.
(HPKESender, HPKERecipient) contextsOf(Map<String, String> v, String reason) {
  final hpke = suiteOf(v);
  final info = bytesOf(v, 'info');
  final recipient = hpke.keygen(seed: bytesOf(v, 'ikmR'));
  expect(toHex(recipient.privateKey), v['skR'], reason: reason);
  expect(toHex(recipient.publicKey), v['pkR'], reason: reason);
  final ephemeral = hpke.keygen(seed: bytesOf(v, 'ikmE'));
  expect(toHex(ephemeral.publicKey), v['enc'], reason: reason);
  if (v.containsKey('skE')) {
    expect(toHex(ephemeral.privateKey), v['skE'], reason: reason);
  }
  final s = $hpkeSender(
    hpke,
    recipient.publicKey,
    bytesOf(v, 'ikmE'),
    info: info,
    psk: pskOf(v, 'psk'),
    pskId: pskOf(v, 'pskId'),
  );
  expect(toHex(s.enc), v['enc'], reason: reason);
  final r = hpke.recipient(
    bytesOf(v, 'enc'),
    recipient.privateKey,
    info: info,
    psk: pskOf(v, 'psk'),
    pskId: pskOf(v, 'pskId'),
  );
  return (s, r);
}

/// Checks the three exports of a vector on both sides.
void expectExports(
    Map<String, String> v, HPKESender s, HPKERecipient r, String reason) {
  for (int i = 0; i < 3; ++i) {
    final context = bytesOf(v, 'context$i');
    final length = int.parse(v['length$i']!);
    expect(s.export(context, length).hex(), v['export$i'],
        reason: '$reason, export $i of the sender');
    expect(r.export(context, length).hex(), v['export$i'],
        reason: '$reason, export $i of the recipient');
  }
}

String nameOf(Map<String, String> v) => '${suiteOf(v).name}, mode ${v['mode']}';

/// LabeledExtract of RFC 9180, section 4, written from its definition.
Uint8List labeledExtract(BlockHashBase hash, List<int> suite, List<int> salt,
        String label, List<int> ikm) =>
    HMAC(hash).sign(salt,
        [...'HPKE-v1'.codeUnits, ...suite, ...label.codeUnits, ...ikm]).bytes;

/// LabeledExpand of RFC 9180, section 4, written from its definition:
/// HKDF-Expand of RFC 5869, a block at a time.
Uint8List labeledExpand(BlockHashBase hash, List<int> suite, List<int> prk,
    String label, List<int> info, int length) {
  final labeled = [
    length >>> 8,
    length & 0xFF,
    ...'HPKE-v1'.codeUnits,
    ...suite,
    ...label.codeUnits,
    ...info,
  ];
  final out = <int>[];
  List<int> block = [];
  for (int i = 1; out.length < length; ++i) {
    block = HMAC(hash).sign(prk, [...block, ...labeled, i]).bytes;
    out.addAll(block);
  }
  return Uint8List.fromList(out.sublist(0, length));
}

void main() {
  group('HPKE parameters', () {
    test('name, parts and sizes', () {
      expect(x25519Suite.name,
          'HPKE(DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305)');
      expect(x25519Suite.kem, HPKEKEM.x25519);
      expect(x25519Suite.kdf, HPKEKDF.sha256);
      expect(x25519Suite.aead, HPKEAEAD.chacha20poly1305);
      expect(
          const HPKE(
            kem: HPKEKEM.p521,
            kdf: HPKEKDF.sha512,
            aead: HPKEAEAD.exportOnly,
          ).name,
          'HPKE(DHKEM(P-521, HKDF-SHA512), HKDF-SHA512, Export-only)');
      expect(
          const HPKE(
            kem: HPKEKEM.p384,
            kdf: HPKEKDF.sha384,
            aead: HPKEAEAD.aes256gcm,
          ).name,
          'HPKE(DHKEM(P-384, HKDF-SHA384), HKDF-SHA384, AES-256-GCM)');
      expect(p256Suite.name,
          'HPKE(DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-128-GCM)');
      const sizes = {
        HPKEKEM.p256: [65, 32],
        HPKEKEM.p384: [97, 48],
        HPKEKEM.p521: [133, 66],
        HPKEKEM.x25519: [32, 32],
      };
      for (final kem in HPKEKEM.values) {
        final hpke = HPKE(
            kem: kem, kdf: HPKEKDF.sha256, aead: HPKEAEAD.chacha20poly1305);
        expect(hpke.encSize, sizes[kem]![0]);
        expect(hpke.publicKeySize, sizes[kem]![0]);
        expect(hpke.privateKeySize, sizes[kem]![1]);
      }
    });

    // The registries of RFC 9180, section 7
    test('the ids of the IANA registries', () {
      expect(HPKEKEM.values.map((e) => e.id), [0x10, 0x11, 0x12, 0x20]);
      expect(HPKEKDF.values.map((e) => e.id), [1, 2, 3]);
      expect(HPKEAEAD.values.map((e) => e.id), [1, 2, 3, 0xFFFF]);
    });

    test('keygen without a seed makes random key pairs of the curve', () {
      for (final kem in HPKEKEM.values) {
        final hpke =
            HPKE(kem: kem, kdf: HPKEKDF.sha256, aead: HPKEAEAD.aes128gcm);
        final a = hpke.keygen();
        final b = hpke.keygen();
        expect(a.privateKey, hasLength(hpke.privateKeySize));
        expect(a.publicKey, hasLength(hpke.publicKeySize));
        expect(a.privateKey, isNot(equals(b.privateKey)));
        final Uint8List public;
        switch (kem) {
          case HPKEKEM.p256:
            public = const ECDH.p256().publicKey(a.privateKey);
          case HPKEKEM.p384:
            public = const ECDH.p384().publicKey(a.privateKey);
          case HPKEKEM.p521:
            public = const ECDH.p521().publicKey(a.privateKey);
          case HPKEKEM.x25519:
            public = const X25519().publicKey(a.privateKey);
        }
        expect(a.publicKey, equals(public), reason: kem.name);
      }
    });
  });

  group('HPKE known answers: RFC 9180', () {
    for (final kem in [HPKEKEM.x25519, HPKEKEM.p256, HPKEKEM.p521]) {
      test('appendix A, ${kem.name}', () {
        final vectors = vectorsOf(hpkeRfcVectors, kem);
        for (final v in vectors) {
          final reason = nameOf(v);
          final (s, r) = contextsOf(v, reason);
          if (v.containsKey('pt')) {
            final pt = bytesOf(v, 'pt');
            for (int seq = 0; seq <= 256; ++seq) {
              final aad = 'Count-$seq'.codeUnits;
              final ct = s.seal(pt, aad: aad);
              if (v.containsKey('ct$seq')) {
                expect(toHex(aad), v['aad$seq'], reason: reason);
                expect(toHex(ct), v['ct$seq'], reason: '$reason, $seq');
              }
              expect(r.open(ct, aad: aad), equals(pt), reason: '$reason, $seq');
            }
            // the single-shot form is the first message
            final hpke = suiteOf(v);
            expect(
                hpke.open(
                  bytesOf(v, 'enc'),
                  bytesOf(v, 'skR'),
                  bytesOf(v, 'ct0'),
                  info: bytesOf(v, 'info'),
                  aad: bytesOf(v, 'aad0'),
                  psk: pskOf(v, 'psk'),
                  pskId: pskOf(v, 'pskId'),
                ),
                equals(pt),
                reason: reason);
          }
          expectExports(v, s, r, reason);
        }
        // two KDFs, four ciphers and two modes
        expect(vectors, hasLength(sampled(kem) ? 6 : 16));
      });
    }
  });

  group('HPKE known answers: CIRCL', () {
    for (final kem in HPKEKEM.values) {
      test('every suite of ${kem.name}', () {
        final vectors = vectorsOf(hpkeCirclVectors, kem);
        for (final v in vectors) {
          final reason = nameOf(v);
          final (s, r) = contextsOf(v, reason);
          for (int i = 0; i < 3; ++i) {
            final pt = bytesOf(v, 'pt$i');
            final aad = bytesOf(v, 'aad$i');
            expect(toHex(s.seal(pt, aad: aad)), v['ct$i'],
                reason: '$reason, $i');
            expect(r.open(bytesOf(v, 'ct$i'), aad: aad), equals(pt),
                reason: '$reason, $i');
          }
          expectExports(v, s, r, reason);
          final max = v['maxExport'];
          if (max != null) {
            // the longest export: 255 hashes of 32, 48 or 64 bytes
            final length = 255 * const [32, 48, 64][int.parse(v['kdf']!) - 1];
            expect(sha256.convert(s.export(const [], length).bytes).hex(), max,
                reason: reason);
          }
        }
        // three KDFs, three ciphers and two modes
        expect(vectors, hasLength(sampled(kem) ? 6 : 18));
      });
    }
  });

  group('HPKE known answers: hpke-js', () {
    test('the export-only suites, with seeds of any length', () {
      final vectors = vectorsOf(hpkeExportOnlyVectors);
      for (final v in vectors) {
        final reason = nameOf(v);
        final (s, r) = contextsOf(v, reason);
        expectExports(v, s, r, reason);
        expect(() => s.seal(const [1]), throwsUnsupportedError, reason: reason);
        expect(() => r.open(Uint8List(17)), throwsUnsupportedError,
            reason: reason);
      }
      // four KEMs, three KDFs and two modes; two each of the sampled KEMs
      expect(vectors, hasLength(onWeb ? 16 : 24));
    });
  });

  group('HPKE message numbers', () {
    // ComputeNonce and IncrementSeq of RFC 9180, section 5.2, with the key
    // and the base nonce of a vector of the RFC
    test('a nonce is the base nonce XORed with the number, to the last', () {
      final v = hpkeRfcVectors.firstWhere((v) =>
          v['kem'] == '32' &&
          v['kdf'] == '1' &&
          v['aead'] == '1' &&
          v['mode'] == '0');
      final (s, r) = contextsOf(v, 'message numbers');
      final gcm = AES(bytesOf(v, 'key')).gcm();
      final base = bytesOf(v, 'baseNonce');
      final message = randomBytes(40);
      final aad = randomBytes(9);
      // a carry through one, several and all but one byte, and the last two
      // numbers a message takes, 2^96 - 3 and 2^96 - 2
      for (final first in [
        '0000000000000000000000ff',
        '000000000000000000ffffff',
        '0000000000ffffffffffffff',
        '00ffffffffffffffffffffff',
        'fffffffffffffffffffffffd',
      ]) {
        $hpkeSequence(sender: s).setAll(0, fromHex(first));
        $hpkeSequence(recipient: r).setAll(0, fromHex(first));
        BigInt number = BigInt.parse(first, radix: 16);
        for (int k = 0; k < 2; ++k) {
          final seq = fromHex(number.toRadixString(16).padLeft(24, '0'));
          final nonce = [for (int i = 0; i < 12; ++i) base[i] ^ seq[i]];
          final ct = s.seal(message, aad: aad);
          expect(ct, equals(gcm.encrypt(message, nonce: nonce, aad: aad)),
              reason: '$first + $k');
          expect(r.open(ct, aad: aad), equals(message), reason: '$first + $k');
          number += BigInt.one;
        }
      }
      // the limit is all twelve bytes at 0xFF: one bit less in any byte is
      // a number that a message takes
      for (int i = 0; i < 12; ++i) {
        final seq = Uint8List(12)..fillRange(0, 12, 0xFF);
        seq[i] = 0xFE;
        $hpkeSequence(sender: s).setAll(0, seq);
        $hpkeSequence(recipient: r).setAll(0, seq);
        expect(r.open(s.seal(message)), equals(message), reason: 'byte $i');
      }
      // both counters are at 2^96 - 1, which no message takes
      expect($hpkeSequence(sender: s),
          equals(Uint8List(12)..fillRange(0, 12, 255)));
      expect($hpkeSequence(recipient: r), equals($hpkeSequence(sender: s)));
      const limit = 'Bad state: The context has reached its message limit';
      expect(() => s.seal(message), throwsWith<StateError>(limit));
      expect(() => r.open(Uint8List(16)), throwsWith<StateError>(limit));
      expect(
          s.export(const [], 32).bytes, equals(r.export(const [], 32).bytes));
    });
  });

  group('HPKE single shot', () {
    final suites = [
      x25519Suite,
      p256Suite,
      const HPKE(
        kem: HPKEKEM.p384,
        kdf: HPKEKDF.sha384,
        aead: HPKEAEAD.aes256gcm,
      ),
      const HPKE(
        kem: HPKEKEM.p521,
        kdf: HPKEKDF.sha512,
        aead: HPKEAEAD.chacha20poly1305,
      ),
    ];

    test('seal makes what open takes, with a new key each time', () {
      for (final hpke in suites) {
        final keys = hpke.keygen();
        final message = randomBytes(100);
        final info = randomBytes(20);
        final aad = randomBytes(10);
        final a = hpke.seal(keys.publicKey, message, info: info, aad: aad);
        final b = hpke.seal(keys.publicKey, message, info: info, aad: aad);
        expect(a.enc, hasLength(hpke.encSize), reason: hpke.name);
        expect(a.cipherText, hasLength(116), reason: hpke.name);
        expect(a.enc, isNot(equals(b.enc)), reason: hpke.name);
        expect(a.cipherText, isNot(equals(b.cipherText)), reason: hpke.name);
        expect(
            hpke.open(a.enc, keys.privateKey, a.cipherText,
                info: info, aad: aad),
            equals(message),
            reason: hpke.name);
        final psk = randomBytes(32);
        final c = hpke.seal(keys.publicKey, message, psk: psk, pskId: [7]);
        expect(
            hpke.open(c.enc, keys.privateKey, c.cipherText,
                psk: psk, pskId: [7]),
            equals(message),
            reason: hpke.name);
      }
    });

    test('an empty message seals to its tag alone', () {
      final keys = x25519Suite.keygen();
      final sealed = x25519Suite.seal(keys.publicKey, const []);
      expect(sealed.cipherText, hasLength(16));
      expect(x25519Suite.open(sealed.enc, keys.privateKey, sealed.cipherText),
          isEmpty);
    });

    test('open refuses anything but what was sealed', () {
      const hpke = x25519Suite;
      final keys = hpke.keygen();
      final other = hpke.keygen();
      final message = randomBytes(33);
      final info = randomBytes(5);
      final aad = randomBytes(6);
      final psk = randomBytes(32);
      final id = randomBytes(4);
      final sealed = hpke.seal(keys.publicKey, message,
          info: info, aad: aad, psk: psk, pskId: id);
      Uint8List open({
        List<int>? enc,
        List<int>? key,
        List<int>? ct,
        List<int>? i,
        List<int>? a,
        List<int>? p,
        List<int>? d,
      }) =>
          hpke.open(
            enc ?? sealed.enc,
            key ?? keys.privateKey,
            ct ?? sealed.cipherText,
            info: i ?? info,
            aad: a ?? aad,
            psk: p ?? psk,
            pskId: d ?? id,
          );
      expect(open(), equals(message));
      final refused = throwsA(isA<AuthenticationException>());
      expect(() => open(i: randomBytes(5)), refused);
      expect(() => open(i: const []), refused);
      expect(() => open(a: randomBytes(6)), refused);
      expect(() => open(a: const []), refused);
      expect(() => open(p: randomBytes(32)), refused);
      expect(() => open(d: randomBytes(4)), refused);
      expect(() => open(key: other.privateKey), refused);
      expect(() => open(enc: other.publicKey), refused);
      // the base mode is another context
      expect(
          () => hpke.open(sealed.enc, keys.privateKey, sealed.cipherText,
              info: info, aad: aad),
          refused);
      for (int i = 0; i < sealed.cipherText.length; i += 5) {
        final ct = Uint8List.fromList(sealed.cipherText);
        ct[i] ^= 1 << (i & 7);
        expect(() => open(ct: ct), refused, reason: 'byte $i');
      }
      expect(() => open(ct: sealed.cipherText.sublist(1)), refused);
      expect(() => open(ct: sealed.cipherText.sublist(0, 15)), refused);
      expect(() => open(ct: const []), refused);
    });

    test('an export-only suite refuses seal and open before anything', () {
      const hpke = HPKE(
        kem: HPKEKEM.x25519,
        kdf: HPKEKDF.sha256,
        aead: HPKEAEAD.exportOnly,
      );
      const message = 'Unsupported operation: An export-only suite seals '
          'and opens no message: use export';
      expect(() => hpke.seal(const [1], const [2]),
          throwsWith<UnsupportedError>(message));
      expect(() => hpke.open(const [1], const [2], const [3]),
          throwsWith<UnsupportedError>(message));
    });
  });

  group('HPKE contexts', () {
    test('messages open in the order they were sealed, each once', () {
      const hpke = p256Suite;
      final keys = hpke.keygen();
      final s = hpke.sender(keys.publicKey);
      final r = hpke.recipient(s.enc, keys.privateKey);
      final messages = [for (int i = 0; i < 3; ++i) randomBytes(10 + i)];
      final sealed = [for (final m in messages) s.seal(m)];
      final refused = throwsA(isA<AuthenticationException>());
      // a refused message leaves the context where it was
      expect(() => r.open(sealed[1]), refused);
      expect(() => r.open(sealed[2]), refused);
      expect(r.open(sealed[0]), equals(messages[0]));
      expect(() => r.open(sealed[0]), refused);
      expect(r.open(sealed[1]), equals(messages[1]));
      expect(r.open(sealed[2]), equals(messages[2]));
      expect(() => r.open(sealed[2]), refused);
    });

    test('an export depends on its context bytes and its length', () {
      final keys = x25519Suite.keygen();
      final s = x25519Suite.sender(keys.publicKey);
      final r = x25519Suite.recipient(s.enc, keys.privateKey);
      final a = s.export(const [1, 2, 3], 32);
      expect(a.bytes, hasLength(32));
      expect(r.export(const [1, 2, 3], 32).bytes, equals(a.bytes));
      expect(s.export(const [1, 2, 4], 32).bytes, isNot(equals(a.bytes)));
      // the length is hashed in: a shorter one is not a prefix
      expect(s.export(const [1, 2, 3], 16).bytes,
          isNot(equals(a.bytes.sublist(0, 16))));
      // sealing does not change what is exported
      s.seal(const [1]);
      expect(s.export(const [1, 2, 3], 32).bytes, equals(a.bytes));
    });

    test('export refuses a length outside 1 to 255 hashes', () {
      for (final kdf in HPKEKDF.values) {
        final hpke =
            HPKE(kem: HPKEKEM.x25519, kdf: kdf, aead: HPKEAEAD.exportOnly);
        final keys = hpke.keygen();
        final s = hpke.sender(keys.publicKey);
        final r = hpke.recipient(s.enc, keys.privateKey);
        final max = 255 * const {1: 32, 2: 48, 3: 64}[kdf.id]!;
        final message = 'RangeError (length): Invalid value: Not in '
            'inclusive range 1..$max: ';
        for (final n in [0, -1, max + 1]) {
          expect(() => s.export(const [], n),
              throwsWith<RangeError>('$message$n'));
          expect(() => r.export(const [], n),
              throwsWith<RangeError>('$message$n'));
        }
        expect(r.export(const [], max).bytes,
            equals(s.export(const [], max).bytes));
      }
    });

    test('dispose ends a context', () {
      const disposed = 'Bad state: The cipher is disposed';
      for (final hpke in [
        p256Suite,
        x25519Suite,
        const HPKE(
          kem: HPKEKEM.x25519,
          kdf: HPKEKDF.sha256,
          aead: HPKEAEAD.exportOnly,
        ),
      ]) {
        final keys = hpke.keygen();
        final s = hpke.sender(keys.publicKey);
        final r = hpke.recipient(s.enc, keys.privateKey);
        s.dispose();
        r.dispose();
        expect(() => s.seal(const [1]), throwsWith<StateError>(disposed),
            reason: hpke.name);
        expect(() => r.open(Uint8List(17)), throwsWith<StateError>(disposed),
            reason: hpke.name);
        expect(() => s.export(const [], 32), throwsWith<StateError>(disposed),
            reason: hpke.name);
        expect(() => r.export(const [], 32), throwsWith<StateError>(disposed),
            reason: hpke.name);
        // a second dispose does nothing
        s.dispose();
        r.dispose();
        // the encapsulated key is public, and stays
        expect(s.enc, hasLength(hpke.encSize));
      }
    });
  });

  group('HPKE pre-shared keys', () {
    final keys = x25519Suite.keygen();
    final psk = randomBytes(32);

    test('a key and its id go together', () {
      const noId = 'Invalid argument(s) (pskId): psk and pskId go together: '
          'this one is missing';
      const noKey = 'Invalid argument(s) (psk): psk and pskId go together: '
          'this one is missing';
      final enc = x25519Suite.sender(keys.publicKey).enc;
      for (final (p, d, message) in [
        (psk, null, noId),
        (psk, const <int>[], noId),
        (null, const [1], noKey),
        (const <int>[], const [1], noKey),
      ]) {
        final error = throwsWith<ArgumentError>(message);
        expect(
            () => x25519Suite.sender(keys.publicKey, psk: p, pskId: d), error);
        expect(
            () => x25519Suite.recipient(enc, keys.privateKey, psk: p, pskId: d),
            error);
        expect(
            () => x25519Suite.seal(keys.publicKey, const [], psk: p, pskId: d),
            error);
        expect(
            () => x25519Suite.open(enc, keys.privateKey, Uint8List(16),
                psk: p, pskId: d),
            error);
        expect(
            () => $hpkeSender(x25519Suite, keys.publicKey, const [1],
                psk: p, pskId: d),
            error);
      }
    });

    // Section 9.5: at least 32 bytes of entropy
    test('a key under 32 bytes is refused', () {
      final error = throwsWith<ArgumentError>(
          'Invalid argument (psk): length must be at least 32 bytes: 31');
      final short = randomBytes(31);
      expect(() => x25519Suite.sender(keys.publicKey, psk: short, pskId: [1]),
          error);
      expect(
          () => x25519Suite.recipient(Uint8List(32), keys.privateKey,
              psk: short, pskId: [1]),
          error);
    });

    test('an empty key and id are the base mode', () {
      final seed = randomBytes(32);
      final a = $hpkeSender(x25519Suite, keys.publicKey, seed);
      final b = $hpkeSender(x25519Suite, keys.publicKey, seed,
          psk: const [], pskId: const []);
      expect(b.seal(const [1, 2, 3]), equals(a.seal(const [1, 2, 3])));
      final c =
          $hpkeSender(x25519Suite, keys.publicKey, seed, psk: psk, pskId: [1]);
      expect(c.enc, equals(a.enc));
      expect(c.seal(const [1, 2, 3]), isNot(equals(b.seal(const [1, 2, 3]))));
    });
  });

  group('HPKE rejection', () {
    test('a key or an encapsulated key of another length', () {
      for (final (hpke, public, private) in [
        (x25519Suite, 32, 32),
        (p256Suite, 65, 32),
      ]) {
        final keys = hpke.keygen();
        // 1 + the private key size is a compressed point on a NIST curve
        for (final n in [0, public - 1, public + 1, private + 1]) {
          if (n == public) continue;
          expect(
              () => hpke.sender(Uint8List(n)),
              throwsWith<ArgumentError>(
                  'Invalid argument (recipientPublicKey): length must be '
                  '$public bytes: $n'),
              reason: hpke.name);
          expect(
              () => $hpkeSender(hpke, Uint8List(n), const [1]),
              throwsWith<ArgumentError>(
                  'Invalid argument (recipientPublicKey): length must be '
                  '$public bytes: $n'),
              reason: hpke.name);
          expect(
              () => hpke.recipient(Uint8List(n), keys.privateKey),
              throwsWith<ArgumentError>(
                  'Invalid argument (enc): length must be $public bytes: $n'),
              reason: hpke.name);
        }
        for (final n in [0, private - 1, private + 1]) {
          expect(
              () => hpke.recipient(keys.publicKey, Uint8List(n)),
              throwsWith<ArgumentError>('Invalid argument (privateKey): '
                  'length must be $private bytes: $n'),
              reason: hpke.name);
        }
        // with both wrong, the private key is named: no copy of it is made
        expect(
            () => hpke.recipient(Uint8List(1), Uint8List(1)),
            throwsWith<ArgumentError>('Invalid argument (privateKey): '
                'length must be $private bytes: 1'),
            reason: hpke.name);
      }
    });

    // Section 7.1.4: a public key is checked before it is used
    test('a point that is not on a NIST curve', () {
      final keys = p256Suite.keygen();
      final enc = p256Suite.sender(keys.publicKey).enc;
      Matcher refuses(String name) =>
          throwsA(isA<ArgumentError>().having((e) => e.name, 'name', name));
      for (final change in [0, 1, 32, 33, 64]) {
        final point = Uint8List.fromList(keys.publicKey);
        point[change] ^= change == 0 ? 6 : 1;
        expect(() => p256Suite.sender(point), refuses('recipientPublicKey'),
            reason: 'byte $change');
        expect(() => p256Suite.seal(point, const [1]),
            refuses('recipientPublicKey'),
            reason: 'byte $change');
        final other = Uint8List.fromList(enc);
        other[change] ^= change == 0 ? 6 : 1;
        expect(
            () => p256Suite.recipient(other, keys.privateKey), refuses('enc'),
            reason: 'byte $change');
      }
      // the point at infinity has no encoding of this length
      expect(
          () => p256Suite.sender(Uint8List(65)), refuses('recipientPublicKey'));
    });

    test('a private key that is 0, or the order or more', () {
      final keys = p256Suite.keygen();
      final enc = p256Suite.sender(keys.publicKey).enc;
      const message = 'Invalid argument(s) (privateKey): gives no scalar '
          'from 1 to n - 1';
      // n of P-256, FIPS 186-5
      final n = fromHex('ffffffff00000000ffffffffffffffff'
          'bce6faada7179e84f3b9cac2fc632551');
      for (final key in [
        Uint8List(32),
        n,
        Uint8List(32)..fillRange(0, 32, 255),
      ]) {
        expect(() => p256Suite.recipient(enc, key),
            throwsWith<ArgumentError>(message));
      }
      final last = Uint8List.fromList(n);
      last[31] -= 1;
      expect(p256Suite.recipient(enc, last), isA<HPKERecipient>());
    });

    // Section 7.1.4, as RFC 7748 allows: the all-zero secret is refused
    test('an X25519 point of small order', () {
      final keys = x25519Suite.keygen();
      const order = 'a point of small order: the shared secret is all zero';
      // 0, 1 and the point of order 8 that RFC 7748's check must catch
      for (final point in [
        Uint8List(32),
        Uint8List(32)..[0] = 1,
        fromHex('e0eb7a7c3b41b8ae1656e3faf19fc46a'
            'da098deb9c32b1fd866205165f49b800'),
      ]) {
        expect(
            () => x25519Suite.sender(point),
            throwsWith<ArgumentError>(
                'Invalid argument(s) (recipientPublicKey): $order'));
        expect(() => x25519Suite.recipient(point, keys.privateKey),
            throwsWith<ArgumentError>('Invalid argument(s) (enc): $order'));
      }
    });
  });

  group('HPKE inputs', () {
    test('every list type gives the same result', () {
      for (final hpke in [x25519Suite, p256Suite]) {
        final keys = hpke.keygen();
        final lists = [
          keys.publicKey,
          keys.privateKey,
          randomBytes(hpke.privateKeySize),
          randomBytes(21),
          randomBytes(32),
          randomBytes(9),
          randomBytes(50),
          randomBytes(13),
        ];
        HPKESender sender(List<List<int>> l) =>
            $hpkeSender(hpke, l[0], l[2], info: l[3], psk: l[4], pskId: l[5]);
        final first = sender(lists);
        final enc = first.enc;
        final ct = first.seal(lists[6], aad: lists[7]);
        final secret = first.export(lists[7], 40).bytes;
        eachInputType([...lists, enc, ct], (type, l) {
          final s = sender(l);
          expect(s.enc, equals(enc), reason: type);
          expect(s.seal(l[6], aad: l[7]), equals(ct), reason: type);
          expect(s.export(l[7], 40).bytes, equals(secret), reason: type);
          final r =
              hpke.recipient(l[8], l[1], info: l[3], psk: l[4], pskId: l[5]);
          expect(r.open(l[9], aad: l[7]), equals(lists[6]), reason: type);
          expect(r.export(l[7], 40).bytes, equals(secret), reason: type);
          expect(hpke.keygen(seed: l[2]).publicKey,
              equals(hpke.keygen(seed: lists[2]).publicKey),
              reason: type);
        });
      }
    });

    test('an element is read as its low 8 bits', () {
      const hpke = x25519Suite;
      final keys = hpke.keygen();
      final lists = [
        keys.publicKey,
        keys.privateKey,
        randomBytes(32),
        randomBytes(21),
        randomBytes(32),
        randomBytes(9),
        randomBytes(50),
        randomBytes(13),
      ];
      List<int> high(List<int> bytes) =>
          [for (int i = 0; i < bytes.length; ++i) bytes[i] + 256 * (i + 1)];
      final a = $hpkeSender(hpke, lists[0], lists[2],
          info: lists[3], psk: lists[4], pskId: lists[5]);
      final b = $hpkeSender(hpke, high(lists[0]), high(lists[2]),
          info: high(lists[3]), psk: high(lists[4]), pskId: high(lists[5]));
      expect(b.enc, equals(a.enc));
      final ct = a.seal(lists[6], aad: lists[7]);
      expect(b.seal(high(lists[6]), aad: high(lists[7])), equals(ct));
      expect(b.export(high(lists[7]), 32).bytes,
          equals(a.export(lists[7], 32).bytes));
      expect(
          hpke.open(high(a.enc), high(lists[1]), high(ct),
              info: high(lists[3]),
              aad: high(lists[7]),
              psk: high(lists[4]),
              pskId: high(lists[5])),
          equals(lists[6]));
      expect(hpke.keygen(seed: high(lists[2])).privateKey,
          equals(hpke.keygen(seed: lists[2]).privateKey));
    });

    test('no call changes its inputs', () {
      for (final hpke in [x25519Suite, p256Suite]) {
        final keys = hpke.keygen();
        final lists = [
          keys.publicKey,
          keys.privateKey,
          randomBytes(hpke.privateKeySize),
          randomBytes(21),
          randomBytes(32),
          randomBytes(9),
          randomBytes(50),
          randomBytes(13),
        ];
        final copies = [for (final l in lists) Uint8List.fromList(l)];
        hpke.keygen(seed: lists[2]);
        final sealed = hpke.seal(lists[0], lists[6],
            info: lists[3], aad: lists[7], psk: lists[4], pskId: lists[5]);
        final enc = Uint8List.fromList(sealed.enc);
        final ct = Uint8List.fromList(sealed.cipherText);
        hpke.open(sealed.enc, lists[1], sealed.cipherText,
            info: lists[3], aad: lists[7], psk: lists[4], pskId: lists[5]);
        final s = $hpkeSender(hpke, lists[0], lists[2],
            info: lists[3], psk: lists[4], pskId: lists[5]);
        s.export(lists[7], 32);
        s.dispose();
        for (int i = 0; i < lists.length; ++i) {
          expect(lists[i], equals(copies[i]), reason: '${hpke.name}, $i');
        }
        expect(sealed.enc, equals(enc));
        expect(sealed.cipherText, equals(ct));
      }
    });
  });

  // DeriveKeyPair of RFC 9180, section 7.1.3. On P-256 one candidate in
  // 2^32 is refused, and no seed is known that has one, so the loop takes
  // the test of a private key from the caller here.
  group('HPKE DeriveKeyPair', () {
    const kems = [
      (HPKEKEM.p256, sha256, 32, 0xFF),
      (HPKEKEM.p384, sha384, 48, 0xFF),
      (HPKEKEM.p521, sha512, 66, 0x01),
    ];

    test('a refused candidate gives way to the next', () {
      for (final (kem, hash, size, mask) in kems) {
        final seed = randomBytes(size);
        final suite = [...'KEM'.codeUnits, 0, kem.id];
        final prk = labeledExtract(hash, suite, const [], 'dkp_prk', seed);
        Uint8List candidate(int i) =>
            labeledExpand(hash, suite, prk, 'candidate', [i], size)
              ..[0] &= mask;
        for (final skip in [0, 1, 2, 255]) {
          int calls = 0;
          final seen = <List<int>>[];
          final key = $hpkeCandidates(kem, seed, (sk) {
            seen.add(List.of(sk));
            return ++calls > skip;
          });
          expect(key, equals(candidate(skip)), reason: '${kem.name}, $skip');
          expect(calls, skip + 1);
          expect(seen.first, equals(candidate(0)));
        }
        final hpke =
            HPKE(kem: kem, kdf: HPKEKDF.sha256, aead: HPKEAEAD.aes128gcm);
        expect(hpke.keygen(seed: seed).privateKey, equals(candidate(0)),
            reason: kem.name);
      }
    });

    test('a seed with no private key in 256 candidates is refused', () {
      for (final (kem, _, size, _) in kems) {
        int calls = 0;
        expect(
            () => $hpkeCandidates(kem, randomBytes(size), (sk) {
                  calls++;
                  return false;
                }),
            throwsWith<ArgumentError>('Invalid argument(s) (seed): gives no '
                'private key in 256 candidates'));
        expect(calls, 256);
      }
    });
  });
}
