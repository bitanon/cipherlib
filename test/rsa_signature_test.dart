// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart'
    show
        BlockHashBase,
        BlockHashSink,
        md5,
        sha1,
        sha224,
        sha256,
        sha384,
        sha512;
import 'package:cipherlib/random.dart';
import 'package:cipherlib/src/rsa.dart' show $rsaPssSign, $rsaPublic;
import 'package:test/test.dart';

import 'fixtures/rsa_pyca_vectors.dart';
import 'fixtures/rsa_sig_nist_vectors.dart';
import 'fixtures/rsa_sig_pyca_vectors.dart';
import 'fixtures/rsa_sig_wycheproof_vectors.dart';
import 'fixtures/rsa_wycheproof_vectors.dart';
import 'rsa_utils.dart';
import 'utils.dart';

/// Whether this runs on the web, where a private operation takes long
const bool onWeb = bool.fromEnvironment('dart.library.js_interop');

/// The hashes by the names the fixtures give them, with their digest sizes
const hashes = <String, BlockHashBase>{
  'sha1': sha1,
  'sha256': sha256,
  'sha384': sha384,
  'sha512': sha512,
};
const sizes = {'sha1': 20, 'sha256': 32, 'sha384': 48, 'sha512': 64};

/// The DigestInfo of RFC 8017, section 9.2, note 1, up to the digest
const digestInfos = {
  'sha1': '3021300906052b0e03021a05000414',
  'sha256': '3031300d060960864801650304020105000420',
  'sha384': '3041300d060960864801650304020205000430',
  'sha512': '3051300d060960864801650304020305000440',
};

/// SHA-256 as another object than hashlib's constant
class OtherSha256 extends BlockHashBase {
  const OtherSha256();

  @override
  String get name => sha256.name;

  @override
  BlockHashSink createSink() => sha256.createSink();
}

/// The pyca key called [name], as PKCS #8
Uint8List pyca(String name) => fromHex(
    rsaPycaVectors.firstWhere((v) => v['name'] == name)['pkcs8'] as String);

/// The public key of the hex numbers [n] and [e], or `null` if cipherlib
/// refuses them, as it does an even exponent
RSAPublicKey? publicKey(String n, String e) {
  try {
    return RSAPublicKey(fromHex(n), fromHex(e));
  } on ArgumentError {
    return null;
  }
}

/// EMSA-PSS-VERIFY of RFC 8017, section 9.1.2, in `BigInt` and lists: the
/// salt of the encoding [em] of [emBits] bits for the [digest], or `null`
/// if it is not one.
List<int>? pssSalt(
    BlockHashBase hash, List<int> digest, List<int> em, int emBits) {
  final h = digest.length;
  final emLen = (emBits + 7) >> 3;
  if (em.length != emLen || emLen < h + 2 || em.last != 0xBC) return null;
  final db = em.sublist(0, emLen - h - 1);
  final seed = em.sublist(emLen - h - 1, emLen - 1);
  if (db[0] >> (8 - (8 * emLen - emBits)) != 0) return null;
  final mask = <int>[];
  for (int c = 0; mask.length < db.length; ++c) {
    mask.addAll(hash.convert([...seed, 0, 0, c >> 8, c & 0xFF]).bytes);
  }
  for (int i = 0; i < db.length; ++i) {
    db[i] ^= mask[i];
  }
  db[0] &= 0xFF >> (8 * emLen - emBits);
  final at = db.indexWhere((b) => b != 0);
  if (at < 0 || db[at] != 1) return null;
  final salt = db.sublist(at + 1);
  final again = hash.convert([...List.filled(8, 0), ...digest, ...salt]).bytes;
  return toHex(again) == toHex(seed) ? salt : null;
}

void main() {
  final der2048 = pyca('2048 bits');
  final der1024 = pyca('1024 bits');
  final message = Uint8List.fromList(List.generate(77, (i) => 3 * i + 1));

  group('RSA signatures: parameters', () {
    test('the names', () {
      expect(const RSAPSS(sha256).name, 'RSASSA-PSS-with-SHA-256');
      expect(const RSAPSS(sha384).name, 'RSASSA-PSS-with-SHA-384');
      expect(const RSAPSS(sha512).name, 'RSASSA-PSS-with-SHA-512');
      expect(const RSAPSS(sha1).name, 'RSASSA-PSS-with-SHA1');
      expect(const RSAPKCS1(sha256).name, 'RSASSA-PKCS1-v1_5-with-SHA-256');
      expect(const RSAPKCS1(sha384).name, 'RSASSA-PKCS1-v1_5-with-SHA-384');
      expect(const RSAPKCS1(sha512).name, 'RSASSA-PKCS1-v1_5-with-SHA-512');
      expect(const RSAPKCS1(sha1).name, 'RSASSA-PKCS1-v1_5-with-SHA1');
      expect(const RSAPSS(sha256).hash, same(sha256));
      expect(const RSAPSS(sha256).saltLength, isNull);
      expect(const RSAPSS(sha256, saltLength: 20).saltLength, 20);
      expect(const RSAPKCS1(sha512).hash, same(sha512));
    });

    test('a hash the schemes do not take throws before the key is read', () {
      final key = RSAPrivateKey.fromDer(der2048)..dispose();
      final pub = key.publicKey;
      final sig = Uint8List(256), digest = Uint8List(32);
      for (final bad in [md5, sha224]) {
        final error = throwsWith<ArgumentError>(
            'Invalid argument (hash): is not a hash RSA signatures take: '
            '"${bad.name}"');
        final pss = RSAPSS(bad), old = RSAPKCS1(bad);
        expect(() => pss.name, error);
        expect(() => pss.sign(key, message), error);
        expect(() => pss.signDigest(key, digest), error);
        expect(() => pss.verify(pub, message, sig), error);
        expect(() => pss.verifyDigest(pub, digest, sig), error);
        expect(() => old.name, error);
        expect(() => old.sign(key, message), error);
        expect(() => old.signDigest(key, digest), error);
        expect(() => old.verify(pub, message, sig), error);
        expect(() => old.verifyDigest(pub, digest, sig), error);
      }
    });

    test('a hash is found by its name too', () {
      final key = RSAPrivateKey.fromDer(der2048);
      // not hashlib's constant
      const other = OtherSha256();
      expect(identical(other, sha256), isFalse);
      expect(RSAPSS(other).name, 'RSASSA-PSS-with-SHA-256');
      final sig = RSAPKCS1(other).sign(key, message);
      expect(sig, const RSAPKCS1(sha256).sign(key, message));
      final pss = RSAPSS(other).sign(key, message);
      expect(const RSAPSS(sha256).verify(key.publicKey, message, pss), isTrue);
    });

    test('SHA-1 verifies and does not sign', () {
      final key = RSAPrivateKey.fromDer(der2048)..dispose();
      final error = throwsWith<ArgumentError>(
          'Invalid argument (hash): verifies only, it cannot sign: "SHA-1"');
      final digest = Uint8List(20);
      expect(() => const RSAPSS(sha1).sign(key, message), error);
      expect(() => const RSAPSS(sha1).signDigest(key, digest), error);
      expect(() => const RSAPKCS1(sha1).sign(key, message), error);
      expect(() => const RSAPKCS1(sha1).signDigest(key, digest), error);
    });

    test('the salt length of RSASSA-PSS', () {
      final key = RSAPrivateKey.fromDer(der2048);
      final pub = key.publicKey;
      for (final name in ['sha256', 'sha384', 'sha512']) {
        final hash = hashes[name]!, h = sizes[name]!;
        final digest = hash.convert(message).bytes;
        for (final s in [0, 1, h - 1, h]) {
          final pss = RSAPSS(hash, saltLength: s);
          final sig = pss.sign(key, message);
          expect(sig.length, 256);
          expect(pss.verify(pub, message, sig), isTrue);
          // the salt inside is that long
          final em = $rsaPublic(pub, sig)!;
          expect(pssSalt(hash, digest, em, 2047)?.length, s,
              reason: '$name $s');
          // and only that length verifies
          for (final other in [0, 1, h - 1, h]) {
            expect(RSAPSS(hash, saltLength: other).verify(pub, message, sig),
                other == s);
          }
        }
        expect(
            pssSalt(hash, digest,
                    $rsaPublic(pub, RSAPSS(hash).sign(key, message))!, 2047)
                ?.length,
            h);
        for (final s in [-1, h + 1, 1000]) {
          final pss = RSAPSS(hash, saltLength: s);
          final error = throwsWith<ArgumentError>(
              'Invalid argument (saltLength): must be from 0 to $h bytes: $s');
          expect(() => pss.sign(key, message), error);
          expect(() => pss.signDigest(key, digest), error);
          expect(() => pss.verify(pub, message, Uint8List(256)), error);
          expect(() => pss.verifyDigest(pub, digest, Uint8List(256)), error);
        }
      }
    }, timeout: const Timeout.factor(4));

    test('a modulus too short for the digest and the salt', () {
      final key = RSAPrivateKey.fromDer(der1024);
      final pub = key.publicKey;
      const pss = RSAPSS(sha512);
      final error = throwsWith<ArgumentError>(
          'Invalid argument (key): the modulus is too short for the digest '
          'and the salt: 1024');
      expect(() => pss.sign(key, message), error);
      expect(() => pss.signDigest(key, Uint8List(64)), error);
      expect(pss.verify(pub, message, Uint8List(128)..[127] = 2), isFalse);
      // 62 bytes of salt are the most 1024 bits hold with SHA-512
      expect(
          () => const RSAPSS(sha512, saltLength: 63).sign(key, message), error);
      const fits = RSAPSS(sha512, saltLength: 62);
      final sig = fits.sign(key, message);
      expect(fits.verify(pub, message, sig), isTrue);
      final em = $rsaPublic(pub, sig)!;
      // no zero byte is left before the 1
      expect(em[0] & 0x80, 0);
      expect(
          pssSalt(sha512, sha512.convert(message).bytes, em, 1023)?.length, 62);
      // RSASSA-PKCS1-v1_5 fits in every key
      const old = RSAPKCS1(sha512);
      expect(old.verify(pub, message, old.sign(key, message)), isTrue);
    });
  });

  group('RSA signatures', () {
    for (final name in ['sha256', 'sha384', 'sha512']) {
      test('sign and verify with $name', () {
        final hash = hashes[name]!;
        final key = RSAPrivateKey.fromDer(der2048);
        final pub = key.publicKey;
        final nums = RsaNumbers.pkcs1(key.toPkcs1());
        final pss = RSAPSS(hash), old = RSAPKCS1(hash);
        // the length of a message only reaches the hash
        for (final n in onWeb ? [200] : [0, 200]) {
          final m = randomBytes(n);
          final digest = hash.convert(m).bytes;
          // RSASSA-PKCS1-v1_5: the encoding of RFC 8017 to the power d
          final want = [
            0,
            1,
            ...List.filled(256 - 3 - 19 - digest.length, 0xFF),
            0,
            ...fromHex(digestInfos[name]!),
            ...digest,
          ];
          final sig = old.sign(key, m);
          expect(sig, bytesOf(big(want).modPow(nums.d, nums.n), 256));
          expect(old.signDigest(key, digest), sig);
          expect(old.verify(pub, m, sig), isTrue);
          expect(old.verifyDigest(pub, digest, sig), isTrue);
          expect(pss.verify(pub, m, sig), isFalse);
          // RSASSA-PSS: a new salt each time, which the encoding holds
          final a = pss.sign(key, m), b = pss.signDigest(key, digest);
          expect(a, isNot(b));
          for (final s in [a, b]) {
            expect(s.length, 256);
            expect(pss.verify(pub, m, s), isTrue);
            expect(pss.verifyDigest(pub, digest, s), isTrue);
            expect(old.verify(pub, m, s), isFalse);
            final em = $rsaPublic(pub, s)!;
            expect(pssSalt(hash, digest, em, 2047)?.length, digest.length);
          }
          // another message, and another hash
          expect(pss.verify(pub, [...m, 0], a), isFalse);
          expect(old.verify(pub, [...m, 0], sig), isFalse);
          for (final other in hashes.values) {
            if (identical(other, hash)) continue;
            expect(RSAPSS(other).verify(pub, m, a), isFalse);
            expect(RSAPKCS1(other).verify(pub, m, sig), isFalse);
          }
        }
      }, timeout: const Timeout.factor(4));
    }

    test('RSASSA-PSS with no salt gives one signature', () {
      final key = RSAPrivateKey.fromDer(der2048);
      const pss = RSAPSS(sha256, saltLength: 0);
      final sig = pss.sign(key, message);
      expect(pss.sign(key, message), sig);
      expect(pss.signDigest(key, sha256.convert(message).bytes), sig);
      expect(
          $rsaPssSign(pss, key, sha256.convert(message).bytes, const []), sig);
      expect(pss.verify(key.publicKey, message, sig), isTrue);
    });

    test('a change at any byte of a signature', () {
      final key = RSAPrivateKey.fromDer(der2048);
      final pub = key.publicKey;
      const pss = RSAPSS(sha256), old = RSAPKCS1(sha256);
      final a = pss.sign(key, message), b = old.sign(key, message);
      for (int i = 0; i < 256; ++i) {
        for (final bit in [1, 0x80]) {
          a[i] ^= bit;
          b[i] ^= bit;
          expect(pss.verify(pub, message, a), isFalse, reason: '$i');
          expect(old.verify(pub, message, b), isFalse, reason: '$i');
          a[i] ^= bit;
          b[i] ^= bit;
        }
      }
      expect(pss.verify(pub, message, a), isTrue);
      expect(old.verify(pub, message, b), isTrue);
    });

    test('a signature that is not a number below the modulus', () {
      final key = RSAPrivateKey.fromDer(der2048);
      final pub = key.publicKey;
      final n = big(pub.modulus);
      const pss = RSAPSS(sha256), old = RSAPKCS1(sha256);
      final a = pss.sign(key, message), b = old.sign(key, message);
      for (final sig in [a, b]) {
        final plus = bytesOf(big(sig) + n, 257);
        for (final bad in <List<int>>[
          const [],
          [0],
          sig.sublist(1),
          sig.sublist(0, 255),
          [0, ...sig],
          [...sig, 0],
          plus,
          plus.sublist(1),
          pub.modulus,
          List.filled(256, 0xFF),
          List.filled(256, 0),
          [...List.filled(255, 0), 1],
        ]) {
          expect(pss.verify(pub, message, bad), isFalse);
          expect(old.verify(pub, message, bad), isFalse);
          expect(pss.verifyDigest(pub, Uint8List(32), bad), isFalse);
          expect(old.verifyDigest(pub, Uint8List(32), bad), isFalse);
        }
      }
    });

    test('a digest of the wrong length', () {
      final key = RSAPrivateKey.fromDer(der2048);
      final pub = key.publicKey;
      final sig = Uint8List(256);
      hashes.forEach((name, hash) {
        final h = sizes[name]!;
        for (final n in [0, h - 1, h + 1, 2 * h]) {
          final error = throwsWith<ArgumentError>(
              'Invalid argument (digest): length must be $h bytes: $n');
          final digest = Uint8List(n);
          expect(() => RSAPSS(hash).verifyDigest(pub, digest, sig), error);
          expect(() => RSAPKCS1(hash).verifyDigest(pub, digest, sig), error);
          if (name == 'sha1') continue;
          expect(() => RSAPSS(hash).signDigest(key, digest), error);
          expect(() => RSAPKCS1(hash).signDigest(key, digest), error);
        }
      });
    });

    test('a disposed key', () {
      final key = RSAPrivateKey.fromDer(der2048);
      const pss = RSAPSS(sha256), old = RSAPKCS1(sha256);
      final a = pss.sign(key, message), b = old.sign(key, message);
      key.dispose();
      final error = throwsWith<StateError>('Bad state: The key is disposed');
      final digest = Uint8List(32);
      expect(() => pss.sign(key, message), error);
      expect(() => pss.signDigest(key, digest), error);
      expect(() => old.sign(key, message), error);
      expect(() => old.signDigest(key, digest), error);
      // the public key works on
      expect(pss.verify(key.publicKey, message, a), isTrue);
      expect(old.verify(key.publicKey, message, b), isTrue);
    });

    test('inputs of every list type, which are not changed', () {
      final key = RSAPrivateKey.fromDer(der2048);
      final pub = key.publicKey;
      const pss = RSAPSS(sha256), old = RSAPKCS1(sha256);
      final digest = sha256.convert(message).bytes;
      final a = pss.sign(key, message), b = old.sign(key, message);
      final copies = [
        Uint8List.fromList(message),
        Uint8List.fromList(digest),
        Uint8List.fromList(a),
        Uint8List.fromList(b),
      ];
      final m = inputTypes(message), d = inputTypes(digest);
      final sa = inputTypes(a), sb = inputTypes(b);
      for (final type in m.keys) {
        expect(old.sign(key, m[type]!), b, reason: type);
        expect(old.signDigest(key, d[type]!), b, reason: type);
        expect(old.verify(pub, m[type]!, sb[type]!), isTrue, reason: type);
        expect(old.verifyDigest(pub, d[type]!, sb[type]!), isTrue,
            reason: type);
        expect(pss.verify(pub, m[type]!, sa[type]!), isTrue, reason: type);
        expect(pss.verifyDigest(pub, d[type]!, sa[type]!), isTrue,
            reason: type);
        final s = pss.sign(key, m[type]!), t = pss.signDigest(key, d[type]!);
        expect(pss.verify(pub, message, s), isTrue, reason: type);
        expect(pss.verify(pub, message, t), isTrue, reason: type);
      }
      expect([message, digest, a, b], copies);
    }, timeout: const Timeout.factor(4));

    test('keys of every size, and an encoding a byte shorter', () {
      for (final g in rsaSigPycaVectors) {
        final bits = int.parse(g['bits'] as String);
        if (onWeb && bits > 2049) continue;
        final key = RSAPrivateKey.fromDer(fromHex(g['pkcs8'] as String));
        final pub = key.publicKey;
        expect(key.bits, bits);
        for (final name in onWeb ? ['sha256'] : ['sha256', 'sha384']) {
          final hash = hashes[name]!;
          final pss = RSAPSS(hash), old = RSAPKCS1(hash);
          final a = pss.sign(key, message), b = old.sign(key, message);
          expect(a.length, pub.size);
          expect(b.length, pub.size);
          expect(pss.verify(pub, message, a), isTrue, reason: '$bits');
          expect(old.verify(pub, message, b), isTrue, reason: '$bits');
          final digest = hash.convert(message).bytes;
          final em = $rsaPublic(pub, a)!;
          // of 1025 or 2049 bits: the encoding starts after a zero byte
          final skip = bits % 8 == 1 ? 1 : 0;
          expect(em.sublist(0, skip), List.filled(skip, 0));
          expect(pssSalt(hash, digest, em.sublist(skip), bits - 1)?.length,
              digest.length,
              reason: '$bits');
          if (skip == 1) {
            // the same encoding after a first byte of 1 is refused. Half
            // the encodings stay below n with it: the salt is drawn until
            // one does
            final n = big(pub.modulus);
            final nums = RsaNumbers.pkcs1(key.toPkcs1());
            BigInt up = n;
            for (int i = 0; i < 64 && up >= n; ++i) {
              final other = $rsaPublic(pub, pss.sign(key, message))!;
              up = big(other) + (one << (8 * (pub.size - 1)));
            }
            expect(up < n, isTrue);
            final forged = bytesOf(up.modPow(nums.d, n), pub.size);
            expect($rsaPublic(pub, forged), bytesOf(up, pub.size));
            expect(pss.verify(pub, message, forged), isFalse);
          }
        }
      }
    }, timeout: const Timeout.factor(8));
  });

  group('RSA signatures known answers: Wycheproof', () {
    for (int i = 0; i < rsaPssWycheproofVectors.length; ++i) {
      final g = rsaPssWycheproofVectors[i];
      final sha = g['sha'] as String, mgf = g['mgfSha'] as String;
      final sLen = int.parse(g['sLen'] as String);
      test('RSASSA-PSS, ${g['file']} group $i: $sha, $mgf, salt $sLen', () {
        final key = RSAPublicKey.fromDer(fromHex(g['spki'] as String));
        expect(key.bits, int.parse(g['bits'] as String));
        final hash = hashes[sha]!;
        final pss = RSAPSS(hash, saltLength: sLen);
        final tests = (g['tests'] as List).cast<Map<String, String>>();
        for (final t in tests) {
          final m = fromHex(t['msg']!), sig = fromHex(t['sig']!);
          if (sLen > sizes[sha]!) {
            // a salt longer than the digest, which cipherlib does not take
            expect(() => pss.verify(key, m, sig), throwsArgumentError);
            expect(RSAPSS(hash).verify(key, m, sig), isFalse);
            continue;
          }
          // MGF1 over another hash than the message's is not taken
          final want = t['result'] == 'valid' && mgf == sha;
          expect(pss.verify(key, m, sig), want, reason: t['tcId']);
          expect(pss.verifyDigest(key, hash.convert(m).bytes, sig), want);
          if (want) {
            final em = $rsaPublic(key, sig)!;
            final skip = key.size - ((key.bits + 6) >> 3);
            expect(
              pssSalt(hash, hash.convert(m).bytes, em.sublist(skip),
                      key.bits - 1)
                  ?.length,
              sLen,
            );
          }
        }
      });
    }

    final pkcs1 = [
      for (final g in rsaWycheproofVerifyVectors) {...g, 'sha': 'sha256'},
      ...rsaPkcs1WycheproofVectors,
    ];
    for (int i = 0; i < pkcs1.length; ++i) {
      final g = pkcs1[i];
      final sha = g['sha'] as String;
      test('RSASSA-PKCS1-v1_5, key $i of ${g['bits']} bits with $sha', () {
        final key = RSAPublicKey.fromDer(fromHex(g['spki'] as String));
        final hash = hashes[sha]!;
        final old = RSAPKCS1(hash);
        int acceptable = 0;
        for (final t in (g['tests'] as List).cast<Map<String, String>>()) {
          final m = fromHex(t['msg']!), sig = fromHex(t['sig']!);
          // an acceptable case leaves the NULL out of its DigestInfo: only
          // the one encoding of RFC 8017 verifies here
          final want = t['result'] == 'valid';
          if (t['result'] == 'acceptable') ++acceptable;
          expect(old.verify(key, m, sig), want, reason: t['tcId']);
          expect(old.verifyDigest(key, hash.convert(m).bytes, sig), want);
          // the files hold a signature of the other scheme, which is one
          if (t['comment'] != 'RSASSA-PSS signature') {
            expect(RSAPSS(hash).verify(key, m, sig), isFalse,
                reason: t['tcId']);
          }
        }
        expect(acceptable, lessThan(3));
      });
    }
  });

  group('RSA signatures known answers: NIST', () {
    test('CAVP, RSASSA-PKCS1-v1_5 signing', () {
      final keys = [
        for (final k in rsaPkcs1CavpSignVectorsKeys)
          RSAPrivateKey.fromDer(fromHex(k))
      ];
      int done = 0;
      for (final t in rsaPkcs1CavpSignVectors) {
        // a few of each on the web, where a signature takes long
        if (onWeb && done++ % 7 != 0) continue;
        final key = keys[int.parse(t['key']!)];
        expect(key.bits, int.parse(t['bits']!));
        final old = RSAPKCS1(hashes[t['sha']]!);
        final m = fromHex(t['msg']!);
        expect(toHex(old.sign(key, m)), t['sig']);
        expect(old.verify(key.publicKey, m, fromHex(t['sig']!)), isTrue);
      }
    }, timeout: const Timeout.factor(8));

    test('CAVP, RSASSA-PSS signing with the salt given', () {
      final keys = [
        for (final k in rsaPssCavpSignVectorsKeys)
          RSAPrivateKey.fromDer(fromHex(k))
      ];
      int done = 0;
      for (final t in rsaPssCavpSignVectors) {
        if (onWeb && done++ % 7 != 0) continue;
        final key = keys[int.parse(t['key']!)];
        final hash = hashes[t['sha']]!;
        final salt = fromHex(t['salt']!);
        final pss = RSAPSS(hash, saltLength: salt.length);
        final m = fromHex(t['msg']!);
        final digest = hash.convert(m).bytes;
        expect(toHex($rsaPssSign(pss, key, digest, salt)), t['sig']);
        expect(pss.verify(key.publicKey, m, fromHex(t['sig']!)), isTrue);
        expect(
            RSAPSS(hash, saltLength: salt.length - 1)
                .verify(key.publicKey, m, fromHex(t['sig']!)),
            isFalse);
      }
    }, timeout: const Timeout.factor(8));

    test('CAVP, RSASSA-PKCS1-v1_5 verification', () {
      int passed = 0;
      for (final t in rsaPkcs1CavpVerifyVectors) {
        final key = publicKey(t['n']!, t['e']!);
        final old = RSAPKCS1(hashes[t['sha']]!);
        final good = key != null &&
            old.verify(key, fromHex(t['msg']!), fromHex(t['sig']!));
        expect(good, t['result'] == 'P', reason: '${t['sha']} ${t['reason']}');
        if (good) ++passed;
      }
      expect(passed, greaterThan(20));
    });

    test('CAVP, RSASSA-PSS verification', () {
      int passed = 0;
      for (final t in rsaPssCavpVerifyVectors) {
        final key = publicKey(t['n']!, t['e']!);
        final pss =
            RSAPSS(hashes[t['sha']]!, saltLength: int.parse(t['sLen']!));
        final good = key != null &&
            pss.verify(key, fromHex(t['msg']!), fromHex(t['sig']!));
        expect(good, t['result'] == 'P',
            reason: '${t['bits']} ${t['sha']} ${t['reason']}');
        if (good) ++passed;
      }
      expect(passed, greaterThan(20));
    });

    test('ACVP, RSASSA-PKCS1-v1_5 verification', () {
      int passed = 0;
      for (final t in rsaPkcs1AcvpVerifyVectors) {
        final key = publicKey(t['n']!, t['e']!);
        final good = key != null &&
            const RSAPKCS1(sha256)
                .verify(key, fromHex(t['msg']!), fromHex(t['sig']!));
        expect(good, t['result'] == 'P', reason: '${t['tcId']} ${t['reason']}');
        if (good) ++passed;
      }
      expect(passed, greaterThan(10));
    });

    test('ACVP, the signatures of its signature generation sample', () {
      for (final t in rsaAcvpSignedVectors) {
        final key = publicKey(t['n']!, t['e']!)!;
        final m = fromHex(t['msg']!), sig = fromHex(t['sig']!);
        final pss = RSAPSS(sha256, saltLength: int.parse(t['sLen']!));
        const old = RSAPKCS1(sha256);
        expect(pss.verify(key, m, sig), t['type'] == 'pss', reason: t['tcId']);
        expect(old.verify(key, m, sig), t['type'] == 'pkcs1',
            reason: t['tcId']);
      }
    });
  });

  group('RSA signatures known answers: pyca/cryptography', () {
    for (final g in rsaSigPycaVectors) {
      test('a key of ${g['bits']} bits', () {
        final key = RSAPrivateKey.fromDer(fromHex(g['pkcs8'] as String));
        final pub = RSAPublicKey.fromDer(fromHex(g['spki'] as String));
        int done = 0;
        for (final t in (g['tests'] as List).cast<Map<String, String>>()) {
          final hash = hashes[t['sha']]!;
          final m = fromHex(t['msg']!), sig = fromHex(t['sig']!);
          if (t['type'] == 'pkcs1') {
            final old = RSAPKCS1(hash);
            expect(old.verify(pub, m, sig), isTrue);
            // one signature a message: the same bytes
            if (t['sha'] != 'sha1' && !(onWeb && done++ > 0)) {
              expect(old.sign(key, m), sig, reason: t['sha']);
            }
          } else {
            final s = int.parse(t['sLen']!);
            final pss = RSAPSS(hash, saltLength: s);
            expect(pss.verify(pub, m, sig), isTrue, reason: '${t['sha']} $s');
            // a salt of another length does not verify
            final other = s == 0 ? 1 : s - 1;
            expect(
                RSAPSS(hash, saltLength: other).verify(pub, m, sig), isFalse);
          }
        }
      }, timeout: const Timeout.factor(4));
    }
  });
}
