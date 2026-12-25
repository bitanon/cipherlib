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
import 'package:cipherlib/src/rsa.dart'
    show $rsaKemEncaps, $rsaOaepEncrypt, $rsaPublic;
import 'package:test/test.dart';

import 'fixtures/rsa_kem_vectors.dart';
import 'fixtures/rsa_oaep_acvp_vectors.dart';
import 'fixtures/rsa_oaep_pyca_vectors.dart';
import 'fixtures/rsa_oaep_wycheproof_vectors.dart';
import 'fixtures/rsa_pyca_vectors.dart';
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

/// MGF1 of RFC 8017, appendix B.2.1, in lists
List<int> mgf1(BlockHashBase hash, List<int> seed, int length) {
  final mask = <int>[];
  for (int c = 0; mask.length < length; ++c) {
    mask.addAll(hash.convert([...seed, 0, 0, c >> 8, c & 0xFF]).bytes);
  }
  return mask.sublist(0, length);
}

/// EME-OAEP of RFC 8017, section 7.1.1, in lists: the encoding of [k] bytes
/// of the [message] with the [seed]. [db] changes the data block before it
/// is masked, and [first] is the first byte.
List<int> oaepEncode(
  BlockHashBase hash,
  BlockHashBase mgf,
  int k,
  List<int> message,
  List<int> seed, {
  List<int> label = const [],
  void Function(List<int> db)? db,
  int first = 0,
}) {
  final lHash = hash.convert(label).bytes;
  final h = lHash.length;
  final block = <int>[
    ...lHash,
    ...List.filled(k - message.length - 2 * h - 2, 0),
    1,
    ...message,
  ];
  if (db != null) db(block);
  final dbMask = mgf1(mgf, seed, block.length);
  for (int i = 0; i < block.length; ++i) {
    block[i] ^= dbMask[i];
  }
  final masked = [...seed];
  final seedMask = mgf1(mgf, block, h);
  for (int i = 0; i < h; ++i) {
    masked[i] ^= seedMask[i];
  }
  return [first, ...masked, ...block];
}

/// The message of the encoding [em] of EME-OAEP, read in lists, or `null`
/// if it is not one
List<int>? oaepDecode(
  BlockHashBase hash,
  BlockHashBase mgf,
  List<int> em, {
  List<int> label = const [],
}) {
  final lHash = hash.convert(label).bytes;
  final h = lHash.length;
  if (em.length < 2 * h + 2 || em[0] != 0) return null;
  final seed = em.sublist(1, 1 + h), block = em.sublist(1 + h);
  final seedMask = mgf1(mgf, block, h);
  for (int i = 0; i < h; ++i) {
    seed[i] ^= seedMask[i];
  }
  final dbMask = mgf1(mgf, seed, block.length);
  for (int i = 0; i < block.length; ++i) {
    block[i] ^= dbMask[i];
  }
  if (toHex(block.sublist(0, h)) != toHex(lHash)) return null;
  final at = block.indexWhere((b) => b != 0, h);
  if (at < 0 || block[at] != 1) return null;
  return block.sublist(at + 1);
}

/// KDF3 or KDF2 of ANS X9.44 in lists, counting from 1
List<int> kdf(int which, BlockHashBase hash, List<int> z, int size) {
  final out = <int>[];
  for (int c = 1; out.length < size; ++c) {
    final counter = [0, 0, c >> 8, c & 0xFF];
    out.addAll(hash
        .convert(which == 3 ? [...counter, ...z] : [...z, ...counter])
        .bytes);
  }
  return out.sublist(0, size);
}

final failed = throwsWith<AuthenticationException>(
    'AuthenticationException: Message authentication check failed');

void main() {
  final der2048 = pyca('2048 bits');
  final der1024 = pyca('1024 bits');
  final message = Uint8List.fromList(List.generate(77, (i) => 3 * i + 1));
  final label = Uint8List.fromList(List.generate(19, (i) => 250 - 7 * i));

  group('RSAES-OAEP: parameters', () {
    test('the names', () {
      expect(const RSAOAEP(sha256).name, 'RSAES-OAEP-with-SHA-256');
      expect(const RSAOAEP(sha384).name, 'RSAES-OAEP-with-SHA-384');
      expect(const RSAOAEP(sha512).name, 'RSAES-OAEP-with-SHA-512');
      expect(const RSAOAEP(sha1).name, 'RSAES-OAEP-with-SHA1');
      expect(const RSAOAEP(sha256, mgf1Hash: sha256).name,
          'RSAES-OAEP-with-SHA-256');
      expect(const RSAOAEP(sha256, mgf1Hash: sha1).name,
          'RSAES-OAEP-with-SHA-256-and-MGF1-SHA1');
      expect(const RSAOAEP(sha1, mgf1Hash: sha512).name,
          'RSAES-OAEP-with-SHA1-and-MGF1-SHA-512');
      expect(const RSAOAEP(sha256).hash, same(sha256));
      expect(const RSAOAEP(sha256).mgf1Hash, isNull);
      expect(const RSAOAEP(sha256, mgf1Hash: sha1).mgf1Hash, same(sha1));
    });

    test('a hash the scheme does not take throws before the key is read', () {
      final key = RSAPrivateKey.fromDer(der2048)..dispose();
      final pub = key.publicKey;
      final ct = Uint8List(256);
      for (final bad in [md5, sha224]) {
        for (final param in ['hash', 'mgf1Hash']) {
          final error = throwsWith<ArgumentError>(
              'Invalid argument ($param): is not a hash RSAES-OAEP takes: '
              '"${bad.name}"');
          final oaep =
              param == 'hash' ? RSAOAEP(bad) : RSAOAEP(sha256, mgf1Hash: bad);
          expect(() => oaep.name, error);
          expect(() => oaep.maxMessageSize(pub), error);
          expect(() => oaep.encrypt(pub, message), error);
          expect(() => oaep.decrypt(key, ct), error);
        }
      }
    });

    test('a hash is found by its name', () {
      final key = RSAPrivateKey.fromDer(der2048);
      const other = OtherSha256();
      const oaep = RSAOAEP(other), mixed = RSAOAEP(sha1, mgf1Hash: other);
      expect(oaep.name, 'RSAES-OAEP-with-SHA-256');
      expect(mixed.name, 'RSAES-OAEP-with-SHA1-and-MGF1-SHA-256');
      final a = oaep.encrypt(key.publicKey, message);
      expect(const RSAOAEP(sha256).decrypt(key, a), message);
      final b =
          const RSAOAEP(sha1, mgf1Hash: sha256).encrypt(key.publicKey, message);
      expect(mixed.decrypt(key, b), message);
    });

    test('the most bytes of a message', () {
      final pub = RSAPrivateKey.fromDer(der2048).publicKey;
      final small = RSAPrivateKey.fromDer(der1024).publicKey;
      expect(const RSAOAEP(sha1).maxMessageSize(pub), 214);
      expect(const RSAOAEP(sha256).maxMessageSize(pub), 190);
      expect(const RSAOAEP(sha384).maxMessageSize(pub), 158);
      expect(const RSAOAEP(sha512).maxMessageSize(pub), 126);
      // the hash of MGF1 does not count
      expect(const RSAOAEP(sha512, mgf1Hash: sha1).maxMessageSize(pub), 126);
      expect(const RSAOAEP(sha1, mgf1Hash: sha512).maxMessageSize(pub), 214);
      expect(const RSAOAEP(sha256).maxMessageSize(small), 62);
      expect(const RSAOAEP(sha384).maxMessageSize(small), 30);
    });

    test('a message longer than the most', () {
      final key = RSAPrivateKey.fromDer(der2048);
      final pub = key.publicKey;
      hashes.forEach((name, hash) {
        final oaep = RSAOAEP(hash);
        final max = 256 - 2 * sizes[name]! - 2;
        final most = Uint8List(max)..fillRange(0, max, 0xA5);
        expect(oaep.decrypt(key, oaep.encrypt(pub, most)), most);
        for (final n in [max + 1, 256, 1000]) {
          expect(
            () => oaep.encrypt(pub, Uint8List(n)),
            throwsWith<ArgumentError>(
                'Invalid argument (message): must be at most $max bytes: $n'),
          );
        }
      });
    });

    test('a modulus too short for the hash', () {
      final key = RSAPrivateKey.fromDer(der1024);
      final pub = key.publicKey;
      const oaep = RSAOAEP(sha512);
      final error = throwsWith<ArgumentError>(
          'Invalid argument (key): the modulus is too short for two digests '
          'of the hash: 1024');
      expect(() => oaep.maxMessageSize(pub), error);
      expect(() => oaep.encrypt(pub, const []), error);
      expect(() => oaep.decrypt(key, Uint8List(128)), error);
      expect(() => $rsaOaepEncrypt(oaep, pub, const [], Uint8List(64)), error);
      // 126 bytes of the modulus hold two digests of SHA-384 and no more
      const fits = RSAOAEP(sha384, mgf1Hash: sha512);
      expect(
          fits.decrypt(key, fits.encrypt(pub, Uint8List(30))), Uint8List(30));
    });
  });

  group('RSAES-OAEP', () {
    test('a message comes back, with every pair of hashes', () {
      final key = RSAPrivateKey.fromDer(der2048);
      final pub = key.publicKey;
      final nums = RsaNumbers.pkcs1(key.toPkcs1());
      hashes.forEach((name, hash) {
        hashes.forEach((mgfName, mgf) {
          if (onWeb && name != mgfName && mgfName != 'sha1') return;
          final oaep = RSAOAEP(hash, mgf1Hash: mgf);
          final max = oaep.maxMessageSize(pub);
          // the least and the most; on the web, where BigInt's power takes
          // half a second, both for one hash and the most for the others
          for (final n in onWeb && name != 'sha256' ? [max] : [0, max]) {
            final m = Uint8List.fromList(List.generate(n, (i) => 7 * i + n));
            final ct = oaep.encrypt(pub, m), other = oaep.encrypt(pub, m);
            expect(ct.length, 256);
            expect(ct, isNot(other), reason: 'the seed is random');
            expect(oaep.decrypt(key, ct), m, reason: '$name $mgfName $n');
            // the encoding, by BigInt and by hand
            final em = bytesOf(big(ct).modPow(nums.d, nums.n), 256);
            expect(oaepDecode(hash, mgf, em), m, reason: '$name $mgfName $n');
            // with a label, which another label does not open
            final sealed = oaep.encrypt(pub, m, label: label);
            expect(oaep.decrypt(key, sealed, label: label), m);
            expect(() => oaep.decrypt(key, sealed), failed);
            expect(() => oaep.decrypt(key, ct, label: label), failed);
            expect(() => oaep.decrypt(key, sealed, label: label.sublist(1)),
                failed);
          }
        });
      });
    }, timeout: const Timeout.factor(8));

    test('an empty label is no label', () {
      final key = RSAPrivateKey.fromDer(der2048);
      const oaep = RSAOAEP(sha256);
      final ct = oaep.encrypt(key.publicKey, message, label: const []);
      expect(oaep.decrypt(key, ct), message);
      final other = oaep.encrypt(key.publicKey, message);
      expect(oaep.decrypt(key, other, label: Uint8List(0)), message);
    });

    test('the seed gives the encoding of the RFC', () {
      final key = RSAPrivateKey.fromDer(der2048);
      final pub = key.publicKey;
      hashes.forEach((name, hash) {
        hashes.forEach((mgfName, mgf) {
          final oaep = RSAOAEP(hash, mgf1Hash: mgf);
          final h = sizes[name]!;
          final seed = List.generate(h, (i) => 255 - 3 * i);
          final copy = [...seed];
          for (final l in <List<int>?>[null, label]) {
            final ct = $rsaOaepEncrypt(oaep, pub, message, seed, label: l);
            final em =
                oaepEncode(hash, mgf, 256, message, seed, label: l ?? const []);
            expect(ct, $rsaPublic(pub, em), reason: '$name $mgfName');
            expect(oaep.decrypt(key, ct, label: l), message);
          }
          expect(seed, copy);
        });
      });
    });

    test('another hash, or another hash of MGF1, does not open it', () {
      final key = RSAPrivateKey.fromDer(der2048);
      final pub = key.publicKey;
      final ct = const RSAOAEP(sha256).encrypt(pub, message);
      expect(() => const RSAOAEP(sha1).decrypt(key, ct), failed);
      expect(() => const RSAOAEP(sha384).decrypt(key, ct), failed);
      expect(() => const RSAOAEP(sha512).decrypt(key, ct), failed);
      expect(
          () => const RSAOAEP(sha256, mgf1Hash: sha1).decrypt(key, ct), failed);
      expect(() => const RSAOAEP(sha256, mgf1Hash: sha384).decrypt(key, ct),
          failed);
      expect(const RSAOAEP(sha256, mgf1Hash: sha256).decrypt(key, ct), message);
    });

    test('a change at any byte of a ciphertext', () {
      final key = RSAPrivateKey.fromDer(der2048);
      const oaep = RSAOAEP(sha256);
      final ct = oaep.encrypt(key.publicKey, message);
      for (int i = 0; i < 256; i += 37) {
        for (final bit in [1, 0x80]) {
          ct[i] ^= bit;
          expect(() => oaep.decrypt(key, ct), failed, reason: '$i');
          ct[i] ^= bit;
        }
      }
      expect(oaep.decrypt(key, ct), message);
    }, timeout: const Timeout.factor(4));

    test('every flaw of an encoding fails the same way', () {
      final key = RSAPrivateKey.fromDer(der2048);
      final pub = key.publicKey;
      const oaep = RSAOAEP(sha256);
      final seed = List.generate(32, (i) => 11 * i + 5);
      Uint8List build({void Function(List<int> db)? db, int first = 0}) =>
          $rsaPublic(
              pub,
              oaepEncode(sha256, sha256, 256, message, seed,
                  db: db, first: first))!;
      expect(oaep.decrypt(key, build()), message);
      // the first byte is not zero
      expect(() => oaep.decrypt(key, build(first: 1)), failed);
      expect(() => oaep.decrypt(key, build(first: 0x80)), failed);
      // the hash of the label, at each of its bytes
      for (int i = 0; i < 32; ++i) {
        expect(() => oaep.decrypt(key, build(db: (d) => d[i] ^= 1)), failed);
        expect(() => oaep.decrypt(key, build(db: (d) => d[i] ^= 0x80)), failed);
      }
      // a byte that is not zero before the 1, at each place
      final one = 256 - 1 - 32 - message.length - 1;
      for (int i = 32; i < one; i += onWeb ? 29 : 7) {
        for (final v in [2, 0x80, 0xFF]) {
          expect(() => oaep.decrypt(key, build(db: (d) => d[i] = v)), failed,
              reason: '$i $v');
        }
        // an earlier 1 is the one that counts: the message starts after it
        final longer = oaep.decrypt(key, build(db: (d) => d[i] = 1));
        expect(longer.length, 256 - 1 - 32 - i - 1, reason: '$i');
        expect(longer.sublist(longer.length - message.length), message);
      }
      // another byte where the 1 goes, with a 1 later or none at all
      // the message starts with a 1: with a zero in place of the 1 before
      // it, that one is taken, and the message is a byte shorter
      expect(message[0], 1);
      expect(
          oaep.decrypt(key, build(db: (d) => d[one] = 0)), message.sublist(1));
      for (final v in [2, 3, 0x81, 0xFF]) {
        expect(() => oaep.decrypt(key, build(db: (d) => d[one] = v)), failed,
            reason: '$v');
      }
      expect(
        () => oaep.decrypt(key, build(db: (d) => d.fillRange(32, d.length, 0))),
        failed,
      );
      // the 1 at the very end leaves an empty message
      expect(
        oaep.decrypt(key, build(db: (d) {
          d.fillRange(32, d.length, 0);
          d[d.length - 1] = 1;
        })),
        isEmpty,
      );
      // a 1 right after the hash: all the rest is the message
      final all = oaep.decrypt(key, build(db: (d) {
        d[32] = 1;
      }));
      expect(all.length, 190);
      expect(all.sublist(190 - message.length), message);
    }, timeout: const Timeout.factor(8));

    test('a ciphertext that is not a number below the modulus', () {
      final key = RSAPrivateKey.fromDer(der2048);
      final pub = key.publicKey;
      final n = big(pub.modulus);
      const oaep = RSAOAEP(sha256);
      final ct = oaep.encrypt(pub, message);
      final plus = bytesOf(big(ct) + n, 257);
      for (final bad in <List<int>>[
        const [],
        [0],
        ct.sublist(1),
        ct.sublist(0, 255),
        [0, ...ct],
        [...ct, 0],
        plus,
        plus.sublist(1),
        pub.modulus,
        List.filled(256, 0xFF),
        List.filled(256, 0),
        [...List.filled(255, 0), 1],
      ]) {
        expect(() => oaep.decrypt(key, bad), failed);
        expect(() => oaep.decrypt(key, bad, label: label), failed);
      }
    });

    test('a disposed key', () {
      final key = RSAPrivateKey.fromDer(der2048);
      const oaep = RSAOAEP(sha256);
      final ct = oaep.encrypt(key.publicKey, message);
      key.dispose();
      final error = throwsWith<StateError>('Bad state: The key is disposed');
      expect(() => oaep.decrypt(key, ct), error);
      expect(() => oaep.decrypt(key, const []), error);
      // the public key works on
      expect(oaep.encrypt(key.publicKey, message).length, 256);
    });

    test('inputs of every list type, which are not changed', () {
      final key = RSAPrivateKey.fromDer(der2048);
      final pub = key.publicKey;
      const oaep = RSAOAEP(sha256);
      final ct = oaep.encrypt(pub, message, label: label);
      final copies = [
        Uint8List.fromList(message),
        Uint8List.fromList(label),
        Uint8List.fromList(ct),
      ];
      final m = inputTypes(message), l = inputTypes(label);
      final c = inputTypes(ct);
      for (final type in m.keys) {
        expect(oaep.decrypt(key, c[type]!, label: l[type]!), message,
            reason: type);
        final made = oaep.encrypt(pub, m[type]!, label: l[type]!);
        expect(oaep.decrypt(key, made, label: label), message, reason: type);
      }
      expect([message, label, ct], copies);
    }, timeout: const Timeout.factor(4));
  });

  group('RSAES-OAEP known answers: Wycheproof', () {
    for (int i = 0; i < rsaOaepWycheproofVectors.length; ++i) {
      final g = rsaOaepWycheproofVectors[i];
      final sha = g['sha'] as String, mgf = g['mgfSha'] as String;
      final bits = int.parse(g['bits'] as String);
      test('${g['file']} group $i: $bits bits, $sha, $mgf', () {
        final key = RSAPrivateKey.fromDer(
            fromHex(rsaOaepWycheproofKeys[int.parse(g['key'] as String)]));
        expect(key.bits, bits);
        final oaep = RSAOAEP(hashes[sha]!, mgf1Hash: hashes[mgf]!);
        final tests = (g['tests'] as List).cast<Map<String, String>>();
        for (int j = 0; j < tests.length; ++j) {
          final t = tests[j];
          // on the web, where a private operation is slow, every valid case
          // of a short key and a few of the rest
          if (onWeb && bits > 2048 && j % 6 != 0) continue;
          final ct = fromHex(t['ct']!), l = fromHex(t['label']!);
          final reason = '${t['tcId']} ${t['comment']}';
          // "acceptable" are the three ciphertexts 0 and 1 of an encoding
          // made to be that number: RFC 8017 takes any number below the
          // modulus, and so does cipherlib; SP 800-56B would refuse them
          if (t['result'] == 'acceptable') {
            expect(t['flags'], contains('SmallIntegerCiphertext'));
            expect(big(ct) <= one, isTrue);
          }
          if (t['result'] != 'invalid') {
            expect(toHex(oaep.decrypt(key, ct, label: l)), t['msg'],
                reason: reason);
          } else {
            expect(() => oaep.decrypt(key, ct, label: l), failed,
                reason: reason);
          }
        }
      }, timeout: const Timeout.factor(8));
    }
  });

  group('RSAES-OAEP known answers: RSA Laboratories and pyca', () {
    test('the examples of PKCS #1 v2.1, with their seeds', () {
      const oaep = RSAOAEP(sha1);
      final seen = <int>{};
      for (final t in rsaOaepLabVectors) {
        final key = RSAPrivateKey.fromDer(
            fromHex(rsaOaepLabKeys[int.parse(t['key']!)]));
        expect(key.bits, int.parse(t['bits']!));
        seen.add(key.bits);
        final m = fromHex(t['msg']!), ct = fromHex(t['ct']!);
        expect(
          toHex($rsaOaepEncrypt(oaep, key.publicKey, m, fromHex(t['seed']!))),
          t['ct'],
          reason: t['name'],
        );
        expect(oaep.decrypt(key, ct), m, reason: t['name']);
        expect(const RSAOAEP(sha1, mgf1Hash: sha1).decrypt(key, ct), m);
      }
      // keys with one to seven bits in the first byte of the modulus
      expect(
          seen, {1024, 1025, 1026, 1027, 1028, 1029, 1030, 1031, 1536, 2048});
    }, timeout: const Timeout.factor(4));

    test('the examples pyca made with SHA-2 and checked with Bouncy Castle',
        () {
      final pairs = <String>{};
      for (final t in rsaOaepCustomVectors) {
        final key = RSAPrivateKey.fromDer(
            fromHex(rsaOaepCustomKeys[int.parse(t['key']!)]));
        final sha = t['sha']!, mgf = t['mgfSha']!;
        if (onWeb && !pairs.add('$sha $mgf')) continue;
        pairs.add('$sha $mgf');
        final oaep = RSAOAEP(hashes[sha]!, mgf1Hash: hashes[mgf]!);
        expect(toHex(oaep.decrypt(key, fromHex(t['ct']!))), t['msg'],
            reason: '$sha $mgf');
      }
      expect(pairs.length, 15);
    }, timeout: const Timeout.factor(8));

    for (final bits in rsaOaepPycaKeys.keys) {
      test('ciphertexts of pyca/cryptography, $bits bits', () {
        final key = RSAPrivateKey.fromDer(fromHex(rsaOaepPycaKeys[bits]!));
        int count = 0;
        for (final t in rsaOaepPycaVectors) {
          if (t['bits'] != bits) continue;
          count++;
          // every case of the two shorter keys, which take each pair of
          // hashes, and a part of the longer ones, fewer on the web
          if (bits != '1024' && count % (onWeb ? 7 : 4) != 0) {
            if (onWeb || bits != '2048') continue;
          }
          final oaep =
              RSAOAEP(hashes[t['sha']]!, mgf1Hash: hashes[t['mgfSha']]!);
          final l = fromHex(t['label']!);
          expect(
              toHex(oaep.decrypt(key, fromHex(t['ct']!), label: l)), t['msg'],
              reason: '${t['sha']} ${t['mgfSha']} ${t['msg']!.length}');
        }
        expect(count, bits == '1024' ? 60 : 80);
      }, timeout: const Timeout.factor(8));
    }
  });

  group('RSAES-OAEP known answers: NIST', () {
    test('the key transport of SP 800-56B, from the ACVP sample', () {
      int labels = 0;
      for (final t in rsaOaepAcvpVectors) {
        final key = RSAPrivateKey.fromDer(fromHex(t['pkcs8']!));
        final oaep = RSAOAEP(hashes[t['sha']]!);
        final l = fromHex(t['label']!);
        if (l.isNotEmpty) labels++;
        final ct = fromHex(t['ct']!);
        expect(toHex(oaep.decrypt(key, ct, label: l)), t['msg'],
            reason: t['tcId']);
        if (l.isNotEmpty) {
          expect(() => oaep.decrypt(key, ct), failed, reason: t['tcId']);
        }
      }
      expect(rsaOaepAcvpVectors.length, 40);
      expect(labels, 20);
    }, timeout: const Timeout.factor(4));
  });

  group('RSA-KEM: parameters', () {
    test('the names and the sizes', () {
      expect(const RSAKEM(sha256).name, 'RSA-KEM-KDF3-with-SHA-256');
      expect(const RSAKEM(sha384).name, 'RSA-KEM-KDF3-with-SHA-384');
      expect(const RSAKEM(sha512).name, 'RSA-KEM-KDF3-with-SHA-512');
      expect(const RSAKEM.kdf2(sha256).name, 'RSA-KEM-KDF2-with-SHA-256');
      expect(const RSAKEM.kdf2(sha512).name, 'RSA-KEM-KDF2-with-SHA-512');
      expect(const RSAKEM(sha256).hash, same(sha256));
      expect(const RSAKEM(sha256).secretSize, 32);
      expect(const RSAKEM.kdf2(sha256).secretSize, 32);
      expect(const RSAKEM(sha256, secretSize: 16).secretSize, 16);
      expect(const RSAKEM.kdf2(sha384, secretSize: 24).secretSize, 24);
      expect(const RSAKEM(OtherSha256()).name, 'RSA-KEM-KDF3-with-SHA-256');
    });

    test('a hash or a size the scheme does not take', () {
      final key = RSAPrivateKey.fromDer(der2048)..dispose();
      final pub = key.publicKey;
      final ct = Uint8List(256);
      for (final bad in [md5, sha224, sha1]) {
        final name = identical(bad, sha1) ? 'SHA-1' : bad.name;
        final error = throwsWith<ArgumentError>(
            'Invalid argument (hash): is not a hash RSA-KEM takes: "$name"');
        for (final kem in [RSAKEM(bad), RSAKEM.kdf2(bad)]) {
          expect(() => kem.name, error);
          expect(() => kem.encaps(pub), error);
          expect(() => kem.decaps(key, ct), error);
          expect(() => $rsaKemEncaps(kem, pub, ct), error);
        }
      }
      for (final size in [0, -1, -32]) {
        final error = throwsWith<ArgumentError>(
            'Invalid argument (secretSize): must be at least 1: $size');
        for (final kem in [
          RSAKEM(sha256, secretSize: size),
          RSAKEM.kdf2(sha256, secretSize: size),
        ]) {
          expect(() => kem.name, error);
          expect(() => kem.encaps(pub), error);
          expect(() => kem.decaps(key, ct), error);
        }
      }
    });
  });

  group('RSA-KEM', () {
    test('both sides get one secret, which is the KDF of the number', () {
      final key = RSAPrivateKey.fromDer(der2048);
      final pub = key.publicKey;
      final nums = RsaNumbers.pkcs1(key.toPkcs1());
      for (final hash in [sha256, sha384, sha512]) {
        // BigInt's power takes half a second on the web: there one hash
        // makes three lengths, and the others one
        final few = onWeb && hash != sha256;
        final sizes = onWeb ? [1, 65, 200] : [1, 16, 32, 64, 65, 200];
        for (final size in few ? [65] : sizes) {
          for (final which in [3, 2]) {
            final kem = which == 3
                ? RSAKEM(hash, secretSize: size)
                : RSAKEM.kdf2(hash, secretSize: size);
            final sent = kem.encaps(pub);
            expect(sent.cipherText.length, 256);
            expect(sent.sharedSecret.bytes.length, size);
            expect(kem.decaps(key, sent.cipherText).bytes,
                sent.sharedSecret.bytes);
            final z = bytesOf(big(sent.cipherText).modPow(nums.d, nums.n), 256);
            expect(sent.sharedSecret.bytes, kdf(which, hash, z, size),
                reason: '${kem.name} $size');
          }
        }
      }
    }, timeout: const Timeout.factor(8));

    test('each encapsulation is new, and the two functions differ', () {
      final key = RSAPrivateKey.fromDer(der2048);
      final pub = key.publicKey;
      const kem = RSAKEM(sha256), old = RSAKEM.kdf2(sha256);
      final seen = <String>{};
      for (int i = 0; i < 24; ++i) {
        final sent = kem.encaps(pub);
        expect(seen.add(toHex(sent.cipherText)), isTrue);
        expect(seen.add(sent.sharedSecret.hex()), isTrue);
        expect(big(sent.cipherText) < big(pub.modulus), isTrue);
      }
      final sent = kem.encaps(pub);
      expect(old.decaps(key, sent.cipherText).bytes,
          isNot(sent.sharedSecret.bytes));
      expect(
          const RSAKEM(sha256, secretSize: 16)
              .decaps(key, sent.cipherText)
              .bytes,
          sent.sharedSecret.bytes.sublist(0, 16));
    });

    test('a number that is not below the modulus is not taken', () {
      final key = RSAPrivateKey.fromDer(der2048);
      final pub = key.publicKey;
      final n = big(pub.modulus);
      const kem = RSAKEM(sha256);
      expect($rsaKemEncaps(kem, pub, pub.modulus), isNull);
      expect($rsaKemEncaps(kem, pub, bytesOf(n + one, 256)), isNull);
      expect($rsaKemEncaps(kem, pub, List.filled(256, 0xFF)), isNull);
      expect($rsaKemEncaps(kem, pub, List.filled(255, 0xFF)), isNull);
      expect($rsaKemEncaps(kem, pub, List.filled(257, 0)), isNull);
      // the largest and the smallest
      final z = bytesOf(n - one, 256);
      final copy = [...z];
      final top = $rsaKemEncaps(kem, pub, z)!;
      expect(z, copy);
      expect(big(top.cipherText), n - one);
      expect(top.sharedSecret.bytes, kdf(3, sha256, z, 32));
      expect(kem.decaps(key, top.cipherText).bytes, top.sharedSecret.bytes);
      final zero = $rsaKemEncaps(kem, pub, Uint8List(256))!;
      expect(zero.cipherText, Uint8List(256));
      expect(zero.sharedSecret.bytes, kdf(3, sha256, Uint8List(256), 32));
      expect(kem.decaps(key, zero.cipherText).bytes, zero.sharedSecret.bytes);
    });

    test('a ciphertext that is not a number below the modulus', () {
      final key = RSAPrivateKey.fromDer(der2048);
      final pub = key.publicKey;
      final n = big(pub.modulus);
      const kem = RSAKEM(sha256);
      final ct = kem.encaps(pub).cipherText;
      final plus = bytesOf(big(ct) + n, 257);
      for (final bad in <List<int>>[
        const [],
        [0],
        ct.sublist(1),
        ct.sublist(0, 255),
        [0, ...ct],
        [...ct, 0],
        plus,
        // the largest number below the modulus, and the first above it
        bytesOf(n + one, 256),
        pub.modulus,
        List.filled(256, 0xFF),
      ]) {
        expect(bad.length != 256 || big(bad) >= n, isTrue);
        expect(
          () => kem.decaps(key, bad),
          throwsWith<ArgumentError>(
              'Invalid argument (cipherText): must be 256 bytes, a number '
              'below the modulus: ${bad.length}'),
        );
      }
    });

    test('a changed ciphertext gives another secret and no error', () {
      final key = RSAPrivateKey.fromDer(der2048);
      const kem = RSAKEM(sha256);
      final sent = kem.encaps(key.publicKey);
      final ct = Uint8List.fromList(sent.cipherText);
      for (final i in [1, 100, 255]) {
        ct[i] ^= 1;
        expect(kem.decaps(key, ct).bytes, isNot(sent.sharedSecret.bytes));
        ct[i] ^= 1;
      }
      expect(kem.decaps(key, ct).bytes, sent.sharedSecret.bytes);
    });

    test('a disposed key, and inputs of every list type', () {
      final key = RSAPrivateKey.fromDer(der2048);
      const kem = RSAKEM(sha256);
      final sent = kem.encaps(key.publicKey);
      final copy = Uint8List.fromList(sent.cipherText);
      inputTypes(sent.cipherText).forEach((type, ct) {
        expect(kem.decaps(key, ct).bytes, sent.sharedSecret.bytes,
            reason: type);
      });
      expect(sent.cipherText, copy);
      key.dispose();
      expect(() => kem.decaps(key, sent.cipherText),
          throwsWith<StateError>('Bad state: The key is disposed'));
      expect(kem.encaps(key.publicKey).cipherText.length, 256);
    });

    test('keys with one to seven bits in the first byte', () {
      const kem = RSAKEM(sha256);
      for (final hex in rsaOaepLabKeys) {
        final key = RSAPrivateKey.fromDer(fromHex(hex));
        final pub = key.publicKey;
        for (int i = 0; i < 6; ++i) {
          final sent = kem.encaps(pub);
          expect(sent.cipherText.length, pub.size);
          expect(
              kem.decaps(key, sent.cipherText).bytes, sent.sharedSecret.bytes,
              reason: '${key.bits}');
        }
      }
    }, timeout: const Timeout.factor(4));
  });

  group('RSA-KEM known answers', () {
    test('the example of RFC 9690, appendix D', () {
      final v = rsaKemRfc9690;
      final pub = RSAPublicKey.fromDer(fromHex(v['spki']!));
      final key = RSAPrivateKey.fromDer(fromHex(v['pkcs8']!));
      expect(key.bits, 3072);
      expect(key.publicKey.modulus, pub.modulus);
      const kem = RSAKEM(sha256, secretSize: 16);
      final sent = $rsaKemEncaps(kem, pub, fromHex(v['z']!))!;
      expect(toHex(sent.cipherText), v['ct']);
      expect(sent.sharedSecret.hex(), v['ss']);
      expect(kem.decaps(key, fromHex(v['ct']!)).hex(), v['ss']);
      expect(
          const RSAKEM.kdf2(sha256, secretSize: 16)
              .decaps(key, fromHex(v['ct']!))
              .hex(),
          isNot(v['ss']));
    });

    test('the RSASVE of OpenSSL, with the KDFs of pyca/cryptography', () {
      final keys = rsaKemOpensslKeys.map(
          (bits, hex) => MapEntry(bits, RSAPrivateKey.fromDer(fromHex(hex))));
      int count = 0;
      for (final t in rsaKemOpensslVectors) {
        count++;
        if (count % (onWeb ? 9 : 3) != 0) continue;
        final key = keys[t['bits']]!;
        final hash = hashes[t['sha']]!;
        final size = int.parse(t['size']!);
        final z = fromHex(t['z']!), ct = fromHex(t['ct']!);
        final kem = RSAKEM(hash, secretSize: size);
        final old = RSAKEM.kdf2(hash, secretSize: size);
        final reason = '${t['bits']} ${t['sha']} $size';
        final a = $rsaKemEncaps(kem, key.publicKey, z)!;
        final b = $rsaKemEncaps(old, key.publicKey, z)!;
        expect(toHex(a.cipherText), t['ct'], reason: reason);
        expect(toHex(b.cipherText), t['ct'], reason: reason);
        expect(a.sharedSecret.hex(), t['kdf3'], reason: reason);
        expect(b.sharedSecret.hex(), t['kdf2'], reason: reason);
        expect(kem.decaps(key, ct).hex(), t['kdf3'], reason: reason);
        expect(old.decaps(key, ct).hex(), t['kdf2'], reason: reason);
      }
      expect(count, 108);
    }, timeout: const Timeout.factor(8));
  });
}
