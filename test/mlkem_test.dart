// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart' show HashDigest, Shake128, sha256;
import 'package:cipherlib/src/mlkem.dart'
    show
        $encapsInternal,
        $polyCompress4,
        $polyCompress5,
        $polyDecompress4,
        $polyDecompress5,
        $polyFromBytes,
        $polyFromMsg,
        $polyToBytes,
        $polyToMsg,
        $rejUniform,
        $vecCompress10,
        $vecCompress11,
        $vecDecompress10,
        $vecDecompress11;
import 'package:test/test.dart';

import 'utils.dart';

import 'fixtures/mlkem_decaps_vectors.dart';
import 'fixtures/mlkem_encaps_vectors.dart';
import 'fixtures/mlkem_keygen_vectors.dart';
import 'fixtures/mlkem_wycheproof_vectors.dart';

final kem512 = MLKEM.kem512();
final kem768 = MLKEM.kem768();
final kem1024 = MLKEM.kem1024();
final levels = [kem512, kem768, kem1024];

final keygenVectors = {
  kem512: mlkemKeygen512Vectors,
  kem768: mlkemKeygen768Vectors,
  kem1024: mlkemKeygen1024Vectors,
};
final encapsVectors = {
  kem512: mlkemEncaps512Vectors,
  kem768: mlkemEncaps768Vectors,
  kem1024: mlkemEncaps1024Vectors,
};
final ekCheckVectors = {
  kem512: mlkemEkCheck512Vectors,
  kem768: mlkemEkCheck768Vectors,
  kem1024: mlkemEkCheck1024Vectors,
};
final decapsVectors = {
  kem512: mlkemDecaps512Vectors,
  kem768: mlkemDecaps768Vectors,
  kem1024: mlkemDecaps1024Vectors,
};
final strcmpVectors = {
  kem512: mlkemStrcmp512Vector,
  kem768: mlkemStrcmp768Vector,
  kem1024: mlkemStrcmp1024Vector,
};
final bySet = {'512': kem512, '768': kem768, '1024': kem1024};

/// The accumulated test of Go's crypto/mlkem: [n] tests of [kem] whose
/// inputs, d || z, m and a random cipher text, come from one SHAKE-128
/// stream of the empty string, and whose outputs, ek, the cipher text and
/// secret of encaps, and the secret of decaps of the random cipher text, go
/// into another. Returns 32 bytes of the second stream in hex.
String accumulated(MLKEM kem, int n) {
  final per = 96 + kem.cipherTextSize;
  final input = Shake128(per * n).convert(const <int>[]).bytes;
  final output = const Shake128(32).createSink();
  for (int i = 0, p = 0; i < n; ++i, p += per) {
    final keys = kem.keygen(seed: Uint8List.sublistView(input, p, p + 64));
    final dk = keys.decapsulationKey;
    final m = Uint8List.sublistView(input, p + 64, p + 96);
    final enc = $encapsInternal(kem, keys.encapsulationKey, m);
    if (!kem.decaps(dk, enc.cipherText).isEqual(enc.sharedSecret)) {
      return 'decaps gave another secret in test $i';
    }
    final c = Uint8List.sublistView(input, p + 96, p + per);
    output
      ..add(keys.encapsulationKey)
      ..add(enc.cipherText)
      ..add(enc.sharedSecret.bytes)
      ..add(kem.decaps(dk, c).bytes);
  }
  return output.digest().hex();
}

/// The hashes of [accumulated] by its number of tests, from kyber-py 1.2.0
/// (FIPS 203). Go's mlkem_test.go gives the same two for ML-KEM-768 at
/// 10 000 tests and, with 1114b1b6..., at 100.
const accumulatedHashes = {
  'ML-KEM-512': {
    1000: '1f52919e618f26d802b33dacdc8e0a18005e5e40ebbd473e85faf97f599a2b05',
    10000: 'e0112db334d4240ca6feed5b0beab1318925edd4ff7d840c2ebe6d61971fc14c',
  },
  'ML-KEM-768': {
    1000: '78d7c03e462a9b629602564d7a25a61fe1082beaea54b3b6d13d3d7bea50b43d',
    10000: '8a518cc63da366322a8e7a818c7a0d63483cb3528d34a4cf42f35d5ad73f22fc',
  },
  'ML-KEM-1024': {
    1000: '070478698bfcade6270900c5b7249235ac3873ef2ab94913e059b3913ee809cb',
    10000: 'f1a3925c9cf8538bb104c56efb2f5ecb74cc3df25087460b73f6c873e96bcb6a',
  },
};

/// Whether the tests run on the web, where [accumulated] runs 1000 tests
/// (3 to 7 seconds on node and wasm) instead of 10 000.
const isWeb = bool.fromEnvironment('dart.library.js_interop');

void main() {
  group('ML-KEM parameters', () {
    test('name', () {
      expect(kem512.name, 'ML-KEM-512');
      expect(kem768.name, 'ML-KEM-768');
      expect(kem1024.name, 'ML-KEM-1024');
    });

    test('parameter sizes', () {
      expect([for (final kem in levels) kem.encapsulationKeySize],
          equals([800, 1184, 1568]));
      expect([for (final kem in levels) kem.decapsulationKeySize],
          equals([1632, 2400, 3168]));
      expect([for (final kem in levels) kem.cipherTextSize],
          equals([768, 1088, 1568]));
      expect([for (final kem in levels) kem.sharedSecretSize],
          equals([32, 32, 32]));
      expect([for (final kem in levels) kem.seedSize], equals([64, 64, 64]));
    });

    test('encaps modulus check (FIPS 203, section 7.2)', () {
      // source: NIST ACVP encapsulationKeyCheck VAL vectors; the failing
      // keys have "noisy linear system values too large". These vectors are
      // all over-length, so they are rejected by the length half of the
      // section 7.2 input check; see the coefficient case below for the
      // modulus half.
      for (final kem in levels) {
        for (final tc in ekCheckVectors[kem]!) {
          final ek = fromHex(tc['ek']!);
          if (tc['passed'] == 'true') {
            expect(() => kem.encaps(ek), returnsNormally,
                reason: '${kem.name} tcId: ${tc['tcId']}');
          } else {
            expect(
                () => kem.encaps(ek),
                throwsWith<ArgumentError>(
                    'Invalid argument (encapsulationKey): length must be ${kem.encapsulationKeySize} bytes: ${ek.length}'),
                reason: '${kem.name} tcId: ${tc['tcId']}');
          }
        }
      }
    });

    test('keygen without seed produces random key pairs', () {
      final a = kem512.keygen();
      final b = kem512.keygen();
      expect(a.encapsulationKey, isNot(equals(b.encapsulationKey)));
      expect(a.decapsulationKey, isNot(equals(b.decapsulationKey)));
    });

    test('keygen does not modify the seed buffer', () {
      final seed = Uint8List.fromList(List.filled(64, 7));
      kem768.keygen(seed: seed);
      expect(seed, equals(List.filled(64, 7)));
    });
  });

  group('ML-KEM known answers', () {
    test('ACVP key generation', () {
      // source: NIST ACVP-Server ML-KEM-keyGen-FIPS203 AFT vectors
      // (see fixtures/mlkem_keygen_vectors.dart)
      for (final kem in levels) {
        for (final tc in keygenVectors[kem]!) {
          // KeyGen_internal(d, z) is keygen with seed = d || z
          final d = fromHex(tc['d']!);
          final z = fromHex(tc['z']!);
          final keys = kem.keygen(seed: [...d, ...z]);
          expect(toHex(keys.encapsulationKey), equalsIgnoringCase(tc['ek']!),
              reason: '${kem.name} tcId: ${tc['tcId']} (ek)');
          expect(toHex(keys.decapsulationKey), equalsIgnoringCase(tc['dk']!),
              reason: '${kem.name} tcId: ${tc['tcId']} (dk)');
        }
      }
    });
    test('ACVP encapsulation, chained with decapsulation', () {
      // source: NIST ACVP-Server ML-KEM-encapDecap-FIPS203 AFT vectors
      // (see fixtures/mlkem_encaps_vectors.dart)
      for (final kem in levels) {
        for (final tc in encapsVectors[kem]!) {
          final ek = fromHex(tc['ek']!);
          final m = fromHex(tc['m']!);
          final enc = $encapsInternal(kem, ek, m);
          expect(toHex(enc.cipherText), equalsIgnoringCase(tc['c']!),
              reason: '${kem.name} tcId: ${tc['tcId']} (c)');
          expect(enc.sharedSecret.hex(), equalsIgnoringCase(tc['k']!),
              reason: '${kem.name} tcId: ${tc['tcId']} (k)');
          final ss = kem.decaps(fromHex(tc['dk']!), enc.cipherText);
          expect(ss.hex(), equalsIgnoringCase(tc['k']!),
              reason: '${kem.name} tcId: ${tc['tcId']} (decaps)');
        }
      }
    });
    test('ACVP decapsulation, including implicit rejection', () {
      // source: NIST ACVP-Server ML-KEM-encapDecap-FIPS203 VAL vectors;
      // the "modified ciphertext" cases carry the official expected output
      // of the implicit rejection path (see fixtures/mlkem_decaps_vectors.dart)
      for (final kem in levels) {
        for (final tc in decapsVectors[kem]!) {
          final dk = fromHex(tc['dk']!);
          final c = fromHex(tc['c']!);
          final ss = kem.decaps(dk, c);
          expect(ss.hex(), equalsIgnoringCase(tc['k']!),
              reason: '${kem.name} tcId: ${tc['tcId']} (${tc['reason']})');
        }
      }
    });
    test('CCTV strcmp decapsulation', () {
      // source: C2SP/CCTV strcmp vectors; the re-encrypted ciphertext
      // comparison contains early zero bytes
      // (see fixtures/mlkem_decaps_vectors.dart)
      for (final kem in levels) {
        final tc = strcmpVectors[kem]!;
        final ss = kem.decaps(fromHex(tc['dk']!), fromHex(tc['c']!));
        expect(ss.hex(), equalsIgnoringCase(tc['k']!), reason: kem.name);
      }
    });
    // source: TestAccumulated of Go's crypto/mlkem
    // (https://github.com/golang/go/blob/master/src/crypto/mlkem/mlkem_test.go),
    // after C2SP/CCTV's accumulated vectors, whose published hashes predate
    // FIPS 203 and also hash dk; kyber-py
    // (https://github.com/GiacomoPope/kyber-py) gives the hashes for every
    // parameter set. Thousands of keys, messages and cipher texts reach edge
    // cases that no single vector targets.
    for (final kem in levels) {
      test('accumulated, ${kem.name}', () {
        const n = isWeb ? 1000 : 10000;
        expect(accumulated(kem, n), accumulatedHashes[kem.name]![n]);
      });
    }
  });

  // source: Project Wycheproof's ML-KEM files, a sample of each kind of
  // case (see fixtures/mlkem_wycheproof_vectors.dart): matrices with
  // frequent rejections, zeros or large entries, a zero secret or error,
  // changed and random cipher texts, and keys or inputs it must refuse
  group('ML-KEM Wycheproof', () {
    String reason(Map<String, Object> tc) =>
        'ML-KEM-${tc['set']} tcId: ${tc['tcId']} ${tc['comment']}';
    String sha(List<int> data) => toHex(sha256.convert(data).bytes);

    test('key generation from a seed, then decapsulation', () {
      for (final tc in mlkemWycheproofTests) {
        final kem = bySet[tc['set']]!;
        final seed = fromHex(tc['seed'] as String);
        final c = fromHex(tc['c'] as String);
        if (tc['result'] == 'invalid') {
          expect(() => kem.decaps(kem.keygen(seed: seed).decapsulationKey, c),
              throwsArgumentError,
              reason: reason(tc));
          continue;
        }
        final keys = kem.keygen(seed: seed);
        expect(sha(keys.encapsulationKey), tc['ekSha256'], reason: reason(tc));
        expect(kem.decaps(keys.decapsulationKey, c).hex(), tc['K'],
            reason: reason(tc));
      }
    });
    test('encapsulation', () {
      for (final tc in mlkemWycheproofEncapsTests) {
        final kem = bySet[tc['set']]!;
        final ek = fromHex(tc['ek'] as String);
        final m = fromHex(tc['m'] as String);
        if (tc['result'] == 'invalid') {
          expect(() => $encapsInternal(kem, ek, m), throwsArgumentError,
              reason: reason(tc));
          continue;
        }
        final enc = $encapsInternal(kem, ek, m);
        expect(sha(enc.cipherText), tc['cSha256'], reason: reason(tc));
        expect(enc.sharedSecret.hex(), tc['K'], reason: reason(tc));
      }
    });
    test('key generation from a seed', () {
      for (final tc in mlkemWycheproofKeygenTests) {
        final kem = bySet[tc['set']]!;
        final keys = kem.keygen(seed: fromHex(tc['seed'] as String));
        expect(sha(keys.encapsulationKey), tc['ekSha256'], reason: reason(tc));
        expect(sha(keys.decapsulationKey), tc['dkSha256'], reason: reason(tc));
      }
    });
    test('decapsulation with an expanded key', () {
      for (final tc in mlkemWycheproofDecapsTests) {
        final kem = bySet[tc['set']]!;
        final dk = fromHex(tc['dk'] as String);
        final c = fromHex(tc['c'] as String);
        if (tc['result'] == 'invalid') {
          expect(() => kem.decaps(dk, c), throwsArgumentError,
              reason: reason(tc));
          continue;
        }
        expect(kem.decaps(dk, c).hex(), tc['K'], reason: reason(tc));
      }
    });
  });

  group('ML-KEM round trip', () {
    test('rejection sampling continues across any number of XOF blocks', () {
      // SampleNTT needs more than the usual 3 XOF blocks with probability
      // ~2^-38 per call (see C2SP/CCTV), which no fixed vector for the final
      // FIPS 203 exists for; this exercises the block continuation directly.
      final r = Int16List(256);
      final junk = Uint8List(168); // 0xFF bytes encode 4095 >= q: rejected
      junk.fillRange(0, 168, 0xFF);
      final good = Uint8List(168); // zero bytes encode 0 < q: accepted
      int ctr = 0;
      for (int block = 0; block < 5; block++) {
        ctr = $rejUniform(r, 0, ctr, junk, 168);
        expect(ctr, 0, reason: '[block: $block]');
      }
      ctr = $rejUniform(r, 0, ctr, good, 168);
      expect(ctr, 112); // 2 coefficients per 3 bytes
      ctr = $rejUniform(r, 0, ctr, good, 168);
      expect(ctr, 224);
      ctr = $rejUniform(r, 0, ctr, good, 168);
      expect(ctr, 256); // stops at 256 even with input to spare
    });
    test('rejection sampling keeps 3328 and drops 3329 at every position', () {
      // FIPS 203 Algorithm 7 keeps a 12-bit value d when d < q. A block of
      // 112 values of 3328 fills 112 coefficients; one of 3329 fills none,
      // from coefficient 0 and from 200, where the last 56 take the path
      // that reads one value at a time.
      Uint8List block(int d) {
        final b = Uint8List(168);
        for (int p = 0; p < 168; p += 3) {
          b[p] = d & 0xFF;
          b[p + 1] = (d >> 8) | ((d & 0xF) << 4);
          b[p + 2] = d >> 4;
        }
        return b;
      }

      for (final start in [0, 200]) {
        final r = Int16List(256);
        expect($rejUniform(r, 0, start, block(3329), 168), start,
            reason: 'from $start');
        final end = start + 112 < 256 ? start + 112 : 256;
        expect($rejUniform(r, 0, start, block(3328), 168), end,
            reason: 'from $start');
        expect(r.sublist(start, end), everyElement(3328),
            reason: 'from $start');
      }
    });
    test('keygen -> encaps -> decaps round trip', () {
      for (final kem in levels) {
        for (int j = 0; j < 10; ++j) {
          final keys = kem.keygen();
          final enc = kem.encaps(keys.encapsulationKey);
          final ss = kem.decaps(keys.decapsulationKey, enc.cipherText);
          expect(ss.isEqual(enc.sharedSecret), isTrue,
              reason: '${kem.name} [iter: $j]');
        }
      }
    });
    test('same seed produces identical key pairs', () {
      for (final kem in levels) {
        final seed = List.generate(64, (i) => i);
        final a = kem.keygen(seed: seed);
        final b = kem.keygen(seed: seed);
        expect(a.encapsulationKey, equals(b.encapsulationKey),
            reason: kem.name);
        expect(a.decapsulationKey, equals(b.decapsulationKey),
            reason: kem.name);
      }
    });
    test('same (ek, m) produces identical encapsulation', () {
      final keys = kem768.keygen();
      final m = List.generate(32, (i) => 32 - i);
      final a = $encapsInternal(kem768, keys.encapsulationKey, m);
      final b = $encapsInternal(kem768, keys.encapsulationKey, m);
      expect(a.cipherText, equals(b.cipherText));
      expect(a.sharedSecret.isEqual(b.sharedSecret), isTrue);
    });
    test('random encapsulations produce different secrets', () {
      final keys = kem768.keygen();
      final a = kem768.encaps(keys.encapsulationKey);
      final b = kem768.encaps(keys.encapsulationKey);
      expect(a.cipherText, isNot(equals(b.cipherText)));
      expect(a.sharedSecret.isEqual(b.sharedSecret), isFalse);
    });
    test('tampered cipher text is implicitly rejected', () {
      for (final kem in levels) {
        final keys = kem.keygen();
        final enc = kem.encaps(keys.encapsulationKey);
        for (final at in [0, kem.cipherTextSize >> 1, kem.cipherTextSize - 1]) {
          final bad = Uint8List.fromList(enc.cipherText);
          bad[at] ^= 0xFF;
          late HashDigest ss;
          expect(() => ss = kem.decaps(keys.decapsulationKey, bad),
              returnsNormally,
              reason: '${kem.name} [byte: $at]');
          expect(ss.isEqual(enc.sharedSecret), isFalse,
              reason: '${kem.name} [byte: $at]');
        }
      }
    });
    test('decapsulation with a different key of the same level', () {
      final alice = kem512.keygen();
      final mallory = kem512.keygen();
      final enc = kem512.encaps(alice.encapsulationKey);
      late HashDigest ss;
      expect(() => ss = kem512.decaps(mallory.decapsulationKey, enc.cipherText),
          returnsNormally);
      expect(ss.isEqual(enc.sharedSecret), isFalse);
    });
  });

  group('ML-KEM serialization', () {
    // Circular (mod q) distance between two coefficients.
    int cdist(int a, int b) {
      final d = ((a - b) % 3329 + 3329) % 3329;
      return d < 3329 - d ? d : 3329 - d;
    }

    // Sweeps every residue 0..q-1 through a 256-coefficient pack/unpack round
    // trip and checks the FIPS 203 (Section 4.2.1) compression error bound:
    // Decompress(Compress_d(x)) differs from x by at most ceil(q / 2^(d+1)).
    // A [bound] of 0 means the transform must be lossless. Exercises the
    // compress/decompress twins (arith_64bit / arith_32bit) directly, so it
    // runs on both the VM and node.
    void sweep(
      int byteLength,
      void Function(Int16List orig, Uint8List bytes) pack,
      void Function(Uint8List bytes, Int16List out) unpack,
      int bound,
    ) {
      final orig = Int16List(256);
      final out = Int16List(256);
      final bytes = Uint8List(byteLength);
      var maxErr = 0;
      for (var base = 0; base < 3329; base += 256) {
        for (var i = 0; i < 256; ++i) {
          orig[i] = (base + i) % 3329;
        }
        pack(orig, bytes);
        unpack(bytes, out);
        for (var i = 0; i < 256; ++i) {
          final e = cdist(orig[i], out[i]);
          if (e > maxErr) maxErr = e;
          expect(e, lessThanOrEqualTo(bound),
              reason: 'x=${orig[i]} -> ${out[i]}');
        }
      }
      // Guard against a transform that is trivially lossless (a broken
      // compressor acting as identity): a lossy variant must actually lose
      // precision and reach its bound.
      if (bound == 0) {
        expect(maxErr, 0);
      } else {
        expect(maxErr, inInclusiveRange(1, bound));
      }
    }

    test('ByteEncode12/ByteDecode12 is lossless over 0..q-1', () {
      sweep(384, (o, b) => $polyToBytes(b, o),
          (b, out) => $polyFromBytes(out, b, 0), 0);
    });
    test('Compress/Decompress d=4 within the error bound', () {
      // ceil(3329 / 2^5) = 105
      sweep(128, (o, b) => $polyCompress4(b, 0, o),
          (b, out) => $polyDecompress4(out, b, 0), 105);
    });
    test('Compress/Decompress d=5 within the error bound', () {
      // ceil(3329 / 2^6) = 53
      sweep(160, (o, b) => $polyCompress5(b, 0, o),
          (b, out) => $polyDecompress5(out, b, 0), 53);
    });
    test('Compress/Decompress d=10 within the error bound', () {
      // ceil(3329 / 2^11) = 2
      sweep(320, (o, b) => $vecCompress10(b, o),
          (b, out) => $vecDecompress10(out, b), 2);
    });
    test('Compress/Decompress d=11 within the error bound', () {
      // ceil(3329 / 2^12) = 1
      sweep(352, (o, b) => $vecCompress11(b, o),
          (b, out) => $vecDecompress11(out, b), 1);
    });
    // FIPS 203 Algorithm 5, ByteEncode_d: the d low bits of each value,
    // least significant first, packed into bytes least significant bit first.
    Uint8List byteEncode(List<int> values, int d) {
      final out = Uint8List(values.length * d >> 3);
      for (int i = 0; i < values.length; ++i) {
        for (int j = 0; j < d; ++j) {
          final bit = i * d + j;
          out[bit >> 3] |= ((values[i] >> j) & 1) << (bit & 7);
        }
      }
      return out;
    }

    // FIPS 203 section 4.2.1: x * 2^d / q and y * q / 2^d rounded to the
    // nearest integer, ties up. q is odd, so Compress_d has no ties.
    int compress(int x, int d) =>
        (((x % 3329) << (d + 1)) + 3329) ~/ 6658 % (1 << d);
    int decompress(int y, int d) => (3329 * y + (1 << (d - 1))) >> d;

    test('ByteEncode_12 and Compress_d of every residue', () {
      // the centered residues, as Barrett reduction leaves them
      final poly = Int16List(256);
      final out = Uint8List(384);
      for (int base = 0; base < 3329; base += 256) {
        for (int i = 0; i < 256; ++i) {
          poly[i] = (base + i) % 3329 - 1664;
        }
        List<int> c(int d) => [for (final x in poly) compress(x, d)];
        final reason = 'from ${poly[0]}';
        $polyToBytes(out, poly);
        expect(out, byteEncode([for (final x in poly) x % 3329], 12),
            reason: reason);
        $polyToMsg(out, poly);
        expect(out.sublist(0, 32), byteEncode(c(1), 1), reason: reason);
        $polyCompress4(out, 0, poly);
        expect(out.sublist(0, 128), byteEncode(c(4), 4), reason: reason);
        $polyCompress5(out, 0, poly);
        expect(out.sublist(0, 160), byteEncode(c(5), 5), reason: reason);
        $vecCompress10(out, poly);
        expect(out.sublist(0, 320), byteEncode(c(10), 10), reason: reason);
        $vecCompress11(out, poly);
        expect(out.sublist(0, 352), byteEncode(c(11), 11), reason: reason);
      }
    });

    test('ByteDecode_12 and Decompress_d of every value', () {
      final poly = Int16List(256);
      // ByteDecode_12 keeps values from 3329 to 4095, as the reference does,
      // which only a decapsulation key can hold: they are congruent mod q
      for (int base = 0; base < 4096; base += 256) {
        final values = [for (int i = 0; i < 256; ++i) base + i];
        $polyFromBytes(poly, byteEncode(values, 12), 0);
        expect(poly, values, reason: 'from $base');
      }
      for (final d in [1, 4, 5, 10, 11]) {
        for (int base = 0; base < 1 << d; base += 256) {
          final values = [for (int i = 0; i < 256; ++i) (base + i) % (1 << d)];
          final bytes = byteEncode(values, d);
          switch (d) {
            case 1:
              $polyFromMsg(poly, bytes);
            case 4:
              $polyDecompress4(poly, bytes, 0);
            case 5:
              $polyDecompress5(poly, bytes, 0);
            case 10:
              $vecDecompress10(poly, bytes);
            default:
              $vecDecompress11(poly, bytes);
          }
          expect(poly, [for (final y in values) decompress(y, d)],
              reason: 'd = $d from $base');
        }
      }
    });

    test('poly message encode/decode round trip', () {
      // FIPS 203 Compress_1 / Decompress_1: a bit maps to 0 or 1665 and back.
      final poly = Int16List(256);
      final out = Uint8List(32);
      for (final msg in <List<int>>[
        List.filled(32, 0),
        List.filled(32, 0xFF),
        List.generate(32, (i) => (i * 37) & 0xFF),
        List.generate(32, (i) => (i * i * 91 + 13) & 0xFF),
      ]) {
        final m = Uint8List.fromList(msg);
        $polyFromMsg(poly, m);
        $polyToMsg(out, poly);
        expect(out, equals(m), reason: toHex(m));
      }
    });
  });

  group('ML-KEM rejection', () {
    test('The seed should be 64 bytes', () {
      for (int i = 0; i < 100; ++i) {
        void cb() => kem512.keygen(seed: Uint8List(i));
        if (i == 64) {
          expect(() => cb(), returnsNormally, reason: 'length: $i');
        } else {
          expect(
              cb,
              throwsWith<ArgumentError>(
                  'Invalid argument (seed): length must be 64 bytes: $i'),
              reason: 'length: $i');
        }
      }
    });

    test('The m seed should be 32 bytes', () {
      final ek = kem512.keygen().encapsulationKey;
      expect(() => $encapsInternal(kem512, ek, Uint8List(32)), returnsNormally);
      expect(
          () => $encapsInternal(kem512, ek, Uint8List(31)),
          throwsWith<ArgumentError>(
              'Invalid argument (m): length must be 32 bytes: 31'));
      expect(
          () => $encapsInternal(kem512, ek, Uint8List(33)),
          throwsWith<ArgumentError>(
              'Invalid argument (m): length must be 32 bytes: 33'));
    });

    test('encaps rejects wrong encapsulation key lengths', () {
      for (final kem in levels) {
        final n = kem.encapsulationKeySize;
        expect(
            () => kem.encaps(Uint8List(0)),
            throwsWith<ArgumentError>(
                'Invalid argument (encapsulationKey): length must be $n bytes: 0'),
            reason: '${kem.name} length: 0');
        expect(
            () => kem.encaps(Uint8List(n - 1)),
            throwsWith<ArgumentError>(
                'Invalid argument (encapsulationKey): length must be $n bytes: ${n - 1}'),
            reason: '${kem.name} length: ${n - 1}');
        expect(
            () => kem.encaps(Uint8List(n + 1)),
            throwsWith<ArgumentError>(
                'Invalid argument (encapsulationKey): length must be $n bytes: ${n + 1}'),
            reason: '${kem.name} length: ${n + 1}');
      }
    });

    test('decaps rejects wrong decapsulation key or cipher text lengths', () {
      for (final kem in levels) {
        final keys = kem.keygen();
        final enc = kem.encaps(keys.encapsulationKey);
        final dk = keys.decapsulationKey;
        final ct = enc.cipherText;
        expect(() => kem.decaps(dk, ct), returnsNormally);
        expect(
            () => kem.decaps(dk.sublist(1), ct),
            throwsWith<ArgumentError>(
                'Invalid argument (decapsulationKey): length must be ${dk.length} bytes: ${dk.length - 1}'),
            reason: '${kem.name} short dk');
        expect(
            () => kem.decaps(dk, ct.sublist(1)),
            throwsWith<ArgumentError>(
                'Invalid argument (cipherText): length must be ${ct.length} bytes: ${ct.length - 1}'),
            reason: '${kem.name} short ct');
        expect(
            () => kem.decaps(ct, dk),
            throwsWith<ArgumentError>(
                'Invalid argument (decapsulationKey): length must be ${dk.length} bytes: ${ct.length}'),
            reason: '${kem.name} swapped arguments');
      }
    });

    // The encodings read the copies without bounds checks on the VM, so a
    // copy shorter than the length checked must be refused, not read past
    test('a key or cipher text that shrinks after its length check is refused',
        () {
      for (final kem in levels) {
        final keys = kem.keygen(seed: Uint8List(64));
        final ek = keys.encapsulationKey, dk = keys.decapsulationKey;
        final ct = kem.encaps(ek).cipherText;
        final e = ek.length, d = dk.length, c = ct.length;
        expect(
            () => kem.encaps(ShrinkingList(ek, e ~/ 2)),
            throwsWith<ArgumentError>(
                'Invalid argument (encapsulationKey): length must be $e bytes: ${e ~/ 2}'),
            reason: '${kem.name} ek');
        expect(
            () => kem.decaps(ShrinkingList(dk, d ~/ 2), ct),
            throwsWith<ArgumentError>(
                'Invalid argument (decapsulationKey): length must be $d bytes: ${d ~/ 2}'),
            reason: '${kem.name} dk');
        expect(
            () => kem.decaps(dk, ShrinkingList(ct, c - 1)),
            throwsWith<ArgumentError>(
                'Invalid argument (cipherText): length must be $c bytes: ${c - 1}'),
            reason: '${kem.name} ct');
      }
    });

    test('decaps rejects keys and cipher texts across levels', () {
      final keys = kem768.keygen();
      final enc = kem768.encaps(keys.encapsulationKey);
      expect(
          () => kem512.decaps(keys.decapsulationKey, enc.cipherText),
          throwsWith<ArgumentError>(
              'Invalid argument (decapsulationKey): length must be 1632 bytes: 2400'));
      expect(
          () => kem1024.decaps(keys.decapsulationKey, enc.cipherText),
          throwsWith<ArgumentError>(
              'Invalid argument (decapsulationKey): length must be 3168 bytes: 2400'));
      expect(
          () => kem512.encaps(keys.encapsulationKey),
          throwsWith<ArgumentError>(
              'Invalid argument (encapsulationKey): length must be 800 bytes: 1184'));
    });

    test('decaps rejects a key that fails the hash check (FIPS 203, 7.3)', () {
      for (final kem in levels) {
        final k = kem.k;
        final keys = kem.keygen();
        final enc = kem.encaps(keys.encapsulationKey);
        // dk = dk_PKE || ek || H(ek) || z: flip one bit at each end of ek
        // and of the stored hash
        for (final at in [384 * k, 768 * k + 31, 768 * k + 32, 768 * k + 63]) {
          final dk = Uint8List.fromList(keys.decapsulationKey);
          dk[at] ^= 1;
          expect(
              () => kem.decaps(dk, enc.cipherText),
              throwsWith<ArgumentError>(
                  'Invalid argument(s) (decapsulationKey): hash check failed'),
              reason: '${kem.name} [byte: $at]');
        }
        // dk_PKE is outside the hash: a change there is implicit rejection
        final dk = Uint8List.fromList(keys.decapsulationKey);
        dk[0] ^= 1;
        expect(
            kem.decaps(dk, enc.cipherText).isEqual(enc.sharedSecret), isFalse,
            reason: kem.name);
      }
    });

    test('encaps rejects a coefficient >= q (FIPS 203, section 7.2)', () {
      // The ACVP encapsulationKeyCheck fail vectors are all over-length, so
      // none exercise the coefficient modulus check on a correctly sized key.
      // Corrupt a valid key so its first 12-bit coefficient is 0xFFF (4095,
      // which is >= q = 3329) to reach that check directly.
      for (final kem in levels) {
        final ek = Uint8List.fromList(kem.keygen().encapsulationKey);
        ek[0] = 0xFF;
        ek[1] = 0xFF; // coeff0 = (0xFF | (0xFF << 8)) & 0xFFF = 0xFFF
        expect(
            () => kem.encaps(ek),
            throwsWith<ArgumentError>(
                'Invalid argument(s) (encapsulationKey): modulus check failed'),
            reason: kem.name);
      }
    });

    test('encaps refuses 3329 and keeps 3328 at either place of a pair', () {
      // FIPS 203, section 7.2: every coefficient of ek must be below q. The
      // 12-bit coefficient i of ByteEncode_12 is at bit 12i.
      void setCoefficient(Uint8List ek, int i, int d) {
        final p = 3 * (i >> 1);
        if (i.isEven) {
          ek[p] = d & 0xFF;
          ek[p + 1] = (ek[p + 1] & 0xF0) | (d >> 8);
        } else {
          ek[p + 1] = (ek[p + 1] & 0x0F) | ((d & 0xF) << 4);
          ek[p + 2] = d >> 4;
        }
      }

      for (final kem in levels) {
        final valid = kem.keygen(seed: Uint8List(64)).encapsulationKey;
        for (final i in [0, 1, (kem.k << 8) - 2, (kem.k << 8) - 1]) {
          final ek = Uint8List.fromList(valid);
          setCoefficient(ek, i, 3328);
          expect(() => kem.encaps(ek), returnsNormally,
              reason: '${kem.name}, 3328 at $i');
          setCoefficient(ek, i, 3329);
          expect(
              () => kem.encaps(ek),
              throwsWith<ArgumentError>(
                  'Invalid argument(s) (encapsulationKey): modulus check failed'),
              reason: '${kem.name}, 3329 at $i');
        }
      }
    });
  });
}
