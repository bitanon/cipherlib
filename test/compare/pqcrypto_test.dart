// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// Every pqcrypto version requires Dart SDK 3.10+, so on the 3.0 floor pub
// cannot resolve `pqcrypto: any` and this file cannot compile. The generic
// `stable-only` tag lets CI exclude it (`-x stable-only`) on non-stable SDKs,
// where the file is skipped at the parse phase before it is ever compiled.
@Tags(['stable-only'])
library;

import 'dart:typed_data' show Uint8List;

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart' show sha256, sha384, sha512;
import 'package:cipherlib/random.dart';
import 'package:cipherlib/src/mldsa.dart' show $hashMldsaSign, $mldsaSign;
import 'package:cipherlib/src/mlkem.dart' show $encapsInternal;
import 'package:pqcrypto/pqcrypto.dart' as pqc;
import 'package:test/test.dart';

final levels = {
  MLKEM.kem512(): pqc.PqcKem.kyber512,
  MLKEM.kem768(): pqc.PqcKem.kyber768,
  MLKEM.kem1024(): pqc.PqcKem.kyber1024,
};

final dsaLevels = {
  const MLDSA.dsa44(deterministic: true): pqc.DilithiumParams.mlDsa44,
  const MLDSA.dsa65(deterministic: true): pqc.DilithiumParams.mlDsa65,
  const MLDSA.dsa87(deterministic: true): pqc.DilithiumParams.mlDsa87,
};

// pqcrypto's HashML-DSA pre-hashes with one hash a set: SHA-256 for
// ML-DSA-44, SHA-384 for ML-DSA-65 and SHA-512 for ML-DSA-87
final hashDsaLevels = {
  const HashMLDSA.dsa44(sha256, deterministic: true):
      pqc.DilithiumParams.mlDsa44,
  const HashMLDSA.dsa65(sha384, deterministic: true):
      pqc.DilithiumParams.mlDsa65,
  const HashMLDSA.dsa87(sha512, deterministic: true):
      pqc.DilithiumParams.mlDsa87,
};

void main() {
  group('ML-KEM', () {
    test('pqcrypto: key generation from the same seed', () {
      levels.forEach((kem, other) {
        for (int i = 0; i < 10; ++i) {
          final seed = randomBytes(64);
          final keys = kem.keygen(seed: seed);
          final (ek, dk) = other.generateKeyPair(seed);
          expect(toHex(ek), toHex(keys.encapsulationKey),
              reason: '${kem.name} ek [round: $i]');
          expect(toHex(dk), toHex(keys.decapsulationKey),
              reason: '${kem.name} dk [round: $i]');
        }
      });
    });
    test('pqcrypto: encapsulation from the same (ek, m)', () {
      levels.forEach((kem, other) {
        for (int i = 0; i < 10; ++i) {
          final keys = kem.keygen();
          final m = randomBytes(32);
          final enc = $encapsInternal(kem, keys.encapsulationKey, m);
          final (ct, ss) = other.encapsulate(keys.encapsulationKey, m);
          expect(toHex(ct), toHex(enc.cipherText),
              reason: '${kem.name} ct [round: $i]');
          expect(enc.sharedSecret.isEqual(ss), isTrue,
              reason: '${kem.name} ss [round: $i]');
        }
      });
    });
    test('pqcrypto: cross decapsulation', () {
      levels.forEach((kem, other) {
        for (int i = 0; i < 10; ++i) {
          final keys = kem.keygen();
          final enc = kem.encaps(keys.encapsulationKey);
          final ss = other.decapsulate(keys.decapsulationKey, enc.cipherText);
          expect(enc.sharedSecret.isEqual(ss), isTrue,
              reason: '${kem.name} [round: $i]');
        }
      });
    });
    test('pqcrypto: implicit rejection of a tampered cipher text', () {
      levels.forEach((kem, other) {
        for (int i = 0; i < 10; ++i) {
          final keys = kem.keygen();
          final enc = kem.encaps(keys.encapsulationKey);
          final bad = Uint8List.fromList(enc.cipherText);
          bad[i % bad.length] ^= 0xFF;
          // both must derive the same rejection secret J(z || ct)
          final r1 = kem.decaps(keys.decapsulationKey, bad);
          final r2 = other.decapsulate(keys.decapsulationKey, bad);
          expect(r1.isEqual(r2), isTrue, reason: '${kem.name} [round: $i]');
          expect(r1.isEqual(enc.sharedSecret), isFalse,
              reason: '${kem.name} [round: $i]');
        }
      });
    }, tags: ['vm-only']);
  });

  group('ML-DSA', () {
    test('pqcrypto: key generation from the same seed', () {
      dsaLevels.forEach((dsa, params) {
        for (int i = 0; i < 10; ++i) {
          final seed = randomBytes(32);
          final keys = dsa.keygen(seed: seed);
          final (pk, sk) = pqc.MlDsa.generateKeyPairSeeded(params, seed);
          expect(toHex(keys.publicKey), toHex(pk),
              reason: '${dsa.name} pk [round: $i]');
          expect(toHex(keys.privateKey), toHex(sk),
              reason: '${dsa.name} sk [round: $i]');
        }
      });
    });
    test('pqcrypto: the same signature from the same rnd', () {
      dsaLevels.forEach((dsa, params) {
        final keys = dsa.keygen();
        for (int i = 0; i < 10; ++i) {
          final message = randomBytes(i * 37);
          final context = randomBytes(i * 28);
          final rnd = randomBytes(32);
          expect(
              toHex(dsa.sign(keys.privateKey, message, context: context)),
              toHex(pqc.MlDsa.signDeterministic(
                  keys.privateKey, message, params,
                  ctx: context)),
              reason: '${dsa.name} deterministic [round: $i]');
          expect(
              toHex($mldsaSign(dsa, keys.privateKey, message, rnd,
                  context: context)),
              toHex(pqc.MlDsa.sign(keys.privateKey, message, params,
                  ctx: context, rnd: rnd)),
              reason: '${dsa.name} hedged [round: $i]');
        }
      });
    });
    test('pqcrypto: cross verification', () {
      dsaLevels.forEach((dsa, params) {
        final keys = dsa.keygen();
        for (int i = 0; i < 10; ++i) {
          final message = randomBytes(i * 41);
          final context = randomBytes(i * 3);
          // both hedged
          final ours = $mldsaSign(
              dsa, keys.privateKey, message, randomBytes(32),
              context: context);
          final theirs =
              pqc.MlDsa.sign(keys.privateKey, message, params, ctx: context);
          expect(
              pqc.MlDsa.verify(keys.publicKey, message, ours, params,
                  ctx: context),
              isTrue,
              reason: '${dsa.name} ours [round: $i]');
          expect(dsa.verify(keys.publicKey, message, theirs, context: context),
              isTrue,
              reason: '${dsa.name} theirs [round: $i]');
          final bad = Uint8List.fromList(theirs);
          bad[(i * 211) % bad.length] ^= 0x10;
          expect(
              dsa.verify(keys.publicKey, message, bad, context: context),
              pqc.MlDsa.verify(keys.publicKey, message, bad, params,
                  ctx: context),
              reason: '${dsa.name} tampered [round: $i]');
        }
      });
    });
  });

  group('HashML-DSA', () {
    test('pqcrypto: the same signature from the same rnd', () {
      hashDsaLevels.forEach((dsa, params) {
        final keys = dsa.keygen();
        for (int i = 0; i < 10; ++i) {
          final message = randomBytes(i * 37);
          final context = randomBytes(i * 28);
          final rnd = randomBytes(32);
          final theirs = pqc.MlDsa.hashSign(keys.privateKey, message, params,
              ctx: context, rnd: Uint8List(32));
          expect(toHex(dsa.sign(keys.privateKey, message, context: context)),
              toHex(theirs),
              reason: '${dsa.name} deterministic [round: $i]');
          expect(
              toHex(dsa.signDigest(
                  keys.privateKey, dsa.preHash.convert(message).bytes,
                  context: context)),
              toHex(theirs),
              reason: '${dsa.name} digest [round: $i]');
          expect(
              toHex($hashMldsaSign(dsa, keys.privateKey, message, rnd,
                  context: context)),
              toHex(pqc.MlDsa.hashSign(keys.privateKey, message, params,
                  ctx: context, rnd: rnd)),
              reason: '${dsa.name} hedged [round: $i]');
        }
      });
    });
    test('pqcrypto: cross verification', () {
      hashDsaLevels.forEach((dsa, params) {
        final keys = dsa.keygen();
        for (int i = 0; i < 10; ++i) {
          final message = randomBytes(i * 41);
          final context = randomBytes(i * 3);
          // both hedged
          final ours = $hashMldsaSign(
              dsa, keys.privateKey, message, randomBytes(32),
              context: context);
          final theirs = pqc.MlDsa.hashSign(keys.privateKey, message, params,
              ctx: context);
          expect(
              pqc.MlDsa.hashVerify(keys.publicKey, message, ours, params,
                  ctx: context),
              isTrue,
              reason: '${dsa.name} ours [round: $i]');
          expect(dsa.verify(keys.publicKey, message, theirs, context: context),
              isTrue,
              reason: '${dsa.name} theirs [round: $i]');
          final bad = Uint8List.fromList(theirs);
          bad[(i * 211) % bad.length] ^= 0x10;
          expect(
              dsa.verify(keys.publicKey, message, bad, context: context),
              pqc.MlDsa.hashVerify(keys.publicKey, message, bad, params,
                  ctx: context),
              reason: '${dsa.name} tampered [round: $i]');
        }
      });
    });
  });
}
