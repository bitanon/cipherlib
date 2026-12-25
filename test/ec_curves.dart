// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// What the ECDH and ECDSA tests need of each curve: its numbers, its forms
// and its vectors.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart' show sha256, sha384, sha512;
import 'package:test/test.dart';

import 'fixtures/ecdh_bp256_vectors.dart';
import 'fixtures/ecdh_bp384_vectors.dart';
import 'fixtures/ecdh_bp512_vectors.dart';
import 'fixtures/ecdh_p256_vectors.dart';
import 'fixtures/ecdh_p384_vectors.dart';
import 'fixtures/ecdh_p521_vectors.dart';
import 'fixtures/ecdh_secp256k1_vectors.dart';
import 'fixtures/ecdsa_bp256_vectors.dart';
import 'fixtures/ecdsa_bp384_vectors.dart';
import 'fixtures/ecdsa_bp512_vectors.dart';
import 'fixtures/ecdsa_p256_vectors.dart';
import 'fixtures/ecdsa_p384_vectors.dart';
import 'fixtures/ecdsa_p521_vectors.dart';
import 'fixtures/ecdsa_secp256k1_vectors.dart';
import 'p384_helpers.dart';

typedef Vectors = List<Map<String, String>>;

/// Whether this runs on the web, as JavaScript or WebAssembly
const bool onWeb = bool.fromEnvironment('dart.library.js_interop');

/// One curve of the ECDH and ECDSA tests
class EcCurve {
  const EcCurve(
    this.name,
    this.size, {
    required this.p,
    required this.n,
    required this.hashName,
    required this.hash,
    required this.derSize,
    required this.ecdh,
    required this.ecdsa,
    required this.ecdsaDer,
    required this.det,
    required this.detDer,
    required this.ecdhWycheproof,
    required this.ecdhCounts,
    required this.keygenReference,
    required this.ecdhReference,
    required this.ecdsaWycheproof,
    required this.ecdsaValid,
    required this.ecdsaP1363Wycheproof,
    required this.ecdsaP1363Own,
    required this.ecdsaRfc6979,
    required this.ecdsaReference,
    this.ecdsaEdge = const [],
    this.a = -3,
    this.ecdhAsn = false,
    this.ecdhRfc7027 = const [],
    this.twistA,
    this.twistU,
  });

  /// The name of the curve, such as P-256
  final String name;

  /// The bytes of a private key
  final int size;

  /// The field prime and the group order, as [size] bytes
  final Uint8List p, n;

  /// The a of the curve y^2 = x^3 + ax + b: -3, or 0 on secp256k1
  final int a;

  /// On a Brainpool curve, whose a is a random number: that a, and the Z
  /// of RFC 5639, section 3, the u with a u^4 = -3 that takes the curve to
  /// its twist, both as hex
  final String? twistA, twistU;

  /// The vectors of RFC 7027, on a Brainpool curve
  final Vectors ecdhRfc7027;

  /// Whether the public keys of [ecdhWycheproof] are SubjectPublicKeyInfo,
  /// not SEC 1 points
  final bool ecdhAsn;

  /// The hash of the signatures, and its name
  final String hashName;
  final List<int> Function(List<int> message) hash;

  /// The longest DER signature
  final int derSize;

  final ECDH ecdh;
  final ECDSA ecdsa, ecdsaDer, det, detDer;

  final Vectors ecdhWycheproof, keygenReference, ecdhReference;
  final Map<String, int> ecdhCounts;
  final Vectors ecdsaWycheproof, ecdsaP1363Wycheproof;
  final int ecdsaValid;

  /// The cases of [ecdsaP1363Wycheproof] that [ecdsaWycheproof] does not
  /// hold in DER
  final int ecdsaP1363Own;
  final Vectors ecdsaRfc6979, ecdsaReference;

  /// Signatures on the paths a random message does not take, where the
  /// curve has any within reach: only P-256's n is far enough below a
  /// power of two
  final Vectors ecdsaEdge;

  /// The step through a long list of cases: 1, or [web] for a curve over
  /// 256 bits on the web. A field operation there is one loop on 16-bit
  /// limbs for every curve, and a Wycheproof file of a large curve takes
  /// most of a minute. The VM runs every case, and the web every case of
  /// the 256-bit curves, which take each path of the larger ones: a of -3,
  /// a of 0 and the twist.
  int step([int web = 16]) => onWeb && size > 32 ? web : 1;

  /// Declares a test of code that every curve shares (recovery, digests)
  /// with random keys or many cases, which takes seconds on a curve over
  /// 256 bits on the web: the VM runs it on every curve, and the web on the
  /// 256-bit curves.
  void deep(String name, dynamic Function() body) {
    if (!onWeb || size == 32) test(name, body);
  }

  /// Declares a test of how a call reads its arguments (list types, values
  /// outside a byte, a change at each place), which is the same code for
  /// every curve: the 256-bit curves run it. The larger curves keep their
  /// known answers, where their own arithmetic runs.
  void shared(String name, dynamic Function() body) {
    if (size == 32) test(name, body);
  }

  /// The four forms of ECDSA
  Map<String, ECDSA> get forms => {
        'raw': ecdsa,
        'der': ecdsaDer,
        'deterministic raw': det,
        'deterministic der': detDer,
      };

  /// ECDSA whose signatures end in the recovery id
  ECDSA recoverable({bool der = false, bool deterministic = false}) {
    switch (name) {
      case 'P-256':
        return ECDSA.p256(
            der: der, deterministic: deterministic, recoverable: true);
      case 'P-384':
        return ECDSA.p384(
            der: der, deterministic: deterministic, recoverable: true);
      case 'P-521':
        return ECDSA.p521(
            der: der, deterministic: deterministic, recoverable: true);
      case 'brainpoolP256r1':
        return ECDSA.brainpoolP256r1(
            der: der, deterministic: deterministic, recoverable: true);
      case 'brainpoolP384r1':
        return ECDSA.brainpoolP384r1(
            der: der, deterministic: deterministic, recoverable: true);
      case 'brainpoolP512r1':
        return ECDSA.brainpoolP512r1(
            der: der, deterministic: deterministic, recoverable: true);
      default:
        return ECDSA.secp256k1(
            der: der, deterministic: deterministic, recoverable: true);
    }
  }

  /// The compressed form of the uncompressed point [q]: 02 or 03 by the
  /// parity of y, then x
  Uint8List compress(List<int> q) =>
      Uint8List.fromList([2 + (q[2 * size] & 1), ...q.sublist(1, 1 + size)]);
}

BigInt big(List<int> b) => BigInt.parse('0${toHex(b)}', radix: 16);

Uint8List bytes(BigInt v, int size) =>
    fromHex(v.toRadixString(16).padLeft(2 * size, '0'));

final curves = [
  EcCurve(
    'P-256',
    32,
    // 2^256 - 2^224 + 2^192 + 2^96 - 1
    p: fromHex('ffffffff00000001000000000000000000000000'
        'ffffffffffffffffffffffff'),
    // SEC 2, section 2.4.2
    n: fromHex('ffffffff00000000ffffffffffffffffbce6faad'
        'a7179e84f3b9cac2fc632551'),
    hashName: 'SHA-256',
    hash: (m) => sha256.convert(m).bytes,
    derSize: 72,
    ecdh: const ECDH.p256(),
    ecdsa: const ECDSA.p256(),
    ecdsaDer: const ECDSA.p256(der: true),
    det: const ECDSA.p256(deterministic: true),
    detDer: const ECDSA.p256(der: true, deterministic: true),
    ecdhWycheproof: ecdhP256WycheproofVectors,
    ecdhCounts: const {'valid': 330, 'acceptable': 1, 'invalid': 24},
    keygenReference: p256KeygenReferenceVectors,
    ecdhReference: ecdhP256ReferenceVectors,
    ecdsaWycheproof: ecdsaP256WycheproofVectors,
    ecdsaValid: 174,
    ecdsaP1363Wycheproof: ecdsaP256P1363WycheproofVectors,
    ecdsaP1363Own: 21,
    ecdsaRfc6979: ecdsaP256Rfc6979Vectors,
    ecdsaReference: ecdsaP256ReferenceVectors,
    ecdsaEdge: ecdsaP256EdgeVectors,
  ),
  EcCurve(
    'P-384',
    48,
    p: p384p,
    n: p384n,
    hashName: 'SHA-384',
    hash: (m) => sha384.convert(m).bytes,
    derSize: 104,
    ecdh: const ECDH.p384(),
    ecdsa: const ECDSA.p384(),
    ecdsaDer: const ECDSA.p384(der: true),
    det: const ECDSA.p384(deterministic: true),
    detDer: const ECDSA.p384(der: true, deterministic: true),
    ecdhWycheproof: ecdhP384WycheproofVectors,
    ecdhCounts: const {'valid': 771, 'acceptable': 1, 'invalid': 18},
    keygenReference: p384KeygenReferenceVectors,
    ecdhReference: ecdhP384ReferenceVectors,
    ecdsaWycheproof: ecdsaP384WycheproofVectors,
    ecdsaValid: 194,
    ecdsaP1363Wycheproof: ecdsaP384P1363WycheproofVectors,
    ecdsaP1363Own: 19,
    ecdsaRfc6979: ecdsaP384Rfc6979Vectors,
    ecdsaReference: ecdsaP384ReferenceVectors,
  ),
  EcCurve(
    'P-521',
    66,
    // 2^521 - 1
    p: fromHex('01${'ff' * 65}'),
    // SEC 2, section 2.6.1
    n: fromHex('01${'ff' * 32}'
        'fa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409'),
    hashName: 'SHA-512',
    hash: (m) => sha512.convert(m).bytes,
    derSize: 139,
    ecdh: const ECDH.p521(),
    ecdsa: const ECDSA.p521(),
    ecdsaDer: const ECDSA.p521(der: true),
    det: const ECDSA.p521(deterministic: true),
    detDer: const ECDSA.p521(der: true, deterministic: true),
    ecdhWycheproof: ecdhP521WycheproofVectors,
    ecdhCounts: const {'valid': 632, 'acceptable': 1, 'invalid': 28},
    keygenReference: p521KeygenReferenceVectors,
    ecdhReference: ecdhP521ReferenceVectors,
    ecdsaWycheproof: ecdsaP521WycheproofVectors,
    ecdsaValid: 232,
    ecdsaP1363Wycheproof: ecdsaP521P1363WycheproofVectors,
    ecdsaP1363Own: 14,
    ecdsaRfc6979: ecdsaP521Rfc6979Vectors,
    ecdsaReference: ecdsaP521ReferenceVectors,
  ),
  EcCurve(
    'secp256k1',
    32,
    a: 0,
    // 2^256 - 2^32 - 977
    p: fromHex('${'ff' * 27}fefffffc2f'),
    // SEC 2, section 2.4.1
    n: fromHex('fffffffffffffffffffffffffffffffebaaedce6'
        'af48a03bbfd25e8cd0364141'),
    hashName: 'SHA-256',
    hash: (m) => sha256.convert(m).bytes,
    derSize: 72,
    ecdh: const ECDH.secp256k1(),
    ecdsa: const ECDSA.secp256k1(),
    ecdsaDer: const ECDSA.secp256k1(der: true),
    det: const ECDSA.secp256k1(deterministic: true),
    detDer: const ECDSA.secp256k1(der: true, deterministic: true),
    ecdhWycheproof: ecdhSecp256k1WycheproofVectors,
    ecdhAsn: true,
    ecdhCounts: const {'valid': 473, 'acceptable': 230, 'invalid': 49},
    keygenReference: secp256k1KeygenReferenceVectors,
    ecdhReference: ecdhSecp256k1ReferenceVectors,
    ecdsaWycheproof: ecdsaSecp256k1WycheproofVectors,
    ecdsaValid: 168,
    ecdsaP1363Wycheproof: ecdsaSecp256k1P1363WycheproofVectors,
    ecdsaP1363Own: 18,
    // RFC 6979 has no vector of this curve
    ecdsaRfc6979: const [],
    ecdsaReference: ecdsaSecp256k1ReferenceVectors,
  ),
  EcCurve(
    'brainpoolP256r1',
    32,
    // RFC 5639, section 3
    p: fromHex('a9fb57dba1eea9bc3e660a909d838d726e3bf623d52620282013481d1f6e'
        '5377'),
    n: fromHex('a9fb57dba1eea9bc3e660a909d838d718c397aa3b561a6f7901e0e829748'
        '56a7'),
    twistA: '7d5a0975fc2c3057eef67530417affe7fb8055c126dc5c6ce94a4b44f330'
        'b5d9',
    twistU: '3e2d4bd9597b58639ae7aa669cab9837cf5cf20a2c852d10f655668dfc15'
        '0ef0',
    hashName: 'SHA-256',
    hash: (m) => sha256.convert(m).bytes,
    derSize: 72,
    ecdh: const ECDH.brainpoolP256r1(),
    ecdsa: const ECDSA.brainpoolP256r1(),
    ecdsaDer: const ECDSA.brainpoolP256r1(der: true),
    det: const ECDSA.brainpoolP256r1(deterministic: true),
    detDer: const ECDSA.brainpoolP256r1(der: true, deterministic: true),
    ecdhWycheproof: ecdhBp256WycheproofVectors,
    ecdhAsn: true,
    ecdhCounts: const {'valid': 517, 'acceptable': 230, 'invalid': 57},
    ecdhRfc7027: ecdhBp256Rfc7027Vectors,
    keygenReference: bp256KeygenReferenceVectors,
    ecdhReference: ecdhBp256ReferenceVectors,
    ecdsaWycheproof: ecdsaBp256WycheproofVectors,
    ecdsaValid: 176,
    ecdsaP1363Wycheproof: ecdsaBp256P1363WycheproofVectors,
    ecdsaP1363Own: 17,
    // RFC 6979 has no vector of this curve
    ecdsaRfc6979: const [],
    ecdsaReference: ecdsaBp256ReferenceVectors,
  ),
  EcCurve(
    'brainpoolP384r1',
    48,
    // RFC 5639, section 3
    p: fromHex('8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b412b1da197fb7'
        '1123acd3a729901d1a71874700133107ec53'),
    n: fromHex('8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b31f166e6cac04'
        '25a7cf3ab6af6b7fc3103b883202e9046565'),
    twistA: '7bc382c63d8c150c3c72080ace05afa0c2bea28e4fb22787139165efba91'
        'f90f8aa5814a503ad4eb04a8c7dd22ce2826',
    twistU: '41dfe8dd399331f7166a66076734a89cd0d2bcdb7d068e44e1f378f41ecb'
        'ae97d2d63dbc87bccddccc5da39e8589291c',
    hashName: 'SHA-384',
    hash: (m) => sha384.convert(m).bytes,
    derSize: 104,
    ecdh: const ECDH.brainpoolP384r1(),
    ecdsa: const ECDSA.brainpoolP384r1(),
    ecdsaDer: const ECDSA.brainpoolP384r1(der: true),
    det: const ECDSA.brainpoolP384r1(deterministic: true),
    detDer: const ECDSA.brainpoolP384r1(der: true, deterministic: true),
    ecdhWycheproof: ecdhBp384WycheproofVectors,
    ecdhAsn: true,
    ecdhCounts: const {'valid': 641, 'acceptable': 230, 'invalid': 65},
    ecdhRfc7027: ecdhBp384Rfc7027Vectors,
    keygenReference: bp384KeygenReferenceVectors,
    ecdhReference: ecdhBp384ReferenceVectors,
    ecdsaWycheproof: ecdsaBp384WycheproofVectors,
    ecdsaValid: 207,
    ecdsaP1363Wycheproof: ecdsaBp384P1363WycheproofVectors,
    ecdsaP1363Own: 16,
    // RFC 6979 has no vector of this curve
    ecdsaRfc6979: const [],
    ecdsaReference: ecdsaBp384ReferenceVectors,
  ),
  EcCurve(
    'brainpoolP512r1',
    64,
    // RFC 5639, section 3
    p: fromHex('aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca7033'
        '08717d4d9b009bc66842aecda12ae6a380e62881ff2f2d82c68528aa6056'
        '583a48f3'),
    n: fromHex('aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca7033'
        '0870553e5c414ca92619418661197fac10471db1d381085ddaddb5879682'
        '9ca90069'),
    twistA: '7830a3318b603b89e2327145ac234cc594cbdd8d3df91610a83441caea98'
        '63bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d'
        '77fc94ca',
    twistU: '12ee58e6764838b69782136f0f2d3ba06e27695716054092e60a80bedb21'
        '2b64e585d90bce13761f85c3f1d2a64e3be8fea2220f01eba5eeb0f35dbd'
        '29d922ab',
    hashName: 'SHA-512',
    hash: (m) => sha512.convert(m).bytes,
    derSize: 137,
    ecdh: const ECDH.brainpoolP512r1(),
    ecdsa: const ECDSA.brainpoolP512r1(),
    ecdsaDer: const ECDSA.brainpoolP512r1(der: true),
    det: const ECDSA.brainpoolP512r1(deterministic: true),
    detDer: const ECDSA.brainpoolP512r1(der: true, deterministic: true),
    ecdhWycheproof: ecdhBp512WycheproofVectors,
    ecdhAsn: true,
    ecdhCounts: const {'valid': 511, 'acceptable': 228, 'invalid': 55},
    ecdhRfc7027: ecdhBp512Rfc7027Vectors,
    keygenReference: bp512KeygenReferenceVectors,
    ecdhReference: ecdhBp512ReferenceVectors,
    ecdsaWycheproof: ecdsaBp512WycheproofVectors,
    ecdsaValid: 252,
    ecdsaP1363Wycheproof: ecdsaBp512P1363WycheproofVectors,
    ecdsaP1363Own: 18,
    // RFC 6979 has no vector of this curve
    ecdsaRfc6979: const [],
    ecdsaReference: ecdsaBp512ReferenceVectors,
  ),
];
