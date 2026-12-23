// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// What the ECDH and ECDSA tests need of each curve: its numbers, its forms
// and its vectors.

import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart' show sha256, sha384, sha512;

import 'fixtures/ecdh_p256_vectors.dart';
import 'fixtures/ecdh_p384_vectors.dart';
import 'fixtures/ecdh_p521_vectors.dart';
import 'fixtures/ecdsa_p256_vectors.dart';
import 'fixtures/ecdsa_p384_vectors.dart';
import 'fixtures/ecdsa_p521_vectors.dart';
import 'p384_helpers.dart';

typedef Vectors = List<Map<String, String>>;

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
    required this.ecdsaP1363Valid,
    required this.ecdsaRfc6979,
    required this.ecdsaReference,
    this.ecdsaEdge = const [],
  });

  /// The name of the curve, such as P-256
  final String name;

  /// The bytes of a private key
  final int size;

  /// The field prime and the group order, as [size] bytes
  final Uint8List p, n;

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
  final int ecdsaValid, ecdsaP1363Valid;
  final Vectors ecdsaRfc6979, ecdsaReference;

  /// Signatures on the paths a random message does not take, where the
  /// curve has any within reach: only P-256's n is far enough below a
  /// power of two
  final Vectors ecdsaEdge;

  /// The four forms of ECDSA
  Map<String, ECDSA> get forms => {
        'raw': ecdsa,
        'der': ecdsaDer,
        'deterministic raw': det,
        'deterministic der': detDer,
      };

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
    ecdsaP1363Valid: 173,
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
    ecdsaP1363Valid: 193,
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
    ecdsaP1363Valid: 231,
    ecdsaRfc6979: ecdsaP521Rfc6979Vectors,
    ecdsaReference: ecdsaP521ReferenceVectors,
  ),
];
