// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// RSA in BigInt, for the tests: the numbers of a key, its DER written and
// read by hand, the two paddings that the outside vectors use, and a
// Miller-Rabin test. Nothing here comes from the library under test.

import 'dart:typed_data';

import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart' show sha256;

final one = BigInt.one, two = BigInt.two;

/// The number of the big-endian [bytes]
BigInt big(List<int> bytes) {
  BigInt v = BigInt.zero;
  for (final b in bytes) {
    v = (v << 8) | BigInt.from(b);
  }
  return v;
}

/// The number of the hex text [hex]
BigInt bigHex(String hex) => big(fromHex(hex.length.isOdd ? '0$hex' : hex));

/// [v] as [size] big-endian bytes, or as few as hold it
Uint8List bytesOf(BigInt v, [int? size]) {
  final n = size ?? (v.bitLength + 7) >> 3;
  final out = Uint8List(n);
  for (int i = n - 1; i >= 0; --i) {
    out[i] = (v & BigInt.from(0xFF)).toInt();
    v >>= 8;
  }
  return out;
}

/// The DER value of the tag [tag] and the [content]
List<int> tlv(int tag, List<int> content) {
  final n = content.length;
  return [
    tag,
    if (n < 0x80)
      n
    else if (n < 0x100) ...[
      0x81,
      n
    ] else if (n < 0x10000) ...[
      0x82,
      n >> 8,
      n & 0xFF
    ] else ...[
      0x83,
      n >> 16,
      (n >> 8) & 0xFF,
      n & 0xFF
    ],
    ...content,
  ];
}

/// The DER INTEGER of [v], which is not negative
List<int> derInt(BigInt v) {
  final bytes = bytesOf(v);
  return tlv(0x02, [
    if (bytes.isEmpty || bytes[0] >= 0x80) 0,
    ...bytes,
  ]);
}

/// The AlgorithmIdentifier of rsaEncryption
const rsaAlgorithm = [
  0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 1, 1, //
  0x05, 0x00,
];

/// The numbers of an RSA key
class RsaNumbers {
  RsaNumbers(this.n, this.e, this.d, this.p, this.q, this.dp, this.dq, this.qi);

  /// The key of the primes [p] and [q] and the exponent [e], with d taken
  /// modulo lcm(p - 1, q - 1), or as [d]
  factory RsaNumbers.of(BigInt p, BigInt q, BigInt e, [BigInt? d]) {
    final a = p - one, b = q - one;
    d ??= e.modInverse(a * b ~/ a.gcd(b));
    return RsaNumbers(p * q, e, d, p, q, d % a, d % b, q.modInverse(p));
  }

  /// Reads the numbers of a PKCS #1 RSAPrivateKey
  factory RsaNumbers.pkcs1(List<int> der) {
    final v = readInts(der);
    return RsaNumbers(v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8]);
  }

  final BigInt n, e, d, p, q, dp, dq, qi;

  int get size => (n.bitLength + 7) >> 3;

  /// The PKCS #1 RSAPrivateKey
  Uint8List get pkcs1 => Uint8List.fromList(tlv(0x30, [
        for (final v in [BigInt.zero, n, e, d, p, q, dp, dq, qi]) ...derInt(v),
      ]));

  /// The PKCS #8 PrivateKeyInfo
  Uint8List get pkcs8 => Uint8List.fromList(tlv(0x30, [
        ...derInt(BigInt.zero),
        ...rsaAlgorithm,
        ...tlv(0x04, pkcs1),
      ]));

  /// The PKCS #1 RSAPublicKey
  Uint8List get publicPkcs1 =>
      Uint8List.fromList(tlv(0x30, [...derInt(n), ...derInt(e)]));

  /// The SubjectPublicKeyInfo
  Uint8List get spki => Uint8List.fromList(tlv(0x30, [
        ...rsaAlgorithm,
        ...tlv(0x03, [0, ...publicPkcs1]),
      ]));

  RsaNumbers copy({
    BigInt? n,
    BigInt? e,
    BigInt? d,
    BigInt? p,
    BigInt? q,
    BigInt? dp,
    BigInt? dq,
    BigInt? qi,
  }) =>
      RsaNumbers(n ?? this.n, e ?? this.e, d ?? this.d, p ?? this.p,
          q ?? this.q, dp ?? this.dp, dq ?? this.dq, qi ?? this.qi);
}

/// The INTEGERs of the DER SEQUENCE [der], for lengths in the short form or
/// the long form of 1 to 3 bytes
List<BigInt> readInts(List<int> der) {
  int i = 0;
  int length() {
    int n = der[i++];
    if (n >= 0x80) {
      final count = n & 0x7F;
      n = 0;
      for (int k = 0; k < count; ++k) {
        n = (n << 8) | der[i++];
      }
    }
    return n;
  }

  if (der[i++] != 0x30) throw StateError('not a sequence');
  final end = length() + i;
  final out = <BigInt>[];
  while (i < end) {
    if (der[i++] != 0x02) throw StateError('not an integer');
    final n = length();
    out.add(big(der.sublist(i, i + n)));
    i += n;
  }
  return out;
}

/// The content of the last OCTET STRING or BIT STRING of the SEQUENCE
/// [der]: the PKCS #1 key inside a PKCS #8 or SubjectPublicKeyInfo
List<int> innerKey(List<int> der) {
  // the algorithm identifier is the same 15 bytes in both
  for (int i = 0; i + rsaAlgorithm.length < der.length; ++i) {
    bool same = true;
    for (int k = 0; same && k < rsaAlgorithm.length; ++k) {
      same = der[i + k] == rsaAlgorithm[k];
    }
    if (!same) continue;
    int at = i + rsaAlgorithm.length;
    final tag = der[at++];
    int n = der[at++];
    if (n >= 0x80) {
      final count = n & 0x7F;
      n = 0;
      for (int k = 0; k < count; ++k) {
        n = (n << 8) | der[at++];
      }
    }
    if (tag == 0x03) {
      ++at;
      --n;
    }
    return der.sublist(at, at + n);
  }
  throw StateError('no rsaEncryption key');
}

/// EMSA-PKCS1-v1_5 of RFC 8017 section 9.2 with SHA-256, in [size] bytes
Uint8List emsaPkcs1Sha256(List<int> message, int size) {
  const info = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, //
    0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
  ];
  final t = [...info, ...sha256.convert(message).bytes];
  final out = Uint8List(size)..fillRange(2, size - t.length - 1, 0xFF);
  out[1] = 1;
  out.setRange(size - t.length, size, t);
  return out;
}

/// The message of the EME-PKCS1-v1_5 block [em] of RFC 8017 section 7.2.2,
/// or `null` if it is not one
List<int>? unpadPkcs1(List<int> em) {
  if (em[0] != 0 || em[1] != 2) return null;
  final end = em.indexOf(0, 2);
  if (end < 10) return null;
  return em.sublist(end + 1);
}

/// Whether [w] passes Miller-Rabin to the first twelve primes, which is
/// enough to tell a random number's primality
bool isPrime(BigInt w) {
  if (w < two) return false;
  for (final s in [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]) {
    final b = BigInt.from(s);
    if (w == b) return true;
    if (w % b == BigInt.zero) return false;
    BigInt m = w - one;
    int a = 0;
    while (m.isEven) {
      m >>= 1;
      ++a;
    }
    BigInt z = b.modPow(m, w);
    if (z == one || z == w - one) continue;
    bool witness = true;
    for (int j = 1; witness && j < a; ++j) {
      z = z * z % w;
      witness = z != w - one;
    }
    if (witness) return false;
  }
  return true;
}

/// A random generator for tests, the same on every platform: a linear
/// congruence of 16-bit steps, whose bytes are in no way secure
Uint8List Function(int) seeded(int seed) {
  int state = seed & 0xFFFF, other = (seed >> 16) & 0xFFFF;
  return (int length) {
    final out = Uint8List(length);
    for (int i = 0; i < length; ++i) {
      state = (state * 75 + 74) % 65537;
      other = (other * 171 + 1) % 30269;
      out[i] = (state ^ (other >> 3)) & 0xFF;
    }
    return out;
  };
}
