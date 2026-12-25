// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../xmss.dart';

// The verification of XMSS and of XMSS^MT (RFC 8391, Algorithms 13, 14 and
// 17), over the bytes of a public key and a signature.
//
// A public key starts with the number of its parameter set, of which NIST
// SP 800-208, section 5, approves those of four hash families: SHA-256,
// SHA-256/192, SHAKE256/256 and SHAKE256/192, so an odd family has hash
// values of 24 bytes. XMSS has three tree heights in each family, and
// XMSS^MT eight shapes: a height and a number of layers. The Winternitz
// parameter is 16 in all of them. The two schemes number their sets apart,
// so a number alone does not tell which scheme a key is of.

/// The heights of the whole tree of XMSS^MT, by the shape of a set, then the
/// numbers of layers (RFC 8391, section 5.4)
const List<int> _heights = [20, 20, 40, 40, 40, 60, 60, 60];
const List<int> _layers = [2, 4, 2, 4, 8, 3, 6, 12];

/// The 4 bytes of [b] from [o] as a number, the first the highest.
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
int _u32(Uint8List b, int o) =>
    (b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3];

/// Throws the [ArgumentError] of a public key whose parameter set is not
/// one of NIST SP 800-208.
@pragma('vm:never-inline')
Never _badSet() => throw ArgumentError(
      'the parameter set must be one of NIST SP 800-208',
      'publicKey',
    );

/// Returns a copy of [publicKey], after checking that it is a public key of
/// a parameter set of a hash family: the number of the set, the root and
/// SEED (RFC 8391, section 4.1.7). [family] gives the family, 0 to 3, of the
/// number of a set, and -1 for any other number.
///
/// Throws [ArgumentError] if it is not.
Uint8List _publicKey(List<int> publicKey, int Function(int oid) family) {
  final pk = toUint8List(publicKey);
  final int len = pk.length;
  if (len < 4) {
    lengthError('publicKey', len, {52, 68});
  }
  final int g = family(_u32(pk, 0));
  if (g < 0) _badSet();
  final int size = (g & 1) == 0 ? 68 : 52;
  if (len != size) {
    lengthError('publicKey', len, {size});
  }
  return pk;
}

/// The hash family, 0 to 3, of the XMSS parameter set [oid], or -1 if it is
/// not one of NIST SP 800-208, Tables 10 to 13: 1 to 3, and 13 to 21.
int _xmssFamily(int oid) {
  if (oid >= 1 && oid <= 3) return 0;
  if (oid >= 13 && oid <= 21) return (oid - 10) ~/ 3;
  return -1;
}

/// The hash family, 0 to 3, of the XMSS^MT parameter set [oid], or -1 if it
/// is not one of NIST SP 800-208, Tables 14 to 17: 1 to 8, and 33 to 56.
int _xmssmtFamily(int oid) {
  if (oid >= 1 && oid <= 8) return 0;
  if (oid >= 33 && oid <= 56) return (oid - 25) >>> 3;
  return -1;
}

/// Returns whether the [signature] of the [message] verifies under the
/// public key [pk], one [_publicKey] accepted, of the hash family [g]: a
/// tree of the height [h] in [d] layers, and a signature that starts with
/// the number of its leaf in [idxLen] bytes (RFC 8391, Algorithms 14 and
/// 17).
bool _verify(
  Uint8List pk,
  List<int> message,
  List<int> signature,
  int g,
  int h,
  int d,
  int idxLen,
) {
  final sig = toUint8List(signature);
  final int n = (g & 1) == 0 ? 32 : 24;
  // the hash values of a one-time signature: 2n digits of 4 bits, and 3 of
  // their checksum
  final int len = n + n + 3;
  final int th = h ~/ d;
  if (sig.length != idxLen + n * (1 + d * (len + th))) return false;

  // The number of the leaf, in two halves of 32 bits. It is below 2^h: a
  // tree has no other leaf. With a height below 32 the number is at most 4
  // bytes, all in the low half.
  int hi = 0, lo = 0, i, a, sum;
  for (i = 0; i < idxLen; i++) {
    hi = ((hi << 8) | (lo >>> 24)) & 0xFFFFFFFF;
    lo = ((lo << 8) | sig[i]) & 0xFFFFFFFF;
  }
  if ((h < 32 ? lo >>> h : hi >>> (h - 32)) != 0) return false;

  final $XmssHash hash = g < 2 ? $XmssSha256(n) : $XmssShake(n);
  hash.start(pk, 4 + n);

  // The hash of the message, then the root of each layer, start this list;
  // the values of a one-time public key fill it, and the nodes above them
  final t = Uint8List(len * n);
  final digits = Uint8List(len);
  final int mask = (1 << th) - 1;
  int s = idxLen + n;
  int leaf, l, half, height;
  hash.message(t, sig, idxLen, pk, message, 0, message.length);
  for (int layer = 0; layer < d; layer++) {
    // The lowest bits are the leaf of this layer's tree, the rest the tree
    leaf = lo & mask;
    lo = ((lo >>> th) | (hi << (32 - th))) & 0xFFFFFFFF;
    hi >>>= th;
    hash.tree(layer, hi, lo);

    // The digits of the value signed, then of their checksum: the sum of
    // what each lacks to 15, which is below 2^12 (RFC 8391, Algorithm 6)
    sum = 0;
    for (i = 0; i < n; i++) {
      a = t[i];
      digits[i + i] = a >>> 4;
      digits[i + i + 1] = a & 15;
      sum += 30 - (a >>> 4) - (a & 15);
    }
    digits[n + n] = sum >>> 8;
    digits[n + n + 1] = (sum >>> 4) & 15;
    digits[n + n + 2] = sum & 15;

    // Each value of the signature, taken to the end of its chain from the
    // step its digit gives
    for (i = 0; i < len; i++, s += n) {
      hash.chain(t, i * n, sig, s, leaf, i, digits[i], 15);
    }

    // The leaf: the root of an unbalanced tree over the values, where a
    // last node without a pair goes up as it is (RFC 8391, Algorithm 8)
    height = 0;
    for (l = len; l > 1; l = (l + 1) >>> 1, height++) {
      half = l >>> 1;
      for (i = 0; i < half; i++) {
        a = (i + i) * n;
        hash.node(t, i * n, t, a, t, a + n, 1, leaf, height, i);
      }
      if ((l & 1) != 0) {
        a = (l - 1) * n;
        half *= n;
        for (i = 0; i < n; i++) {
          t[half + i] = t[a + i];
        }
      }
    }

    // The path up to the root (RFC 8391, Algorithm 13)
    for (height = 0; height < th; height++, s += n) {
      a = leaf >>> (height + 1);
      if (((leaf >>> height) & 1) != 0) {
        hash.node(t, 0, sig, s, t, 0, 2, 0, height, a);
      } else {
        hash.node(t, 0, t, 0, sig, s, 2, 0, height, a);
      }
    }
  }

  // The root of the public key follows the number of its set
  a = 0;
  for (i = 0; i < n; i++) {
    a |= t[i] ^ pk[4 + i];
  }
  return a == 0;
}
