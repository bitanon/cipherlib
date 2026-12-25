// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../lms.dart';

// The verification of LMS (RFC 8554, Algorithms 4b and 6a) and of HSS
// (section 6.3), over the bytes of a public key and a signature.
//
// A parameter set is two type codes. An LMS type, 5 to 24, is a hash family
// and a tree height: five heights of each of the four families, in order. An
// LM-OTS type, 1 to 16, is a hash family and a Winternitz width: four widths
// of each family, in the same order (RFC 8554, section 8, and RFC 9858,
// sections 3 and 4). The families are SHA-256, SHA-256/192, SHAKE256/256 and
// SHAKE256/192, so an odd one has hash values of 24 bytes.

/// The number of hash values p of a one-time signature, by the width (1, 2,
/// 4, 8) for values of 32 bytes, then of 24 (RFC 8554, Table 1, and RFC
/// 9858, Table 1)
const List<int> _elements = [265, 133, 67, 34, 200, 101, 51, 26];

/// The left shift ls of a checksum, as [_elements]
const List<int> _shifts = [7, 6, 4, 0, 8, 6, 4, 0];

/// The 4 bytes of [b] from [o] as a number, the first the highest.
@pragma('vm:prefer-inline')
@pragma('dart2js:prefer-inline')
int _u32(Uint8List b, int o) =>
    (b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3];

/// The hash family, 0 to 3, of the LMS type [lms] and the LM-OTS type [ots],
/// or -1 if either is not a type of RFC 8554 or RFC 9858, or the two are of
/// different families: RFC 8554, section 5.1, wants one hash function in
/// both, and SP 800-208 allows nothing else.
int _family(int lms, int ots) {
  if (lms < 5 || lms > 24 || ots < 1 || ots > 16) return -1;
  final int g = (lms - 5) ~/ 5;
  return g == (ots - 1) >>> 2 ? g : -1;
}

/// Throws the [ArgumentError] of a public key whose types are not known, or
/// not of one hash function.
@pragma('vm:never-inline')
Never _badTypes() => throw ArgumentError(
      'the LMS and LM-OTS types must be types of one hash function',
      'publicKey',
    );

/// Throws the [ArgumentError] of an HSS public key with a number of levels
/// that is not 1 to 8.
@pragma('vm:never-inline')
Never _badLevels() =>
    throw ArgumentError('the number of levels must be 1 to 8', 'publicKey');

/// Returns a copy of [publicKey], after checking that an LMS public key
/// starts at [head] in it and ends with it: two types of one family, the
/// identifier and a hash value (RFC 8554, Algorithm 6, steps 1 and 2).
///
/// Throws [ArgumentError] if it is not.
Uint8List _publicKey(List<int> publicKey, int head) {
  final pk = toUint8List(publicKey);
  final int len = pk.length;
  if (len < head + 8) {
    lengthError('publicKey', len, {head + 48, head + 56});
  }
  final int g = _family(_u32(pk, head), _u32(pk, head + 4));
  if (g < 0) _badTypes();
  final int size = head + ((g & 1) == 0 ? 56 : 48);
  if (len != size) {
    lengthError('publicKey', len, {size});
  }
  return pk;
}

/// Returns the byte length of the LMS public key that starts at [s] in
/// [sig], the signed public key of an HSS signature, or -1 if it is not one
/// or not all there.
int _keySize(Uint8List sig, int s) {
  final int left = sig.length - s;
  if (left < 8) return -1;
  final int g = _family(_u32(sig, s), _u32(sig, s + 4));
  if (g < 0) return -1;
  final int size = (g & 1) == 0 ? 56 : 48;
  return left < size ? -1 : size;
}

/// Returns the byte length of the LMS signature that starts at [s] in [sig],
/// or -1 if its types are not those of the public key at [k] in [key], a
/// key [_publicKey] or [_keySize] accepted, or it is not all there (RFC 8554,
/// Algorithm 6a, step 2, without the leaf number).
int _lmsSize(Uint8List key, int k, Uint8List sig, int s) {
  final int left = sig.length - s;
  if (left < 8) return -1;
  final int lms = _u32(key, k);
  final int ots = _u32(key, k + 4);
  if (_u32(sig, s + 4) != ots) return -1;
  final int n = ((ots - 1) & 4) == 0 ? 32 : 24;
  final int p = _elements[(ots - 1) & 7];
  final int h = 5 * ((lms - 5) % 5 + 1);
  // q and the one-time signature: its type, C and the p values
  final int t = 8 + n * (p + 1);
  final int len = t + 4 + n * h;
  if (left < len) return -1;
  if (_u32(sig, s + t) != lms) return -1;
  return len;
}

/// Returns whether the LMS signature that starts at [s] in [sig], one
/// [_lmsSize] gave a length for, verifies the elements of [message] from
/// [start] to [end] under the public key at [k] in [key] (RFC 8554,
/// Algorithms 4b and 6a).
bool _lmsVerify(
  Uint8List key,
  int k,
  Uint8List sig,
  int s,
  List<int> message,
  int start,
  int end,
) {
  final int lms = _u32(key, k);
  final int ots = _u32(key, k + 4);
  final int n = ((ots - 1) & 4) == 0 ? 32 : 24;
  // the width as a shift: w is 1, 2, 4 or 8 bits
  final int ws = (ots - 1) & 3;
  final int w = 1 << ws;
  final int max = (1 << w) - 1;
  final int p = _elements[(ots - 1) & 7];
  final int ls = _shifts[(ots - 1) & 7];
  final int h = 5 * ((lms - 5) % 5 + 1);
  final int q = _u32(sig, s);
  if (q >= (1 << h)) return false;

  final $LmsHash hash = ots < 9 ? $LmsSha256(n) : $LmsShake(n);
  hash.start(key, k + 8, q);

  // Q, then its checksum: the sum of what each of its digits of w bits
  // lacks to the largest, shifted to the top of 16 bits
  final qc = Uint8List(n + 2);
  hash.message(qc, sig, s + 8, message, start, end);
  final int digits = (n << 3) >>> ws;
  // the digits in a byte, less one
  final int mask = (8 >>> ws) - 1;
  int i, a, sum = 0;
  for (i = 0; i < digits; i++) {
    a = (qc[(i << ws) >>> 3] >>> (8 - w - w * (i & mask))) & max;
    sum += max - a;
  }
  sum = (sum << ls) & 0xFFFF;
  qc[n] = sum >>> 8;
  qc[n + 1] = sum;

  // Each value of the signature, taken to the end of its chain from the
  // step its digit gives
  final int pn = p * n;
  final z = Uint8List(pn);
  final int y = s + 8 + n;
  for (i = 0; i < p; i++) {
    a = (qc[(i << ws) >>> 3] >>> (8 - w - w * (i & mask))) & max;
    hash.chain(z, i * n, sig, y + i * n, i, a, max);
  }

  // The one-time public key, its leaf, and the path up to the root
  final t = Uint8List(n);
  final pair = Uint8List(n + n);
  hash.tagged(t, 0, q, 0x8080, z, 0, pn);
  int node = (1 << h) + q;
  hash.tagged(t, 0, node, 0x8282, t, 0, n);
  for (a = s + 12 + n * (p + 1); node > 1; node >>>= 1, a += n) {
    if ((node & 1) != 0) {
      for (i = 0; i < n; i++) {
        pair[i] = sig[a + i];
        pair[n + i] = t[i];
      }
    } else {
      for (i = 0; i < n; i++) {
        pair[i] = t[i];
        pair[n + i] = sig[a + i];
      }
    }
    hash.tagged(t, 0, node >>> 1, 0x8383, pair, 0, n + n);
  }

  // The root of the public key follows its types and identifier
  a = 0;
  for (i = 0; i < n; i++) {
    a |= t[i] ^ key[k + 24 + i];
  }
  return a == 0;
}

/// Returns whether the LMS [signature] of the [message] verifies under the
/// public key [pk], one [_publicKey] accepted (RFC 8554, Algorithm 6).
bool _lms(Uint8List pk, List<int> message, List<int> signature) {
  final sig = toUint8List(signature);
  if (_lmsSize(pk, 0, sig, 0) != sig.length) return false;
  return _lmsVerify(pk, 0, sig, 0, message, 0, message.length);
}

/// Returns whether the HSS [signature] of the [message] verifies under the
/// public key [pk], whose LMS public key [_publicKey] accepted at 4 (RFC
/// 8554, section 6.3).
bool _hss(Uint8List pk, List<int> message, List<int> signature) {
  final sig = toUint8List(signature);
  final int end = sig.length;
  if (end < 4) return false;
  // A signature holds one signed public key for each level below the first
  final int signed = _u32(sig, 0);
  if (signed + 1 != _u32(pk, 0)) return false;
  Uint8List key = pk;
  int k = 4, s = 4, len, size;
  for (int i = 0; i < signed; i++) {
    // the signature of the next public key, then that key: its message
    len = _lmsSize(key, k, sig, s);
    if (len < 0) return false;
    size = _keySize(sig, s + len);
    if (size < 0) return false;
    if (!_lmsVerify(key, k, sig, s, sig, s + len, s + len + size)) {
      return false;
    }
    key = sig;
    k = s + len;
    s = k + size;
  }
  if (_lmsSize(key, k, sig, s) != end - s) return false;
  return _lmsVerify(key, k, sig, s, message, 0, message.length);
}
