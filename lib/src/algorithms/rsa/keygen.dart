// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../rsa.dart';

/// The public exponent of a generated key, 2^16 + 1, which is prime
const int _e = 65537;

/// RSA of [RFC 8017][rfc] (PKCS #1): the keys that RSA signatures and RSA
/// encryption share.
///
/// [keygen] makes a key pair; [RSAPrivateKey] and [RSAPublicKey] read and
/// write keys as PKCS #8, SubjectPublicKeyInfo and PKCS #1, in DER and PEM.
///
/// [rfc]: https://www.rfc-editor.org/rfc/rfc8017
///
/// {@category Signatures}
abstract final class RSA {
  /// Generates a key pair with a modulus of [bits] bits and the public
  /// exponent 65537, from a secure random generator, as
  /// [FIPS 186-5][fips] Appendix A.1.3 does: two random primes of half the
  /// bits that are probably prime, each tested with the Miller-Rabin rounds
  /// of its Table B.1.
  ///
  /// 2048 bits give a security of 112 bits, 3072 bits one of 128 bits, and
  /// 4096 bits about 140. It is slow, and slower still on the web: the
  /// time grows with about the fourth power of [bits], and varies from one
  /// call to the next with the candidates it draws.
  ///
  /// Throws an [ArgumentError] if [bits] is not 2048, 3072 or 4096, and a
  /// [StateError] if no prime turns up in the tries the standard allows,
  /// which only a broken random generator causes.
  ///
  /// [fips]: https://csrc.nist.gov/pubs/fips/186-5/final
  static RSAKeyPair keygen({int bits = 3072}) => $rsaKeygen(bits, randomBytes);
}

/// [RSA.keygen] with the random bytes of [random], which returns as many
/// bytes as it is asked for.
RSAKeyPair $rsaKeygen(int bits, Uint8List Function(int length) random) {
  if (bits != 2048 && bits != 3072 && bits != 4096) {
    throw ArgumentError.value(bits, 'bits', 'must be 2048, 3072 or 4096');
  }
  final half = bits >>> 1;
  final l = _limbs(half);
  // FIPS 186-5 Table B.1: 5 rounds for primes of 1024 bits, 4 for longer
  final rounds = half < 1536 ? 5 : 4;
  final primes = _smallPrimes();
  final p = _prime(half, rounds, 5 * bits, null, primes, random);
  final q = _prime(half, rounds, 10 * bits, p, primes, random);

  // lambda = lcm(p - 1, q - 1) = 2 a (b / gcd(a, b)), for the odd halves a
  // and b of p - 1 and q - 1
  final a = Uint32List(l), b = Uint32List(l);
  final g = Uint32List(l), t = Uint32List(l), u = Uint32List(l);
  _halve(a, p, l);
  _halve(b, q, l);
  t.setRange(0, l, a);
  u.setRange(0, l, b);
  _gcd(g, t, u, l);
  _divide(t, b, l, g, l, u);
  final lambda = Uint32List(2 * l);
  _mulWide(lambda, a, l, u, l);
  _add(lambda, lambda, lambda, 2 * l);
  final d = _invertE(lambda, 2 * l);
  // p - 1 and q - 1 are twice the halves
  _add(a, a, a, l);
  _add(b, b, b, l);
  final dp = _invertE(a, l), dq = _invertE(b, l);
  // q^-1 = q^(p - 2) mod p
  final ring = _Ring(Uint32List.fromList(p));
  final qinv = Uint32List(l);
  a[0] -= 1;
  ring.enter(t, q);
  ring.power(qinv, t, a);
  ring.leave(qinv, qinv);
  ring.erase();
  final n = Uint32List(2 * l);
  _mulWide(n, p, l, q, l);

  final size = bits >>> 3;
  final parts = [
    _store(n, 2 * l, size),
    Uint8List.fromList(const [1, 0, 1]),
    _store(d, 2 * l, size),
    _store(p, l, size),
    _store(q, l, size),
    _store(dp, l, size),
    _store(dq, l, size),
    _store(qinv, l, size),
  ];
  for (final v in [p, q, a, b, g, t, u, lambda, d, dp, dq, qinv]) {
    wipe(v);
  }
  try {
    final key = RSAPrivateKey._build(
      [for (final part in parts) _strip(part, 0, part.length)],
      size,
      'bits',
    );
    return RSAKeyPair(key, key.publicKey);
  } finally {
    for (final part in parts) {
      wipe(part);
    }
  }
}

/// Returns a random probable prime of [bits] bits in [bits] / w limbs,
/// rounded up, after FIPS 186-5 Appendix A.1.3: its top two bits are set,
/// which keeps it above sqrt(2) 2^(bits - 1) and the product of two of them
/// at twice the bits; it is 3 modulo 4; and e does not divide it less 1.
/// With [other], it is also more than 2^(bits - 100) away from it.
///
/// Throws a [StateError] after [tries] candidates that were not prime.
Uint32List _prime(
  int bits,
  int rounds,
  int tries,
  Uint32List? other,
  List<int> primes,
  Uint8List Function(int length) random,
) {
  final l = _limbs(bits);
  final size = bits >>> 3;
  for (int i = 0; i < tries;) {
    final bytes = random(size);
    bytes[0] |= 0xC0;
    bytes[size - 1] |= 3;
    final w = _fit(bytes, l)!;
    wipe(bytes);
    if (other != null && _near(w, other, l, bits - 100)) {
      wipe(w);
      continue;
    }
    if (_sieved(w, l, primes) && _isProbablePrime(w, l, rounds, random)) {
      return w;
    }
    wipe(w);
    ++i;
  }
  throw StateError('No prime found: the random generator may be broken');
}

/// Whether |a - b| is at most 2^[k].
bool _near(Uint32List a, Uint32List b, int n, int k) {
  final t = Uint32List(n), u = Uint32List(n);
  final borrow = _sub(t, a, b, n);
  _sub(u, b, a, n);
  // t = |a - b| - 1, which is below 2^k when a bit from k up is set in
  // none of its limbs; equal numbers are near too
  final mask = -borrow & $lm;
  int same = 0, c = 1;
  for (int j = 0; j < n; ++j) {
    final v = t[j] ^ ((t[j] ^ u[j]) & mask);
    same |= v;
    final x = v - c;
    t[j] = x & $lm;
    c = (x >> $w) & 1;
  }
  int high = t[k ~/ $w] >>> (k % $w);
  for (int j = k ~/ $w + 1; j < n; ++j) {
    high |= t[j];
  }
  wipe(t);
  wipe(u);
  return same == 0 || high == 0;
}

/// Returns the odd primes below 2000.
List<int> _smallPrimes() {
  final primes = <int>[];
  for (int v = 3; v < 2000; v += 2) {
    bool prime = true;
    for (int k = 0; k < primes.length && primes[k] * primes[k] <= v; ++k) {
      if (v % primes[k] == 0) {
        prime = false;
        break;
      }
    }
    if (prime) primes.add(v);
  }
  return primes;
}

/// Whether none of the [primes] divides w, and e does not divide w - 1:
/// the remainder of w by a product of a few primes, below 2^26, shows
/// which of them divide it.
bool _sieved(Uint32List w, int n, List<int> primes) {
  for (int i = 0; i < primes.length;) {
    int product = 1;
    int j = i;
    while (j < primes.length && product * primes[j] < 0x4000000) {
      product *= primes[j++];
    }
    final r = _modSmall(w, n, product);
    for (; i < j; ++i) {
      if (r % primes[i] == 0) return false;
    }
  }
  return _modSmall(w, n, _e) != 1;
}

/// Whether the odd [w], above 3, passes [rounds] of the Miller-Rabin test
/// of FIPS 186-5 Appendix B.3.1, each with a random base.
///
/// The exponentiation of a round takes the same steps for every w of a
/// length. For a w that is 3 modulo 4, as [_prime] draws them, there is
/// nothing after it: w passes a round if the power is 1 or w - 1.
bool _isProbablePrime(
  Uint32List w,
  int n,
  int rounds,
  Uint8List Function(int length) random,
) {
  final ring = _Ring(w);
  final size = (ring.bits + 7) >>> 3;
  final less = Uint32List.fromList(w);
  less[0] -= 1;
  // w - 1 = 2^a m, for an odd m
  final m = Uint32List.fromList(less);
  int a = 0;
  do {
    _halve(m, m, n);
    ++a;
  } while (m[0] & 1 == 0);
  // w - 1 in Montgomery form
  final minus = Uint32List(n);
  _sub(minus, w, ring.one, n);
  final z = Uint32List(n);
  bool prime = true;
  for (int round = 0; prime && round < rounds; ++round) {
    Uint32List b;
    while (true) {
      final bytes = random(size);
      bytes[0] &= 0xFF >>> (8 * size - ring.bits);
      b = _fit(bytes, n)!;
      wipe(bytes);
      // 1 < b < w - 1
      if (_differs(b, n, 0) != 0 &&
          _differs(b, n, 1) != 0 &&
          _less(b, less, n) == 1) {
        break;
      }
    }
    ring.enter(b, b);
    ring.power(z, b, m);
    wipe(b);
    if (_differ(z, ring.one, n) == 0 || _differ(z, minus, n) == 0) continue;
    prime = false;
    for (int j = 1; j < a; ++j) {
      ring.mod.sqr(z, z);
      if (_differ(z, minus, n) == 0) {
        prime = true;
        break;
      }
      if (_differ(z, ring.one, n) == 0) break;
    }
  }
  ring.mod.wipe();
  wipe(ring.one);
  wipe(ring.r2);
  wipe(less);
  wipe(m);
  wipe(minus);
  wipe(z);
  return prime;
}

/// Returns e^-1 mod x in [n] limbs, for an [x] of [n] limbs that e does not
/// divide: (1 + k x) / e, for the k below e that makes it whole, which is
/// -x^-1 mod e.
///
/// The division by e is the processor's, as in [_modSmall].
Uint32List _invertE(Uint32List x, int n) {
  // x^-1 = x^(e - 2) mod e, as e is prime
  final r = _modSmall(x, n, _e);
  int inv = 1;
  for (int i = 15; i >= 0; --i) {
    inv = (inv * inv) % _e;
    if (((_e - 2) >> i) & 1 == 1) inv = (inv * r) % _e;
  }
  final k = _e - inv;
  final t = Uint32List(n + 1);
  int c = 1;
  for (int j = 0; j < n; ++j) {
    final v = x[j] * k + c;
    t[j] = v & $lm;
    c = v ~/ _base;
  }
  t[n] = c;
  final out = Uint32List(n);
  int rem = t[n];
  for (int j = n - 1; j >= 0; --j) {
    final v = rem * _base + t[j];
    final q = v ~/ _e;
    out[j] = q;
    rem = v - q * _e;
  }
  wipe(t);
  return out;
}

/// RSAEP and RSAVP1 of RFC 8017 with [key]: [input]^e mod n, or `null` if
/// [input] is not as many bytes as the modulus that hold a number below it.
Uint8List? $rsaPublic(RSAPublicKey key, List<int> input) =>
    key._apply(toUint8List(input));

/// RSADP and RSASP1 of RFC 8017 with [key]: [input]^d mod n, or `null` if
/// [input] is not as many bytes as the modulus that hold a number below it.
Uint8List? $rsaPrivate(RSAPrivateKey key, List<int> input) =>
    key._apply(toUint8List(input));

/// Whether the big-endian number [w], odd and above 3, passes [rounds] of
/// the Miller-Rabin test with the bases of [random].
bool $rsaIsProbablePrime(
  List<int> w,
  int rounds,
  Uint8List Function(int length) random,
) {
  final bytes = toUint8List(w);
  final s = _strip(bytes, 0, bytes.length);
  final n = _limbs(8 * s.length - 8 + s[0].bitLength);
  return _isProbablePrime(_fit(s, n)!, n, rounds, random);
}
