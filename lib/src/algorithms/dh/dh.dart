// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../rsa.dart';

/// Diffie-Hellman key agreement over the finite-field groups of RFC 7919
/// (ffdhe2048 to ffdhe8192, which TLS 1.3 names) and of RFC 3526 (the MODP
/// groups 14 to 18, which SSH and IKE name).
///
/// Each party makes a key pair with [keygen] and sends its public key; then
/// [sharedSecret] of the own private key and the other party's public key
/// is the same for both. The secret is not uniformly random: pass it
/// through a key derivation function before it is used as a key.
///
/// New designs use `X25519` or `ECDH`, which are far faster at the same
/// strength. These groups serve protocols that still negotiate them.
///
/// ```dart
/// final dh = DH.ffdhe3072();
/// final alice = dh.keygen();
/// final bob = dh.keygen();
/// final secret = dh.sharedSecret(alice.privateKey, bob.publicKey);
/// ```
///
/// A public key is g^x mod p for the generator 2 and the private key x, a
/// big-endian number of as many bytes as p. [sharedSecret] checks that the
/// key of the other party is from 2 to p - 2 and of order q = (p - 1) / 2,
/// the full validation of SP 800-56A, section 5.6.2.3.1. A private key is a
/// big-endian number from 1 to q - 1: [privateKeySize] bytes as [keygen]
/// makes it, a short exponent of the size RFC 7919 gives for the group, or
/// as many bytes as p for a key made elsewhere.
///
/// This implementation is based on [RFC 7919][rfc7919], [RFC 3526][rfc3526]
/// and [NIST SP 800-56A Rev. 3][sp].
///
/// **Note:** No branch or memory index depends on a secret, but Dart
/// runtimes (JIT, AOT, dart2js) cannot guarantee constant-time execution.
/// Consider the deployment environment before relying on it in
/// side-channel-sensitive settings.
///
/// [rfc7919]: https://www.rfc-editor.org/rfc/rfc7919
/// [rfc3526]: https://www.rfc-editor.org/rfc/rfc3526
/// [sp]: https://doi.org/10.6028/NIST.SP.800-56Ar3
///
/// {@category Key encapsulation}
final class DH {
  /// DH in ffdhe2048 of RFC 7919: 256-byte public keys and shared secrets,
  /// and 29-byte private keys.
  const DH.ffdhe2048() : _g = _ffdhe2048;

  /// DH in ffdhe3072 of RFC 7919: 384-byte public keys and shared secrets,
  /// and 35-byte private keys.
  const DH.ffdhe3072() : _g = _ffdhe3072;

  /// DH in ffdhe4096 of RFC 7919: 512-byte public keys and shared secrets,
  /// and 41-byte private keys.
  const DH.ffdhe4096() : _g = _ffdhe4096;

  /// DH in ffdhe6144 of RFC 7919: 768-byte public keys and shared secrets,
  /// and 47-byte private keys.
  const DH.ffdhe6144() : _g = _ffdhe6144;

  /// DH in ffdhe8192 of RFC 7919: 1024-byte public keys and shared secrets,
  /// and 50-byte private keys.
  const DH.ffdhe8192() : _g = _ffdhe8192;

  /// DH in the 2048-bit MODP group of RFC 3526, group 14: 256-byte public
  /// keys and shared secrets, and 29-byte private keys.
  const DH.modp2048() : _g = _modp2048;

  /// DH in the 3072-bit MODP group of RFC 3526, group 15: 384-byte public
  /// keys and shared secrets, and 35-byte private keys.
  const DH.modp3072() : _g = _modp3072;

  /// DH in the 4096-bit MODP group of RFC 3526, group 16: 512-byte public
  /// keys and shared secrets, and 41-byte private keys.
  const DH.modp4096() : _g = _modp4096;

  /// DH in the 6144-bit MODP group of RFC 3526, group 17: 768-byte public
  /// keys and shared secrets, and 47-byte private keys.
  const DH.modp6144() : _g = _modp6144;

  /// DH in the 8192-bit MODP group of RFC 3526, group 18: 1024-byte public
  /// keys and shared secrets, and 50-byte private keys.
  const DH.modp8192() : _g = _modp8192;

  final _Group _g;

  /// The name of the algorithm: DH/ffdhe2048 to DH/ffdhe8192, or
  /// DH/modp2048 to DH/modp8192
  String get name => 'DH/${_g.name}';

  /// Byte length of a private key made by [keygen]
  int get privateKeySize => _g.exponent;

  /// Byte length of a public key: that of the prime
  int get publicKeySize => _g.size;

  /// Byte length of the shared secret: that of the prime
  int get sharedSecretSize => _g.size;

  /// Byte length of the seed accepted by [keygen]: 8 more than a private
  /// key
  int get seedSize => _g.exponent + 8;

  /// Generates a [KeyPair]: a random one, or the one of a [seed] of
  /// [seedSize] bytes.
  ///
  /// The private key is (c mod (2^N - 1)) + 1 for the seed as a big-endian
  /// number c and the N bits of a private key: the method of SP 800-56A,
  /// section 5.6.1.1.3, which is uniform up to 2^-64. Without a seed, c is
  /// [seedSize] bytes from a secure random generator.
  ///
  /// Throws [ArgumentError] if a provided [seed] is not [seedSize] bytes.
  KeyPair keygen({List<int>? seed}) => _g.keygen(seed);

  /// Returns the public key of the [privateKey]: 2 to its power modulo p,
  /// [publicKeySize] bytes.
  ///
  /// Throws [ArgumentError] if [privateKey] is not [privateKeySize] or
  /// [publicKeySize] bytes, or not from 1 to q - 1.
  Uint8List publicKey(List<int> privateKey) => _g.power(privateKey, null);

  /// Returns the secret that the owner of the [privateKey] shares with the
  /// owner of the [publicKey]: [sharedSecretSize] bytes with their leading
  /// zeros, as TLS 1.3 takes it.
  ///
  /// Throws [ArgumentError] if [publicKey] is not [publicKeySize] bytes of
  /// a number from 2 to p - 2 of order q, or if [privateKey] is not
  /// [privateKeySize] or [publicKeySize] bytes from 1 to q - 1.
  HashDigest sharedSecret(List<int> privateKey, List<int> publicKey) =>
      HashDigest(_g.power(privateKey, publicKey));
}

/// A group of [DH]: a safe prime p with the generator 2.
final class _Group {
  const _Group(this.name, this.size, this.exponent, this.words, this.x);

  /// The name of the group in its RFC
  final String name;

  /// The bytes of p
  final int size;

  /// The bytes of a private key made here
  final int exponent;

  /// The constant that p is cut from, in words of 32 bits
  final List<int> words;

  /// What p adds to the constant
  final int x;

  /// Returns p, in [n] limbs.
  Uint32List prime(int n) {
    // plus X - 1: the 1 goes to the 64 bits below, which it leaves as ones
    final p = Uint32List(n);
    $prime(p, n, words, size >>> 2, x);
    return p;
  }

  /// Returns the key pair of the [seed], or of random bytes.
  KeyPair keygen(List<int>? seed) {
    final k = exponent;
    if (seed != null && seed.length != k + 8) {
      lengthError('seed', seed.length, {k + 8});
    }
    final c = seed == null ? randomBytes(k + 8) : Uint8List.fromList(seed);
    final n = _limbs(8 * k), cn = _limbs(8 * k + 64);
    final v = Uint32List(cn);
    final r = Uint32List(n);
    final m = Uint32List(n);
    final one = Uint32List(n);
    try {
      // m = 2^(8 k) - 1
      for (int j = 0; j < n; ++j) {
        m[j] = $lm;
      }
      m[n - 1] = (1 << (8 * k - $w * (n - 1))) - 1;
      _load(v, cn, c, 0, k + 8);
      _divide(r, v, cn, m, n);
      one[0] = 1;
      _add(r, r, one, n);
      final sk = _store(r, n, k);
      return KeyPair(sk, power(sk, null));
    } finally {
      wipe(c);
      wipe(v);
      wipe(r);
    }
  }

  /// Returns [pk] to the power [sk] modulo p, or 2 to that power without a
  /// [pk], in [size] bytes, after the checks of both.
  Uint8List power(List<int> sk, List<int>? pk) {
    final size = this.size;
    final n = _limbs(8 * size);
    final len = sk.length;
    if (pk != null && pk.length != size) {
      lengthError('publicKey', pk.length, {size});
    }
    if (len != exponent && len != size) {
      lengthError('privateKey', len, {exponent, size});
    }
    final ring = _Ring(prime(n), pk != null);
    final m = ring.m;
    final base = Uint32List(n);
    final e = Uint32List(n);
    final o = Uint32List(n);
    final bytes = Uint8List.fromList(sk);
    try {
      if (pk != null) {
        // a public value: its checks may take a time that depends on it
        _load(base, n, toUint8List(pk), 0, size);
        // p - 1 has the order 2, so the second check refuses it
        if (_differs(base, n, 0) == 0 ||
            _differs(base, n, 1) == 0 ||
            _less(base, m, n) == 0) {
          _notInGroup();
        }
        o.setAll(0, m);
        e.setAll(0, base);
        if (_residue(e, o, n) != 1) _notInGroup();
        ring.enter(base, base);
      }
      _load(e, n, bytes, 0, len);
      // q = (p - 1) / 2
      _halve(o, m, n);
      final zero = _differs(e, n, 0), below = _less(e, o, n);
      if (zero == 0 || below == 0) {
        throw ArgumentError('must be in [1, q - 1]', 'privateKey');
      }
      if (pk == null) {
        ring.powerOfTwo(o, e, 8 * len);
      } else {
        ring.power(o, base, e, 8 * len);
      }
      ring.leave(o, o);
      return _store(o, n, size);
    } finally {
      wipe(bytes);
      wipe(base);
      wipe(e);
      wipe(o);
      ring.erase();
    }
  }
}

/// Returns the Legendre symbol of [a] over the odd prime [m]: 1 if a is a
/// square modulo m, and -1 if not, for an a from 1 to m - 1. Both lists are
/// overwritten.
///
/// By Euler's criterion it is a^((m - 1) / 2) mod m, so for a safe prime it
/// tells whether a has the order q, without the exponentiation. The binary
/// algorithm, with the rules of the Jacobi symbol: an even a loses its
/// zero bits, each of which changes the sign if m is 3 or 5 modulo 8; the
/// two are swapped to keep a the larger, which changes it if both are 3
/// modulo 4; and a loses m. Its time depends on [a], which is public: the
/// limbs that both have at zero are left out, and a compare stops at the
/// first limb that differs.
int _residue(Uint32List a, Uint32List m, int n) {
  int t = 1;
  while (true) {
    while (a[0] & 1 == 0) {
      // the zero bits of the low limb, w - 1 of them at most in one pass
      final low = a[0] | (1 << ($w - 1));
      final k = (low & -low).bitLength - 1;
      for (int j = 0; j < n - 1; ++j) {
        a[j] = (a[j] >>> k) | ((a[j + 1] << ($w - k)) & $lm);
      }
      a[n - 1] >>>= k;
      final r = m[0] & 7;
      if (k & 1 == 1 && (r == 3 || r == 5)) t = -t;
    }
    while (n > 1 && (a[n - 1] | m[n - 1]) == 0) {
      --n;
    }
    int i = n - 1;
    while (i > 0 && a[i] == m[i]) {
      --i;
    }
    if (a[i] < m[i]) {
      final x = a;
      a = m;
      m = x;
      if (a[0] & m[0] & 3 == 3) t = -t;
    }
    int borrow = 0, any = 0;
    for (int j = 0; j < n; ++j) {
      final x = a[j] - m[j] - borrow;
      final v = x & $lm;
      a[j] = v;
      any |= v;
      borrow = (x >> $w) & 1;
    }
    // at zero the two were equal: both 1, as they had no common factor
    if (any == 0) return t;
  }
}

/// Throws the [ArgumentError] of a public key outside the group.
@pragma('vm:never-inline')
Never _notInGroup() =>
    throw ArgumentError('not an element of order q', 'publicKey');
