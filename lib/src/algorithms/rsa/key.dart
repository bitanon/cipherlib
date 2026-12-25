// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../rsa.dart';

/// The content of the OBJECT IDENTIFIER rsaEncryption, 1.2.840.113549.1.1.1
const List<int> _rsaOid = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 1, 1];

/// The least and the most bits of a modulus
const int _minBits = 1024;
const int _maxBits = 8192;

const String _pemPublic = 'PUBLIC KEY';
const String _pemPublicPkcs1 = 'RSA PUBLIC KEY';
const String _pemPrivate = 'PRIVATE KEY';
const String _pemPrivatePkcs1 = 'RSA PRIVATE KEY';

/// Returns the AlgorithmIdentifier of rsaEncryption, whose parameters are
/// NULL.
Uint8List _algorithm() => derValue(derSequence, [
      derValue(derOid, [Uint8List.fromList(_rsaOid)]),
      derValue(derNull, const []),
    ]);

/// Reads the AlgorithmIdentifier of rsaEncryption from [r].
void _readAlgorithm(DerReader r) {
  final a = r.read(derSequence);
  a.expect(derOid, _rsaOid);
  a.expect(derNull, const []);
  a.done();
}

/// Returns the [len] bytes of [b] from [start] without their leading zeros.
Uint8List _strip(Uint8List b, int start, int len) {
  final end = start + len;
  while (start < end && b[start] == 0) {
    ++start;
  }
  return Uint8List.sublistView(b, start, end);
}

/// Returns the big-endian number [b] in [n] limbs, or `null` if it takes
/// more.
Uint32List? _fit(Uint8List b, int n) {
  final full = _limbs(8 * b.length);
  final t = Uint32List(full > n ? full : n);
  _load(t, t.length, b, 0, b.length);
  int over = 0;
  for (int j = n; j < t.length; ++j) {
    over |= t[j];
  }
  final out = over == 0 ? (Uint32List(n)..setRange(0, n, t)) : null;
  wipe(t);
  return out;
}

@pragma('vm:never-inline')
Never _disposedKey() => throw StateError('The key is disposed');

/// An RSA public key: the modulus n and the public exponent e.
///
/// A key is read and checked once, by [RSAPublicKey.fromDer],
/// [RSAPublicKey.fromPem] or from its two numbers, and then holds what
/// every operation with it needs. The modulus is odd and has 1024 to 8192
/// bits, and the exponent is odd, at least 3 and at most 256 bits long.
/// Keys of fewer than 2048 bits are read for old data only:
/// [SP 800-131A][sp] does not allow them for anything new.
///
/// [sp]: https://csrc.nist.gov/pubs/sp/800/131/a/r2/final
///
/// {@category Signatures}
final class RSAPublicKey {
  RSAPublicKey._(this._ring, this._e, this.bits);

  /// Creates a key from its [modulus] and its public [exponent], each a
  /// big-endian number; leading zeros are ignored.
  ///
  /// Throws an [ArgumentError] if the modulus is even or has fewer than
  /// 1024 or more than 8192 bits, or if the exponent is even, below 3 or
  /// longer than 256 bits.
  factory RSAPublicKey(List<int> modulus, List<int> exponent) {
    final n = toUint8List(modulus);
    final e = toUint8List(exponent);
    return _make(_strip(n, 0, n.length), _strip(e, 0, e.length), 'modulus');
  }

  /// Reads a key from DER: a SubjectPublicKeyInfo of RFC 5280, or the
  /// RSAPublicKey of PKCS #1 (RFC 8017) on its own.
  ///
  /// Throws an [ArgumentError] if [der] is neither, has bytes left over, or
  /// holds a key that [RSAPublicKey.new] refuses.
  factory RSAPublicKey.fromDer(List<int> der) =>
      _read(toUint8List(der), 'der', null);

  /// Reads a key from the PEM text of RFC 7468: a `PUBLIC KEY` block, which
  /// holds a SubjectPublicKeyInfo, or an `RSA PUBLIC KEY` block, which
  /// holds the RSAPublicKey of PKCS #1.
  ///
  /// Throws an [ArgumentError] if [pem] is not one block of either kind, or
  /// holds what [RSAPublicKey.fromDer] refuses.
  factory RSAPublicKey.fromPem(String pem) {
    final (label, der) = pemDecode(pem, 'pem');
    if (label != _pemPublic && label != _pemPublicPkcs1) {
      throw ArgumentError.value(pem.length, 'pem', 'not an RSA public key');
    }
    return _read(der, 'pem', label == _pemPublicPkcs1);
  }

  /// The modulus, in Montgomery form
  final _Ring _ring;

  /// The public exponent, big-endian with no leading zero
  final Uint8List _e;

  /// The length of the modulus in bits
  final int bits;

  /// The length of the modulus in bytes, which is the length of a signature
  /// and of a ciphertext
  int get size => (bits + 7) >>> 3;

  /// The modulus n, as [size] big-endian bytes
  Uint8List get modulus => _store(_ring.m, _ring.n, size);

  /// The public exponent e, as big-endian bytes with no leading zero
  Uint8List get exponent => Uint8List.fromList(_e);

  /// Returns the key as the DER of a SubjectPublicKeyInfo (RFC 5280), the
  /// form of a `PUBLIC KEY` block and of an X.509 certificate.
  Uint8List toSpki() {
    final key = toPkcs1();
    return derValue(derSequence, [
      _algorithm(),
      derValue(derBitString, [Uint8List(1), key]),
    ]);
  }

  /// Returns the key as the DER of the RSAPublicKey of PKCS #1 (RFC 8017).
  Uint8List toPkcs1() =>
      derValue(derSequence, [derUnsigned(modulus), derUnsigned(_e)]);

  /// Returns the key as PEM text: a `PUBLIC KEY` block of [toSpki], or an
  /// `RSA PUBLIC KEY` block of [toPkcs1] if [pkcs1] is true.
  String toPem({bool pkcs1 = false}) => pkcs1
      ? pemEncode(_pemPublicPkcs1, toPkcs1())
      : pemEncode(_pemPublic, toSpki());

  static RSAPublicKey _read(Uint8List der, String name, bool? pkcs1) {
    final top = DerReader(der, name);
    DerReader key = top.read(derSequence);
    top.done();
    if (!(pkcs1 ?? key.tag == derInteger)) {
      _readAlgorithm(key);
      final bits = key.read(derBitString);
      key.done();
      // a bit string of whole bytes
      if (bits.isDone || der[bits.pos] != 0) top.fail();
      bits.pos++;
      key = bits.read(derSequence);
      bits.done();
    }
    final (ni, nn) = key.integer();
    final (ei, en) = key.integer();
    key.done();
    return _make(
      Uint8List.sublistView(der, ni, ni + nn),
      Uint8List.sublistView(der, ei, ei + en),
      name,
    );
  }

  /// Makes the key of the modulus [n] and the exponent [e], big-endian
  /// with no leading zeros.
  static RSAPublicKey _make(Uint8List n, Uint8List e, String name) {
    final bits = n.isEmpty ? 0 : 8 * n.length - 8 + n[0].bitLength;
    if (bits < _minBits || bits > _maxBits) {
      throw ArgumentError.value(
        bits,
        name,
        'the modulus must have $_minBits to $_maxBits bits',
      );
    }
    if (n[n.length - 1] & 1 == 0) {
      throw ArgumentError.value(bits, name, 'the modulus must be odd');
    }
    if (e.isEmpty ||
        e.length > 32 ||
        e[e.length - 1] & 1 == 0 ||
        (e.length == 1 && e[0] < 3)) {
      throw ArgumentError.value(
        e.length,
        name,
        'the public exponent must be odd, at least 3 and at most 256 bits',
      );
    }
    return RSAPublicKey._(
      _Ring(_fit(n, _limbs(bits))!),
      Uint8List.fromList(e),
      bits,
    );
  }

  /// Returns [input]^e mod n as [size] bytes: RSAEP and RSAVP1 of RFC 8017.
  /// Returns `null` if [input] is not [size] bytes that hold a number below
  /// n.
  Uint8List? _apply(Uint8List input) {
    final ring = _ring;
    final n = ring.n;
    if (input.length != size) return null;
    final x = _fit(input, n);
    if (x == null || _less(x, ring.m, n) == 0) return null;
    final y = Uint32List(n);
    ring.enter(x, x);
    ring.powerPublic(y, x, _e);
    ring.leave(y, y);
    return _store(y, n, size);
  }
}

/// An RSA private key, in the form of PKCS #1 (RFC 8017): the modulus and
/// both exponents, the two primes p and q, and the three numbers of the
/// Chinese remainder theorem.
///
/// A key is read and checked once, by [RSAPrivateKey.fromDer] or
/// [RSAPrivateKey.fromPem], or made by [RSA.keygen]. It holds its secrets
/// until [dispose] zeroes them; any use after that throws a [StateError].
///
/// An operation with it runs in a time that depends on the size of the key
/// and not on its value: the two exponentiations take every step for every
/// bit, and pick their table entries with masks. The input is blinded with
/// a random number, and the result is checked with the public key before
/// it leaves, so that a fault in one half cannot give away a prime.
///
/// {@category Signatures}
final class RSAPrivateKey {
  RSAPrivateKey._(
    this.publicKey,
    this._p,
    this._q,
    this._d,
    this._dp,
    this._dq,
    this._qinv,
  );

  /// Reads a key from DER: a PrivateKeyInfo of PKCS #8 (RFC 5958) that is
  /// not encrypted, or the RSAPrivateKey of PKCS #1 (RFC 8017) on its own,
  /// with two primes.
  ///
  /// Throws an [ArgumentError] if [der] is neither, has bytes left over, or
  /// holds numbers that are not one key: n is p q, each of d, dP and dQ
  /// inverts e, and qInv inverts q modulo p. The public part follows the
  /// rules of [RSAPublicKey.new]. The primes are not tested for primality.
  factory RSAPrivateKey.fromDer(List<int> der) {
    final copy = toUint8List(der);
    try {
      return _read(copy, 'der', null);
    } finally {
      wipe(copy);
    }
  }

  /// Reads a key from the PEM text of RFC 7468: a `PRIVATE KEY` block,
  /// which holds a PrivateKeyInfo of PKCS #8, or an `RSA PRIVATE KEY`
  /// block, which holds the RSAPrivateKey of PKCS #1.
  ///
  /// Throws an [ArgumentError] if [pem] is not one block of either kind,
  /// such as an `ENCRYPTED PRIVATE KEY`, or holds what
  /// [RSAPrivateKey.fromDer] refuses.
  factory RSAPrivateKey.fromPem(String pem) {
    final (label, der) = pemDecode(pem, 'pem');
    try {
      if (label != _pemPrivate && label != _pemPrivatePkcs1) {
        throw ArgumentError.value(pem.length, 'pem', 'not an RSA private key');
      }
      return _read(der, 'pem', label == _pemPrivatePkcs1);
    } finally {
      wipe(der);
    }
  }

  /// The public key of this key
  final RSAPublicKey publicKey;

  /// The primes, in Montgomery form, in the same number of limbs
  final _Ring _p, _q;

  /// The private exponent d, in twice the limbs of a prime
  final Uint32List _d;

  /// d mod (p - 1), d mod (q - 1) and q^-1 mod p
  final Uint32List _dp, _dq, _qinv;

  /// r^e and r^-1 modulo n, in Montgomery form, for the random r that
  /// blinds the next operation
  Uint32List? _blind, _unblind;

  /// The operations since the r was drawn
  int _uses = 0;

  bool _disposed = false;

  /// The length of the modulus in bits
  int get bits => publicKey.bits;

  /// Returns the key as the DER of a PrivateKeyInfo of PKCS #8 (RFC 5958),
  /// not encrypted: the form of a `PRIVATE KEY` block.
  ///
  /// The bytes are the key itself: keep them as carefully as the key.
  Uint8List toPkcs8() {
    final key = toPkcs1();
    final octets = derValue(derOctetString, [key]);
    final out = derValue(derSequence, [
      derUnsigned(Uint8List(1)),
      _algorithm(),
      octets,
    ]);
    wipe(key);
    wipe(octets);
    return out;
  }

  /// Returns the key as the DER of the RSAPrivateKey of PKCS #1 (RFC 8017).
  ///
  /// The bytes are the key itself: keep them as carefully as the key.
  Uint8List toPkcs1() {
    if (_disposed) _disposedKey();
    final pub = publicKey;
    final l = _p.n;
    final size = pub.size;
    final parts = [
      Uint8List(1),
      pub.modulus,
      pub._e,
      _store(_d, 2 * l, size),
      _store(_p.m, l, size),
      _store(_q.m, l, size),
      _store(_dp, l, size),
      _store(_dq, l, size),
      _store(_qinv, l, size),
    ];
    final fields = [for (final part in parts) derUnsigned(part)];
    final out = derValue(derSequence, fields);
    for (int i = 3; i < parts.length; ++i) {
      wipe(parts[i]);
      wipe(fields[i]);
    }
    return out;
  }

  /// Returns the key as PEM text: a `PRIVATE KEY` block of [toPkcs8], or an
  /// `RSA PRIVATE KEY` block of [toPkcs1] if [pkcs1] is true.
  ///
  /// The text is the key itself: keep it as carefully as the key.
  String toPem({bool pkcs1 = false}) {
    final der = pkcs1 ? toPkcs1() : toPkcs8();
    final text = pemEncode(pkcs1 ? _pemPrivatePkcs1 : _pemPrivate, der);
    wipe(der);
    return text;
  }

  /// Zeroes the secrets of the key. The key cannot be used after this; its
  /// [publicKey] can.
  void dispose() {
    _disposed = true;
    _p.erase();
    _q.erase();
    wipe(_d);
    wipe(_dp);
    wipe(_dq);
    wipe(_qinv);
    _dropBlinding();
  }

  void _dropBlinding() {
    final blind = _blind, unblind = _unblind;
    if (blind != null) wipe(blind);
    if (unblind != null) wipe(unblind);
    _blind = null;
    _unblind = null;
    _uses = 0;
  }

  static RSAPrivateKey _read(Uint8List der, String name, bool? pkcs1) {
    final top = DerReader(der, name);
    DerReader key = top.read(derSequence);
    top.done();
    int version = key.small();
    if (!(pkcs1 ?? key.tag == derInteger)) {
      // PKCS #8, of version 1 or 2: the algorithm, the key, and then
      // attributes and, in version 2, a public key, which are not read
      if (version > 1) top.fail();
      _readAlgorithm(key);
      final octets = key.read(derOctetString);
      if (key.tag == 0xA0) key.read(0xA0);
      if (version == 1 && key.tag == 0x81) key.read(0x81);
      key.done();
      key = octets.read(derSequence);
      octets.done();
      version = key.small();
    }
    // two primes only
    if (version != 0) top.fail();
    final parts = <Uint8List>[];
    for (int i = 0; i < 8; ++i) {
      final (at, n) = key.integer();
      parts.add(Uint8List.sublistView(der, at, at + n));
    }
    key.done();
    return _build(parts, der.length, name);
  }

  /// Makes the key of n, e, d, p, q, dP, dQ and qInv, the [parts] in that
  /// order, each big-endian with no leading zeros, after checking that
  /// they are one key. A failure names [name] and [length].
  static RSAPrivateKey _build(List<Uint8List> parts, int length, String name) {
    final pub = RSAPublicKey._make(parts[0], parts[1], name);
    final pb = parts[3], qb = parts[4];
    final ln = pub._ring.n;
    // the limbs of the longer prime, for both; the lengths are not secret
    final pBits = pb.isEmpty ? 0 : 8 * pb.length - 8 + pb[0].bitLength;
    final qBits = qb.isEmpty ? 0 : 8 * qb.length - 8 + qb[0].bitLength;
    final l = _limbs(pBits > qBits ? pBits : qBits);
    final n = _fit(parts[0], 2 * l);
    final e = _fit(parts[1], _limbs(8 * parts[1].length))!;
    final d = _fit(parts[2], 2 * l);
    final p = _fit(pb, l)!, q = _fit(qb, l)!;
    final dp = _fit(parts[5], l), dq = _fit(parts[6], l);
    final qinv = _fit(parts[7], l);
    final t = Uint32List(2 * l + e.length);
    final r = Uint32List(l);
    final less = Uint32List(l);
    bool good = pBits > 1 &&
        qBits > 1 &&
        2 * l >= ln &&
        n != null &&
        d != null &&
        dp != null &&
        dq != null &&
        qinv != null;
    if (good) {
      // n = p q, both are odd, and qInv is below p
      int bad = ((p[0] & q[0] & 1) ^ 1) | (1 ^ _less(qinv, p, l));
      _mulWide(t, p, l, q, l);
      bad |= _differ(t, n, 2 * l);
      for (int half = 0; half < 2; ++half) {
        final prime = half == 0 ? p : q;
        final ex = half == 0 ? dp : dq;
        // the prime less 1
        less.setRange(0, l, prime);
        less[0] &= $lm - 1;
        // e dP = 1 mod (p - 1): the product is odd, and without its last
        // bit it is a multiple
        _mulWide(t, ex, l, e, e.length);
        bad |= (t[0] & 1) ^ 1;
        t[0] &= $lm - 1;
        _divide(r, t, l + e.length, less, l);
        bad |= _differs(r, l, 0);
        // d = dP mod (p - 1)
        _divide(r, d, 2 * l, less, l);
        bad |= _differ(r, ex, l);
      }
      good = bad == 0;
    }
    wipe(t);
    wipe(less);
    if (good) {
      // qInv q = 1 mod p
      final rp = _Ring(p), rq = _Ring(q);
      rp.enter(r, q);
      rp.mod.mul(r, r, qinv!);
      rp.mod.wipe();
      if (_differs(r, l, 1) == 0) {
        wipe(r);
        return RSAPrivateKey._(pub, rp, rq, d!, dp!, dq!, qinv);
      }
      rp.erase();
      rq.erase();
    }
    for (final v in [r, p, q, d, dp, dq, qinv]) {
      if (v != null) wipe(v);
    }
    throw ArgumentError.value(length, name, 'not a consistent RSA private key');
  }

  /// o = x^(a mod (p - 1), b mod (q - 1)) mod n by the Chinese remainder
  /// theorem, for the exponents [a] modulo p - 1 and [b] modulo q - 1;
  /// [o] and [x] hold twice the limbs of a prime, and [x] is below n.
  void _crt(Uint32List o, Uint32List x, Uint32List a, Uint32List b) {
    final rp = _p, rq = _q;
    final l = rp.n;
    final xp = Uint32List(l), xq = Uint32List(l);
    final m1 = Uint32List(l), m2 = Uint32List(l);
    rp.reduce(xp, x, m1);
    rq.reduce(xq, x, m1);
    // an exponent is below its prime, whose length is not secret
    rp.power(m1, xp, a, rp.bits);
    rq.power(m2, xq, b, rq.bits);
    // h = qInv (m1 - m2) mod p, and the result is m2 + h q
    rq.leave(m2, m2);
    rp.enter(xp, m2);
    _modSub(m1, m1, xp, rp.m, l);
    rp.mod.mul(m1, m1, _qinv);
    _mulWide(o, m1, l, rq.m, l);
    int c = 0;
    for (int j = 0; j < l; ++j) {
      final v = o[j] + m2[j] + c;
      o[j] = v & $lm;
      c = v >>> $w;
    }
    for (int j = l; j < 2 * l; ++j) {
      final v = o[j] + c;
      o[j] = v & $lm;
      c = v >>> $w;
    }
    wipe(xp);
    wipe(xq);
    wipe(m1);
    wipe(m2);
  }

  /// Draws the r of the next operations, and sets r^e and r^-1 modulo n.
  ///
  /// r is below n and odd. Its inverse is r^(p - 2) modulo p and r^(q - 2)
  /// modulo q, put together as a result is, so it costs what an operation
  /// costs; it is then squared for each operation, and drawn again after
  /// 32 of them.
  void _newBlinding() {
    final pub = publicKey;
    final ring = pub._ring;
    final ln = ring.n;
    final l = _p.n;
    final size = pub.size;
    final bytes = randomBytes(size);
    bytes[0] &= 0xFF >>> (8 * size - pub.bits + 1);
    bytes[size - 1] |= 1;
    final r = _fit(bytes, 2 * l)!;
    final inv = Uint32List(2 * l);
    final a = Uint32List(l), b = Uint32List(l);
    final two = Uint32List(l);
    two[0] = 2;
    _sub(a, _p.m, two, l);
    _sub(b, _q.m, two, l);
    _crt(inv, r, a, b);
    final blind = Uint32List(ln), unblind = Uint32List(ln);
    ring.enter(r, r);
    ring.powerPublic(blind, r, pub._e);
    ring.enter(unblind, inv);
    _blind = blind;
    _unblind = unblind;
    wipe(bytes);
    wipe(r);
    wipe(inv);
    wipe(a);
    wipe(b);
  }

  /// Returns [input]^d mod n as as many bytes as the modulus has: RSADP and
  /// RSASP1 of RFC 8017. Returns `null` if [input] is not that many bytes
  /// that hold a number below n.
  ///
  /// Throws a [StateError] if the result fails its check with the public
  /// key, which a fault in the computation causes, and after [dispose].
  Uint8List? _apply(Uint8List input) {
    if (_disposed) _disposedKey();
    final pub = publicKey;
    final ring = pub._ring;
    final mod = ring.mod;
    final ln = ring.n;
    final l = _p.n;
    if (input.length != pub.size) return null;
    final c = _fit(input, ln);
    if (c == null || _less(c, ring.m, ln) == 0) return null;
    if (_uses == 0) _newBlinding();
    final blind = _blind!, unblind = _unblind!;
    final x = Uint32List(2 * l), y = Uint32List(2 * l);
    final t = Uint32List(ln);
    try {
      // (c r^e)^d = m r
      mod.mul(x, c, blind);
      _crt(y, x, _dp, _dq);
      mod.mul(y, y, unblind);
      // m^e is c again, or a half went wrong
      ring.enter(x, y);
      ring.powerPublic(t, x, pub._e);
      ring.leave(t, t);
      if (_differ(t, c, ln) != 0) {
        _dropBlinding();
        throw StateError('The RSA private-key operation failed its check');
      }
      mod.sqr(blind, blind);
      mod.sqr(unblind, unblind);
      _uses = (_uses + 1) & 31;
      return _store(y, ln, pub.size);
    } finally {
      wipe(x);
      wipe(y);
      wipe(t);
      mod.wipe();
      _p.mod.wipe();
      _q.mod.wipe();
    }
  }
}

/// An RSA private key and its public key, as [RSA.keygen] makes them.
///
/// {@category Signatures}
final class RSAKeyPair {
  /// The private key, which stays with its owner
  final RSAPrivateKey privateKey;

  /// The public key, which goes to the other party
  final RSAPublicKey publicKey;

  /// Holds a [privateKey] and its [publicKey], without checking that they
  /// match. [RSA.keygen] makes a pair that does.
  const RSAKeyPair(this.privateKey, this.publicKey);
}
