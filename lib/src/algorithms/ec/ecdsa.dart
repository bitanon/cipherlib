// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../ec.dart';

/// The Elliptic Curve Digital Signature Algorithm (ECDSA) on a NIST curve:
/// the owner of a private key signs a message, and anyone with the public
/// key verifies it.
///
/// A signature is r then s, each as big-endian bytes as long as a private
/// key (IEEE P1363, as in JOSE and WebAuthn), or with [der] the DER
/// encoding SEQUENCE { INTEGER r, INTEGER s } that X.509, TLS and OpenSSL
/// use. [verify] takes only the strict form of the one it is set to.
///
/// Each signature takes a new nonce k, and two signatures with one k give
/// away the private key. k comes from RFC 6979's HMAC-DRBG over the private
/// key and the message hash, which also takes fresh random bytes, as many
/// as a private key has, as RFC 6979, section 3.6, allows: k is unique even
/// if the random generator fails, and unpredictable even if a fault or side
/// channel lets an attacker see how it was made. With [deterministic], it
/// is plain RFC 6979: the same key and message always give the same
/// signature.
///
/// A public key is a SEC 1 point: uncompressed (04, x, y) or compressed
/// (02 or 03, x). A private key is a scalar from 1 to n - 1, big-endian.
///
/// This implementation is based on [FIPS 186-5][fips], [RFC 6979][rfc]
/// and [SEC 1 v2][sec1], with the complete addition formulas of [Renes,
/// Costello and Batina][rcb].
///
/// **Note:** No branch or memory index depends on a secret, but Dart
/// runtimes (JIT, AOT, dart2js) cannot guarantee constant-time execution.
/// Consider the deployment environment before relying on it in
/// side-channel-sensitive settings.
///
/// [fips]: https://doi.org/10.6028/NIST.FIPS.186-5
/// [rfc]: https://www.rfc-editor.org/rfc/rfc6979
/// [sec1]: https://www.secg.org/sec1-v2.pdf
/// [rcb]: https://eprint.iacr.org/2015/1060
///
/// {@category Signatures}
final class ECDSA extends SignatureBase {
  /// ECDSA on P-256 (secp256r1) with SHA-256: 32-byte private keys, 65-byte
  /// public keys, and signatures of 64 bytes, or up to 72 with [der].
  const ECDSA.p256({this.der = false, this.deterministic = false})
      : _c = _p256,
        _mac = const HMAC(sha256);

  /// ECDSA on P-384 (secp384r1) with SHA-384: 48-byte private keys, 97-byte
  /// public keys, and signatures of 96 bytes, or up to 104 with [der].
  const ECDSA.p384({this.der = false, this.deterministic = false})
      : _c = _p384,
        _mac = const HMAC(sha384);

  /// ECDSA on P-521 (secp521r1) with SHA-512: 66-byte private keys,
  /// 133-byte public keys, and signatures of 132 bytes, or up to 139 with
  /// [der].
  const ECDSA.p521({this.der = false, this.deterministic = false})
      : _c = _p521,
        _mac = const HMAC(sha512);

  final _Curve _c;

  /// HMAC over the hash of the signatures
  final HMAC _mac;

  /// Whether a signature is DER-encoded, rather than r then s
  final bool der;

  /// Whether the nonce is plain RFC 6979, with no random bytes
  final bool deterministic;

  @override
  String get name => 'ECDSA/${_c.name}/${_mac.algo.name}';

  @override
  int get privateKeySize => _c.size;

  /// Byte length of a public key made by [keygen]: an uncompressed point
  @override
  int get publicKeySize => 1 + 2 * _c.size;

  /// Byte length of the longest signature: two scalars, plus up to 8 bytes
  /// with [der], whose signatures are shorter when r or s has leading zeros
  @override
  int get signatureSize {
    final n = 2 * _c.size;
    if (!der) return n;
    // two INTEGERs, each a byte longer where the top bit of a scalar may be
    // set, in a SEQUENCE whose length takes two bytes from 128 on
    final m = n + ((_c.bits & 7) == 0 ? 6 : 4);
    return m < 128 ? m + 2 : m + 3;
  }

  /// Byte length of the seed accepted by [keygen]: 8 more than a private
  /// key
  @override
  int get seedSize => _c.size + 8;

  /// Generates a [KeyPair]: a random one, or the one of a [seed] of
  /// [seedSize] bytes.
  ///
  /// The private key is (c mod (n - 1)) + 1 for the seed as a big-endian
  /// number c: the method of FIPS 186-5, appendix A.2.1, which is uniform
  /// up to 2^-64. Without a seed, c is [seedSize] bytes from a secure random
  /// generator.
  ///
  /// Throws [ArgumentError] if a provided [seed] is not [seedSize] bytes.
  @override
  KeyPair keygen({List<int>? seed}) => _c.keygen(seed);

  /// Returns the public key of the [privateKey]: the uncompressed point of
  /// the private key times the generator, the same as `ECDH`'s.
  ///
  /// Throws [ArgumentError] if [privateKey] is not [privateKeySize] bytes,
  /// or not from 1 to n - 1.
  @override
  Uint8List publicKey(List<int> privateKey) => _c.publicKey(privateKey);

  /// Reads a public key from DER: a SubjectPublicKeyInfo (RFC 5480) that
  /// names this curve, with the point compressed or not. Returns the
  /// uncompressed point, as [publicKey] makes it.
  ///
  /// Throws [ArgumentError] if [der] is not such an encoding, has bytes
  /// left over, is a key of another algorithm or curve, gives the curve by
  /// its parameters, or holds a point that is not on the curve.
  Uint8List publicKeyFromDer(List<int> der) =>
      _c.publicFromDer(toUint8List(der), 'der');

  /// Reads a public key from the PEM text of RFC 7468: a `PUBLIC KEY`
  /// block, which holds what [publicKeyFromDer] reads.
  ///
  /// Throws [ArgumentError] if [pem] is not one such block, or holds what
  /// [publicKeyFromDer] refuses.
  Uint8List publicKeyFromPem(String pem) => _c.publicFromPem(pem);

  /// Returns the [publicKey], a SEC 1 point, compressed or not, as the DER
  /// of a SubjectPublicKeyInfo (RFC 5480), with the point uncompressed: the
  /// form of a `PUBLIC KEY` block and of an X.509 certificate.
  ///
  /// Throws [ArgumentError] if [publicKey] is not a SEC 1 point on the
  /// curve.
  Uint8List publicKeyToDer(List<int> publicKey) => _c.publicToDer(publicKey);

  /// Returns the [publicKey] as PEM text: a `PUBLIC KEY` block of
  /// [publicKeyToDer].
  ///
  /// Throws [ArgumentError] if [publicKey] is not a SEC 1 point on the
  /// curve.
  String publicKeyToPem(List<int> publicKey) =>
      pemEncode(pemPublicKey, _c.publicToDer(publicKey));

  /// Reads a private key from DER: a PrivateKeyInfo of PKCS #8 (RFC 5958)
  /// that is not encrypted and names this curve, or the ECPrivateKey of
  /// SEC 1 (RFC 5915) on its own. Returns the scalar, [privateKeySize]
  /// bytes.
  ///
  /// Throws [ArgumentError] if [der] is neither, has bytes left over, is a
  /// key of another algorithm or curve, holds a scalar that is not
  /// [privateKeySize] bytes from 1 to n - 1, or holds a public key that is
  /// not the one of the scalar.
  Uint8List privateKeyFromDer(List<int> der) {
    final copy = toUint8List(der);
    try {
      return _c.privateFromDer(copy, 'der', null);
    } finally {
      wipe(copy);
    }
  }

  /// Reads a private key from the PEM text of RFC 7468: a `PRIVATE KEY`
  /// block, which holds a PrivateKeyInfo of PKCS #8, or an `EC PRIVATE KEY`
  /// block, which holds the ECPrivateKey of SEC 1.
  ///
  /// Throws [ArgumentError] if [pem] is not one block of either kind, such
  /// as an `ENCRYPTED PRIVATE KEY`, or holds what [privateKeyFromDer]
  /// refuses.
  Uint8List privateKeyFromPem(String pem) => _c.privateFromPem(pem);

  /// Returns the [privateKey] as the DER of a PrivateKeyInfo of PKCS #8
  /// (RFC 5958), not encrypted, or with [sec1] as the ECPrivateKey of SEC 1
  /// (RFC 5915) with the name of the curve. Each holds the public key too,
  /// as OpenSSL writes it.
  ///
  /// The bytes are the key itself: keep them as carefully as the key.
  ///
  /// Throws [ArgumentError] if [privateKey] is not [privateKeySize] bytes,
  /// or not from 1 to n - 1.
  Uint8List privateKeyToDer(List<int> privateKey, {bool sec1 = false}) =>
      _c.privateToDer(privateKey, sec1);

  /// Returns the [privateKey] as PEM text: a `PRIVATE KEY` block of
  /// [privateKeyToDer], or with [sec1] an `EC PRIVATE KEY` block.
  ///
  /// The text is the key itself: keep it as carefully as the key.
  ///
  /// Throws [ArgumentError] if [privateKey] is not [privateKeySize] bytes,
  /// or not from 1 to n - 1.
  String privateKeyToPem(List<int> privateKey, {bool sec1 = false}) =>
      _c.privateToPem(privateKey, sec1);

  /// Signs the [message] with the [privateKey].
  ///
  /// Throws [ArgumentError] if [privateKey] is not [privateKeySize] bytes,
  /// or not from 1 to n - 1.
  @override
  Uint8List sign(List<int> privateKey, List<int> message) {
    final c = _c;
    final f = c.fn;
    final size = c.size;
    final l = f.m.length;
    final s = c.work();
    // the hash, whose length is that of K and V of the HMAC-DRBG
    final h = _mac.algo.convert(message).bytes;
    final hl = h.length;
    var k = Uint8List(hl);
    var v = Uint8List(hl);
    final x = Uint8List(size);
    final h1 = Uint8List(size);
    final kb = Uint8List(size);
    // the bits past the top of n in a value of [size] bytes
    final cut = 8 * size - c.bits;
    Uint8List? e;
    try {
      c.scalar(s, privateKey);
      final k1 = c.at(_sK1), r2 = c.at(_sR2), one = c.at(_sOne);
      final d = c.at(_sE0), z = d + l, ax = z + l, ay = ax + l, az = ay + l;
      final r = az + l, rm = r + l, t = rm + l;
      s.setRange(d, d + l, s, k1);
      // z is the hash as a number: it has no more bits than n, so bits2int
      // takes it whole, and it is below 2n.
      $fromBytes(s, z, l, h, 0, hl);
      // int2octets(d), and bits2octets(h) = z mod n
      $toBytes(x, 0, size, s, d, l);
      s.setRange(0, l, s, z);
      $Mont.csub(s, r, 0, f.m);
      $toBytes(h1, 0, size, s, r, l);
      // d and z in Montgomery form mod n
      c.load(s, r2, f.r2);
      f.mul(s, d, d, r2);
      f.mul(s, z, z, r2);
      final g = c.base();
      // RFC 6979, section 3.2, steps b to g, with k' of section 3.6
      for (int i = 0; i < hl; ++i) {
        v[i] = 1;
      }
      if (!deterministic) e = randomBytes(size);
      var u = _hmac(k, [
        v,
        const [0],
        x,
        h1,
        if (e != null) e
      ]);
      wipe(k);
      k = u;
      u = _hmac(k, [v]);
      wipe(v);
      v = u;
      u = _hmac(k, [
        v,
        const [1],
        x,
        h1,
        if (e != null) e
      ]);
      wipe(k);
      k = u;
      u = _hmac(k, [v]);
      wipe(v);
      v = u;
      for (;;) {
        // step h: blocks of HMAC_K(V) until they are as long as n, then
        // bits2int of them: as many of their top bits as n has
        for (int i = 0; i < size; i += hl) {
          u = _hmac(k, [v]);
          wipe(v);
          v = u;
          kb.setRange(i, i + hl < size ? i + hl : size, v);
        }
        if (cut != 0) {
          for (int i = size - 1; i > 0; --i) {
            kb[i] = (kb[i] >>> cut) | (kb[i - 1] << (8 - cut));
          }
          kb[0] >>>= cut;
        }
        $fromBytes(s, k1, l, kb, 0, size);
        if (c.inRange(s, k1)) {
          c.mulBase(s, g);
          c.affine(s, ax, ay, az);
          // r = x mod n, with x below p, below 2n
          s.setRange(0, l, s, ax);
          $Mont.csub(s, r, 0, f.m);
          // s = (z + r d) / k mod n
          f.mul(s, rm, r, r2);
          f.mul(s, t, rm, d);
          f.add(s, t, t, z);
          f.mul(s, ax, k1, r2);
          f.mul(s, ay, r2, one);
          f.pow(s, ay, ax, c.nInv, c.at(_sPow));
          f.mul(s, t, ay, t);
          f.mul(s, t, t, one);
          if ($Mont.any(s, r, l) != 0 && $Mont.any(s, t, l) != 0) {
            final out = Uint8List(2 * size);
            $toBytes(out, 0, size, s, r, l);
            $toBytes(out, size, size, s, t, l);
            return der ? _toDer(out, size) : out;
          }
        }
        // A k of n or more, which P-256 meets once in 2^32 signatures and
        // the other curves never in practice, or an r or s of 0. Step h
        // then goes on with a new K and V.
        u = _hmac(k, [
          v,
          const [0]
        ]);
        wipe(k);
        k = u;
        u = _hmac(k, [v]);
        wipe(v);
        v = u;
      }
    } finally {
      wipe(s);
      wipe(k);
      wipe(v);
      wipe(x);
      wipe(h1);
      wipe(kb);
      if (e != null) wipe(e);
    }
  }

  /// Returns whether the [signature] of the [message] verifies under the
  /// [publicKey].
  ///
  /// Returns `false` for any signature that is not valid, in the form of
  /// [der] and strictly so, with r and s from 1 to n - 1.
  ///
  /// Throws [ArgumentError] if [publicKey] is not a SEC 1 point on the
  /// curve.
  @override
  bool verify(List<int> publicKey, List<int> message, List<int> signature) {
    final c = _c;
    final f = c.fn;
    final size = c.size;
    final l = f.m.length;
    final s = c.work();
    final ta = c.at(_sTA), tb = c.at(_sTB);
    c.decode(s, tb + 3 * l, publicKey, 'publicKey');
    final rs = der
        ? _fromDer(signature, size)
        : signature.length == 2 * size
            ? signature
            : null;
    if (rs == null) return false;
    final r = c.at(_sE0), sv = r + l, z = sv + l, w = z + l, x = w + l;
    $fromBytes(s, r, l, rs, 0, size);
    $fromBytes(s, sv, l, rs, size, size);
    if (!c.inRange(s, r) || !c.inRange(s, sv)) return false;
    final h = _mac.algo.convert(message).bytes;
    $fromBytes(s, z, l, h, 0, h.length);
    final r2 = c.at(_sR2), one = c.at(_sOne);
    c.load(s, r2, f.r2);
    // w = 1 / s, in Montgomery form; then u1 = z w and u2 = r w, plain
    f.mul(s, x, sv, r2);
    f.mul(s, w, r2, one);
    f.pow(s, w, x, c.nInv, c.at(_sPow));
    f.mul(s, c.at(_sK1), z, w);
    f.mul(s, c.at(_sK2), r, w);
    c.loadG(s, ta + 3 * l);
    c.table(s, ta);
    c.table(s, tb);
    c.mulPublic(s);
    if (c.affine(s, x, x + l, x + 2 * l) == 0) return false;
    // x mod n, with x below p, below 2n, against r
    s.setRange(0, l, s, x);
    $Mont.csub(s, x, 0, f.m);
    int diff = 0;
    for (int j = 0; j < l; ++j) {
      diff |= s[x + j] ^ s[r + j];
    }
    return diff == 0;
  }

  /// HMAC of the [parts] under the [key], as RFC 6979 uses it. It leaves no
  /// copy of the key: both the MAC and its sink are disposed.
  Uint8List _hmac(Uint8List key, List<List<int>> parts) {
    final mac = _mac.by(key);
    final sink = mac.createSink();
    for (int i = 0; i < parts.length; ++i) {
      sink.add(parts[i]);
    }
    final out = sink.digest().bytes;
    sink.dispose();
    mac.dispose();
    return out;
  }
}

/// The DER encoding SEQUENCE { INTEGER r, INTEGER s } of the signature
/// [rs], r then s of [size] bytes each. The length of an INTEGER fits in
/// one byte, and that of the SEQUENCE in two, for a [size] up to 125.
Uint8List _toDer(Uint8List rs, int size) {
  // skip leading zeros: r and s are not 0
  int i = 0, j = size;
  for (; rs[i] == 0; ++i) {}
  for (; rs[j] == 0; ++j) {}
  // an INTEGER whose top bit is set takes a 0 in front, to stay positive
  final lr = size - i + (rs[i] >>> 7), ls = 2 * size - j + (rs[j] >>> 7);
  // a length of 128 or more is 0x81, then the length
  final n = 4 + lr + ls, p = n < 128 ? 2 : 3;
  final out = Uint8List(p + n);
  out[0] = 0x30;
  // written over by the length when that takes one byte
  out[1] = 0x81;
  out[p - 1] = n;
  out[p] = 2;
  out[p + 1] = lr;
  out.setRange(p + 2 + lr - (size - i), p + 2 + lr, rs, i);
  out[p + 2 + lr] = 2;
  out[p + 3 + lr] = ls;
  out.setRange(p + n - (2 * size - j), p + n, rs, j);
  return out;
}

/// The signature r then s, [size] bytes each, of the DER encoding [sig], or
/// `null` for anything else: a length in a longer form than it needs, a
/// negative INTEGER, a zero in front that is not needed, a value longer
/// than [size] bytes, or bytes after the end. Each element is read as its
/// low 8 bits.
Uint8List? _fromDer(List<int> sig, int size) {
  final b = toUint8List(sig);
  final n = b.length;
  // the longest has two INTEGERs of 1 + size bytes
  if (n < 8 || n > 2 * size + 9 || b[0] != 0x30) return null;
  // the length of the SEQUENCE: one byte below 128, or 0x81 and one byte
  int p = n < 130 ? 2 : 3;
  if (b[p - 1] != n - p || (p == 3 && (b[1] != 0x81 || n < 131))) return null;
  final out = Uint8List(2 * size);
  for (int end = size; end <= 2 * size; end += size) {
    if (p + 2 > n || b[p] != 2) return null;
    int len = b[p + 1];
    p += 2;
    if (len == 0 || p + len > n || b[p] >= 0x80) return null;
    if (b[p] == 0 && len > 1) {
      if (b[p + 1] < 0x80) return null;
      ++p;
      --len;
    }
    if (len > size) return null;
    out.setRange(end - len, end, b, p);
    p += len;
  }
  return p == n ? out : null;
}
