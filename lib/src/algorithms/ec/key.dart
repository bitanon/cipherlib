// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../ec.dart';

/// The content of the OBJECT IDENTIFIER id-ecPublicKey, 1.2.840.10045.2.1
const List<int> _ecOid = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];

/// The label of a PEM block that holds the ECPrivateKey of RFC 5915
const String _pemEc = 'EC PRIVATE KEY';

/// The keys of a curve as DER and PEM: the SubjectPublicKeyInfo of RFC
/// 5480, the PrivateKeyInfo of PKCS #8 (RFC 5958) and the ECPrivateKey of
/// SEC 1 (RFC 5915), each with the curve by its name only.
extension _CurveKeys on _Curve {
  /// Returns the uncompressed point of the SEC 1 point [pk], compressed or
  /// not.
  ///
  /// Throws the [ArgumentError] of [decode], naming [name], if it is not a
  /// point on the curve.
  Uint8List point(List<int> pk, String name) {
    final s = work();
    final l = fp.m.length;
    final p = at(_sTA), x = at(_sE0), one = at(_sOne);
    decode(s, p, pk, name);
    // out of Montgomery form
    fp.mul(s, x, p, one);
    fp.mul(s, x + l, p + l, one);
    return encode(s, x, x + l);
  }

  /// Returns the uncompressed point of [key], a point held by the encoding
  /// [der].
  Uint8List _held(Uint8List key, Uint8List der, String name) {
    if (key.length != 1 + size && key.length != 1 + 2 * size) {
      DerReader(der, name).fail();
    }
    return point(key, name);
  }

  /// Reads the SubjectPublicKeyInfo [der] and returns its point,
  /// uncompressed.
  Uint8List publicFromDer(Uint8List der, String name) =>
      _held(spkiDecode(der, name, this.name, _ecOid, oid), der, name);

  /// Reads a `PUBLIC KEY` block and returns its point, uncompressed.
  Uint8List publicFromPem(String pem) {
    final (der, _) = pemKey(pem, 'a public key', pemPublicKey);
    return publicFromDer(der, 'pem');
  }

  /// Returns the SubjectPublicKeyInfo of the SEC 1 point [pk], with the
  /// point uncompressed.
  Uint8List publicToDer(List<int> pk) =>
      spkiEncode(_ecOid, oid, point(pk, 'publicKey'));

  /// Reads the private key of [der]: a PrivateKeyInfo, or with [sec1] an
  /// ECPrivateKey on its own, or whichever it is when [sec1] is `null`.
  ///
  /// Throws [ArgumentError] if it is neither, is of another curve, holds a
  /// scalar that is not [size] bytes from 1 to n - 1, or holds a public key
  /// that is not the one of the scalar.
  Uint8List privateFromDer(Uint8List der, String name, bool? sec1) {
    final top = DerReader(der, name);
    DerReader key;
    Uint8List? outer;
    if (sec1 == null) {
      // the second value of an ECPrivateKey is the scalar, and that of a
      // PrivateKeyInfo is the algorithm
      final r = DerReader(der, name).read(derSequence);
      r.small();
      sec1 = r.tag == derOctetString;
    }
    if (sec1) {
      key = top.read(derSequence);
      top.done();
    } else {
      final (octets, public) = pkcs8Decode(der, name, this.name, _ecOid, oid);
      key = octets.read(derSequence);
      octets.done();
      outer = public;
    }
    if (key.small() != 1) top.fail();
    final d = key.read(derOctetString);
    if (d.end - d.pos != size) top.fail();
    if (key.tag == 0xA0) {
      final p = key.read(0xA0);
      if (!isOid(p, oid)) notKeyOf(this.name, name, der.length);
      p.done();
    }
    Uint8List? inner;
    if (key.tag == 0xA1) {
      final p = key.read(0xA1);
      final bits = p.read(derBitString);
      p.done();
      if (bits.isDone || der[bits.pos] != 0) top.fail();
      inner = Uint8List.sublistView(der, bits.pos + 1, bits.end);
    }
    key.done();
    final s = work();
    try {
      final k = at(_sK1);
      $fromBytes(s, k, fp.m.length, der, d.pos, size);
      if (!inRange(s, k)) top.fail();
      if (inner != null || outer != null) {
        final made = _public(s);
        if (inner != null && !_same(made, _held(inner, der, name)) ||
            outer != null && !_same(made, _held(outer, der, name))) {
          notOnePair(name, der.length);
        }
      }
      return Uint8List(size)..setRange(0, size, der, d.pos);
    } finally {
      wipe(s);
    }
  }

  /// Reads the private key of a `PRIVATE KEY` or an `EC PRIVATE KEY` block.
  Uint8List privateFromPem(String pem) {
    final (der, sec1) = pemKey(pem, 'a private key', pemPrivateKey, _pemEc);
    try {
      return privateFromDer(der, 'pem', sec1);
    } finally {
      wipe(der);
    }
  }

  /// Returns the private key [sk] as a PrivateKeyInfo, or with [sec1] as an
  /// ECPrivateKey with the name of its curve, each with its public key, as
  /// OpenSSL writes them.
  Uint8List privateToDer(List<int> sk, bool sec1) {
    final public = publicKey(sk);
    final d = toUint8List(sk);
    final octets = derValue(derOctetString, [d]);
    final key = derValue(derSequence, [
      derUnsigned(Uint8List(1)..[0] = 1),
      octets,
      if (sec1)
        derValue(0xA0, [
          derValue(derOid, [Uint8List.fromList(oid)])
        ]),
      derValue(0xA1, [
        derValue(derBitString, [Uint8List(1), public]),
      ]),
    ]);
    wipe(d);
    wipe(octets);
    if (sec1) return key;
    final out = pkcs8Encode(_ecOid, oid, key);
    wipe(key);
    return out;
  }

  /// Returns [privateToDer] as a `PRIVATE KEY` block, or with [sec1] as an
  /// `EC PRIVATE KEY` block.
  String privateToPem(List<int> sk, bool sec1) {
    final der = privateToDer(sk, sec1);
    final text = pemEncode(sec1 ? _pemEc : pemPrivateKey, der);
    wipe(der);
    return text;
  }
}

/// Whether the points [a] and [b], both uncompressed and public, are one.
bool _same(Uint8List a, Uint8List b) {
  int diff = a.length ^ b.length;
  for (int i = 0; i < a.length && i < b.length; ++i) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}
