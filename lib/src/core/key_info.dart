// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// The SubjectPublicKeyInfo of RFC 5280 and the PrivateKeyInfo of PKCS #8
// (RFC 5958), for a key whose algorithm is one OBJECT IDENTIFIER, with a
// second one as its parameters for a named curve (RFC 5480) or with none
// (RFC 8410). Every failure names the argument and the length of the whole
// encoding, never its bytes.

import 'dart:typed_data';

import '../utils/wipe.dart';
import 'der.dart';
import 'pem.dart';

/// The label of a PEM block that holds a SubjectPublicKeyInfo
const String pemPublicKey = 'PUBLIC KEY';

/// The label of a PEM block that holds a PrivateKeyInfo
const String pemPrivateKey = 'PRIVATE KEY';

/// The content of the OBJECT IDENTIFIER id-X25519, 1.3.101.110
const List<int> oidX25519 = [0x2B, 0x65, 0x6E];

/// The content of the OBJECT IDENTIFIER id-Ed25519, 1.3.101.112
const List<int> oidEd25519 = [0x2B, 0x65, 0x70];

/// Throws the [ArgumentError] of an encoding of [length] bytes that holds
/// a key of another algorithm or curve than [algorithm].
Never notKeyOf(String algorithm, String name, int length) =>
    throw ArgumentError.value(length, name, 'not a key of $algorithm');

/// Throws the [ArgumentError] of an encoding of [length] bytes whose public
/// key is not the one of its private key.
Never notOnePair(String name, int length) => throw ArgumentError.value(
    length, name, 'its public key is not the one of its private key');

/// Returns the AlgorithmIdentifier of the algorithm [oid], whose parameters
/// are the named [curve], or absent without one.
Uint8List _algorithm(List<int> oid, List<int>? curve) => derValue(derSequence, [
      derValue(derOid, [Uint8List.fromList(oid)]),
      if (curve != null) derValue(derOid, [Uint8List.fromList(curve)]),
    ]);

/// Reads an OBJECT IDENTIFIER from [r] and returns whether its content is
/// [oid].
bool isOid(DerReader r, List<int> oid) {
  final v = r.read(derOid);
  if (v.end - v.pos != oid.length) return false;
  for (int k = 0; k < oid.length; ++k) {
    if (r.data[v.pos + k] != oid[k]) return false;
  }
  return true;
}

/// Reads the AlgorithmIdentifier of [oid] and [curve] from [r].
///
/// Throws [notKeyOf] for another algorithm or named curve, and the error of
/// [DerReader.fail] for anything else, such as a curve given by its
/// parameters.
void _readAlgorithm(
    DerReader r, String algorithm, List<int> oid, List<int>? curve) {
  final a = r.read(derSequence);
  if (!isOid(a, oid)) notKeyOf(algorithm, r.name, r.data.length);
  if (curve != null && !isOid(a, curve)) {
    notKeyOf(algorithm, r.name, r.data.length);
  }
  a.done();
}

/// Returns the SubjectPublicKeyInfo of the public [key] of the algorithm
/// [oid] and the named [curve], if it has one.
Uint8List spkiEncode(List<int> oid, List<int>? curve, Uint8List key) =>
    derValue(derSequence, [
      _algorithm(oid, curve),
      derValue(derBitString, [Uint8List(1), key]),
    ]);

/// Reads the SubjectPublicKeyInfo [der] of the algorithm [oid] and the
/// named [curve], if it has one, and returns a view of its key: a BIT
/// STRING of whole bytes.
Uint8List spkiDecode(Uint8List der, String name, String algorithm,
    List<int> oid, List<int>? curve) {
  final top = DerReader(der, name);
  final info = top.read(derSequence);
  top.done();
  _readAlgorithm(info, algorithm, oid, curve);
  final bits = info.read(derBitString);
  info.done();
  if (bits.isDone || der[bits.pos] != 0) top.fail();
  return Uint8List.sublistView(der, bits.pos + 1, bits.end);
}

/// Returns the PrivateKeyInfo of version 1 whose privateKey holds [key],
/// for the algorithm [oid] and the named [curve], if it has one.
Uint8List pkcs8Encode(List<int> oid, List<int>? curve, Uint8List key) {
  final octets = derValue(derOctetString, [key]);
  final out = derValue(derSequence, [
    derUnsigned(Uint8List(1)),
    _algorithm(oid, curve),
    octets,
  ]);
  wipe(octets);
  return out;
}

/// Reads the PrivateKeyInfo [der] of the algorithm [oid] and the named
/// [curve], if it has one: of version 1, or of version 2 (RFC 5958), which
/// may hold a public key. Attributes are not read.
///
/// Returns a reader of the content of its privateKey, and a view of the
/// public key, or `null` without one.
(DerReader, Uint8List?) pkcs8Decode(Uint8List der, String name,
    String algorithm, List<int> oid, List<int>? curve) {
  final top = DerReader(der, name);
  final info = top.read(derSequence);
  top.done();
  final version = info.small();
  if (version > 1) top.fail();
  _readAlgorithm(info, algorithm, oid, curve);
  final octets = info.read(derOctetString);
  if (info.tag == 0xA0) info.read(0xA0);
  Uint8List? public;
  if (version == 1 && info.tag == 0x81) {
    // [1] IMPLICIT BIT STRING, of whole bytes
    final bits = info.read(0x81);
    if (bits.isDone || der[bits.pos] != 0) top.fail();
    public = Uint8List.sublistView(der, bits.pos + 1, bits.end);
  }
  info.done();
  return (octets, public);
}

/// Returns the DER of the PEM text [pem], one block with the label
/// [label], or with [other] if it is given, and whether the label is
/// [other]. The caller zeroes the DER of a private key.
///
/// Throws [ArgumentError] if [pem] is not one PEM block, or has another
/// label; [kind] says what was expected, such as `a public key`.
(Uint8List, bool) pemKey(String pem, String kind, String label,
    [String? other]) {
  final (found, der) = pemDecode(pem, 'pem');
  if (found != label && found != other) {
    wipe(der);
    throw ArgumentError.value(pem.length, 'pem', 'not $kind');
  }
  return (der, found != label);
}

/// Reads the SubjectPublicKeyInfo [der] of the algorithm [oid], whose keys
/// are 32 bytes (RFC 8410), and returns a copy of its key.
Uint8List publicFromSpki32(
    Uint8List der, String name, String algorithm, List<int> oid) {
  final key = spkiDecode(der, name, algorithm, oid, null);
  if (key.length != 32) DerReader(der, name).fail();
  return Uint8List.fromList(key);
}

/// Returns the PrivateKeyInfo of the 32-byte private [key] of the algorithm
/// [oid] (RFC 8410): its privateKey holds an OCTET STRING of the key.
Uint8List privateToPkcs832(List<int> oid, Uint8List key) {
  final inner = derValue(derOctetString, [key]);
  final out = pkcs8Encode(oid, null, inner);
  wipe(inner);
  return out;
}

/// Reads the PrivateKeyInfo [der] of the algorithm [oid], whose keys are 32
/// bytes (RFC 8410), and returns a copy of its private key, and a view of
/// the public key of 32 bytes, or `null` without one.
(Uint8List, Uint8List?) privateFromPkcs832(
    Uint8List der, String name, String algorithm, List<int> oid) {
  final (octets, public) = pkcs8Decode(der, name, algorithm, oid, null);
  final key = octets.read(derOctetString);
  octets.done();
  if (key.end - key.pos != 32 || (public != null && public.length != 32)) {
    octets.fail();
  }
  return (
    Uint8List.fromList(Uint8List.sublistView(der, key.pos, key.end)),
    public
  );
}
