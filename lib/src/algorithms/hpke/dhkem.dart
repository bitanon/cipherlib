// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../hpke.dart';

/// `eae_prk`, the label of the extract of a Diffie-Hellman secret
const _eaePrk = [0x65, 0x61, 0x65, 0x5f, 0x70, 0x72, 0x6b];

/// `shared_secret`, the label of the expand to the KEM's shared secret
const _sharedSecret = [
  0x73, 0x68, 0x61, 0x72, 0x65, 0x64, 0x5f, //
  0x73, 0x65, 0x63, 0x72, 0x65, 0x74,
];

/// `dkp_prk`, the label of the extract of DeriveKeyPair
const _dkpPrk = [0x64, 0x6b, 0x70, 0x5f, 0x70, 0x72, 0x6b];

/// `candidate`, the label of a candidate private key on a NIST curve
const _candidate = [0x63, 0x61, 0x6e, 0x64, 0x69, 0x64, 0x61, 0x74, 0x65];

/// `sk`, the label of the X25519 private key
const _sk = [0x73, 0x6b];

/// A Diffie-Hellman KEM of RFC 9180, section 4.1, over one group. Each
/// [HPKEKEM] holds its own as a constant, so that a program links only the
/// groups of the values it names.
abstract class _Dhkem {
  const _Dhkem();

  /// The KDF of the KEM, which is not the KDF of the suite
  HMAC get mac;

  /// The suite id of the KEM: `KEM`, then its id in two bytes
  List<int> get suite;

  /// Nsecret: the byte length of the shared secret
  int get secretSize;

  /// Npk and Nenc: the byte length of a public key
  int get publicSize;

  /// Nsk: the byte length of a private key
  int get privateSize;

  /// DeriveKeyPair(ikm) of section 7.1.3: returns the private key.
  ///
  /// Throws [ArgumentError] naming [name] if the [ikm] gives no private
  /// key.
  Uint8List derive(Uint8List ikm, String name);

  /// Returns a random private key.
  Uint8List random();

  /// Returns the public key of [sk], and with a [point], DH([sk], [point])
  /// of section 4.1.
  ///
  /// Throws [ArgumentError] naming [pointName] if the [point] fails the
  /// checks of section 7.1.4, and naming [skName] if [sk] is no private
  /// key.
  (Uint8List, Uint8List?) group(Uint8List sk, String skName,
      [Uint8List? point, String pointName = 'point']);

  /// Encap(pkR) of section 4.1 with the ephemeral private key [skE], which
  /// this zeroes: returns enc and the shared secret.
  (Uint8List, Uint8List) encap(Uint8List skE, Uint8List pkR) {
    Uint8List? dh;
    try {
      final (enc, d) = group(skE, 'ephemeralKey', pkR, 'recipientPublicKey');
      dh = d!;
      return (enc, _extractAndExpand(dh, enc, pkR));
    } finally {
      wipe(skE);
      if (dh != null) wipe(dh);
    }
  }

  /// Decap(enc, skR) of section 4.1: returns the shared secret.
  Uint8List decap(Uint8List enc, Uint8List skR) {
    final (pkR, dh) = group(skR, 'privateKey', enc, 'enc');
    try {
      return _extractAndExpand(dh!, enc, pkR);
    } finally {
      wipe(dh!);
    }
  }

  /// ExtractAndExpand(dh, kem_context) of section 4.1, with kem_context =
  /// enc || pkRm.
  Uint8List _extractAndExpand(Uint8List dh, Uint8List enc, Uint8List pkR) {
    final prk = _labeledExtract(mac, suite, const [], _eaePrk, dh);
    final n = enc.length;
    final context = Uint8List(n + pkR.length)
      ..setRange(0, n, enc)
      ..setRange(n, n + pkR.length, pkR);
    final secret =
        _labeledExpand(mac, suite, prk, _sharedSecret, context, secretSize);
    wipe(prk);
    return secret;
  }
}

/// DHKEM(X25519, HKDF-SHA256), id 0x0020
final class _X25519Kem extends _Dhkem {
  const _X25519Kem();

  @override
  HMAC get mac => _hmacSha256;

  @override
  List<int> get suite => const [0x4b, 0x45, 0x4d, 0x00, 0x20];

  @override
  int get secretSize => 32;

  @override
  int get publicSize => 32;

  @override
  int get privateSize => 32;

  @override
  Uint8List derive(Uint8List ikm, String name) {
    final prk = _labeledExtract(mac, suite, const [], _dkpPrk, ikm);
    final sk = _labeledExpand(mac, suite, prk, _sk, Uint8List(0), 32);
    wipe(prk);
    return sk;
  }

  @override
  Uint8List random() => randomBytes(32);

  @override
  (Uint8List, Uint8List?) group(Uint8List sk, String skName,
      [Uint8List? point, String pointName = 'point']) {
    final pk = const X25519().publicKey(sk);
    if (point == null) return (pk, null);
    final dh = $x25519(sk, point);
    // Section 7.1.4: an all-zero secret is refused, as RFC 7748 allows
    int any = 0;
    for (int i = 0; i < 32; ++i) {
      any |= dh[i];
    }
    if (any == 0) {
      throw ArgumentError(
          'a point of small order: the shared secret is all zero', pointName);
    }
    return (pk, dh);
  }
}

/// DHKEM(P-256, HKDF-SHA256), id 0x0010
final class _P256Kem extends _Dhkem {
  const _P256Kem();

  @override
  HMAC get mac => _hmacSha256;

  @override
  List<int> get suite => const [0x4b, 0x45, 0x4d, 0x00, 0x10];

  @override
  int get secretSize => 32;

  @override
  int get publicSize => 65;

  @override
  int get privateSize => 32;

  @override
  Uint8List derive(Uint8List ikm, String name) =>
      _candidates(this, ikm, name, 0xFF, $p256Scalar);

  @override
  Uint8List random() => _randomScalar(this);

  @override
  (Uint8List, Uint8List?) group(Uint8List sk, String skName,
          [Uint8List? point, String pointName = 'point']) =>
      $p256Dhkem(sk, skName, point, pointName);
}

/// DHKEM(P-384, HKDF-SHA384), id 0x0011
final class _P384Kem extends _Dhkem {
  const _P384Kem();

  @override
  HMAC get mac => _hmacSha384;

  @override
  List<int> get suite => const [0x4b, 0x45, 0x4d, 0x00, 0x11];

  @override
  int get secretSize => 48;

  @override
  int get publicSize => 97;

  @override
  int get privateSize => 48;

  @override
  Uint8List derive(Uint8List ikm, String name) =>
      _candidates(this, ikm, name, 0xFF, $p384Scalar);

  @override
  Uint8List random() => _randomScalar(this);

  @override
  (Uint8List, Uint8List?) group(Uint8List sk, String skName,
          [Uint8List? point, String pointName = 'point']) =>
      $p384Dhkem(sk, skName, point, pointName);
}

/// DHKEM(P-521, HKDF-SHA512), id 0x0012
final class _P521Kem extends _Dhkem {
  const _P521Kem();

  @override
  HMAC get mac => _hmacSha512;

  @override
  List<int> get suite => const [0x4b, 0x45, 0x4d, 0x00, 0x12];

  @override
  int get secretSize => 64;

  @override
  int get publicSize => 133;

  @override
  int get privateSize => 66;

  @override
  Uint8List derive(Uint8List ikm, String name) =>
      _candidates(this, ikm, name, 0x01, $p521Scalar);

  @override
  Uint8List random() => _randomScalar(this);

  @override
  (Uint8List, Uint8List?) group(Uint8List sk, String skName,
          [Uint8List? point, String pointName = 'point']) =>
      $p521Dhkem(sk, skName, point, pointName);
}

/// DeriveKeyPair(ikm) of section 7.1.3 on a NIST curve: the first of up to
/// 256 candidates that [isScalar] takes, each the expand of the [ikm]'s
/// extract with its number, under the [mask] of its first byte.
///
/// Throws [ArgumentError] naming [name] if none is taken: on P-256 one in
/// 2^32 candidates is refused, and far fewer on the others.
Uint8List _candidates(_Dhkem kem, Uint8List ikm, String name, int mask,
    bool Function(List<int>) isScalar) {
  final mac = kem.mac, suite = kem.suite;
  final prk = _labeledExtract(mac, suite, const [], _dkpPrk, ikm);
  final counter = Uint8List(1);
  try {
    for (int i = 0; i < 256; ++i) {
      counter[0] = i;
      final sk =
          _labeledExpand(mac, suite, prk, _candidate, counter, kem.privateSize);
      sk[0] &= mask;
      if (isScalar(sk)) return sk;
      wipe(sk);
    }
  } finally {
    wipe(prk);
  }
  throw ArgumentError('gives no private key in 256 candidates', name);
}

/// GenerateKeyPair() on a NIST curve, as section 7.1.3 allows:
/// DeriveKeyPair of as many random bytes as a private key has.
Uint8List _randomScalar(_Dhkem kem) {
  final ikm = randomBytes(kem.privateSize);
  try {
    return kem.derive(ikm, 'random');
  } finally {
    wipe(ikm);
  }
}
