// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../ec.dart';

/// SHA-256 of `BIP0340/aux`: the tagged hash of the auxiliary bytes starts
/// with it twice
const List<int> _tagAux = [
  0xf1, 0xef, 0x4e, 0x5e, 0xc0, 0x63, 0xca, 0xda, 0x6d, 0x94, 0xca, 0xfa, //
  0x9d, 0x98, 0x7e, 0xa0, 0x69, 0x26, 0x58, 0x39, 0xec, 0xc1, 0x1f, 0x97,
  0x2d, 0x77, 0xa5, 0x2e, 0xd8, 0xc1, 0xcc, 0x90
];

/// SHA-256 of `BIP0340/nonce`
const List<int> _tagNonce = [
  0x07, 0x49, 0x77, 0x34, 0xa7, 0x9b, 0xcb, 0x35, 0x5b, 0x9b, 0x8c, 0x7d, //
  0x03, 0x4f, 0x12, 0x1c, 0xf4, 0x34, 0xd7, 0x3e, 0xf7, 0x2d, 0xda, 0x19,
  0x87, 0x00, 0x61, 0xfb, 0x52, 0xbf, 0xeb, 0x2f
];

/// SHA-256 of `BIP0340/challenge`
const List<int> _tagChallenge = [
  0x7b, 0xb5, 0x2d, 0x7a, 0x9f, 0xef, 0x58, 0x32, 0x3e, 0xb1, 0xbf, 0x7a, //
  0x40, 0x7d, 0xb3, 0x82, 0xd2, 0xf3, 0xf2, 0xd8, 0x1b, 0xb1, 0x22, 0x4f,
  0x49, 0xfe, 0x51, 0x8f, 0x6d, 0x48, 0xd3, 0x7c
];

/// Schnorr signatures on secp256k1, as [BIP 340][bip] defines them for
/// Bitcoin's Taproot: the owner of a private key signs a message, and
/// anyone with the public key verifies it.
///
/// A public key is the x-coordinate of a point, 32 bytes: of the two points
/// with that x, it stands for the one whose y is even. A private key is a
/// scalar from 1 to n - 1, big-endian, as for `ECDSA.secp256k1`, and a
/// signature is 64 bytes: the x of a point, then a scalar.
///
/// Each signature takes a new nonce, and two signatures with one nonce give
/// away the private key. The nonce is a hash of the private key, the public
/// key and the message, and also of 32 fresh random bytes: it is unique
/// even if the random generator fails, and unpredictable even if a fault or
/// side channel lets an attacker see how it was made. With
/// [deterministic], the bytes are zeros, as BIP 340 allows: the same key
/// and message always give the same signature.
///
/// A message is of any length. Bitcoin signs a 32-byte hash of the
/// transaction, which is the message here.
///
/// **Note:** No branch or memory index depends on a secret, but Dart
/// runtimes (JIT, AOT, dart2js) cannot guarantee constant-time execution.
/// Consider the deployment environment before relying on it in
/// side-channel-sensitive settings.
///
/// [bip]: https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki
///
/// {@category Signatures}
final class Schnorr extends SignatureBase {
  /// Schnorr signatures of BIP 340: 32-byte private keys, 32-byte public
  /// keys and 64-byte signatures.
  const Schnorr({this.deterministic = false});

  /// Whether the nonce takes no random bytes
  final bool deterministic;

  @override
  String get name => 'Schnorr/secp256k1/SHA-256';

  @override
  int get privateKeySize => 32;

  /// Byte length of a public key: the x of a point
  @override
  int get publicKeySize => 32;

  @override
  int get signatureSize => 64;

  /// Byte length of the seed accepted by [keygen]: 8 more than a private
  /// key
  @override
  int get seedSize => 40;

  /// Generates a [KeyPair]: a random one, or the one of a [seed] of
  /// [seedSize] bytes.
  ///
  /// The private key is the one that `ECDSA.secp256k1` makes of the seed:
  /// (c mod (n - 1)) + 1 for the seed as a big-endian number c, the method
  /// of FIPS 186-5, appendix A.2.1, which is uniform up to 2^-64. Without a
  /// seed, c is [seedSize] bytes from a secure random generator.
  ///
  /// Throws [ArgumentError] if a provided [seed] is not [seedSize] bytes.
  @override
  KeyPair keygen({List<int>? seed}) {
    final keys = _k256.keygen(seed);
    return KeyPair(keys.privateKey, keys.publicKey.sublist(1, 33));
  }

  /// Returns the public key of the [privateKey]: the x of the private key
  /// times the generator, which is the x of the public key of
  /// `ECDSA.secp256k1` too.
  ///
  /// Throws [ArgumentError] if [privateKey] is not 32 bytes, or not from 1
  /// to n - 1.
  @override
  Uint8List publicKey(List<int> privateKey) =>
      _k256.publicKey(privateKey).sublist(1, 33);

  /// Signs the [message] with the [privateKey].
  ///
  /// Throws [ArgumentError] if [privateKey] is not 32 bytes, or not from 1
  /// to n - 1.
  @override
  Uint8List sign(List<int> privateKey, List<int> message) {
    final aux = deterministic ? Uint8List(32) : randomBytes(32);
    try {
      return $schnorrSign(privateKey, message, aux);
    } finally {
      wipe(aux);
    }
  }

  /// Returns whether the [signature] of the [message] verifies under the
  /// [publicKey].
  ///
  /// Returns `false` for any signature that is not valid: one that is not
  /// 64 bytes, or whose first half is p or more, or whose second half is n
  /// or more.
  ///
  /// Throws [ArgumentError] if [publicKey] is not 32 bytes, or not the x of
  /// a point on the curve.
  @override
  bool verify(List<int> publicKey, List<int> message, List<int> signature) {
    const c = _k256;
    final f = c.fn;
    final l = f.m.length;
    final pk = validateLength('publicKey', publicKey, 32);
    final s = c.work();
    final ta = c.at(_sTA), tb = c.at(_sTB), q = tb + 3 * l;
    // the point of the key: the one with its x whose y is even
    $fromBytes(s, q, l, pk, 0, 32);
    if ($Mont.less(s, q, c.fp.m) == 0 || !c.lift(s, q, 2)) {
      _notOnCurve('publicKey');
    }
    final sig = toUint8List(signature);
    if (sig.length != 64) return false;
    final r = c.at(_sE0) + 2 * l, e = r + l, x = e + l;
    final k1 = c.at(_sK1), k2 = c.at(_sK2);
    $fromBytes(s, r, l, sig, 0, 32);
    $fromBytes(s, k1, l, sig, 32, 32);
    if ($Mont.less(s, r, c.fp.m) == 0 || $Mont.less(s, k1, f.m) == 0) {
      return false;
    }
    // e = the challenge mod n, below 2n
    final h = _tagged(_tagChallenge, [
      Uint8List.sublistView(sig, 0, 32),
      pk,
      message,
    ]);
    $fromBytes(s, e, l, h, 0, 32);
    s.setRange(0, l, s, e);
    $Mont.csub(s, e, 0, f.m);
    // R = s G - e P, with s at K1 and n - e at K2
    for (int j = 0; j < l; ++j) {
      s[k2 + j] = 0;
    }
    f.sub(s, k2, k2, e);
    c.loadG(s, ta + 3 * l);
    c.table(s, ta);
    c.table(s, tb);
    c.mulPublic(s);
    // R is a point with an even y whose x is r
    if (c.affine(s, x, x + l, x + 2 * l) == 0) return false;
    if ((s[x + l] & 1) != 0) return false;
    int diff = 0;
    for (int j = 0; j < l; ++j) {
      diff |= s[x + j] ^ s[r + j];
    }
    return diff == 0;
  }
}

/// Signs the [message] with the [privateKey] and the 32 auxiliary bytes
/// [aux]: the signing of BIP 340, which [Schnorr.sign] runs with random
/// bytes or zeros, and the tests with the bytes of a vector.
///
/// Throws [ArgumentError] if [privateKey] is not 32 bytes, or not from 1 to
/// n - 1.
Uint8List $schnorrSign(List<int> privateKey, List<int> message, Uint8List aux) {
  const c = _k256;
  final f = c.fn;
  final l = f.m.length;
  final s = c.work();
  final db = Uint8List(32);
  final px = Uint8List(32);
  final out = Uint8List(64);
  Uint8List? t, rand;
  try {
    c.scalar(s, privateKey);
    final g = c.base();
    final k1 = c.at(_sK1), r2 = c.at(_sR2);
    final x = c.at(_sE0), y = x + l, z = y + l, d = z + l, k = d + l;
    final e = k + l;
    // P = d' G, and d = d' where the y of P is even, n - d' where it is odd
    c.mulBase(s, g);
    c.affine(s, x, y, z);
    $toBytes(px, 0, 32, s, x, l);
    _evenY(s, d, k1, y, z);
    $toBytes(db, 0, 32, s, d, l);
    // t = d xor H_aux(a), then rand = H_nonce(t, x of P, m)
    t = _tagged(_tagAux, [aux]);
    for (int i = 0; i < 32; ++i) {
      t[i] ^= db[i];
    }
    rand = _tagged(_tagNonce, [t, px, message]);
    // k' = rand mod n, below 2n
    $fromBytes(s, k1, l, rand, 0, 32);
    s.setRange(0, l, s, k1);
    $Mont.csub(s, k1, 0, f.m);
    // Once in 2^256 signatures, which no test reaches
    // coverage:ignore-start
    if ($Mont.any(s, k1, l) == 0) _noNonce();
    // coverage:ignore-end
    // R = k' G, and k = k' where the y of R is even, n - k' where it is odd
    c.mulBase(s, g);
    c.affine(s, x, y, z);
    $toBytes(out, 0, 32, s, x, l);
    _evenY(s, k, k1, y, z);
    // e = the challenge mod n, below 2n
    final h = _tagged(_tagChallenge, [
      Uint8List.sublistView(out, 0, 32),
      px,
      message,
    ]);
    $fromBytes(s, e, l, h, 0, 32);
    s.setRange(0, l, s, e);
    $Mont.csub(s, e, 0, f.m);
    // k + e d mod n: with e in Montgomery form, its product with d is plain
    c.load(s, r2, f.r2);
    f.mul(s, e, e, r2);
    f.mul(s, e, e, d);
    f.add(s, e, e, k);
    $toBytes(out, 32, 32, s, e, l);
    return out;
  } finally {
    wipe(s);
    wipe(db);
    if (t != null) wipe(t);
    if (rand != null) wipe(rand);
  }
}

/// Writes to [o] the scalar at [a], or n minus it where the plain value at
/// [y] is odd, with [t] as scratch: both are made, and one is kept by a
/// mask.
void _evenY(Uint32List s, int o, int a, int y, int t) {
  final f = _k256.fn;
  final l = f.m.length;
  final odd = -(s[y] & 1) & $lm;
  for (int j = 0; j < l; ++j) {
    s[t + j] = 0;
  }
  f.sub(s, t, t, a);
  for (int j = 0; j < l; ++j) {
    final v = s[a + j];
    s[o + j] = v ^ ((s[t + j] ^ v) & odd);
  }
}

/// The tagged hash of BIP 340: SHA-256 of the hash of the tag twice, [tag],
/// then the [parts]. It leaves no copy of them: the sink is disposed.
Uint8List _tagged(List<int> tag, List<List<int>> parts) {
  final sink = sha256.createSink();
  sink.add(tag);
  sink.add(tag);
  for (int i = 0; i < parts.length; ++i) {
    sink.add(parts[i]);
  }
  final out = sink.digest().bytes;
  sink.dispose();
  return out;
}

// coverage:ignore-start
/// Throws the [StateError] of a nonce of 0.
@pragma('vm:never-inline')
Never _noNonce() => throw StateError('the nonce is 0');
// coverage:ignore-end
