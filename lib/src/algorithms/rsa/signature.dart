// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../rsa.dart';

/// The hashes of the RSA signatures: SHA-1, which only verifies, then the
/// three that also sign
const _sigHashes = <BlockHashBase>[sha1, sha256, sha384, sha512];

/// The digest sizes of [_sigHashes], in bytes. A hash tells its size only
/// through a sink, which would cost an allocation a call.
const _sigHashSizes = [20, 32, 48, 64];

/// The DER of the DigestInfo of each of [_sigHashes] up to its digest: RFC
/// 8017, section 9.2, note 1. The parameters of the algorithm are NULL.
const _digestInfos = <List<int>>[
  [
    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A, 0x05, //
    0x00, 0x04, 0x14,
  ],
  [
    0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, //
    0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
  ],
  [
    0x30, 0x41, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, //
    0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30,
  ],
  [
    0x30, 0x51, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, //
    0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40,
  ],
];

/// The index in [_sigHashes] of the hash named as [hash] is. Signing takes
/// none below 1.
///
/// Throws [ArgumentError] if there is none, naming the parameter [param]
/// with the [reason].
int _sigHashIndex(
  BlockHashBase hash, [
  String param = 'hash',
  String reason = 'is not a hash RSA signatures take',
]) {
  int i;
  // hashlib's constants first, by reference: no call to each one's name
  for (i = 0; i < _sigHashes.length; i++) {
    if (identical(_sigHashes[i], hash)) return i;
  }
  final name = hash.name;
  for (i = 0; i < _sigHashes.length; i++) {
    if (_sigHashes[i].name == name) return i;
  }
  throw ArgumentError.value(name, param, reason);
}

/// XORs the bytes of [o] from [start] to [end] with MGF1 of the [seed]: the
/// hash of the seed and a counter of four bytes, for each block (RFC 8017,
/// appendix B.2.1). A modulus takes fewer than 256 blocks. The copy of the
/// seed and each block of the mask are zeroed, as RSAES-OAEP keeps both
/// secret.
void _mgf1(
  BlockHashBase hash,
  Uint8List seed,
  Uint8List o,
  int start,
  int end,
) {
  final s = seed.length;
  final block = Uint8List(s + 4);
  for (int j = 0; j < s; ++j) {
    block[j] = seed[j];
  }
  final sink = hash.createSink();
  for (int at = start; at < end; block[s + 3]++) {
    sink.reset();
    sink.add(block);
    final mask = sink.digest().bytes;
    for (int j = 0; j < mask.length && at < end; ++j, ++at) {
      o[at] ^= mask[j];
    }
    wipe(mask);
  }
  wipe(block);
}

/// Throws the [ArgumentError] of a signature asked for with SHA-1.
@pragma('vm:never-inline')
Never _sha1Signs() =>
    throw ArgumentError.value('SHA-1', 'hash', 'verifies only, it cannot sign');

/// Whether [a] and [b] are equal. Both are public: it stops at the first
/// byte that differs.
bool _same(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  for (int j = 0; j < a.length; ++j) {
    if (a[j] != b[j]) return false;
  }
  return true;
}

/// RSASSA-PKCS1-v1_5 of RFC 8017, section 8.2: the signature scheme of
/// most X.509 certificates and of JWT's `RS256`, `RS384` and `RS512`. A
/// signature is as long as the modulus of its key, and the same message
/// under the same key always gives the same one.
///
/// New designs use [RSAPSS], which has a proof of security; this one has
/// none, though no attack on it is known.
///
/// ```dart
/// const rsa = RSAPKCS1(sha256);
/// final pair = RSA.keygen();
/// final signature = rsa.sign(pair.privateKey, message);
/// final good = rsa.verify(pair.publicKey, message, signature);
/// ```
///
/// [hash] is [sha256], [sha384] or [sha512]. [sha1] is taken too, to verify
/// old signatures only: signing with it throws, as
/// [SP 800-131A][sp] no longer allows it, and collisions of SHA-1 are
/// known.
///
/// [verify] builds the one encoding the message has and compares the whole
/// of it. It never reads the encoding inside a signature, which is where
/// the forgeries of this scheme with a public exponent of 3 came from.
///
/// This implementation is based on [RFC 8017][rfc].
///
/// **Note:** No branch or memory index depends on a secret, but Dart
/// runtimes (JIT, AOT, dart2js) cannot guarantee constant-time execution.
/// Consider the deployment environment before relying on it in
/// side-channel-sensitive settings.
///
/// [rfc]: https://www.rfc-editor.org/rfc/rfc8017
/// [sp]: https://csrc.nist.gov/pubs/sp/800/131/a/r2/final
///
/// {@category Signatures}
final class RSAPKCS1 {
  /// RSASSA-PKCS1-v1_5 with the [hash] of a message.
  const RSAPKCS1(this.hash);

  /// The hash a message goes through before it is signed. With any but the
  /// four [RSAPKCS1] lists, [name], signing and verifying throw
  /// [ArgumentError].
  final BlockHashBase hash;

  /// The name, with that of the hash, such as
  /// `RSASSA-PKCS1-v1_5-with-SHA-256`.
  ///
  /// Throws [ArgumentError] if [hash] is not one the scheme takes.
  String get name =>
      'RSASSA-PKCS1-v1_5-with-${_sigHashes[_sigHashIndex(hash)].name}';

  /// Signs the [message] with the [key]. The signature is as many bytes as
  /// the modulus of the key.
  ///
  /// Throws [ArgumentError] if [hash] is SHA-1 or not one the scheme takes,
  /// and [StateError] if the [key] is disposed.
  Uint8List sign(RSAPrivateKey key, List<int> message) {
    final i = _sigHashIndex(hash);
    if (i == 0) _sha1Signs();
    return _sign(key, i, _sigHashes[i].convert(message).bytes);
  }

  /// Signs the [digest] of a message, made with [hash] elsewhere, such as of
  /// content hashed as it streams. The signature is the one [sign] gives
  /// for the message.
  ///
  /// Throws [ArgumentError] if [hash] is SHA-1 or not one the scheme takes,
  /// or if [digest] is not as long as a digest of [hash], and [StateError]
  /// if the [key] is disposed.
  Uint8List signDigest(RSAPrivateKey key, List<int> digest) {
    final i = _sigHashIndex(hash);
    if (i == 0) _sha1Signs();
    return _sign(key, i, validateLength('digest', digest, _sigHashSizes[i]));
  }

  /// Returns whether the [signature] of the [message] verifies under the
  /// [key]. A signature of another length than the modulus does not.
  ///
  /// Throws [ArgumentError] if [hash] is not one the scheme takes.
  bool verify(RSAPublicKey key, List<int> message, List<int> signature) {
    final i = _sigHashIndex(hash);
    return _verify(key, i, _sigHashes[i].convert(message).bytes, signature);
  }

  /// Returns whether the [signature] verifies under the [key] for the
  /// [digest] of a message, made with [hash] elsewhere.
  ///
  /// Throws [ArgumentError] if [hash] is not one the scheme takes, or if
  /// [digest] is not as long as a digest of [hash].
  bool verifyDigest(
    RSAPublicKey key,
    List<int> digest,
    List<int> signature,
  ) {
    final i = _sigHashIndex(hash);
    final d = validateLength('digest', digest, _sigHashSizes[i]);
    return _verify(key, i, d, signature);
  }

  static Uint8List _sign(RSAPrivateKey key, int i, Uint8List digest) =>
      key._apply(_encode(i, digest, key.publicKey.size))!;

  static bool _verify(
    RSAPublicKey key,
    int i,
    Uint8List digest,
    List<int> signature,
  ) {
    final em = key._apply(toUint8List(signature));
    return em != null && _same(em, _encode(i, digest, key.size));
  }

  /// EMSA-PKCS1-v1_5 of the [digest] of the hash [i] in [k] bytes: 0, 1,
  /// bytes of ones, 0, and the DigestInfo. The shortest modulus, of 128
  /// bytes, leaves 42 bytes of ones with the longest hash, where 8 are
  /// asked for.
  static Uint8List _encode(int i, Uint8List digest, int k) {
    final info = _digestInfos[i];
    final em = Uint8List(k);
    final at = k - digest.length;
    final from = at - info.length;
    em[1] = 1;
    for (int j = 2; j < from - 1; ++j) {
      em[j] = 0xFF;
    }
    for (int j = 0; j < info.length; ++j) {
      em[from + j] = info[j];
    }
    for (int j = 0; j < digest.length; ++j) {
      em[at + j] = digest[j];
    }
    return em;
  }
}

/// RSASSA-PSS of RFC 8017, section 8.1: the RSA signature scheme of TLS
/// 1.3 and of JWT's `PS256`, `PS384` and `PS512`, and the one to use for
/// anything new. A signature is as long as the modulus of its key, and
/// takes a random salt, so two signatures of one message differ.
///
/// ```dart
/// const pss = RSAPSS(sha256);
/// final pair = RSA.keygen();
/// final signature = pss.sign(pair.privateKey, message);
/// final good = pss.verify(pair.publicKey, message, signature);
/// ```
///
/// [hash] is [sha256], [sha384] or [sha512], and the mask generation
/// function is MGF1 with the same hash. [sha1] is taken too, to verify old
/// signatures only: signing with it throws, as [SP 800-131A][sp] no longer
/// allows it.
///
/// The salt is as long as a digest of the hash, or [saltLength] bytes from 0
/// to that length, the range of FIPS 186-5; with 0 a signature is the same
/// each time. [verify] takes only signatures made with a salt of that
/// length.
///
/// This implementation is based on [RFC 8017][rfc].
///
/// **Note:** No branch or memory index depends on a secret, but Dart
/// runtimes (JIT, AOT, dart2js) cannot guarantee constant-time execution.
/// Consider the deployment environment before relying on it in
/// side-channel-sensitive settings.
///
/// [rfc]: https://www.rfc-editor.org/rfc/rfc8017
/// [sp]: https://csrc.nist.gov/pubs/sp/800/131/a/r2/final
///
/// {@category Signatures}
final class RSAPSS {
  /// RSASSA-PSS with the [hash] of a message, and a salt of [saltLength]
  /// bytes, or of the length of a digest without it.
  const RSAPSS(this.hash, {this.saltLength});

  /// The hash a message goes through before it is signed, which MGF1 uses
  /// too. With any but the four [RSAPSS] lists, [name], signing and
  /// verifying throw [ArgumentError].
  final BlockHashBase hash;

  /// The bytes of the salt, from 0 to the length of a digest of [hash], or
  /// `null` for that length. Signing and verifying throw [ArgumentError] for
  /// any other.
  final int? saltLength;

  /// The name, with that of the hash, such as `RSASSA-PSS-with-SHA-256`.
  ///
  /// Throws [ArgumentError] if [hash] is not one the scheme takes.
  String get name => 'RSASSA-PSS-with-${_sigHashes[_sigHashIndex(hash)].name}';

  /// Signs the [message] with the [key], with a new random salt. The
  /// signature is as many bytes as the modulus of the key.
  ///
  /// Throws [ArgumentError] if [hash] is SHA-1 or not one the scheme takes,
  /// if [saltLength] is out of range, or if the modulus of the [key] is too
  /// short for the digest and the salt, as 1024 bits are for SHA-512 with a
  /// salt of 64 bytes; and [StateError] if the [key] is disposed.
  Uint8List sign(RSAPrivateKey key, List<int> message) {
    final i = _sigHashIndex(hash);
    if (i == 0) _sha1Signs();
    final s = _saltSize(i);
    return _sign(key, i, _sigHashes[i].convert(message).bytes, randomBytes(s));
  }

  /// Signs the [digest] of a message, made with [hash] elsewhere, such as of
  /// content hashed as it streams. [verify] takes the signature for the
  /// message.
  ///
  /// Throws as [sign] does, and [ArgumentError] if [digest] is not as long
  /// as a digest of [hash].
  Uint8List signDigest(RSAPrivateKey key, List<int> digest) {
    final i = _sigHashIndex(hash);
    if (i == 0) _sha1Signs();
    final s = _saltSize(i);
    final d = validateLength('digest', digest, _sigHashSizes[i]);
    return _sign(key, i, d, randomBytes(s));
  }

  /// Returns whether the [signature] of the [message] verifies under the
  /// [key]. A signature of another length than the modulus does not, nor
  /// one with a salt of another length.
  ///
  /// Throws [ArgumentError] if [hash] is not one the scheme takes, or if
  /// [saltLength] is out of range.
  bool verify(RSAPublicKey key, List<int> message, List<int> signature) {
    final i = _sigHashIndex(hash);
    final s = _saltSize(i);
    final d = _sigHashes[i].convert(message).bytes;
    return _verify(key, i, d, s, signature);
  }

  /// Returns whether the [signature] verifies under the [key] for the
  /// [digest] of a message, made with [hash] elsewhere.
  ///
  /// Throws [ArgumentError] if [hash] is not one the scheme takes, if
  /// [saltLength] is out of range, or if [digest] is not as long as a digest
  /// of [hash].
  bool verifyDigest(
    RSAPublicKey key,
    List<int> digest,
    List<int> signature,
  ) {
    final i = _sigHashIndex(hash);
    final s = _saltSize(i);
    final d = validateLength('digest', digest, _sigHashSizes[i]);
    return _verify(key, i, d, s, signature);
  }

  /// The bytes of the salt with the hash [i].
  int _saltSize(int i) {
    final h = _sigHashSizes[i];
    final s = saltLength ?? h;
    if (s < 0 || s > h) {
      throw ArgumentError.value(s, 'saltLength', 'must be from 0 to $h bytes');
    }
    return s;
  }

  /// RSASSA-PSS-SIGN with the [salt]: EMSA-PSS-ENCODE of RFC 8017, section
  /// 9.1.1, in the bits of the modulus less one, then RSASP1.
  static Uint8List _sign(
    RSAPrivateKey key,
    int i,
    Uint8List digest,
    Uint8List salt,
  ) {
    final hash = _sigHashes[i];
    final pub = key.publicKey;
    final k = pub.size;
    final h = digest.length, s = salt.length;
    // the encoding is a byte shorter than the modulus where the modulus has
    // one bit in its first byte: it then starts at 1
    final emBits = pub.bits - 1;
    final emLen = (emBits + 7) >>> 3;
    final at = k - emLen;
    if (emLen < h + s + 2) {
      throw ArgumentError.value(
        pub.bits,
        'key',
        'the modulus is too short for the digest and the salt',
      );
    }
    final em = Uint8List(k);
    final hAt = k - 1 - h;
    // H = Hash(eight zeros, the digest, the salt)
    final sink = hash.createSink();
    sink.add(const [0, 0, 0, 0, 0, 0, 0, 0]);
    sink.add(digest);
    sink.add(salt);
    final seed = sink.digest().bytes;
    // DB = zeros, 1, the salt, under the mask of H
    em[hAt - s - 1] = 1;
    for (int j = 0; j < s; ++j) {
      em[hAt - s + j] = salt[j];
    }
    _mgf1(hash, seed, em, at, hAt);
    em[at] &= 0xFF >>> (8 * emLen - emBits);
    for (int j = 0; j < h; ++j) {
      em[hAt + j] = seed[j];
    }
    em[k - 1] = 0xBC;
    return key._apply(em)!;
  }

  /// RSASSA-PSS-VERIFY: RSAVP1, then EMSA-PSS-VERIFY of RFC 8017, section
  /// 9.1.2, with a salt of [s] bytes. All of it is public.
  static bool _verify(
    RSAPublicKey key,
    int i,
    Uint8List digest,
    int s,
    List<int> signature,
  ) {
    final em = key._apply(toUint8List(signature));
    if (em == null) return false;
    final hash = _sigHashes[i];
    final k = key.size;
    final h = digest.length;
    final emBits = key.bits - 1;
    final emLen = (emBits + 7) >>> 3;
    final at = k - emLen;
    final hAt = k - 1 - h;
    final top = 0xFF >>> (8 * emLen - emBits);
    if (emLen < h + s + 2 || em[k - 1] != 0xBC) return false;
    // the number is below 2^emBits: no byte before the encoding, and no bit
    // above its length
    if ((at == 1 && em[0] != 0) || em[at] & ~top != 0) return false;
    final seed = Uint8List.sublistView(em, hAt, hAt + h);
    _mgf1(hash, seed, em, at, hAt);
    em[at] &= top;
    final one = hAt - s - 1;
    for (int j = at; j < one; ++j) {
      if (em[j] != 0) return false;
    }
    if (em[one] != 1) return false;
    final sink = hash.createSink();
    sink.add(const [0, 0, 0, 0, 0, 0, 0, 0]);
    sink.add(digest);
    sink.add(em, one + 1, hAt);
    return _same(sink.digest().bytes, seed);
  }
}

/// [RSAPSS.sign] of the [digest] of a message with the [salt] given, for
/// the known answers of the tests.
Uint8List $rsaPssSign(
  RSAPSS pss,
  RSAPrivateKey key,
  List<int> digest,
  List<int> salt,
) =>
    RSAPSS._sign(
      key,
      _sigHashIndex(pss.hash),
      toUint8List(digest),
      toUint8List(salt),
    );
