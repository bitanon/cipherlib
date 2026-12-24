// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../rsa.dart';

/// Throws the [ArgumentError] of a modulus of [bits] bits that leaves no
/// room for a message under RSAES-OAEP.
@pragma('vm:never-inline')
Never _oaepKeyShort(int bits) => throw ArgumentError.value(
      bits,
      'key',
      'the modulus is too short for two digests of the hash',
    );

/// RSAES-OAEP of RFC 8017, section 7.1: encryption of a short message, such
/// as the key of a cipher, to an RSA public key. It is the `RSA-OAEP`
/// family of JWE and the RSA encryption of WebCrypto and CMS. A ciphertext
/// is as long as the modulus of its key, and takes random bytes, so two of
/// one message differ.
///
/// ```dart
/// const oaep = RSAOAEP(sha256);
/// final pair = RSA.keygen();
/// final cipherText = oaep.encrypt(pair.publicKey, key);
/// final again = oaep.decrypt(pair.privateKey, cipherText);
/// ```
///
/// A message is at most [maxMessageSize] bytes: the bytes of the modulus
/// less two digests of [hash] and two more, which is 190 with a key of 2048
/// bits and SHA-256. Encrypt the key of an AEAD with it, and the data with
/// that AEAD.
///
/// [hash] is [sha256], [sha384] or [sha512], and new designs use one of
/// those. [sha1] is taken too, as the `RSA-OAEP` of JWE and the default of
/// many libraries are made with it. The mask generation function is MGF1
/// with [mgf1Hash], or with [hash] without it; some libraries pair SHA-256
/// with MGF1 of SHA-1. Both sides need the same two hashes and the same
/// label.
///
/// [decrypt] throws one [AuthenticationException] for a ciphertext that is
/// not one of this key, these hashes and this label, and does not say which
/// check failed: an answer that told one failure from another would let an
/// attacker decrypt a ciphertext with a few thousand tries.
///
/// This implementation is based on [RFC 8017][rfc].
///
/// **Note:** No branch or memory index depends on a secret before the one
/// check [decrypt] ends with, but Dart runtimes (JIT, AOT, dart2js) cannot
/// guarantee constant-time execution. Consider the deployment environment
/// before relying on it in side-channel-sensitive settings.
///
/// [rfc]: https://www.rfc-editor.org/rfc/rfc8017
///
/// {@category Key encapsulation}
final class RSAOAEP {
  /// RSAES-OAEP with the [hash] of the label, and MGF1 with [mgf1Hash], or
  /// with [hash] without it.
  const RSAOAEP(this.hash, {this.mgf1Hash});

  /// The hash of the label, which also sets how long a message can be. With
  /// any but the four [RSAOAEP] lists, [name], encrypting and decrypting
  /// throw [ArgumentError].
  final BlockHashBase hash;

  /// The hash of MGF1, one of the four [RSAOAEP] lists, or `null` for
  /// [hash].
  final BlockHashBase? mgf1Hash;

  /// The name, with that of the hash, such as `RSAES-OAEP-with-SHA-256`, and
  /// with that of MGF1 where it is another, such as
  /// `RSAES-OAEP-with-SHA-256-and-MGF1-SHA1`.
  ///
  /// Throws [ArgumentError] if a hash is not one the scheme takes.
  String get name {
    final i = _hashIndex(), g = _mgf1Index(i);
    final first = 'RSAES-OAEP-with-${_sigHashes[i].name}';
    return i == g ? first : '$first-and-MGF1-${_sigHashes[g].name}';
  }

  /// The most bytes of a message that [encrypt] takes with the [key]: the
  /// bytes of its modulus less two digests of [hash] and two more.
  ///
  /// Throws [ArgumentError] if a hash is not one the scheme takes, or if the
  /// modulus of the [key] is too short for the hash, as 1024 bits are for
  /// SHA-512.
  int maxMessageSize(RSAPublicKey key) {
    final i = _hashIndex();
    _mgf1Index(i);
    final max = key.size - 2 * _sigHashSizes[i] - 2;
    if (max < 0) _oaepKeyShort(key.bits);
    return max;
  }

  /// Encrypts the [message] to the [key], with new random bytes. The
  /// ciphertext is as many bytes as the modulus of the key.
  ///
  /// The [label] is data both sides know, such as the name of a protocol:
  /// [decrypt] takes the ciphertext only with the same one. It is not kept
  /// secret and not sent. Without it the label is empty.
  ///
  /// Throws [ArgumentError] if a hash is not one the scheme takes, if the
  /// modulus of the [key] is too short for the hash, or if the [message] is
  /// longer than [maxMessageSize].
  Uint8List encrypt(
    RSAPublicKey key,
    List<int> message, {
    List<int>? label,
  }) {
    final i = _hashIndex(), g = _mgf1Index(i);
    final seed = randomBytes(_sigHashSizes[i]);
    return _encrypt(key, i, g, message, label, seed);
  }

  /// Decrypts the [cipherText] with the [key], and returns the message.
  ///
  /// The [label] is the one given to [encrypt], or none if none was.
  ///
  /// Throws [AuthenticationException] if the [cipherText] is not one made
  /// for this key with these hashes and this label, whatever is wrong with
  /// it, its length included; [ArgumentError] if a hash is not one the
  /// scheme takes, or if the modulus of the [key] is too short for the
  /// hash; and [StateError] if the [key] is disposed.
  Uint8List decrypt(
    RSAPrivateKey key,
    List<int> cipherText, {
    List<int>? label,
  }) {
    final i = _hashIndex(), g = _mgf1Index(i);
    final mgf = _sigHashes[g];
    final h = _sigHashSizes[i];
    final pub = key.publicKey;
    final k = pub.size;
    if (k < 2 * h + 2) _oaepKeyShort(pub.bits);
    final lHash = _sigHashes[i].convert(label ?? const <int>[]).bytes;
    final em = key._apply(toUint8List(cipherText));
    if (em == null) authenticationError();
    try {
      // EM = 0, the masked seed, the masked DB
      final dbAt = 1 + h;
      _mgf1(mgf, Uint8List.sublistView(em, dbAt, k), em, 1, dbAt);
      _mgf1(mgf, Uint8List.sublistView(em, 1, dbAt), em, dbAt, k);
      // DB = the hash of the label, zeros, 1, the message. Every check
      // goes into one number, and every byte is read whatever it holds:
      // which check failed, or where, must not show (Manger's attack).
      int bad = em[0];
      for (int j = 0; j < h; ++j) {
        bad |= em[dbAt + j] ^ lHash[j];
      }
      // [found] turns 1 at the first 1, and [at] stops there
      int found = 0, at = dbAt + h;
      for (int j = dbAt + h; j < k; ++j) {
        final b = em[j];
        final zero = ((b - 1) >> 8) & 1;
        final one = (((b ^ 1) - 1) >> 8) & 1;
        bad |= (found | zero | one) ^ 1;
        found |= one;
        at += found ^ 1;
      }
      bad |= found ^ 1;
      if (bad != 0) authenticationError();
      return em.sublist(at + 1);
    } finally {
      wipe(em);
    }
  }

  /// The index of [hash] in [_sigHashes].
  int _hashIndex() =>
      _sigHashIndex(hash, 'hash', 'is not a hash RSAES-OAEP takes');

  /// The index of the hash of MGF1 in [_sigHashes], with [i] that of [hash].
  int _mgf1Index(int i) {
    final mgf = mgf1Hash;
    if (mgf == null) return i;
    return _sigHashIndex(mgf, 'mgf1Hash', 'is not a hash RSAES-OAEP takes');
  }

  /// RSAES-OAEP-ENCRYPT with the [seed]: EME-OAEP of RFC 8017, section
  /// 7.1.1, with the hash [i] and MGF1 of the hash [g], then RSAEP.
  static Uint8List _encrypt(
    RSAPublicKey key,
    int i,
    int g,
    List<int> message,
    List<int>? label,
    Uint8List seed,
  ) {
    final mgf = _sigHashes[g];
    final h = seed.length;
    final k = key.size;
    final max = k - 2 * h - 2;
    if (max < 0) _oaepKeyShort(key.bits);
    final n = message.length;
    if (n > max) {
      throw ArgumentError.value(n, 'message', 'must be at most $max bytes');
    }
    final lHash = _sigHashes[i].convert(label ?? const <int>[]).bytes;
    final em = Uint8List(k);
    try {
      // DB = the hash of the label, zeros, 1, the message
      final dbAt = 1 + h, mAt = k - n;
      for (int j = 0; j < h; ++j) {
        em[dbAt + j] = lHash[j];
      }
      em[mAt - 1] = 1;
      for (int j = 0; j < n; ++j) {
        em[mAt + j] = message[j];
      }
      // EM = 0, the seed under the mask of the masked DB, the masked DB
      _mgf1(mgf, seed, em, dbAt, k);
      for (int j = 0; j < h; ++j) {
        em[1 + j] = seed[j];
      }
      _mgf1(mgf, Uint8List.sublistView(em, dbAt, k), em, 1, dbAt);
      return key._apply(em)!;
    } finally {
      wipe(em);
      wipe(seed);
    }
  }
}

/// RSA-KEM of RFC 9690: a key encapsulation mechanism on an RSA key, which
/// CMS uses. The sender draws a random number below the modulus, sends it
/// raised to the public exponent, and both sides derive the shared secret
/// from the number. There is no padding to check, so there is nothing for a
/// padding oracle to answer.
///
/// ```dart
/// const kem = RSAKEM(sha256);
/// final pair = RSA.keygen();
/// final sent = kem.encaps(pair.publicKey);
/// final secret = kem.decaps(pair.privateKey, sent.cipherText);
/// // secret.bytes equals sent.sharedSecret.bytes
/// ```
///
/// The secret is [secretSize] bytes from a key derivation function of ANS
/// X9.44 over [hash], which is [sha256], [sha384] or [sha512]: KDF3, which
/// RFC 9690 requires and uses by default, or KDF2 with [RSAKEM.kdf2], which
/// older messages of CMS may name. Both sides need the same three choices.
///
/// It takes key objects, not bytes, so it is not a [KEMBase]: a key is read
/// and checked once, by [RSAPublicKey.fromDer] or [RSAPrivateKey.fromDer].
/// RFC 9690 asks that a key used here signs nothing and is used with no
/// other encryption scheme.
///
/// This implementation is based on [RFC 9690][rfc].
///
/// **Note:** No branch or memory index depends on a secret, but Dart
/// runtimes (JIT, AOT, dart2js) cannot guarantee constant-time execution.
/// Consider the deployment environment before relying on it in
/// side-channel-sensitive settings.
///
/// [rfc]: https://www.rfc-editor.org/rfc/rfc9690
///
/// {@category Key encapsulation}
final class RSAKEM {
  /// RSA-KEM with KDF3 over the [hash], and a secret of [secretSize] bytes.
  const RSAKEM(this.hash, {this.secretSize = 32}) : _kdf = 3;

  /// RSA-KEM with KDF2 over the [hash], and a secret of [secretSize] bytes.
  const RSAKEM.kdf2(this.hash, {this.secretSize = 32}) : _kdf = 2;

  /// The hash of the key derivation function: [sha256], [sha384] or
  /// [sha512]. With any other, [name], [encaps] and [decaps] throw
  /// [ArgumentError].
  final BlockHashBase hash;

  /// The bytes of a shared secret, at least 1: the length of the key it is
  /// used as, such as 16, 24 or 32 for a key of AES.
  final int secretSize;

  /// 3 for KDF3, 2 for KDF2
  final int _kdf;

  /// The name, with those of the function and its hash, such as
  /// `RSA-KEM-KDF3-with-SHA-256`.
  ///
  /// Throws [ArgumentError] if [hash] is not one the scheme takes.
  String get name => 'RSA-KEM-KDF$_kdf-with-${_sigHashes[_check()].name}';

  /// Draws a random number below the modulus of the [key] of the other
  /// party, and returns it under that key, as many bytes as the modulus,
  /// with the shared secret derived from it.
  ///
  /// Throws [ArgumentError] if [hash] is not one the scheme takes, or if
  /// [secretSize] is below 1.
  KEMSecret encaps(RSAPublicKey key) {
    final i = _check();
    final k = key.size;
    final top = 0xFF >>> (8 * k - key.bits);
    // a number of as many bits as the modulus is below it at least every
    // second time; one that is not is thrown away whole, so those kept are
    // spread evenly below the modulus
    KEMSecret? out;
    do {
      final z = randomBytes(k);
      z[0] &= top;
      out = _encaps(key, i, z);
    } while (out == null);
    return out;
  }

  /// Recovers the shared secret from the [cipherText] with the [key].
  ///
  /// Any [cipherText] below the modulus gives a secret: one that was
  /// changed gives another secret, and no error.
  ///
  /// Throws [ArgumentError] if [hash] is not one the scheme takes, if
  /// [secretSize] is below 1, or if the [cipherText] is not as many bytes
  /// as the modulus, holding a number below it; and [StateError] if the
  /// [key] is disposed.
  HashDigest decaps(RSAPrivateKey key, List<int> cipherText) {
    final i = _check();
    final z = key._apply(toUint8List(cipherText));
    if (z == null) {
      throw ArgumentError.value(
        cipherText.length,
        'cipherText',
        'must be ${key.publicKey.size} bytes, a number below the modulus',
      );
    }
    final secret = _derive(i, z);
    wipe(z);
    return HashDigest(secret);
  }

  /// The index of [hash] in [_sigHashes], after the checks of the
  /// parameters.
  int _check() {
    final i = _sigHashIndex(hash, 'hash', 'is not a hash RSA-KEM takes');
    if (i == 0) {
      throw ArgumentError.value('SHA-1', 'hash', 'is not a hash RSA-KEM takes');
    }
    if (secretSize < 1) {
      throw ArgumentError.value(secretSize, 'secretSize', 'must be at least 1');
    }
    return i;
  }

  /// The ciphertext and the secret of the number [z], which is zeroed, or
  /// `null` if it is not below the modulus of the [key].
  KEMSecret? _encaps(RSAPublicKey key, int i, Uint8List z) {
    final c = key._apply(z);
    final out = c == null ? null : KEMSecret(c, HashDigest(_derive(i, z)));
    wipe(z);
    return out;
  }

  /// KDF3 or KDF2 of ANS X9.44 over the hash [i]: the digests of the bytes
  /// [z] with a counter of four bytes, one after the other, up to
  /// [secretSize] bytes. The counter starts at 1, as the example of RFC
  /// 9690 shows; KDF3 puts it before the bytes and KDF2 after them, which
  /// makes them the one-step KDF of SP 800-56A and the KDF of ANS X9.63.
  Uint8List _derive(int i, Uint8List z) {
    final size = secretSize;
    final out = Uint8List(size);
    final counter = Uint8List(4);
    final sink = _sigHashes[i].createSink();
    for (int at = 0, c = 1; at < size; ++c) {
      counter[0] = c >>> 24;
      counter[1] = c >>> 16;
      counter[2] = c >>> 8;
      counter[3] = c;
      sink.reset();
      if (_kdf == 3) {
        sink.add(counter);
        sink.add(z);
      } else {
        sink.add(z);
        sink.add(counter);
      }
      final block = sink.digest().bytes;
      for (int j = 0; j < block.length && at < size; ++j, ++at) {
        out[at] = block[j];
      }
      wipe(block);
    }
    return out;
  }
}

/// [RSAOAEP.encrypt] with the [seed] given, for the known answers of the
/// tests.
Uint8List $rsaOaepEncrypt(
  RSAOAEP oaep,
  RSAPublicKey key,
  List<int> message,
  List<int> seed, {
  List<int>? label,
}) {
  final i = oaep._hashIndex();
  final copy = Uint8List.fromList(seed);
  return RSAOAEP._encrypt(key, i, oaep._mgf1Index(i), message, label, copy);
}

/// [RSAKEM.encaps] with the number [z] given, for the known answers of the
/// tests: `null` if it is not below the modulus.
KEMSecret? $rsaKemEncaps(RSAKEM kem, RSAPublicKey key, List<int> z) =>
    kem._encaps(key, kem._check(), Uint8List.fromList(z));
