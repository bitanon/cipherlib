// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../hpke.dart';

/// The key encapsulation mechanisms of [HPKE]: Diffie-Hellman on a curve,
/// with the HKDF that RFC 9180 pairs it with.
///
/// A public key is as the curve's own class writes it: 32 bytes for
/// X25519, and the uncompressed point of `ECDH` on a NIST curve. A private
/// key is the scalar, as there.
///
/// {@category Key encapsulation}
enum HPKEKEM {
  /// DHKEM(P-256, HKDF-SHA256): 65-byte public keys, 32-byte private keys
  p256(0x0010, 'DHKEM(P-256, HKDF-SHA256)', _P256Kem()),

  /// DHKEM(P-384, HKDF-SHA384): 97-byte public keys, 48-byte private keys
  p384(0x0011, 'DHKEM(P-384, HKDF-SHA384)', _P384Kem()),

  /// DHKEM(P-521, HKDF-SHA512): 133-byte public keys, 66-byte private keys
  p521(0x0012, 'DHKEM(P-521, HKDF-SHA512)', _P521Kem()),

  /// DHKEM(X25519, HKDF-SHA256): 32-byte public and private keys
  x25519(0x0020, 'DHKEM(X25519, HKDF-SHA256)', _X25519Kem());

  const HPKEKEM(this.id, this._label, this._kem);

  /// The number of the KEM in the IANA registry of HPKE, which protocols
  /// send in two bytes
  final int id;

  final String _label;
  final _Dhkem _kem;
}

/// The key derivation functions of [HPKE]: HKDF with a SHA-2 hash.
///
/// {@category Key encapsulation}
enum HPKEKDF {
  /// HKDF-SHA256
  sha256(0x0001, 'HKDF-SHA256', _hmacSha256, 32),

  /// HKDF-SHA384
  sha384(0x0002, 'HKDF-SHA384', _hmacSha384, 48),

  /// HKDF-SHA512
  sha512(0x0003, 'HKDF-SHA512', _hmacSha512, 64);

  const HPKEKDF(this.id, this._label, this._mac, this._size);

  /// The number of the KDF in the IANA registry of HPKE, which protocols
  /// send in two bytes
  final int id;

  final String _label;
  final HMAC _mac;

  /// Nh: the byte length of the hash
  final int _size;
}

/// The ciphers of [HPKE], each with a 12-byte nonce that the context
/// makes and a 16-byte tag, and the choice of none.
///
/// {@category Key encapsulation}
enum HPKEAEAD {
  /// AES-128-GCM
  aes128gcm(0x0001, 'AES-128-GCM', 16, _GcmKey.new),

  /// AES-256-GCM
  aes256gcm(0x0002, 'AES-256-GCM', 32, _GcmKey.new),

  /// ChaCha20-Poly1305 of RFC 8439
  chacha20poly1305(0x0003, 'ChaCha20Poly1305', 32, _ChaChaKey.new),

  /// No cipher: the context only exports secrets, and its `seal` and
  /// `open` throw [UnsupportedError].
  exportOnly(0xFFFF, 'Export-only', 0, null);

  const HPKEAEAD(this.id, this._label, this._keySize, this._make);

  /// The number of the AEAD in the IANA registry of HPKE, which protocols
  /// send in two bytes
  final int id;

  final String _label;

  /// Nk: the byte length of the key
  final int _keySize;

  /// Makes the cipher under a key, or `null` for no cipher
  final _AeadKey Function(Uint8List key)? _make;
}

/// What [HPKE.seal] returns: the two parts of one sealed message, which a
/// protocol sends in its own framing.
///
/// {@category Key encapsulation}
final class HPKESealed {
  /// The encapsulated key: the sender's ephemeral public key, of
  /// [HPKE.encSize] bytes
  final Uint8List enc;

  /// The encrypted message, then its 16-byte tag
  final Uint8List cipherText;

  /// Holds the two parts of a sealed message, such as those a protocol
  /// read from its own framing, without copying them.
  const HPKESealed(this.enc, this.cipherText);
}

/// Hybrid Public Key Encryption (HPKE) encrypts messages to the holder of a
/// private key, from the public key alone. The sender makes an ephemeral
/// key pair, agrees on a secret with the recipient's public key, derives a
/// cipher key from it with HKDF, and encrypts with an AEAD. It is the
/// encryption of MLS, TLS Encrypted Client Hello and Oblivious HTTP.
///
/// A suite is three choices, which both sides must share: a [kem], a
/// [kdf] and an [aead]. [seal] and [open] handle one message. [sender]
/// and [recipient] make a context for several messages, which must be
/// opened in the order they were sealed, and which also exports secrets.
///
/// Giving a pre-shared key (`psk`) with its id (`pskId`) also proves that
/// the sender holds that key. Without one, anyone can encrypt to a public
/// key: a message says nothing about who sent it. The `info` binds a
/// context to its use, such as the name of a protocol and the two
/// parties: both sides must give the same bytes.
///
/// Nothing here stops an attacker from sending a recorded message again:
/// a protocol that minds must detect replays itself.
///
/// This implementation is based on [RFC 9180][rfc] as its revision,
/// [draft-ietf-hpke-hpke-06][bis], keeps it: the base and PSK modes. The
/// revision leaves out the two modes that authenticate the sender by a
/// key pair.
///
/// **Note:** No branch or memory index depends on a secret, but Dart
/// runtimes (JIT, AOT, dart2js) cannot guarantee constant-time execution.
/// Consider the deployment environment before relying on it in
/// side-channel-sensitive settings.
///
/// [rfc]: https://www.rfc-editor.org/rfc/rfc9180
/// [bis]: https://datatracker.ietf.org/doc/html/draft-ietf-hpke-hpke-06
///
/// {@category Key encapsulation}
final class HPKE {
  /// Creates the HPKE suite of a [kem], a [kdf] and an [aead]. It holds no
  /// key: each call takes its own.
  const HPKE({required this.kem, required this.kdf, required this.aead});

  /// The key encapsulation mechanism, which fixes the kind of key pair
  final HPKEKEM kem;

  /// The key derivation function of the key schedule
  final HPKEKDF kdf;

  /// The cipher of the messages
  final HPKEAEAD aead;

  /// The name of the suite, from the names RFC 9180 gives its parts, such
  /// as `HPKE(DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305)`
  String get name => 'HPKE(${kem._label}, ${kdf._label}, ${aead._label})';

  /// Byte length of the encapsulated key that goes with the first message
  int get encSize => kem._kem.publicSize;

  /// Byte length of a public key
  int get publicKeySize => kem._kem.publicSize;

  /// Byte length of a private key
  int get privateKeySize => kem._kem.privateSize;

  /// Generates a [KeyPair] of the [kem]: a random one, or the one that
  /// DeriveKeyPair of RFC 9180, section 7.1.3, makes of a [seed].
  ///
  /// A [seed] of any length gives the same key pair every time, and the
  /// keys are only as hard to guess as the seed: it should hold at least
  /// [privateKeySize] random bytes.
  ///
  /// Throws [ArgumentError] if the [seed] gives no private key, which on
  /// a NIST curve has a chance far below 2^-256.
  KeyPair keygen({List<int>? seed}) {
    final k = kem._kem;
    final Uint8List sk;
    if (seed == null) {
      sk = k.random();
    } else {
      final ikm = toUint8List(seed);
      try {
        sk = k.derive(ikm, 'seed');
      } finally {
        wipe(ikm);
      }
    }
    final (pk, _) = k.group(sk, 'seed');
    return KeyPair(sk, pk);
  }

  /// Returns the [message] sealed to the [recipientPublicKey]: the
  /// encapsulated key and the cipher text, which [open] takes. The [aad]
  /// is authenticated with the message and not sent in it.
  ///
  /// This is the single-shot form of RFC 9180, section 6: a [sender]
  /// context that seals one message.
  ///
  /// Throws [ArgumentError] as [sender] does, and [UnsupportedError] in an
  /// export-only suite.
  HPKESealed seal(
    List<int> recipientPublicKey,
    List<int> message, {
    List<int>? info,
    List<int>? aad,
    List<int>? psk,
    List<int>? pskId,
  }) {
    if (aead._make == null) _exportOnly();
    final s = sender(recipientPublicKey, info: info, psk: psk, pskId: pskId);
    try {
      return HPKESealed(s.enc, s.seal(message, aad: aad));
    } finally {
      s.dispose();
    }
  }

  /// Checks and decrypts the [cipherText] that [seal] made with the
  /// encapsulated key [enc], using the recipient's [privateKey], and
  /// returns the message. The [info], the [aad] and a pre-shared key must
  /// be the sender's.
  ///
  /// Throws [AuthenticationException] if the tag does not match,
  /// [ArgumentError] as [recipient] does, and [UnsupportedError] in an
  /// export-only suite.
  Uint8List open(
    List<int> enc,
    List<int> privateKey,
    List<int> cipherText, {
    List<int>? info,
    List<int>? aad,
    List<int>? psk,
    List<int>? pskId,
  }) {
    if (aead._make == null) _exportOnly();
    final r = recipient(enc, privateKey, info: info, psk: psk, pskId: pskId);
    try {
      return r.open(cipherText, aad: aad);
    } finally {
      r.dispose();
    }
  }

  /// Makes the sender's context for the holder of the
  /// [recipientPublicKey]: SetupBaseS of RFC 9180, section 5.1.1, or with
  /// a [psk] and its [pskId], SetupPSKS of section 5.1.2.
  ///
  /// Send [HPKESender.enc] with the first message. A [psk] must hold at
  /// least 32 random bytes: it is not a password.
  ///
  /// Throws [ArgumentError] if the [recipientPublicKey] is not
  /// [publicKeySize] bytes, is not a point on the curve, or on X25519 is a
  /// point of small order; if only one of [psk] and [pskId] is given; or
  /// if the [psk] is under 32 bytes.
  HPKESender sender(
    List<int> recipientPublicKey, {
    List<int>? info,
    List<int>? psk,
    List<int>? pskId,
  }) {
    final has = _hasPsk(psk, pskId);
    final k = kem._kem;
    final pk =
        validateLength('recipientPublicKey', recipientPublicKey, k.publicSize);
    return _sender(pk, k.random(), info, psk, pskId, has);
  }

  /// [sender] with the ephemeral private key [skE], which this zeroes.
  HPKESender _sender(Uint8List pk, Uint8List skE, List<int>? info,
      List<int>? psk, List<int>? pskId, bool has) {
    final (enc, shared) = kem._kem.encap(skE, pk);
    return HPKESender._(enc, _schedule(this, shared, info, psk, pskId, has));
  }

  /// Makes the recipient's context from the encapsulated key [enc] and the
  /// recipient's [privateKey]: SetupBaseR of RFC 9180, section 5.1.1, or
  /// with a [psk] and its [pskId], SetupPSKR of section 5.1.2.
  ///
  /// A context made with another [info] or pre-shared key than the
  /// sender's is made all the same: its first [HPKERecipient.open] fails.
  ///
  /// Throws [ArgumentError] if [enc] is not [encSize] bytes, is not a
  /// point on the curve, or on X25519 is a point of small order; if the
  /// [privateKey] is not [privateKeySize] bytes, or on a NIST curve not
  /// from 1 to n - 1; if only one of [psk] and [pskId] is given; or if the
  /// [psk] is under 32 bytes.
  HPKERecipient recipient(
    List<int> enc,
    List<int> privateKey, {
    List<int>? info,
    List<int>? psk,
    List<int>? pskId,
  }) {
    final has = _hasPsk(psk, pskId);
    final k = kem._kem;
    // Both lengths are checked before the key is copied, so that a refused
    // call leaves no copy of it
    if (privateKey.length != k.privateSize) {
      lengthError('privateKey', privateKey.length, {k.privateSize});
    }
    final e = validateLength('enc', enc, k.publicSize);
    final sk = validateLength('privateKey', privateKey, k.privateSize);
    final Uint8List shared;
    try {
      shared = k.decap(e, sk);
    } finally {
      wipe(sk);
    }
    return HPKERecipient._(_schedule(this, shared, info, psk, pskId, has));
  }
}

/// The sender's side of an [HPKE] context: it seals messages in order and
/// exports secrets. [HPKE.sender] makes one.
///
/// Each message gets its own nonce from a counter, so the recipient must
/// open them in the same order, and none twice. Call [dispose] when done.
///
/// {@category Key encapsulation}
final class HPKESender {
  HPKESender._(this.enc, this._context);

  /// The encapsulated key, of [HPKE.encSize] bytes, which the recipient
  /// needs to make its context: send it with the first message.
  final Uint8List enc;

  final _Context _context;

  /// Returns the [message] encrypted, then its 16-byte tag, which
  /// authenticates it and the additional data [aad].
  ///
  /// Throws [StateError] after [dispose], or once the context has sealed
  /// 2^96 - 1 messages, and [UnsupportedError] in an export-only suite.
  Uint8List seal(List<int> message, {List<int>? aad}) =>
      _context.seal(message, aad);

  /// Returns a secret of [length] bytes that only the two sides of this
  /// context can compute, for the [context] bytes given: the same on both
  /// sides, and unrelated for another [context].
  ///
  /// Throws [RangeError] if [length] is not from 1 to 255 times the length
  /// of the suite's hash, and [StateError] after [dispose].
  HashDigest export(List<int> context, int length) =>
      _context.export(context, length);

  /// Zeroes the keys of the context, which then refuses every call.
  void dispose() => _context.dispose();
}

/// The recipient's side of an [HPKE] context: it opens the sender's
/// messages in order and exports the same secrets. [HPKE.recipient] makes
/// one.
///
/// Call [dispose] when done.
///
/// {@category Key encapsulation}
final class HPKERecipient {
  HPKERecipient._(this._context);

  final _Context _context;

  /// Checks the tag of the [cipherText], then returns the message it came
  /// from. The [aad] must be the sender's.
  ///
  /// A failed call leaves the context as it was: the next message in
  /// order still opens.
  ///
  /// Throws [AuthenticationException] if the tag does not match, as for a
  /// message out of order, [StateError] after [dispose], and
  /// [UnsupportedError] in an export-only suite.
  Uint8List open(List<int> cipherText, {List<int>? aad}) =>
      _context.open(cipherText, aad);

  /// Returns the secret that [HPKESender.export] gives for the same
  /// [context] and [length].
  ///
  /// Throws [RangeError] if [length] is not from 1 to 255 times the length
  /// of the suite's hash, and [StateError] after [dispose].
  HashDigest export(List<int> context, int length) =>
      _context.export(context, length);

  /// Zeroes the keys of the context, which then refuses every call.
  void dispose() => _context.dispose();
}

/// [HPKE.sender] with the ephemeral key pair that DeriveKeyPair makes of
/// the [ephemeralSeed]: a hook for known-answer tests. Applications call
/// [HPKE.sender], which draws the key from a secure random generator.
HPKESender $hpkeSender(
  HPKE hpke,
  List<int> recipientPublicKey,
  List<int> ephemeralSeed, {
  List<int>? info,
  List<int>? psk,
  List<int>? pskId,
}) {
  final has = _hasPsk(psk, pskId);
  final k = hpke.kem._kem;
  final pk =
      validateLength('recipientPublicKey', recipientPublicKey, k.publicSize);
  final ikm = toUint8List(ephemeralSeed);
  final Uint8List skE;
  try {
    skE = k.derive(ikm, 'ephemeralSeed');
  } finally {
    wipe(ikm);
  }
  return hpke._sender(pk, skE, info, psk, pskId, has);
}

/// The message counter of the [sender] or of the [recipient], 12 bytes,
/// big-endian: a hook for the tests of the message limit.
Uint8List $hpkeSequence({HPKESender? sender, HPKERecipient? recipient}) =>
    (sender?._context ?? recipient!._context).seq;

/// The candidate loop of DeriveKeyPair on the NIST curve of [kem], with
/// the test of a private key given as [isScalar]: a hook for the tests of
/// a refused candidate, which no seed reaches in practice.
Uint8List $hpkeCandidates(
        HPKEKEM kem, List<int> seed, bool Function(List<int>) isScalar) =>
    _candidates(kem._kem, toUint8List(seed), 'seed',
        kem == HPKEKEM.p521 ? 0x01 : 0xFF, isScalar);
