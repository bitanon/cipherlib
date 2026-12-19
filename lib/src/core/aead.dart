// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// What every authenticated cipher shares: its interface, and the exception
// of a failed check.

import 'dart:convert' show Converter;
import 'dart:typed_data' show Uint8List;

import 'package:hashlib/codecs.dart' show Charset;

/// Thrown when an authenticated cipher cannot confirm that a message is the
/// one that was encrypted: its ciphertext, tag, nonce or additional data was
/// changed, or the input is too short to hold a tag.
///
/// It does not say which check failed: that is no help to a reader, and could
/// help someone forging messages. No byte of the message is returned with it.
///
/// {@category Authenticated encryption}
final class AuthenticationException implements Exception {
  /// Creates the exception.
  const AuthenticationException();

  /// What went wrong.
  String get message => 'Message authentication check failed';

  @override
  String toString() => 'AuthenticationException: $message';
}

/// Throws an [AuthenticationException].
@pragma('vm:never-inline')
Never authenticationError() => throw const AuthenticationException();

/// An authenticated cipher (AEAD): it encrypts a message and makes a tag,
/// and it checks the tag before it returns any byte of a message.
///
/// [seal] and [open] are the simple way: [seal] picks a random nonce and
/// returns it in front of the ciphertext and the tag, and [open] reads it
/// from there. When a protocol fixes the nonce, pass it to [encrypt],
/// [encryptDetached] and [decrypt] instead: a nonce of [nonceSize] bytes,
/// never used for two messages under one key.
///
/// The additional data `aad` is authenticated but not encrypted, such as a
/// header sent in the clear. Decrypting needs the same bytes.
///
/// For data too large for memory, such as a file, [sealer] and [opener]
/// encrypt and decrypt in chunks, each checked on its own.
///
/// A failed check throws an [AuthenticationException].
///
/// No AEAD here commits to its key: whoever knows two keys can make one
/// ciphertext that opens under both, to two different messages. Where the
/// one who seals may be the attacker and a ciphertext may be opened with
/// more than one key, send a value derived from the key with it, and check
/// that first.
///
/// {@category Authenticated encryption}
abstract interface class AEAD {
  /// The name of the algorithm.
  String get name;

  /// The length of a nonce in bytes.
  int get nonceSize;

  /// The length of a tag in bytes.
  int get tagSize;

  /// Returns the [message] encrypted under the [nonce] of [nonceSize] bytes,
  /// with its tag, which authenticates it and the additional data [aad].
  ///
  /// Throws [ArgumentError] if the [nonce] has the wrong length or the
  /// [message] is longer than the cipher allows.
  Uint8List encrypt(
    List<int> message, {
    required List<int> nonce,
    List<int>? aad,
  });

  /// Returns the [message] encrypted under the [nonce], and its tag apart,
  /// as [encrypt] makes them.
  ///
  /// Throws [ArgumentError] if the [nonce] has the wrong length or the
  /// [message] is longer than the cipher allows.
  ({Uint8List cipherText, Uint8List tag}) encryptDetached(
    List<int> message, {
    required List<int> nonce,
    List<int>? aad,
  });

  /// Checks the tag of the [cipherText], then returns the message it came
  /// from. The tag is part of the [cipherText], as [encrypt] returns it,
  /// unless it is given apart as [tag], as [encryptDetached] returns it.
  ///
  /// Throws [AuthenticationException] if the tag does not match, and
  /// [ArgumentError] if the [nonce] or a [tag] has the wrong length.
  Uint8List decrypt(
    List<int> cipherText, {
    required List<int> nonce,
    List<int>? aad,
    List<int>? tag,
  });

  /// Returns the [message] encrypted under a new random nonce: the nonce,
  /// then what [encrypt] returns.
  ///
  /// Throws [ArgumentError] if the [message] is longer than the cipher
  /// allows.
  Uint8List seal(List<int> message, {List<int>? aad});

  /// Checks and decrypts the [box] that [seal] made, and returns the
  /// message.
  ///
  /// Throws [AuthenticationException] if the tag does not match, or the
  /// [box] is too short to hold a nonce and a tag.
  Uint8List open(List<int> box, {List<int>? aad});

  /// Encodes the [text] with the [encoding], UTF-8 by default, then does
  /// what [seal] does.
  Uint8List sealString(
    String text, {
    List<int>? aad,
    Charset encoding = Charset.utf8,
  });

  /// Does what [open] does, then decodes the message with the [encoding],
  /// UTF-8 by default.
  String openString(
    List<int> box, {
    List<int>? aad,
    Charset encoding = Charset.utf8,
  });

  /// Returns a converter that encrypts data of any size, such as a file,
  /// in chunks that [opener] checks one at a time: no byte of a chunk comes
  /// out of [opener] before its tag matches.
  ///
  /// ```dart
  /// await file.openRead().transform(aead.sealer()).pipe(out.openWrite());
  /// ```
  ///
  /// Each conversion picks a new random salt, so the converter can be used
  /// again. Its output is the chunked stream format of cipherlib, version 1:
  ///
  /// - a random 16-byte salt;
  /// - then the data in chunks of 64 KiB, the last one 64 KiB or shorter,
  ///   and empty only when the whole data is. Each chunk is encrypted by this
  ///   algorithm with a 16-byte tag, as [encrypt] lays it out, under:
  ///   - the stream key: HKDF-SHA256 of the key, with the salt and the
  ///     info `cipherlib/stream/v1/` followed by the name of the algorithm,
  ///     as long as the key: `AES-GCM`, `AES-CCM`, `AES-GCM-SIV`, `AES-SIV`,
  ///     `AES-EAX`, `AES-OCB`, `ChaCha20-Poly1305`, `XChaCha20-Poly1305` or
  ///     `XSalsa20-Poly1305`;
  ///   - a nonce of 12 bytes, or 24 for XChaCha20-Poly1305 and
  ///     XSalsa20-Poly1305: zeros, then the number of the chunk from 0 in 4
  ///     bytes, big-endian, then a byte that is 1 for the last chunk and 0
  ///     for the others;
  ///   - the additional data [aad], the same for every chunk.
  ///
  /// The format is the same whatever the [nonceSize] and [tagSize] of this
  /// object. A stream holds at most 2^32 chunks: 2^48 bytes of data.
  ///
  /// The sealer keeps up to 64 KiB of pending data between input events.
  /// One event can complete many chunks, returned together in one list.
  /// Limit input event sizes to bound the size of each output allocation.
  ///
  /// Throws [ArgumentError] if the data grows longer than 2^48 bytes, and
  /// [UnsupportedError] for `ChaCha20Poly1305.original`, whose 8-byte nonce
  /// the format does not take.
  Converter<List<int>, List<int>> sealer({List<int>? aad});

  /// Returns a converter that decrypts what [sealer] made, under the same
  /// key and additional data [aad].
  ///
  /// The opener checks each chunk's tag before releasing its bytes. It
  /// holds back up to one sealed chunk (64 KiB plus a 16-byte tag) between
  /// input events. A single output list can contain many verified chunks.
  /// Limit input event sizes and consume the output as it arrives.
  ///
  /// A changed, moved, truncated, extra or missing chunk causes an
  /// [AuthenticationException]. Earlier chunks may already have reached
  /// the destination. Commit the output only after the stream ends without
  /// error. The converter can be used again.
  Converter<List<int>, List<int>> opener({List<int>? aad});
}
