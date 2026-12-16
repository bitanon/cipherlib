// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// What every authenticated cipher shares: its interface, and the exception
// of a failed check.

import 'dart:typed_data' show Uint8List;

import 'package:hashlib/codecs.dart' show Charset, Codecs;

/// Thrown when an authenticated cipher cannot confirm that a message is the
/// one that was encrypted: its ciphertext, tag, nonce or additional data was
/// changed, or the input is too short to hold a tag.
///
/// It does not say which check failed: that is no help to a reader, and could
/// help someone forging messages. No byte of the message is returned with it.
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
/// A failed check throws an [AuthenticationException].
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
    Charset encoding = Codecs.utf8,
  });

  /// Does what [open] does, then decodes the message with the [encoding],
  /// UTF-8 by default.
  String openString(
    List<int> box, {
    List<int>? aad,
    Charset encoding = Codecs.utf8,
  });
}
