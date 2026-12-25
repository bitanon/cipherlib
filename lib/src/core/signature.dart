// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'key_pair.dart';

/// Template for all digital signature algorithms: the owner of a private
/// key signs a message, and anyone with the public key verifies it.
///
/// {@category Signatures}
abstract class SignatureBase {
  /// The constructor of a subclass: a signature algorithm holds no key, so
  /// it can be a constant.
  const SignatureBase();

  /// The name of the algorithm
  String get name;

  /// Byte length of a private key
  int get privateKeySize;

  /// Byte length of a public key made by [keygen]
  int get publicKeySize;

  /// Byte length of the longest signature [sign] returns
  int get signatureSize;

  /// Byte length of the seed accepted by [keygen]
  int get seedSize;

  /// Generates a random [KeyPair], or a deterministic one from a [seed] of
  /// [seedSize] bytes.
  KeyPair keygen({List<int>? seed});

  /// Returns the public key of the [privateKey], as [keygen] makes it.
  Uint8List publicKey(List<int> privateKey);

  /// Signs the [message] with the [privateKey].
  Uint8List sign(List<int> privateKey, List<int> message);

  /// Returns whether the [signature] of the [message] verifies under the
  /// [publicKey].
  bool verify(List<int> publicKey, List<int> message, List<int> signature);
}
