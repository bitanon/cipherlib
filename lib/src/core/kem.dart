// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:hashlib/hashlib.dart' show HashDigest;

/// A key pair for a Key Encapsulation Mechanism (KEM)
///
/// {@category Key encapsulation}
class KEMKeyPair {
  /// The public key used by [KEMBase.encaps] (FIPS 203: `ek`)
  final Uint8List encapsulationKey;

  /// The private key used by [KEMBase.decaps] (FIPS 203: `dk`)
  final Uint8List decapsulationKey;

  /// Holds an [encapsulationKey] and its [decapsulationKey], without
  /// copying or checking them. [KEMBase.keygen] makes a pair that matches.
  const KEMKeyPair(this.encapsulationKey, this.decapsulationKey);
}

/// A shared secret together with its encapsulation
///
/// {@category Key encapsulation}
class KEMSecret {
  /// The encapsulated form of the secret to transmit to the other party
  final Uint8List cipherText;

  /// The shared secret key
  final HashDigest sharedSecret;

  /// Holds a [cipherText] and the [sharedSecret] it encapsulates, without
  /// copying them. [KEMBase.encaps] makes one.
  const KEMSecret(this.cipherText, this.sharedSecret);
}

/// Template for all Key Encapsulation Mechanism algorithms
///
/// {@category Key encapsulation}
abstract class KEMBase {
  /// The constructor of a subclass: a KEM holds no key, so it can be a
  /// constant.
  const KEMBase();

  /// The name of the algorithm
  String get name;

  /// Byte length of the encapsulation key produced by [keygen]
  int get encapsulationKeySize;

  /// Byte length of the decapsulation key produced by [keygen]
  int get decapsulationKeySize;

  /// Byte length of the cipher text produced by [encaps]
  int get cipherTextSize;

  /// Byte length of the shared secret
  int get sharedSecretSize;

  /// Byte length of the seed accepted by [keygen]
  int get seedSize;

  /// Generates a random [KEMKeyPair], or a deterministic one from a [seed]
  /// of [seedSize] bytes.
  KEMKeyPair keygen({List<int>? seed});

  /// Generates a random shared secret and encapsulates it with the
  /// [encapsulationKey] of the other party.
  KEMSecret encaps(List<int> encapsulationKey);

  /// Recovers the shared secret from the [cipherText] using the
  /// [decapsulationKey].
  HashDigest decaps(List<int> decapsulationKey, List<int> cipherText);
}
