// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

/// A private key and the public key made from it, for key agreement
/// (X25519, ECDH) and for signatures (ECDSA).
///
/// {@category Key encapsulation}
/// {@category Signatures}
final class KeyPair {
  /// The private key, which stays with its owner
  final Uint8List privateKey;

  /// The public key, which goes to the other party
  final Uint8List publicKey;

  /// Holds a [privateKey] and its [publicKey], without copying or checking
  /// them. An algorithm's `keygen` makes a pair that matches.
  const KeyPair(this.privateKey, this.publicKey);
}
