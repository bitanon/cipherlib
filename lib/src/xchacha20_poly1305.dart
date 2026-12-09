// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:hashlib/hashlib.dart' show Poly1305;

import 'algorithms/aead_cipher.dart';
import 'algorithms/chacha20.dart';
import 'core/cipher.dart';
import 'utils/nonce.dart';

/// XChaCha20-Poly1305 is a cryptographic algorithm combining [XChaCha20]
/// stream cipher for encryption and [Poly1305] for generating message
/// authentication code.
///
/// This class can not be instantiated directly, instead use this method:
/// ```dart
/// final algo = XChaCha20(key, nonce, counter).poly1305(aad);
/// ```
///
/// This implementation is based on the [RFC-8439][rfc]
///
/// [rfc]: https://www.rfc-editor.org/rfc/rfc8439.html
final class XChaCha20Poly1305 extends AEADStreamCipher<XChaCha20, Poly1305>
    with SaltedCipher {
  const XChaCha20Poly1305._(super.cipher, super.algo);

  @override
  Uint8List get iv => cipher.iv;

  @override
  @pragma('vm:prefer-inline')
  @pragma('dart2js:tryInline')
  void resetIV() {
    cipher.resetIV();
    algo.keypair.setAll(0, cipher.$otk());
  }

  @override
  @pragma('vm:prefer-inline')
  @pragma('dart2js:tryInline')
  AEADResultWithIV sign(List<int> message, [List<int>? aad]) =>
      super.sign(message, aad).withIV(cipher.iv);

  @override
  @pragma('vm:prefer-inline')
  @pragma('dart2js:tryInline')
  AEADStreamResult signStream(Stream<List<int>> stream, [List<int>? aad]) =>
      super.signStream(stream, aad).withIV(cipher.iv);
}

/// Adds [poly1305] to [XChaCha20] to create an instance of [XChaCha20Poly1305]
extension XChaCha20ExtensionForPoly1305 on XChaCha20 {
  /// Creates an instance of [XChaCha20Poly1305] that uses [XChaCha20] for
  /// message encryption and [Poly1305] for MAC (Message Authentication Code)
  /// generation to ensure data integrity.
  ///
  /// The [Poly1305] hash instance is initialized by a 32-byte long OTK.
  ///
  /// A zero counter is bumped so the message never encrypts over the block that
  /// holds the Poly1305 key.
  @pragma('vm:prefer-inline')
  @pragma('dart2js:tryInline')
  XChaCha20Poly1305 poly1305() {
    final aead = $aead();
    return XChaCha20Poly1305._(aead, Poly1305(aead.$otk()));
  }
}

/// Encrypts or Decrypts the [message] using XChaCha20 cipher and generates an
/// authentication tag with Poly1305.
///
/// Parameters:
/// - [message] : arbitrary length plain-text.
/// - [key] : Either 16 or 32 bytes key.
/// - [nonce] : Either 8 or 12 bytes nonce.
/// - [aad] : Additional authenticated data.
/// - [counter] : Initial block number.
/// - [mac] : A 128-bit or 16-bytes long authentication tag for verification.
///
/// Throws: [StateError] on [mac] verification failure.
///
/// Both the encryption and decryption can be done using this same method.
AEADResultWithIV xchacha20poly1305(
  List<int> message,
  List<int> key, {
  List<int>? mac,
  List<int>? nonce,
  List<int>? aad,
  Nonce64? counter,
}) {
  final algo = XChaCha20(key, nonce, counter).poly1305();
  if (mac != null && !algo.verify(message, mac, aad)) {
    throw StateError('Message authenticity check failed');
  }
  return algo.sign(message, aad);
}
