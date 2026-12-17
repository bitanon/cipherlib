// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:convert' show Converter;
import 'dart:math' show pow;
import 'dart:typed_data';

import 'package:hashlib/codecs.dart' show Charset, toUint8List;

import 'algorithms/padding.dart';
import 'core/block_modes.dart'
    show BlockDecryptSink, BlockEncryptSink, inputSizeError, padMessage;
import 'core/checks.dart'
    show checkWebLength, disposedError, lengthError, validateLength;
import 'core/converter.dart' show CipherConverter, CipherSink;
import 'utils/wipe.dart';

part 'algorithms/twofish_modes/cbc.dart';
part 'algorithms/twofish_modes/ctr.dart';
part 'algorithms/twofish_modes/ecb.dart';
part 'core/twofish.dart';

/// Twofish is a 128-bit symmetric-key block cipher designed by Bruce
/// Schneier, John Kelsey, Doug Whiting, David Wagner, Chris Hall, and Niels
/// Ferguson. It was one of the five finalists of the AES contest, and it
/// remains unbroken. It uses keys of 128, 192, or 256 bits with a Feistel
/// network structure, key-dependent S-boxes, and an MDS matrix.
///
/// ```dart
/// final twofish = Twofish(key);
/// final cbc = twofish.cbc();
/// final cipherText = cbc.encrypt(message, iv: iv);
/// final plainText = cbc.decrypt(cipherText, iv: iv);
/// twofish.dispose();
/// ```
///
/// Its modes have no tag, so a change to the ciphertext goes unnoticed. For
/// authenticated encryption, use AES-GCM: `AES(key).gcm()`.
///
/// The key schedule is computed once, when the object is made, and every
/// mode made from it shares it. [dispose] zeroes it.
///
/// This implementation is based on the [Twofish][spec] specification.
///
/// [spec]: https://www.schneier.com/academic/twofish/
///
/// {@category Block ciphers}
final class Twofish {
  /// The key schedule: the 40 round subkeys, the 4 x 256 key-dependent
  /// S-box entries, then one word that [dispose] sets to 1.
  final Uint32List _w;

  const Twofish._(this._w);

  /// Creates a Twofish cipher with the [key] of 16, 24 or 32 bytes (128,
  /// 192 or 256 bits), each element taken as its low 8 bits. The key
  /// schedule is computed from it here; no copy of [key] is kept.
  ///
  /// Throws [ArgumentError] if [key] is not 16, 24 or 32 bytes long.
  factory Twofish(List<int> key) {
    final n = key.length;
    if (n != 16 && n != 24 && n != 32) {
      lengthError('key', n, const {16, 24, 32});
    }
    final key8 = toUint8List(key);
    final w = _TwofishCore.expandKey(key8);
    wipe(key8);
    return Twofish._(w);
  }

  /// The Electronic Codeblock (ECB) mode encrypts each block of plaintext
  /// independently using the same key, with the [padding] on the last
  /// block.
  ///
  /// **Not Recommended: It is vulnerable to pattern analysis.**
  ///
  /// This implementation follows the specification from [(NIST SP 800-38A) -
  /// Recommendation for Block Cipher Modes of Operation: Methods and
  /// Techniques][spec].
  ///
  /// ```
  ///            (key)
  ///              |
  ///              v
  /// PT ---> [Twofish] ---> CT
  /// ```
  ///
  /// Throws [StateError] after [dispose].
  ///
  /// [spec]: https://csrc.nist.gov/pubs/sp/800/38/a/final
  TwofishECB ecb({Padding padding = Padding.pkcs7}) {
    _TwofishCore.check(_w);
    return TwofishECB._(_w, padding);
  }

  /// The Cipher Block Chaining (CBC) mode chains together blocks of plaintext
  /// by XORing each block with the previous ciphertext block before encryption.
  /// An initialization vector (IV), given to each call, is used for the first
  /// block to ensure unique encryption. The [padding] fills the last block.
  ///
  /// This implementation follows the specification from [(NIST SP 800-38A) -
  /// Recommendation for Block Cipher Modes of Operation: Methods and
  /// Techniques][spec].
  ///
  /// ```
  ///           IV          (Key)
  ///            |            |
  ///            v            v
  /// PT1 ---> (XOR) ---> [Twofish] ---> CT1
  ///             ________________________|
  ///            |          (Key)
  ///            |            |
  ///            v            v
  /// PT2 ---> (XOR) ---> [Twofish] ---> CT2
  /// ```
  ///
  /// Throws [StateError] after [dispose].
  ///
  /// [spec]: https://csrc.nist.gov/pubs/sp/800/38/a/final
  TwofishCBC cbc({Padding padding = Padding.pkcs7}) {
    _TwofishCore.check(_w);
    return TwofishCBC._(_w, padding);
  }

  /// The Counter (CTR) mode converts a block cipher into a stream cipher by
  /// encrypting a counter value with a nonce. The resulting keystream is then
  /// XORed with the plaintext to produce ciphertext. CTR mode allows parallel
  /// encryption and decryption, making it efficient for high-performance
  /// applications.
  ///
  /// The 16-byte IV, given to each call, holds the nonce followed by the
  /// starting counter: its last [counterBits] bits, from 1 to 128, count the
  /// blocks, and wrap around without touching the nonce. A message of more
  /// than 2^[counterBits] blocks would repeat the keystream, so it is
  /// refused.
  ///
  /// This implementation follows the specification from [(NIST SP 800-38A) -
  /// Recommendation for Block Cipher Modes of Operation: Methods and
  /// Techniques][spec].
  ///
  /// ```
  /// (IV = Nonce + Counter)   (Key)
  ///            |               |
  ///            v               v
  ///        [Counter] ---> [Twofish]
  ///                            |
  /// PT1 -------------------> (XOR) ---> CT1
  ///
  /// (IV = Nonce + Counter + 1)  (Key)
  ///            |                 |
  ///            v                 v
  ///        [Counter] ---> [Twofish]
  ///                            |
  /// PT2 ---------------------> (XOR) ---> CT2
  /// ```
  ///
  /// Throws [RangeError] if [counterBits] is not 1 to 128, and [StateError]
  /// after [dispose].
  ///
  /// [spec]: https://csrc.nist.gov/pubs/sp/800/38/a/final
  TwofishCTR ctr({int counterBits = 64}) {
    _TwofishCore.check(_w);
    if (counterBits < 1 || counterBits > 128) {
      throw RangeError.range(counterBits, 1, 128, 'counterBits');
    }
    // exact as a double for every counterBits, on every platform
    final limit = 16 * pow(2.0, counterBits).toDouble();
    return TwofishCTR._(_w, counterBits, limit);
  }

  /// Zeroes the key schedule. Every later call on this object, or on a mode
  /// or converter made from it, throws a [StateError], and so does a stream
  /// that is still running, at its next chunk.
  void dispose() {
    wipe(_w);
    _w[_TwofishCore.flag] = 1;
  }
}
