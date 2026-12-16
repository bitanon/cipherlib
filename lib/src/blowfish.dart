// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:convert' show Converter;
import 'dart:math' show pow;
import 'dart:typed_data';

import 'package:hashlib/codecs.dart' show Charset, toUint8List;

import 'algorithms/padding.dart';
import 'core/block_modes.dart'
    show BlockDecryptSink, BlockEncryptSink, inputSizeError, padMessage;
import 'core/checks.dart' show checkWebLength, disposedError, validateLength;
import 'core/converter.dart' show CipherConverter, CipherSink;
import 'utils/wipe.dart';

part 'algorithms/blowfish_modes/cbc.dart';
part 'algorithms/blowfish_modes/ctr.dart';
part 'algorithms/blowfish_modes/ecb.dart';
part 'core/blowfish.dart';

/// Blowfish is a 64-bit symmetric-key block cipher designed by Bruce Schneier
/// in 1993. It accepts a variable-length key from 4 to 56 bytes, which is
/// expanded into 18 P-box entries and four key-dependent S-boxes using the
/// hexadecimal digits of PI.
///
/// It remains widely deployed in legacy protocols, although its 64-bit block
/// size makes it unsuitable for encrypting large volumes of data with a
/// single key: change the key well before 2^32 blocks (32 GiB). Its modes
/// have no tag, so a change to the ciphertext goes unnoticed. For new
/// applications, consider [AES][aes] instead.
///
/// ```dart
/// final blowfish = Blowfish(key);
/// final cbc = blowfish.cbc();
/// final cipherText = cbc.encrypt(message, iv: iv);
/// final plainText = cbc.decrypt(cipherText, iv: iv);
/// blowfish.dispose();
/// ```
///
/// The key schedule is computed once, when the object is made, and every
/// mode made from it shares it. [dispose] zeroes it.
///
/// This implementation is based on the [Blowfish][spec] specification by
/// Bruce Schneier.
///
/// [spec]: https://www.schneier.com/academic/blowfish/
/// [aes]: https://doi.org/10.6028/NIST.FIPS.197-upd1
///
/// {@category Block ciphers}
final class Blowfish {
  /// The key schedule: the 18 P-box entries, the 4 x 256 S-box entries,
  /// then one word that [dispose] sets to 1.
  final Uint32List _s;

  const Blowfish._(this._s);

  /// Creates a Blowfish cipher with the [key] of 4 to 56 bytes (32 to 448
  /// bits, as the specification defines), each element taken as its low 8
  /// bits. The key schedule is computed from it here; no copy of [key] is
  /// kept.
  ///
  /// Throws [ArgumentError] if [key] is not 4 to 56 bytes long.
  factory Blowfish(List<int> key) {
    final n = key.length;
    if (n < 4 || n > 56) {
      throw ArgumentError.value(n, 'key', 'length must be 4 to 56 bytes');
    }
    return Blowfish._(_BlowfishCore.expandKey(key));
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
  /// PT ---> [Blowfish] ---> CT
  /// ```
  ///
  /// Throws [StateError] after [dispose].
  ///
  /// [spec]: https://csrc.nist.gov/pubs/sp/800/38/a/final
  BlowfishECB ecb({Padding padding = Padding.pkcs7}) {
    _BlowfishCore.check(_s);
    return BlowfishECB._(_s, padding);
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
  /// PT1 ---> (XOR) ---> [Blowfish] ---> CT1
  ///             _________________________|
  ///            |          (Key)
  ///            |            |
  ///            v            v
  /// PT2 ---> (XOR) ---> [Blowfish] ---> CT2
  /// ```
  ///
  /// Throws [StateError] after [dispose].
  ///
  /// [spec]: https://csrc.nist.gov/pubs/sp/800/38/a/final
  BlowfishCBC cbc({Padding padding = Padding.pkcs7}) {
    _BlowfishCore.check(_s);
    return BlowfishCBC._(_s, padding);
  }

  /// The Counter (CTR) mode converts a block cipher into a stream cipher by
  /// encrypting a counter value with a nonce. The resulting keystream is then
  /// XORed with the plaintext to produce ciphertext. CTR mode allows parallel
  /// encryption and decryption, making it efficient for high-performance
  /// applications.
  ///
  /// The 8-byte IV, given to each call, holds the nonce followed by the
  /// starting counter: its last [counterBits] bits, from 1 to 64, count the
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
  ///        [Counter] ---> [Blowfish]
  ///                            |
  /// PT1 -------------------> (XOR) ---> CT1
  ///
  /// (IV = Nonce + Counter + 1)  (Key)
  ///            |                 |
  ///            v                 v
  ///        [Counter] ---> [Blowfish]
  ///                            |
  /// PT2 ---------------------> (XOR) ---> CT2
  /// ```
  ///
  /// Throws [RangeError] if [counterBits] is not 1 to 64, and [StateError]
  /// after [dispose].
  ///
  /// [spec]: https://csrc.nist.gov/pubs/sp/800/38/a/final
  BlowfishCTR ctr({int counterBits = 64}) {
    _BlowfishCore.check(_s);
    if (counterBits < 1 || counterBits > 64) {
      throw RangeError.range(counterBits, 1, 64, 'counterBits');
    }
    // exact as a double for every counterBits, on every platform
    final limit = 8 * pow(2.0, counterBits).toDouble();
    return BlowfishCTR._(_s, counterBits, limit);
  }

  /// Zeroes the key schedule. Every later call on this object, or on a mode
  /// or converter made from it, throws a [StateError], and so does a stream
  /// that is still running, at its next chunk.
  void dispose() {
    wipe(_s);
    _s[_BlowfishCore.flag] = 1;
  }
}
