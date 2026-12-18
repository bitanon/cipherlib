// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:convert' show Converter;
import 'dart:math' show pow;
import 'dart:typed_data';

import 'package:hashlib/codecs.dart'
    show Charset, asUint8List, fromNumber, readUint32, toUint8List;
import 'package:hashlib/hashlib.dart'
    show HashBase, HashDigest, MACHashBase, MACSinkBase;

import 'algorithms/padding.dart';
import 'core/aead.dart' show AEAD, AuthenticationException, authenticationError;
import 'core/aead_core.dart' show AEADCore, AEADMessage;
import 'core/aes.dart';
import 'core/block_modes.dart'
    show BlockDecryptSink, BlockEncryptSink, inputSizeError, padMessage;
import 'core/checks.dart' show checkWebLength, disposedError, lengthError;
import 'core/converter.dart' show CipherConverter, CipherSink;
import 'utils/wipe.dart';

part 'algorithms/aes_modes/cbc.dart';
part 'algorithms/aes_modes/ccm.dart';
part 'algorithms/aes_modes/cfb.dart';
part 'algorithms/aes_modes/cmac.dart';
part 'algorithms/aes_modes/ctr.dart';
part 'algorithms/aes_modes/eax.dart';
part 'algorithms/aes_modes/ecb.dart';
part 'algorithms/aes_modes/ff1.dart';
part 'algorithms/aes_modes/gcm.dart';
part 'algorithms/aes_modes/gcm_siv.dart';
part 'algorithms/aes_modes/ige.dart';
part 'algorithms/aes_modes/kw.dart';
part 'algorithms/aes_modes/kwp.dart';
part 'algorithms/aes_modes/ocb.dart';
part 'algorithms/aes_modes/ofb.dart';
part 'algorithms/aes_modes/pcbc.dart';
part 'algorithms/aes_modes/siv.dart';
part 'algorithms/aes_modes/xts.dart';

/// AES (Advanced Encryption Standard) is a symmetric encryption algorithm used
/// for securing data. It operates on fixed-size blocks of data (128 bits) using
/// keys of 128, 192, or 256 bits.
///
/// The process involves multiple rounds of substitution, permutation, mixing,
/// and key addition to transform plaintext into ciphertext. Decryption reverses
/// this process, using the same key to recover the original plaintext.
///
/// AES is known for its high speed and strong security, making it suitable for
/// various applications,including data protection in software and hardware.
///
/// ```dart
/// final aes = AES(key);
/// final cbc = aes.cbc();
/// final cipherText = cbc.encrypt(message, iv: iv);
/// final plainText = cbc.decrypt(cipherText, iv: iv);
/// aes.dispose();
/// ```
///
/// [gcm], [ccm], [gcmSiv], [eax] and [ocb] are authenticated: a changed
/// ciphertext fails to decrypt. So is [siv], made from a key twice as long
/// instead of from this object. [kw] and [kwp] wrap keys with a check that
/// a change fails, and [cmac] makes a tag for a message it does not
/// encrypt. [ff1] encrypts numerals into numerals of the same length, such
/// as a card number into another. The other modes have no tag, so a change
/// to the ciphertext goes unnoticed: use them for a format that names one.
///
/// The round keys are computed once, when the object is made, and every mode
/// made from it shares them; the round keys for decryption are made on the
/// first decryption, the GHASH table of GCM by the first [gcm], the subkeys
/// of CMAC by the first [cmac], [eax] or [ocb], and the blocks of EAX by the
/// first [eax]. [dispose] zeroes them.
///
/// This implementation is based on **[NIST FIPS 197-upd1][nist]**.
///
/// [nist]: https://doi.org/10.6028/NIST.FIPS.197-upd1
///
/// {@category Block ciphers}
final class AES {
  /// Creates an AES cipher with the [key] of 16, 24 or 32 bytes (128, 192
  /// or 256 bits), each element taken as its low 8 bits. The round keys are
  /// computed from it here.
  ///
  /// Throws [ArgumentError] if [key] is not 16, 24 or 32 bytes long.
  factory AES(List<int> key) {
    final n = key.length;
    if (n != 16 && n != 24 && n != 32) {
      lengthError('key', n, const {16, 24, 32});
    }
    return AES._from(key, 0, n);
  }

  /// Creates an AES cipher with the [n] bytes of [key] from [start], read
  /// straight into the round keys: no other copy of the key is made.
  factory AES._from(List<int> key, int start, int n) {
    final enc = AESCore.$expandEncryptionKeyOf(key, start, n);
    return AES._(
      Uint8List(5),
      enc,
      Uint32List(enc.length),
      Uint32List(64),
      Uint32List(32),
    );
  }

  /// Private constant constructor for the class
  const AES._(
    this._state,
    this._enc,
    this._dec,
    this._ghash,
    this._subkeys,
  );

  static const int _disposed = 0;
  static const int _ready = 1;
  static const int _hashed = 2;
  static const int _keyed = 3;
  static const int _eaxed = 4;

  /// Byte [_disposed], which [dispose] sets to 1; byte [_ready], set to 1
  /// once [_dec] holds the round keys for decryption; byte [_hashed], set
  /// to 1 once [_ghash] holds the GHASH table; byte [_keyed], set to 1 once
  /// [_subkeys] holds the subkeys of CMAC; byte [_eaxed], set to 1 once it
  /// holds the blocks of EAX.
  final Uint8List _state;

  /// The round keys for encryption.
  final Uint32List _enc;

  /// The round keys for decryption, all zero until the first decryption.
  final Uint32List _dec;

  /// The GHASH table of GCM, all zero until the first [gcm].
  final Uint32List _ghash;

  /// The subkeys of CMAC in words 0 to 7, all zero until the first [cmac],
  /// [eax] or [ocb], then the blocks of EAX, all zero until the first [eax].
  final Uint32List _subkeys;

  /// Throws a [StateError] after [dispose].
  @pragma('vm:prefer-inline')
  void _check() {
    if (_state[_disposed] != 0) {
      disposedError();
    }
  }

  /// Returns the round keys for encryption, or throws after [dispose].
  @pragma('vm:prefer-inline')
  Uint32List _encryption() {
    _check();
    return _enc;
  }

  /// Returns a copy of the key, read back from the round keys for
  /// encryption, whose first words are the key itself, or throws after
  /// [dispose].
  Uint8List _key() {
    final rk = _encryption();
    final n = rk.length == 44 ? 4 : (rk.length == 52 ? 6 : 8);
    final key = Uint8List(n << 2);
    for (int i = 0; i < n; ++i) {
      final w = rk[i];
      key[i << 2] = w >>> 24;
      key[(i << 2) + 1] = w >>> 16;
      key[(i << 2) + 2] = w >>> 8;
      key[(i << 2) + 3] = w;
    }
    return key;
  }

  /// Returns the round keys for decryption, made on the first call, or
  /// throws after [dispose].
  @pragma('vm:prefer-inline')
  Uint32List _decryption() {
    final state = _state;
    if (state[_disposed] != 0) {
      disposedError();
    }
    if (state[_ready] == 0) {
      AESCore.$decryptionKey(_enc, _dec);
      state[_ready] = 1;
    }
    return _dec;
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
  ///         (key)
  ///           |
  ///           v
  /// PT ---> [AES] ---> CT
  /// ```
  ///
  /// Throws [StateError] after [dispose].
  ///
  /// [spec]: https://csrc.nist.gov/pubs/sp/800/38/a/final
  AESECB ecb({Padding padding = Padding.pkcs7}) {
    _check();
    return AESECB._(this, padding);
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
  ///           IV        (Key)
  ///            |          |
  ///            v          v
  /// PT1 ---> (XOR) ---> [AES] ---> CT1
  ///             ____________________|
  ///            |        (Key)
  ///            |          |
  ///            v          v
  /// PT2 ---> (XOR) ---> [AES] ---> CT2
  /// ```
  ///
  /// Throws [StateError] after [dispose].
  ///
  /// [spec]: https://csrc.nist.gov/pubs/sp/800/38/a/final
  AESCBC cbc({Padding padding = Padding.pkcs7}) {
    _check();
    return AESCBC._(this, padding);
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
  ///                         (Key)       PT1
  ///                           |          |
  ///                           v          v
  /// <Nonce, Counter> -----> [AES] ---> (XOR) ---> CT1
  ///
  ///                         (Key)       PT2
  ///                           |          |
  ///                           v          v
  /// <Nonce, Counter+1> ---> [AES] ---> (XOR) ---> CT2
  /// ```
  ///
  /// Throws [RangeError] if [counterBits] is not 1 to 128, and [StateError]
  /// after [dispose].
  ///
  /// [spec]: https://csrc.nist.gov/pubs/sp/800/38/a/final
  AESCTR ctr({int counterBits = 64}) {
    _check();
    if (counterBits < 1 || counterBits > 128) {
      throw RangeError.range(counterBits, 1, 128, 'counterBits');
    }
    // exact as a double for every counterBits, on every platform
    final limit = 16 * pow(2.0, counterBits).toDouble();
    return AESCTR._(this, counterBits, limit);
  }

  /// The CFB (Cipher Feedback) mode turns a block cipher into a
  /// self-synchronizing stream cipher. It uses the previous ciphertext block as
  /// input to the block cipher to produce a keystream, which is then XORed with
  /// the plaintext to produce ciphertext. CFB does not require a padding to the
  /// plaintext and can be used for error recovery.
  ///
  /// The message goes in segments of [sbyte] bytes, from 1 to 16, and the
  /// 16-byte IV is given to each call.
  ///
  /// This implementation follows the specification from [(NIST SP 800-38A) -
  /// Recommendation for Block Cipher Modes of Operation: Methods and
  /// Techniques][spec].
  ///
  /// ```
  ///          Key                 PT1 (s-bit)
  ///           |                       |
  ///           v                       v
  /// IV ---> [AES] -- [>>(16-s)] --> (XOR) ---> CT1 (s-bit)
  ///     |         ______________________________|
  ///     |        |
  ///     v        v
  ///  [<< s] -> (XOR)  (Key)              PT2 (s-bit)
  ///              |      |                     |
  ///              |      v                     v
  ///              ---> [AES] --[>>(16-s)]--> (XOR) --> CT2 (s-bit)
  /// ```
  ///
  /// Throws [RangeError] if [sbyte] is not 1 to 16, and [StateError] after
  /// [dispose].
  ///
  /// [spec]: https://csrc.nist.gov/pubs/sp/800/38/a/final
  AESCFB cfb({int sbyte = 16}) {
    _check();
    if (sbyte < 1 || sbyte > 16) {
      throw RangeError.range(sbyte, 1, 16, 'sbyte');
    }
    return AESCFB._(this, sbyte);
  }

  /// [cfb] with 8-bit segments.
  AESCFB cfb8() => cfb(sbyte: 1);

  /// [cfb] with 64-bit segments.
  AESCFB cfb64() => cfb(sbyte: 8);

  /// [cfb] with 128-bit segments.
  AESCFB cfb128() => cfb(sbyte: 16);

  /// The Output Feedback (OFB) mode operates similarly to CFB but generates the
  /// keystream independently of both plaintext and ciphertext. This makes OFB
  /// immune to transmission errors but requires careful management of the IV to
  /// avoid security issues.
  ///
  /// The keystream comes in segments of [sbyte] bytes, from 1 to 16, and the
  /// 16-byte IV is given to each call.
  ///
  /// This implementation follows the specification from [(NIST SP 800-38A) -
  /// Recommendation for Block Cipher Modes of Operation: Methods and
  /// Techniques][spec].
  ///
  /// ```
  ///         (Key)          PT1
  ///           |             |
  ///           v             v
  /// IV ---> [AES] ------> (XOR) ---> CT1
  ///     ____________________|
  ///    |
  ///    |    (Key)          PT2
  ///    |      |             |
  ///    |      v             v
  ///    ---> [AES] ------> (XOR) ---> CT2
  /// ```
  ///
  /// Throws [RangeError] if [sbyte] is not 1 to 16, and [StateError] after
  /// [dispose].
  ///
  /// [spec]: https://csrc.nist.gov/pubs/sp/800/38/a/final
  AESOFB ofb({int sbyte = 16}) {
    _check();
    if (sbyte < 1 || sbyte > 16) {
      throw RangeError.range(sbyte, 1, 16, 'sbyte');
    }
    return AESOFB._(this, sbyte);
  }

  /// [ofb] with 8-bit segments.
  AESOFB ofb8() => ofb(sbyte: 1);

  /// [ofb] with 64-bit segments.
  AESOFB ofb64() => ofb(sbyte: 8);

  /// [ofb] with 128-bit segments.
  AESOFB ofb128() => ofb(sbyte: 16);

  /// The Propagating Cipher Block Chaining (PCBC) mode is a variant of CBC that
  /// propagates changes to both the plaintext and the ciphertext, making it
  /// more resilient to certain attacks. It is not as commonly used as other
  /// modes but can provide additional security in some scenarios. An
  /// initialization vector (IV) is given to each call, and the [padding]
  /// fills the last block.
  ///
  /// ```
  ///           IV        (Key)
  ///            |          |
  ///            v          v
  /// PT1 ---> (XOR) ---> [AES] ---> CT1
  ///  |          ____________________|
  ///  |         |
  ///  +-----> (XOR)      (Key)
  ///            |          |
  ///            v          v
  /// PT2 ---> (XOR) ---> [AES] ---> CT2
  /// ```
  ///
  /// Throws [StateError] after [dispose].
  AESPCBC pcbc({Padding padding = Padding.pkcs7}) {
    _check();
    return AESPCBC._(this, padding);
  }

  /// The Galois Counter Mode (GCM) is an advanced mode of operation for block
  /// ciphers that combines the counter mode of encryption with Galois field
  /// multiplication for authentication. GCM provides both data confidentiality
  /// and authenticity, making it a widely used and highly secure mode.
  ///
  /// Every call takes a nonce of [nonceSize] bytes, 12 by default, and
  /// gives a tag of [tagSize] bytes, 12 to 16, 16 by default, as Go's
  /// `crypto/cipher` allows: a shorter tag is easier to forge. A nonce of 12
  /// bytes is the one to use; any other length is hashed into the first
  /// counter block, as SP 800-38D says. A nonce shorter than 12 bytes is too
  /// short to pick at random, so [AESGCM.seal] refuses one: use it only as
  /// a counter that never repeats under the key.
  ///
  /// The first call builds the GHASH table of the key, which this object
  /// keeps for every [AESGCM] made from it.
  ///
  /// This implementation follows the specification from [(NIST SP 800-38D) -
  /// Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode
  /// (GCM) and GMAC][spec].
  ///
  /// Throws [RangeError] if [nonceSize] is under 1 or [tagSize] is not 12
  /// to 16, and [StateError] after [dispose].
  ///
  /// [spec]: https://csrc.nist.gov/pubs/sp/800/38/d/final
  AESGCM gcm({int nonceSize = 12, int tagSize = 16}) {
    final rk = _encryption();
    if (nonceSize < 1) {
      throw RangeError.range(nonceSize, 1, null, 'nonceSize');
    }
    if (tagSize < 12 || tagSize > 16) {
      throw RangeError.range(tagSize, 12, 16, 'tagSize');
    }
    if (_state[_hashed] == 0) {
      _ghashTable(rk, _ghash);
      _state[_hashed] = 1;
    }
    return AESGCM._(_GCMBox(this, nonceSize, tagSize));
  }

  /// The Counter with CBC-MAC mode (CCM) combines counter mode encryption
  /// with a CBC-MAC authentication tag. It provides confidentiality and
  /// integrity.
  ///
  /// Every call takes a nonce of [nonceSize] bytes, 7 to 13, 12 by default,
  /// and gives a tag of [tagSize] bytes, an even number from 4 to 16, 16 by
  /// default. The longer the nonce, the shorter the longest message: 2^(8 *
  /// (15 - [nonceSize])) - 1 bytes.
  ///
  /// A guess passes a tag of t bytes once in 2^(8t) tries: a 4-byte tag
  /// once in about 4 billion, few enough for someone who can send many
  /// forged messages. Keep the 16-byte default unless a protocol fixes a
  /// shorter tag.
  ///
  /// This implementation follows the specification from
  /// [RFC 3610 - Counter with CBC-MAC (CCM)][spec].
  ///
  /// Throws [RangeError] if [nonceSize] is not 7 to 13, [ArgumentError] if
  /// [tagSize] is not 4, 6, 8, 10, 12, 14 or 16, and [StateError] after
  /// [dispose].
  ///
  /// [spec]: https://datatracker.ietf.org/doc/html/rfc3610
  AESCCM ccm({int nonceSize = 12, int tagSize = 16}) {
    _check();
    if (nonceSize < 7 || nonceSize > 13) {
      throw RangeError.range(nonceSize, 7, 13, 'nonceSize');
    }
    if (tagSize < 4 || tagSize > 16 || tagSize.isOdd) {
      throw ArgumentError.value(
          tagSize, 'tagSize', 'must be 4, 6, 8, 10, 12, 14 or 16');
    }
    return AESCCM._(_CCMBox(this, nonceSize, tagSize));
  }

  /// AES-GCM-SIV is an authenticated mode that resists the reuse of a
  /// nonce: a repeated nonce reveals only whether the two messages under
  /// it, with their additional data, are the same, where GCM exposes both
  /// messages and lets anyone forge tags. Each nonce derives its own keys
  /// from the key.
  ///
  /// Every call takes a nonce of 12 bytes, and gives a tag of 16 bytes.
  /// The key must be 16 or 32 bytes: the specification defines no
  /// 24-byte form.
  ///
  /// This implementation follows the specification from [RFC 8452 -
  /// AES-GCM-SIV: Nonce Misuse-Resistant Authenticated Encryption][spec].
  ///
  /// Throws [UnsupportedError] for a key of 24 bytes, and [StateError] after
  /// [dispose].
  ///
  /// [spec]: https://www.rfc-editor.org/rfc/rfc8452.html
  AESGCMSIV gcmSiv() {
    final rk = _encryption();
    if (rk.length == 52) {
      throw UnsupportedError(
          'AES-GCM-SIV takes a key of 16 or 32 bytes, not 24');
    }
    return AESGCMSIV._(_GCMSIVBox(this));
  }

  /// The Infinite Garble Extension (IGE) mode is specifically designed to
  /// provide error propagation, which is useful in certain cryptographic
  /// applications.
  ///
  /// Error propagation is designed so that a single-bit error in the ciphertext
  /// affects all subsequent blocks during decryption. It is possible due to the
  /// usage of unique Initialization Vector (IV) for each pass. The IV is
  /// given to each call, and the [padding] fills the last block.
  ///
  /// ```
  ///  +----------------------------------------------+
  ///  |        IV1       (Key)       IV2             |
  ///  |         |          |          |              |
  ///  |         v          v          V              |
  /// PT1 ---> (XOR) ---> [AES] ---> (XOR) ---> CT1   |
  ///             _______________________________|    |
  ///            |                                    |
  ///            |        (Key)         ______________|
  ///            |          |          |
  ///            v          v          v
  /// PT2 ---> (XOR) ---> [AES] ---> (XOR) ---> CT2
  /// ```
  ///
  /// Throws [StateError] after [dispose].
  ///
  /// [spec]: https://csrc.nist.gov/pubs/sp/800/38/a/final
  AESIGE ige({Padding padding = Padding.pkcs7}) {
    _check();
    return AESIGE._(this, padding);
  }

  /// AES Key Wrap (KW) wraps key data, such as another key, under this
  /// key, the key-encryption key. The output is 8 bytes longer and holds a
  /// check, so [AESKW.unwrap] refuses a changed byte or a wrong key.
  ///
  /// The key data is a multiple of 8 bytes, at least 16; [kwp] takes any
  /// length from 1 byte. There is no nonce: the same key data always
  /// wraps to the same bytes, which is safe for keys, as they are random.
  ///
  /// This implementation follows the specification from [(NIST SP 800-38F) -
  /// Recommendation for Block Cipher Modes of Operation: Methods for Key
  /// Wrapping][spec], which is [RFC 3394][rfc] with its default initial
  /// value.
  ///
  /// Throws [StateError] after [dispose].
  ///
  /// [spec]: https://csrc.nist.gov/pubs/sp/800/38/f/final
  /// [rfc]: https://www.rfc-editor.org/rfc/rfc3394
  AESKW kw() {
    _check();
    return AESKW._(this);
  }

  /// AES Key Wrap with Padding (KWP) wraps key data of any length from 1
  /// byte under this key, the key-encryption key: it pads the data with
  /// zeros to a multiple of 8 bytes and keeps its length in the check, so
  /// [AESKWP.unwrap] gives back the exact bytes, and refuses a changed byte
  /// or a wrong key. Its output differs from [kw]'s for the same data.
  ///
  /// This implementation follows the specification from [(NIST SP 800-38F) -
  /// Recommendation for Block Cipher Modes of Operation: Methods for Key
  /// Wrapping][spec], the same as [RFC 5649][rfc].
  ///
  /// Throws [StateError] after [dispose].
  ///
  /// [spec]: https://csrc.nist.gov/pubs/sp/800/38/f/final
  /// [rfc]: https://www.rfc-editor.org/rfc/rfc5649
  AESKWP kwp() {
    _check();
    return AESKWP._(this);
  }

  /// The Cipher-based Message Authentication Code (CMAC) makes a tag of
  /// [tagSize] bytes, 4 to 16, 16 by default, which shows that a message
  /// came from a holder of this key and is unchanged. It encrypts nothing.
  ///
  /// The first call makes the two subkeys of the key, which this object
  /// keeps for every [AESCMAC] made from it.
  ///
  /// Keep this key for CMAC alone. The subkeys follow from AES of a zero
  /// block, which another mode under the same key can give away: ECB or CTR
  /// of zero bytes, or GCM after a repeated nonce. With them and one tag,
  /// anyone can make a message that passes.
  ///
  /// A guess passes a tag of t bytes once in 2^(8t) tries: a 4-byte tag
  /// once in about 4 billion, few enough for someone who can send many
  /// forged messages. Keep the 16-byte default unless a protocol fixes a
  /// shorter tag, such as the 12 bytes of AES-CMAC-96 ([RFC 4494][96]).
  ///
  /// This implementation follows the specification from [(NIST SP 800-38B) -
  /// Recommendation for Block Cipher Modes of Operation: The CMAC Mode for
  /// Authentication][spec], the same as [RFC 4493][rfc].
  ///
  /// Throws [RangeError] if [tagSize] is not 4 to 16, and [StateError]
  /// after [dispose].
  ///
  /// [spec]: https://csrc.nist.gov/pubs/sp/800/38/b/upd1/final
  /// [rfc]: https://www.rfc-editor.org/rfc/rfc4493
  /// [96]: https://www.rfc-editor.org/rfc/rfc4494
  AESCMAC cmac({int tagSize = 16}) {
    final rk = _encryption();
    if (tagSize < 4 || tagSize > 16) {
      throw RangeError.range(tagSize, 4, 16, 'tagSize');
    }
    if (_state[_keyed] == 0) {
      AESCMAC._makeSubkeys(_subkeys, rk);
      _state[_keyed] = 1;
    }
    return AESCMAC._(this, _subkeys, tagSize);
  }

  /// The EAX mode encrypts in counter mode and makes its tag with CMAC
  /// (OMAC) under the same key, over the nonce, the additional data and the
  /// ciphertext. It provides confidentiality and integrity, and takes a
  /// nonce of any length and additional data of any length.
  ///
  /// Every call takes a nonce of [nonceSize] bytes, 16 by default, and
  /// gives a tag of [tagSize] bytes, 4 to 16, 16 by default. A nonce
  /// shorter than 12 bytes is too short to pick at random, so
  /// [AESEAX.seal] refuses one: use it only as a counter that never repeats
  /// under the key.
  ///
  /// A guess passes a tag of t bytes once in 2^(8t) tries: a 4-byte tag
  /// once in about 4 billion, few enough for someone who can send many
  /// forged messages. Keep the 16-byte default unless a protocol fixes a
  /// shorter tag.
  ///
  /// The first call makes the subkeys of CMAC and the blocks that start each
  /// OMAC, which this object keeps for every [AESEAX] made from it.
  ///
  /// Keep this key for EAX alone. The tag is the CMAC of the nonce, the
  /// additional data and the ciphertext, each after a block that numbers
  /// it, so [cmac] under the same key makes a tag for any message, and ECB
  /// under it gives the keystream of any nonce.
  ///
  /// This implementation follows the specification from [Bellare, Rogaway
  /// and Wagner - The EAX Mode of Operation][spec].
  ///
  /// Throws [RangeError] if [nonceSize] is under 1 or [tagSize] is not 4 to
  /// 16; [ArgumentError] on the web if [nonceSize] is over 4292870144, the
  /// most a call takes there; and [StateError] after [dispose].
  ///
  /// [spec]: https://web.cs.ucdavis.edu/~rogaway/papers/eax.pdf
  AESEAX eax({int nonceSize = 16, int tagSize = 16}) {
    final rk = _encryption();
    if (nonceSize < 1) {
      throw RangeError.range(nonceSize, 1, null, 'nonceSize');
    }
    if (tagSize < 4 || tagSize > 16) {
      throw RangeError.range(tagSize, 4, 16, 'tagSize');
    }
    // OMAC reads the nonce as it reads the additional data
    checkWebLength(nonceSize, 'nonceSize');
    final state = _state;
    if (state[_keyed] == 0) {
      AESCMAC._makeSubkeys(_subkeys, rk);
      state[_keyed] = 1;
    }
    if (state[_eaxed] == 0) {
      _EAXBox._makeBlocks(_subkeys, rk);
      state[_eaxed] = 1;
    }
    return AESEAX._(_EAXBox(this, nonceSize, tagSize));
  }

  /// The Offset Codebook mode (OCB3) encrypts each block once, between two
  /// XORs with an offset that changes from block to block, and makes its
  /// tag from the XOR of the message blocks: one pass of AES gives both
  /// confidentiality and integrity. OpenPGP ([RFC 9580][pgp]) requires it.
  ///
  /// Every call takes a nonce of [nonceSize] bytes, 1 to 15, 15 by default,
  /// and gives a tag of [tagSize] bytes, 8 to 16, 16 by default. A nonce
  /// shorter than 12 bytes is too short to pick at random, so
  /// [AESOCB.seal] refuses one: use it only as a counter that never repeats
  /// under the key.
  ///
  /// A guess passes a tag of t bytes once in 2^(8t) tries: an 8-byte tag
  /// once in about 2^64. Keep the 16-byte default unless a protocol fixes a
  /// shorter tag, and keep one tag size for a key, refusing a tag of
  /// another size under it, as RFC 7253 asks.
  ///
  /// The first call makes the subkeys of CMAC, which this object keeps for
  /// every [AESOCB] made from it: they are the offsets L_$ and L_0 of OCB,
  /// from which each message makes the others it needs.
  ///
  /// Keep this key for OCB alone. Its offsets follow from AES of a zero
  /// block, which another mode under the same key can give away: ECB or CTR
  /// of zero bytes, or GCM after a repeated nonce. With them, anyone can
  /// swap two blocks of a message so that it still passes.
  ///
  /// This implementation follows the specification from [RFC 7253 - The
  /// OCB Authenticated-Encryption Algorithm][spec].
  ///
  /// Throws [RangeError] if [nonceSize] is not 1 to 15 or [tagSize] is not
  /// 8 to 16, and [StateError] after [dispose].
  ///
  /// [spec]: https://www.rfc-editor.org/rfc/rfc7253
  /// [pgp]: https://www.rfc-editor.org/rfc/rfc9580
  AESOCB ocb({int nonceSize = 15, int tagSize = 16}) {
    final rk = _encryption();
    if (nonceSize < 1 || nonceSize > 15) {
      throw RangeError.range(nonceSize, 1, 15, 'nonceSize');
    }
    if (tagSize < 8 || tagSize > 16) {
      throw RangeError.range(tagSize, 8, 16, 'tagSize');
    }
    if (_state[_keyed] == 0) {
      AESCMAC._makeSubkeys(_subkeys, rk);
      _state[_keyed] = 1;
    }
    return AESOCB._(_OCBBox(this, nonceSize, tagSize));
  }

  /// FF1 is a format-preserving mode: it encrypts a string of numerals into
  /// another of the same length and radix, such as a 16-digit card number
  /// into another 16-digit number, so the result fits where the original
  /// did. Each call takes a tweak of any length, empty by default, that
  /// changes the output as a nonce would.
  ///
  /// Give either the [radix], 2 to 256, or the [alphabet] whose characters
  /// are the numerals 0, 1, 2 and on, in order: 2 to 256 distinct UTF-16
  /// code units, none half of a surrogate pair. With neither, the alphabet
  /// is '0123456789'. [AESFF1.encrypt] takes the numerals as bytes, and
  /// [AESFF1.encryptString] text in the alphabet, which for a [radix]
  /// alone is its first digits, up to 10.
  ///
  /// A message is [AESFF1.minLength] to 4096 numerals: SP 800-38G Rev. 1
  /// requires a million possible values or more, as fewer can be recovered
  /// from a modest number of encryptions. For radix 10 that is 6 digits.
  ///
  /// It is deterministic and has no tag: the same message under the same
  /// key and tweak always gives the same output, and a changed output goes
  /// unnoticed.
  ///
  /// **Note:** Like the AES it runs on, FF1 is not constant-time. Beside
  /// AES's table lookups, it divides numbers made from the message with
  /// the CPU's division, which on many processors takes longer for some
  /// values than others.
  ///
  /// This implementation follows the specification from [(NIST SP 800-38G)
  /// - Recommendation for Block Cipher Modes of Operation: Methods for
  /// Format-Preserving Encryption][spec], with the limits of the draft of
  /// its [Revision 1][rev1].
  ///
  /// Throws [ArgumentError] if both [radix] and [alphabet] are given, or if
  /// the [alphabet] is not 2 to 256 distinct code units or holds half of a
  /// surrogate pair; [RangeError] if [radix] is not 2 to 256; and
  /// [StateError] after [dispose].
  ///
  /// [spec]: https://doi.org/10.6028/NIST.SP.800-38G
  /// [rev1]: https://csrc.nist.gov/pubs/sp/800/38/g/r1/2pd
  AESFF1 ff1({int? radix, String? alphabet}) {
    _check();
    if (radix != null && alphabet != null) {
      throw ArgumentError('Pass either a radix or an alphabet');
    }
    final r = alphabet == null ? radix ?? 10 : alphabet.length;
    if (alphabet != null && (r < 2 || r > 256)) {
      throw ArgumentError.value(
          r, 'alphabet', 'length must be from 2 to 256 characters');
    }
    if (r < 2 || r > 256) {
      throw RangeError.range(r, 2, 256, 'radix');
    }
    final chars = alphabet ?? (r <= 10 ? '0123456789'.substring(0, r) : null);
    Uint16List? index;
    if (chars != null) {
      int last = 0;
      for (int i = 0; i < r; ++i) {
        final c = chars.codeUnitAt(i);
        if ((c & 0xF800) == 0xD800) {
          throw ArgumentError('holds half of a surrogate pair', 'alphabet');
        }
        if (c > last) {
          last = c;
        }
      }
      index = Uint16List(last + 1);
      for (int i = 0; i < r; ++i) {
        final c = chars.codeUnitAt(i);
        if (index[c] != 0) {
          throw ArgumentError('holds a character twice', 'alphabet');
        }
        index[c] = i + 1;
      }
    }
    // The floor of SP 800-38G Rev. 1: r^min >= 1000000
    int min = 2;
    for (int p = r * r; p < 1000000; p *= r) {
      ++min;
    }
    return AESFF1._(this, r, min, chars, index);
  }

  /// AES-SIV is an authenticated mode that resists the reuse of a nonce,
  /// and can do without one: a repeated nonce shows only whether the two
  /// messages under it, with their additional data, are the same. With a
  /// [nonceSize] of 0 it is deterministic, and each call takes an empty
  /// nonce. The tag, 16 bytes, comes before the ciphertext.
  ///
  /// The [key] of 32, 48 or 64 bytes holds two AES keys of the same size:
  /// the first half makes the tag with CMAC, and the second half encrypts
  /// in counter mode.
  ///
  /// [AESSIV.seal] and [AESSIV.open] pick a random nonce, and take a
  /// [nonceSize] of 12 bytes or more.
  ///
  /// This implementation follows the specification from [RFC 5297 -
  /// Synthetic Initialization Vector (SIV) Authenticated Encryption Using
  /// the Advanced Encryption Standard (AES)][spec].
  ///
  /// Throws [ArgumentError] if the [key] is not 32, 48 or 64 bytes long, or
  /// on the web if [nonceSize] is over 4292870144, the most a call takes
  /// there; and [RangeError] if [nonceSize] is negative.
  ///
  /// [spec]: https://www.rfc-editor.org/rfc/rfc5297
  static AESSIV siv(List<int> key, {int nonceSize = 16}) {
    final n = key.length;
    if (n != 32 && n != 48 && n != 64) {
      lengthError('key', n, const {32, 48, 64});
    }
    if (nonceSize < 0) {
      throw RangeError.range(nonceSize, 0, null, 'nonceSize');
    }
    // S2V reads the nonce as it reads the additional data
    checkWebLength(nonceSize, 'nonceSize');
    final mid = n >>> 1;
    return AESSIV._(
      _SIVBox(AES._from(key, 0, mid), AES._from(key, mid, mid), nonceSize),
    );
  }

  /// The XTS or XEX (XOR-Encrypt-XOR) Tweakable Block Cipher with Ciphertext
  /// Stealing mode is a disk encryption mode of operation for cryptographic
  /// block ciphers. _It is designed specifically for encrypting data stored on
  /// block-oriented storage devices_.
  ///
  /// The [key] of 32 or 64 bytes holds two AES-128 or AES-256 keys: the first
  /// half encrypts the data, and the second half the tweak. The two halves
  /// must differ, or the tweak would be encrypted under the data key. IEEE
  /// 1619 defines XTS for AES-128 and AES-256 only, so a 48-byte key is
  /// refused.
  ///
  /// This implementation follows the specification from [1619-2018 - IEEE
  /// Standard for Cryptographic Protection of Data on Block-Oriented Storage
  /// Devices][spec].
  ///
  /// Throws [ArgumentError] if the [key] is not 32 or 64 bytes long, or its
  /// halves are equal.
  ///
  /// [spec]: https://ieeexplore.ieee.org/document/8637988
  static AESXTS xts(List<int> key) {
    final n = key.length;
    if (n != 32 && n != 64) {
      lengthError('key', n, const {32, 64});
    }
    final mid = n >>> 1;
    // Compared in full whatever the bytes, so the time taken says nothing
    // about where the halves differ.
    int diff = 0;
    for (int i = 0; i < mid; ++i) {
      diff |= (key[i] ^ key[mid + i]) & 0xFF;
    }
    if (diff == 0) {
      throw ArgumentError('The two halves of the key must differ', 'key');
    }
    return AESXTS._(AES._from(key, 0, mid), AES._from(key, mid, mid));
  }

  /// Zeroes the round keys, the GHASH table, the CMAC subkeys and the EAX
  /// blocks. Every later call on this object, or on a mode, MAC or
  /// converter made from it, throws a [StateError], and so does a stream
  /// that is still running, at its next chunk.
  void dispose() {
    wipe(_enc);
    wipe(_dec);
    wipe(_ghash);
    wipe(_subkeys);
    wipe(_state);
    _state[_disposed] = 1;
  }
}
