// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../aes.dart';

/// AES in PCBC mode, made by [AES.pcbc]: each 16-byte block is XORed with
/// the previous plaintext and ciphertext blocks, the first one with an IV,
/// before it is encrypted, with the [padding] on the last one.
///
/// Every call takes the 16-byte IV. Use a new random one for each message,
/// such as `randomBytes(16)`, and send it with the ciphertext.
///
/// {@category Block ciphers}
final class AESPCBC {
  const AESPCBC._(this._aes, this.padding);

  /// The [AES] object that holds the round keys.
  final AES _aes;

  /// The padding scheme for the messages.
  final Padding padding;

  /// The name of the algorithm.
  String get name => "AES/PCBC/${padding.name}";

  /// Returns the [message] padded and encrypted, chained from the [iv].
  ///
  /// Throws [ArgumentError] if the [iv] is not 16 bytes, [StateError] if
  /// the [padding] adds no pad and the [message] is not a whole number of
  /// 16-byte blocks, and [StateError] after [AES.dispose].
  Uint8List encrypt(List<int> message, {required List<int> iv}) {
    _aes._check();
    return _encryptFrom(message, _chain(iv));
  }

  /// Returns the [cipherText] decrypted, chained from the [iv], without its
  /// pad.
  ///
  /// Throws [ArgumentError] if the [iv] is not 16 bytes, [StateError] if
  /// the [cipherText] is not a whole number of 16-byte blocks, or its pad
  /// is wrong, and [StateError] after [AES.dispose].
  Uint8List decrypt(List<int> cipherText, {required List<int> iv}) {
    _aes._check();
    return _decryptFrom(cipherText, _chain(iv));
  }

  /// Encodes the [text] with the [encoding], UTF-8 by default, then does
  /// what [encrypt] does.
  Uint8List encryptString(
    String text, {
    required List<int> iv,
    Charset encoding = Charset.utf8,
  }) =>
      encrypt(encoding.encode(text), iv: iv);

  /// Does what [decrypt] does, then decodes the message with the
  /// [encoding], UTF-8 by default.
  String decryptString(
    List<int> cipherText, {
    required List<int> iv,
    Charset encoding = Charset.utf8,
  }) =>
      encoding.decode(decrypt(cipherText, iv: iv));

  /// Returns a converter that does what [encrypt] does with the [iv]. In a
  /// stream, each input chunk gives the whole blocks it completes, and the
  /// padded last block comes when the stream ends.
  ///
  /// The converter encrypts one message: a second use throws [StateError],
  /// as encrypting two messages with one IV would show where they start
  /// the same.
  ///
  /// Throws [ArgumentError] if the [iv] is not 16 bytes, and [StateError]
  /// after [AES.dispose], and so does a stream that is still running when
  /// it is called, at its next chunk.
  Converter<List<int>, List<int>> encryptor({required List<int> iv}) {
    _aes._check();
    final chain = _chain(iv);
    return CipherConverter(
      (message) => _encryptFrom(message, chain),
      (output) => _AESPCBCEncryptSink(_aes, padding, chain, output),
      once: 'IV',
    );
  }

  /// Returns a converter that does what [decrypt] does with the [iv]. In a
  /// stream, each input chunk gives the whole blocks it completes, except
  /// the last block, which comes without its pad when the stream ends.
  ///
  /// The converter can be used again: each message starts from the [iv].
  ///
  /// Throws [ArgumentError] if the [iv] is not 16 bytes, and [StateError]
  /// after [AES.dispose], and so does a stream that is still running when
  /// it is called, at its next chunk.
  Converter<List<int>, List<int>> decryptor({required List<int> iv}) {
    _aes._decryption();
    final chain = _chain(iv);
    return CipherConverter(
      (cipherText) => _decryptFrom(cipherText, Uint32List.fromList(chain)),
      (output) => _AESPCBCDecryptSink(
        _aes,
        padding,
        Uint32List.fromList(chain),
        output,
      ),
    );
  }

  /// Returns a copy of the 16-byte [iv] as four little-endian words, in a
  /// list of its own.
  static Uint32List _chain(List<int> iv) {
    if (iv.length != 16) {
      lengthError('iv', iv.length, const {16});
    }
    return Uint32List(4)
      ..[0] = readUint32(iv, 0)
      ..[1] = readUint32(iv, 4)
      ..[2] = readUint32(iv, 8)
      ..[3] = readUint32(iv, 12);
  }

  Uint8List _encryptFrom(List<int> message, Uint32List chain) {
    final rk = _aes._encryption();
    final output = padMessage(message, padding, 16);
    _encrypt(rk, Uint32List.view(output.buffer), chain);
    return output;
  }

  Uint8List _decryptFrom(List<int> cipherText, Uint32List chain) {
    final rk = _aes._decryption();
    final n = cipherText.length;
    checkWebLength(n);
    if ((n & 15) != 0) {
      inputSizeError();
    }
    final output = toUint8List(cipherText);
    _decrypt(rk, Uint32List.view(output.buffer), chain);
    return padding.unpad(output, n, 16);
  }

  /// Encrypts the blocks of [words] in place with the round keys [rk],
  /// chained from the four little-endian words of [chain], which end as the
  /// last plaintext block XOR its ciphertext block.
  static void _encrypt(Uint32List rk, Uint32List words, Uint32List chain) {
    // each block is encrypted in a list of its own, so that [words] is read
    // and written once per word
    final b = Uint32List(4);
    int s0 = chain[0];
    int s1 = chain[1];
    int s2 = chain[2];
    int s3 = chain[3];
    int h0, h1, h2, h3;
    for (int i = 0; i < words.length; i += 4) {
      h0 = words[i];
      h1 = words[i + 1];
      h2 = words[i + 2];
      h3 = words[i + 3];
      b[0] = h0 ^ s0;
      b[1] = h1 ^ s1;
      b[2] = h2 ^ s2;
      b[3] = h3 ^ s3;
      AESCore.$encryptAt(b, 0, rk);
      words[i] = b[0];
      words[i + 1] = b[1];
      words[i + 2] = b[2];
      words[i + 3] = b[3];
      s0 = b[0] ^ h0;
      s1 = b[1] ^ h1;
      s2 = b[2] ^ h2;
      s3 = b[3] ^ h3;
    }
    chain[0] = s0;
    chain[1] = s1;
    chain[2] = s2;
    chain[3] = s3;
  }

  /// Decrypts the blocks of [words] in place with the round keys [rk],
  /// chained from the four little-endian words of [chain], which end as the
  /// last plaintext block XOR its ciphertext block.
  static void _decrypt(Uint32List rk, Uint32List words, Uint32List chain) {
    final b = Uint32List(4);
    int s0 = chain[0];
    int s1 = chain[1];
    int s2 = chain[2];
    int s3 = chain[3];
    int t0, t1, t2, t3;
    for (int i = 0; i < words.length; i += 4) {
      b[0] = t0 = words[i];
      b[1] = t1 = words[i + 1];
      b[2] = t2 = words[i + 2];
      b[3] = t3 = words[i + 3];
      AESCore.$decryptAt(b, 0, rk);
      s0 ^= b[0];
      s1 ^= b[1];
      s2 ^= b[2];
      s3 ^= b[3];
      words[i] = s0;
      words[i + 1] = s1;
      words[i + 2] = s2;
      words[i + 3] = s3;
      s0 ^= t0;
      s1 ^= t1;
      s2 ^= t2;
      s3 ^= t3;
    }
    chain[0] = s0;
    chain[1] = s1;
    chain[2] = s2;
    chain[3] = s3;
  }
}

/// One message through [AESPCBC.encryptor] in chunks.
final class _AESPCBCEncryptSink extends BlockEncryptSink {
  _AESPCBCEncryptSink(
    this._aes,
    Padding padding,
    this._chain,
    Sink<List<int>> output,
  )   : _rk = _aes._encryption(),
        super(padding, 16, output);

  final AES _aes;
  final Uint32List _rk;
  final Uint32List _chain;

  @override
  void $check() => _aes._check();

  @override
  void $run(Uint32List words) => AESPCBC._encrypt(_rk, words, _chain);
}

/// One message through [AESPCBC.decryptor] in chunks.
final class _AESPCBCDecryptSink extends BlockDecryptSink {
  _AESPCBCDecryptSink(
    this._aes,
    Padding padding,
    this._chain,
    Sink<List<int>> output,
  )   : _rk = _aes._decryption(),
        super(padding, 16, output);

  final AES _aes;
  final Uint32List _rk;
  final Uint32List _chain;

  @override
  void $check() => _aes._check();

  @override
  void $run(Uint32List words) => AESPCBC._decrypt(_rk, words, _chain);
}
