// Copyright (c) 2024, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:async' show Stream;
import 'dart:typed_data';

import 'package:hashlib/codecs.dart' show toUint8List;
import 'package:hashlib/random.dart' show randomBytes;

import '../../core/aes.dart';
import '../../core/cipher.dart';
import '../padding.dart';

// TODO: can we use bits instead of blocks of bytes for (sbyte)?

/// Provides encryption for AES cipher in CFB mode.
final class AESInCFBModeCipher extends StreamCipher with SaltedCipher {
  @override
  String get name =>
      "AES#${forEncryption ? 'encrypt' : 'decrypt'}/CFB/${Padding.none.name}";

  /// Whether the cipher is for encryption or decryption
  final bool forEncryption;

  /// Key for the cipher
  final Uint8List key;

  /// Number of bytes to use per block (1..16)
  final int sbyte;

  @override
  final Uint8List iv;

  const AESInCFBModeCipher(
    this.forEncryption,
    this.key,
    this.iv,
    this.sbyte,
  );

  @override
  Uint8List convert(List<int> message) {
    int i, j, pos;
    int n = message.length;

    final output = Uint8List(n);
    final salt32 = Uint32List(4);
    final block32 = Uint32List(4); // 128-bit
    final iv32 = Uint32List.view(iv.buffer);
    final key32 = Uint32List.view(key.buffer);
    final salt = Uint8List.view(salt32.buffer);
    final block = Uint8List.view(block32.buffer);
    final xkey32 = AESCore.$expandEncryptionKey(key32);

    salt32[0] = iv32[0];
    salt32[1] = iv32[1];
    salt32[2] = iv32[2];
    salt32[3] = iv32[3];

    pos = sbyte;
    for (i = 0; i < n; ++i, ++pos) {
      if (pos == sbyte) {
        block32[0] = salt32[0];
        block32[1] = salt32[1];
        block32[2] = salt32[2];
        block32[3] = salt32[3];
        AESCore.$encryptLE(block32, xkey32);
        for (j = sbyte; j < 16; ++j) {
          salt[j - sbyte] = salt[j];
        }
        pos = 0;
      }
      if (forEncryption) {
        output[i] = block[pos] ^ message[i];
        salt[16 - sbyte + pos] = output[i];
      } else {
        salt[16 - sbyte + pos] = message[i] & 0xFF;
        output[i] = block[pos] ^ message[i];
      }
    }

    return output;
  }

  @override
  Stream<Uint8List> bind(Stream<List<int>> stream) async* {
    int i, j, pos;

    final salt32 = Uint32List(4);
    final block32 = Uint32List(4); // 128-bit
    final iv32 = Uint32List.view(iv.buffer);
    final key32 = Uint32List.view(key.buffer);
    final salt = Uint8List.view(salt32.buffer);
    final block = Uint8List.view(block32.buffer);
    final xkey32 = AESCore.$expandEncryptionKey(key32);

    salt32[0] = iv32[0];
    salt32[1] = iv32[1];
    salt32[2] = iv32[2];
    salt32[3] = iv32[3];

    pos = sbyte;
    await for (final chunk in stream) {
      if (chunk.isEmpty) {
        continue;
      }
      final output = Uint8List(chunk.length);
      for (i = 0; i < chunk.length; ++i, ++pos) {
        if (pos == sbyte) {
          block32[0] = salt32[0];
          block32[1] = salt32[1];
          block32[2] = salt32[2];
          block32[3] = salt32[3];
          AESCore.$encryptLE(block32, xkey32);
          for (j = sbyte; j < 16; ++j) {
            salt[j - sbyte] = salt[j];
          }
          pos = 0;
        }
        if (forEncryption) {
          output[i] = block[pos] ^ chunk[i];
          salt[16 - sbyte + pos] = output[i];
        } else {
          salt[16 - sbyte + pos] = chunk[i] & 0xFF;
          output[i] = block[pos] ^ chunk[i];
        }
      }
      yield output;
    }
  }
}

/// Provides encryption and decryption for AES cipher in CFB mode.
final class AESInCFBMode extends StreamCipherPair with SaltedCipher {
  @override
  String get name => "AES/CFB/${Padding.none.name}";

  @override
  final AESInCFBModeCipher encryptor;

  @override
  final AESInCFBModeCipher decryptor;

  const AESInCFBMode._({
    required this.encryptor,
    required this.decryptor,
  });

  @override
  Uint8List get iv => encryptor.iv;

  /// Creates AES cipher in CFB mode.
  ///
  /// Parameters:
  /// - [key] The key for encryption and decryption
  /// - [iv] 128-bit random initialization vector or salt
  /// - [sbyte] number of bytes between 1 and 16 to take per block
  ///   to encrypt/decrypt plaintext.
  factory AESInCFBMode(
    List<int> key, {
    List<int>? iv,
    int sbyte = 16,
  }) {
    if (key.length != 16 && key.length != 24 && key.length != 32) {
      throw StateError('Key must be 16, 24, or 32 bytes');
    }
    if (sbyte < 1 || sbyte > 16) {
      throw StateError('sbyte must be between 1 and 16');
    }
    iv ??= randomBytes(16);
    if (iv.length != 16) {
      throw StateError('IV must be exactly 16-bytes');
    }
    // Normalised like every other mode: a view into a larger buffer is
    // copied, so the word view over `key.buffer` starts at the key.
    final iv8 = toUint8List(iv);
    final key8 = toUint8List(key);
    return AESInCFBMode._(
      encryptor: AESInCFBModeCipher(true, key8, iv8, sbyte),
      decryptor: AESInCFBModeCipher(false, key8, iv8, sbyte),
    );
  }
}
