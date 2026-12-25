// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:typed_data';

import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart' show sha256, sha512;
import 'package:cipherlib/src/core/xmd.dart';
import 'package:test/test.dart';

import '../fixtures/hash_to_curve_vectors.dart';
import '../utils.dart';

void main() {
  group('expand_message_xmd known answers', () {
    // https://www.rfc-editor.org/rfc/rfc9380#appendix-K.1
    test('RFC 9380, appendix K.1: SHA-256', () {
      final vectors = expandMessageXmdVectors['SHA-256']!;
      expect(vectors, hasLength(10));
      for (final v in vectors) {
        final msg = v['msg']!, length = int.parse(v['length']!);
        final out = expandMessageXmd(
            sha256, 64, [msg.codeUnits], v['dst']!.codeUnits, length);
        expect(toHex(out), v['out'], reason: '${msg.length} to $length bytes');
      }
    });

    // https://www.rfc-editor.org/rfc/rfc9380#appendix-K.3
    test('RFC 9380, appendix K.3: SHA-512', () {
      final vectors = expandMessageXmdVectors['SHA-512']!;
      expect(vectors, hasLength(10));
      for (final v in vectors) {
        final msg = v['msg']!, length = int.parse(v['length']!);
        final out = expandMessageXmd(
            sha512, 128, [msg.codeUnits], v['dst']!.codeUnits, length);
        expect(toHex(out), v['out'], reason: '${msg.length} to $length bytes');
      }
    });

    test('a message in parts is the parts joined', () {
      final v = expandMessageXmdVectors['SHA-256']![2];
      final msg = v['msg']!.codeUnits;
      final out = expandMessageXmd(
          sha256,
          64,
          [msg.sublist(0, 5), const [], msg.sublist(5)],
          v['dst']!.codeUnits,
          32);
      expect(toHex(out), v['out']);
    });
  });

  group('expand_message_xmd rejection', () {
    test('a tag of more than 255 bytes', () {
      expect(expandMessageXmd(sha256, 64, const [], Uint8List(255), 32),
          hasLength(32));
      expect(
          () => expandMessageXmd(sha256, 64, const [], Uint8List(256), 32),
          throwsWith<ArgumentError>('Invalid argument (dst): length must be '
              'at most 255 bytes: 256'));
    });

    test('more bytes than 255 digests, or than 65535', () {
      // 255 digests of SHA-256 are 8160 bytes
      expect(expandMessageXmd(sha256, 64, const [], const [1], 8160),
          hasLength(8160));
      for (final length in [8161, 65536]) {
        expect(
            () => expandMessageXmd(sha256, 64, const [], const [1], length),
            throwsWith<ArgumentError>('Invalid argument (length): too many '
                'bytes for the hash: $length'));
      }
    });
  });
}
