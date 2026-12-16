import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';

import 'extending.dart' show AesCounter128;
import 'harness.dart';

/// Padding schemes, nonces and the byte-stream extension.
Future<void> utilitiesApi() async {
  _padding();
  _nonces();
  await _byteStream();
}

void _padding() {
  section('Padding');
  final schemes = <Padding>[
    Padding.zero,
    Padding.byte,
    Padding.ansi,
    Padding.pkcs7,
  ];
  for (final p in schemes) {
    final block = Uint8List(16)..setAll(0, [1, 2, 3, 4, 5]);
    check('${p.name}.pad', p.pad(block, 5), true);
    check('${p.name}.getPadLength', p.getPadLength(block), 11);
    check('${p.name}.unpad', p.unpad(block), [1, 2, 3, 4, 5]);
    // Only the first [size] bytes of the block take part.
    final part = Uint8List(32)..setAll(0, [9, 9]);
    p.pad(part, 2, 8);
    check('${p.name}.unpad(size)', p.unpad(part, 8), [9, 9]);
  }

  final block8 = Uint8List(8)..setAll(0, [1, 2, 3]);
  check('pkcs5.pad', Padding.pkcs5.pad(block8, 3), true);
  check('pkcs5.unpad', Padding.pkcs5.unpad(block8), [1, 2, 3]);
  checkThrows<StateError>(
      'pkcs5.pad (16-byte block)', () => Padding.pkcs5.pad(Uint8List(16), 3));

  final full = Uint8List.fromList([1, 2, 3, 4]);
  check('none.pad', Padding.none.pad(full, 2), false);
  check('none.getPadLength', Padding.none.getPadLength(full), 0);
  check('none.unpad', Padding.none.unpad(full, 2), [1, 2]);
  checkThrows<StateError>(
      'pkcs7.unpad (bad padding)', () => Padding.pkcs7.unpad(full));
}

void _nonces() {
  section('Nonce');
  final n = Nonce([1, 2, 3, 4]);
  check('Nonce', n.bytes, [1, 2, 3, 4]);
  check('Nonce.bytes(size)', Nonce.bytes([1, 2, 3, 4], 6).bytes,
      [1, 2, 3, 4, 0, 0]);
  check('Nonce.hex', Nonce.hex('a1b2').bytes, [0xa1, 0xb2]);
  check('Nonce.zero', Nonce.zero(3).bytes, [0, 0, 0]);
  check('Nonce.random length', Nonce.random(12).length, 12);
  check('Nonce.lengthInBits', n.lengthInBits, 32);
  check('Nonce.reverse', n.reverse().bytes, [4, 3, 2, 1]);
  check('Nonce.padLeft', n.padLeft(2).bytes, [0, 0, 1, 2, 3, 4]);
  check('Nonce.padRight', n.padRight(2).bytes, [1, 2, 3, 4, 0, 0]);
  check('Nonce.pad', n.pad(1).bytes, [0, 1, 2, 3, 4, 0]);
  check('Nonce.copyInto', n.copyInto(Uint8List(6), 1), [0, 1, 2, 3, 4, 0]);
  check('Nonce.hex()', n.hex(), '01020304');

  check('Nonce64.int64', Nonce64.int64(0x0102).bytes, [2, 1, 0, 0, 0, 0, 0, 0]);
  check('Nonce64.int32', Nonce64.int32(1, 2).bytes, [1, 0, 0, 0, 2, 0, 0, 0]);
  final eight = [7, 6, 5, 4, 3, 2, 1, 0];
  check('Nonce64', Nonce64(eight).bytes, eight);
  check('Nonce64.bytes', Nonce64.bytes(eight).bytes, Nonce64(eight).bytes);
  checkThrows<ArgumentError>('Nonce64([7])', () => Nonce64([7]));
  check('Nonce64.hex', Nonce64.hex('0102030405060708').reverse().bytes,
      [8, 7, 6, 5, 4, 3, 2, 1]);
  check('Nonce64.zero', Nonce64.zero().bytes, Uint8List(8));
  check('Nonce64.random length', Nonce64.random().length, 8);

  check('Nonce128.int64', Nonce128.int64(1, 2).bytes,
      [1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]);
  check('Nonce128.int32', Nonce128.int32(1, 2, 3, 4).bytes,
      [1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0]);
  final sixteen = List<int>.generate(16, (i) => i + 5);
  check('Nonce128', Nonce128(sixteen).bytes, sixteen);
  check(
      'Nonce128.bytes', Nonce128.bytes(sixteen).bytes, Nonce128(sixteen).bytes);
  check('Nonce128.hex', Nonce128.hex('ff${'00' * 15}').bytes[0], 0xff);
  checkThrows<ArgumentError>('Nonce128([5])', () => Nonce128([5]));
  checkThrows<ArgumentError>('Nonce128.hex(ff)', () => Nonce128.hex('ff'));
  check('Nonce128.zero', Nonce128.zero().bytes, Uint8List(16));
  check('Nonce128.random length', Nonce128.random().length, 16);
  check('Nonce128.reverse', Nonce128.int64(1).reverse().bytes[15], 1);
}

Future<void> _byteStream() async {
  section('Stream extension');
  final cipher = AesCounter128(bytes(32), bytes(16, 2));
  final expected = cipher.convert(data);
  for (final size in [1, 16, 1024]) {
    final out = await cipher.stream(Stream.fromIterable(data), size).toList();
    check('StreamCipher.stream(chunkSize: $size)', out, expected);
  }
  checkThrows<UnsupportedError>(
      'StreamCipher.cast', () => cipher.cast<int, int>());
}
