import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';

import 'cipher_api.dart';
import 'harness.dart';

/// ChaCha20, XChaCha20, Salsa20, XSalsa20 and XOR: every nonce size, the
/// one-shot helper against the class, and the extended-nonce internals. XOR
/// has the 0.10 shape: `encrypt`, converters and `dispose`.
Future<void> streamCiphersApi() async {
  await _chacha20();
  await _xchacha20();
  await _salsa20();
  await _xsalsa20();
  await _xor();
}

Future<void> _chacha20() async {
  section('ChaCha20');
  final key = bytes(32);
  final counter = Nonce64.int64(7);
  // A 16-byte nonce carries its own counter; shorter ones take one.
  for (final size in [8, 12, 16]) {
    final nonce = bytes(size, 2);
    final ctr = size < 16 ? counter : null;
    final ct = await streamCipherApi(
      'ChaCha20/nonce-$size',
      () => ChaCha20(key, nonce, ctr),
      data,
    );
    check('chacha20() == ChaCha20 (nonce-$size)',
        chacha20(data, key, nonce: nonce, counter: ctr), ct);
  }
  await streamCipherApi(
      'ChaCha20/128-bit key', () => ChaCha20(bytes(16), bytes(12)), data);

  final c = ChaCha20(key, bytes(12, 2));
  check('ChaCha20.key', c.key, key);
  // The IV holds the counter and the nonce: 4 + 12 bytes.
  check('ChaCha20.iv length', c.iv.length, 16);
  run('ChaCha20.counterBytes', () => c.counterBytes);
  check(r'ChaCha20.$otk length', c.$otk().length, 32);

  final random = ChaCha20(key);
  final before = Uint8List.fromList(random.iv);
  random.resetIV();
  check('ChaCha20.resetIV', before.join() == random.iv.join(), false);
}

Future<void> _xchacha20() async {
  section('XChaCha20');
  final key = bytes(32);
  for (final size in [24, 28, 32]) {
    final nonce = bytes(size, 3);
    final ctr = size < 32 ? Nonce64.int32(11) : null;
    final ct = await streamCipherApi(
      'XChaCha20/nonce-$size',
      () => XChaCha20(key, nonce, ctr),
      data,
    );
    check('xchacha20() == XChaCha20 (nonce-$size)',
        xchacha20(data, key, nonce: nonce, counter: ctr), ct);
  }

  // The extended nonce derives a ChaCha20 subkey and subnonce.
  final x = XChaCha20(key, bytes(24, 3));
  check('XChaCha20.key', x.key, key);
  check('XChaCha20.iv', x.iv, bytes(24, 3));
  run('XChaCha20.counter', () => x.counter);
  check('XChaCha20.subkey', x.subkey, x.internal.key);
  check('XChaCha20.subnonce', x.subnonce, x.internal.iv);
  check('XChaCha20 == its internal ChaCha20', x.convert(data),
      x.internal.convert(data));
  check(r'XChaCha20.$otk', x.$otk(), x.internal.$otk());
  final before = Uint8List.fromList(x.iv);
  x.resetIV();
  check('XChaCha20.resetIV', before.join() == x.iv.join(), false);
}

Future<void> _salsa20() async {
  section('Salsa20');
  final key = bytes(32);
  final counter = Nonce64.int64(13);
  for (final size in [8, 16]) {
    final nonce = bytes(size, 4);
    final ctr = size < 16 ? counter : null;
    final ct = await streamCipherApi(
      'Salsa20/nonce-$size',
      () => Salsa20(key, nonce, ctr),
      data,
    );
    check('salsa20() == Salsa20 (nonce-$size)',
        salsa20(data, key, nonce: nonce, counter: ctr), ct);
  }
  await streamCipherApi(
      'Salsa20/128-bit key', () => Salsa20(bytes(16), bytes(8)), data);
  final s = Salsa20(key, bytes(8, 4));
  check('Salsa20.key', s.key, key);
  // The IV holds the nonce and the counter: 8 + 8 bytes.
  check('Salsa20.iv length', s.iv.length, 16);
  check(r'Salsa20.$otk length', s.$otk().length, 32);
}

Future<void> _xsalsa20() async {
  section('XSalsa20');
  final key = bytes(32);
  for (final size in [24, 32]) {
    final nonce = bytes(size, 5);
    final ctr = size < 32 ? Nonce64.int64(17) : null;
    final ct = await streamCipherApi(
      'XSalsa20/nonce-$size',
      () => XSalsa20(key, nonce, ctr),
      data,
    );
    check('xsalsa20() == XSalsa20 (nonce-$size)',
        xsalsa20(data, key, nonce: nonce, counter: ctr), ct);
  }
  final x = XSalsa20(key, bytes(24, 5));
  check('XSalsa20.key', x.key, key);
  check('XSalsa20.iv', x.iv, bytes(24, 5));
  run('XSalsa20.counter', () => x.counter);
  check('XSalsa20.subkey', x.subkey, x.internal.key);
  check('XSalsa20.subnonce', x.subnonce, x.internal.iv);
  check('XSalsa20 == its internal Salsa20', x.convert(data),
      x.internal.convert(data));
  check(r'XSalsa20.$otk', x.$otk(), x.internal.$otk());
  final before = Uint8List.fromList(x.iv);
  x.resetIV();
  check('XSalsa20.resetIV', before.join() == x.iv.join(), false);
}

Future<void> _xor() async {
  section('XOR');
  final cipher = XOR(bytes(7));
  run('XOR.name', () => cipher.name);
  final ct = run('XOR.encrypt', () => cipher.encrypt(data));
  if (ct == null) return;
  check('XOR.decrypt', cipher.decrypt(ct), data);
  check('XOR.encryptor().convert', cipher.encryptor().convert(data), ct);
  check('XOR.decryptor().convert', cipher.decryptor().convert(ct), data);
  check(
    'XOR.encryptor() (stream)',
    await collect(chunked(data).transform(cipher.encryptor())),
    ct,
  );
  check(
    'XOR.decryptor() (stream)',
    await collect(chunked(ct).transform(cipher.decryptor())),
    data,
  );
  cipher.dispose();
  checkThrows<StateError>('XOR.dispose', () => cipher.encrypt(data));
}
