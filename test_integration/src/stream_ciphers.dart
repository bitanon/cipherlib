import 'dart:convert' show Converter;
import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';

import 'cipher_api.dart';
import 'harness.dart';

/// ChaCha20, XChaCha20, Salsa20, XSalsa20 and XOR: every nonce size, the
/// one-shot helper against the class, and the extended-nonce internals.
/// Salsa20, XSalsa20 and XOR have the 0.10 shape: `encrypt`, converters and
/// `dispose`.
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

/// The 64-bit block counter 13, least significant byte first: the counter
/// half of a long Salsa20 or XSalsa20 nonce.
final _counter13 = [13, 0, 0, 0, 0, 0, 0, 0];

/// The last block before the 64-bit counter wraps.
final _lastBlock = List.filled(8, 0xFF);

Future<void> _salsa20() async {
  section('Salsa20');
  // An 8-byte nonce takes a counter; a 16-byte one holds it.
  for (final k in [16, 32]) {
    final salsa = Salsa20(bytes(k));
    final nonce = bytes(8, 4);
    for (final counter in [null, 13]) {
      await _salsaApi(
        'Salsa20/$k-byte key/nonce-8${counter == null ? '' : '/counter'}',
        input: data,
        name: salsa.name,
        encrypt: salsa.encrypt,
        decrypt: salsa.decrypt,
        encryptor: salsa.encryptor,
        decryptor: salsa.decryptor,
        nonce: nonce,
        counter: counter,
      );
    }
    check(
      'Salsa20 counter == 16-byte nonce ($k-byte key)',
      salsa.encrypt(data, nonce: [...nonce, ..._counter13]),
      salsa.encrypt(data, nonce: nonce, counter: 13),
    );
    checkThrows<ArgumentError>(
      'Salsa20 refuses to wrap the counter',
      () => salsa.encrypt(Uint8List(65), nonce: [...nonce, ..._lastBlock]),
    );
    salsa.dispose();
    checkThrows<StateError>(
        'Salsa20.dispose', () => salsa.encrypt(data, nonce: nonce));
  }
  checkThrows<ArgumentError>('Salsa20: 24-byte key', () => Salsa20(bytes(24)));
}

Future<void> _xsalsa20() async {
  section('XSalsa20');
  // A 24-byte nonce takes a counter; a 32-byte one holds it.
  for (final k in [16, 32]) {
    final xsalsa = XSalsa20(bytes(k));
    final nonce = bytes(24, 5);
    for (final counter in [null, 13]) {
      await _salsaApi(
        'XSalsa20/$k-byte key/nonce-24${counter == null ? '' : '/counter'}',
        input: data,
        name: xsalsa.name,
        encrypt: xsalsa.encrypt,
        decrypt: xsalsa.decrypt,
        encryptor: xsalsa.encryptor,
        decryptor: xsalsa.decryptor,
        nonce: nonce,
        counter: counter,
      );
    }
    check(
      'XSalsa20 counter == 32-byte nonce ($k-byte key)',
      xsalsa.encrypt(data, nonce: [...nonce, ..._counter13]),
      xsalsa.encrypt(data, nonce: nonce, counter: 13),
    );
    checkThrows<ArgumentError>(
      'XSalsa20 refuses to wrap the counter',
      () => xsalsa.encrypt(Uint8List(65), nonce: [...nonce, ..._lastBlock]),
    );
    xsalsa.dispose();
    checkThrows<StateError>(
        'XSalsa20.dispose', () => xsalsa.encrypt(data, nonce: nonce));
  }
  checkThrows<ArgumentError>('XSalsa20: 20-byte nonce',
      () => XSalsa20(bytes(32)).encrypt(data, nonce: bytes(20)));
}

/// [modeApi] for a raw Salsa20 or XSalsa20 cipher under the [nonce] and the
/// [counter].
Future<void> _salsaApi(
  String label, {
  required List<int> input,
  required String name,
  required Uint8List Function(List<int>,
          {required List<int> nonce, int? counter})
      encrypt,
  required Uint8List Function(List<int>,
          {required List<int> nonce, int? counter})
      decrypt,
  required Converter<List<int>, Uint8List> Function(
          {required List<int> nonce, int? counter})
      encryptor,
  required Converter<List<int>, Uint8List> Function(
          {required List<int> nonce, int? counter})
      decryptor,
  required List<int> nonce,
  int? counter,
}) =>
    modeApi(
      label,
      input,
      name: name,
      encrypt: (m) => encrypt(m, nonce: nonce, counter: counter),
      decrypt: (c) => decrypt(c, nonce: nonce, counter: counter),
      encryptor: () => encryptor(nonce: nonce, counter: counter),
      decryptor: () => decryptor(nonce: nonce, counter: counter),
    );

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
