import 'dart:convert' show Converter;
import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';

import 'cipher_api.dart';
import 'harness.dart';

/// ChaCha20, XChaCha20, Salsa20, XSalsa20 and XOR: every key and nonce
/// size, with and without a counter, the long nonce that holds the
/// counter, the refused wrap, and `dispose`.
Future<void> streamCiphersApi() async {
  await _chacha20();
  await _xchacha20();
  await _salsa20();
  await _xsalsa20();
  await _xor();
}

/// The 64-bit block counter 13, least significant byte first: the counter
/// in a long nonce.
final _counter13 = [13, 0, 0, 0, 0, 0, 0, 0];

/// The last block before the 64-bit counter wraps.
final _lastBlock = List.filled(8, 0xFF);

Future<void> _chacha20() async {
  section('ChaCha20');
  // An 8-byte nonce takes a 64-bit counter and a 12-byte one a 32-bit
  // counter; a 16-byte one holds the counter, then 8 bytes of nonce.
  for (final k in [16, 32]) {
    final chacha = ChaCha20(bytes(k));
    for (final size in [8, 12]) {
      final nonce = bytes(size, 2);
      for (final counter in [null, 13]) {
        await _rawApi(
          'ChaCha20/$k-byte key/nonce-$size'
          '${counter == null ? '' : '/counter'}',
          input: data,
          name: chacha.name,
          encrypt: chacha.encrypt,
          decrypt: chacha.decrypt,
          encryptor: chacha.encryptor,
          decryptor: chacha.decryptor,
          nonce: nonce,
          counter: counter,
        );
      }
    }
    final nonce = bytes(8, 2);
    check(
      'ChaCha20 counter == 16-byte nonce ($k-byte key)',
      chacha.encrypt(data, nonce: [..._counter13, ...nonce]),
      chacha.encrypt(data, nonce: nonce, counter: 13),
    );
    checkThrows<ArgumentError>(
      'ChaCha20 refuses to wrap the 64-bit counter',
      () => chacha.encrypt(Uint8List(65), nonce: [..._lastBlock, ...nonce]),
    );
    checkThrows<ArgumentError>(
      'ChaCha20 refuses to wrap the 32-bit counter',
      () => chacha.encrypt(Uint8List(65),
          nonce: bytes(12, 2), counter: 0xFFFFFFFF),
    );
    chacha.dispose();
    checkThrows<StateError>(
        'ChaCha20.dispose', () => chacha.encrypt(data, nonce: nonce));
  }
  checkThrows<ArgumentError>(
      'ChaCha20: 24-byte key', () => ChaCha20(bytes(24)));
}

Future<void> _xchacha20() async {
  section('XChaCha20');
  // A 24-byte nonce takes a 64-bit counter and a 28-byte one a 32-bit
  // counter; a 32-byte one holds the counter after its first 16 bytes.
  for (final k in [16, 32]) {
    final xchacha = XChaCha20(bytes(k));
    for (final size in [24, 28]) {
      final nonce = bytes(size, 3);
      for (final counter in [null, 13]) {
        await _rawApi(
          'XChaCha20/$k-byte key/nonce-$size'
          '${counter == null ? '' : '/counter'}',
          input: data,
          name: xchacha.name,
          encrypt: xchacha.encrypt,
          decrypt: xchacha.decrypt,
          encryptor: xchacha.encryptor,
          decryptor: xchacha.decryptor,
          nonce: nonce,
          counter: counter,
        );
      }
    }
    final nonce = bytes(24, 3);
    List<int> long(List<int> counter) =>
        [...nonce.sublist(0, 16), ...counter, ...nonce.sublist(16)];
    check(
      'XChaCha20 counter == 32-byte nonce ($k-byte key)',
      xchacha.encrypt(data, nonce: long(_counter13)),
      xchacha.encrypt(data, nonce: nonce, counter: 13),
    );
    checkThrows<ArgumentError>(
      'XChaCha20 refuses to wrap the counter',
      () => xchacha.encrypt(Uint8List(65), nonce: long(_lastBlock)),
    );
    xchacha.dispose();
    checkThrows<StateError>(
        'XChaCha20.dispose', () => xchacha.encrypt(data, nonce: nonce));
  }
  checkThrows<ArgumentError>('XChaCha20: 20-byte nonce',
      () => XChaCha20(bytes(32)).encrypt(data, nonce: bytes(20)));
}

Future<void> _salsa20() async {
  section('Salsa20');
  // An 8-byte nonce takes a counter; a 16-byte one holds it.
  for (final k in [16, 32]) {
    final salsa = Salsa20(bytes(k));
    final nonce = bytes(8, 4);
    for (final counter in [null, 13]) {
      await _rawApi(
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
      await _rawApi(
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

/// [modeApi] for a raw ChaCha20 or Salsa20 family cipher under the [nonce]
/// and the [counter].
Future<void> _rawApi(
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
