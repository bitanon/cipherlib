import 'package:cipherlib/cipherlib.dart';

import 'cipher_api.dart';
import 'harness.dart';

/// Blowfish: variable key length, 64-bit blocks, the 0.10 shape.
Future<void> blowfishApi() async {
  section('Blowfish');
  final key = bytes(56);
  final iv = bytes(8, 2);
  final bf = Blowfish(key);

  for (final size in [4, 16, 56]) {
    await _blowfishCbc(
        'Blowfish-${size * 8}/CBC', Blowfish(bytes(size)).cbc(), iv, data);
  }
  await _blowfishEcb('Blowfish/ECB', bf.ecb(), data);
  await _blowfishCbc('Blowfish/CBC', bf.cbc(), iv, data);
  await _blowfishCtr('Blowfish/CTR', bf.ctr(), iv, data);
  final ctr32 = bf.ctr(counterBits: 32);
  check('BlowfishCTR.counterBits', ctr32.counterBits, 32);
  await _blowfishCtr('Blowfish/CTR/32-bit counter', ctr32, iv, data);

  final block = bytes(64, 6);
  for (final padding in [
    Padding.none,
    Padding.zero,
    Padding.byte,
    Padding.ansi,
    Padding.pkcs7,
    Padding.pkcs5,
  ]) {
    final ecb = bf.ecb(padding: padding);
    check('BlowfishECB.padding', ecb.padding, padding);
    await _blowfishEcb('Blowfish/ECB/${padding.name}', ecb, block,
        strings: padding != Padding.none);
    await _blowfishCbc(
        'Blowfish/CBC/${padding.name}', bf.cbc(padding: padding), iv, block,
        strings: padding != Padding.none);
  }

  final cbc = bf.cbc();
  final once = cbc.encryptor(iv: iv);
  once.convert(data);
  checkThrows<StateError>(
      'BlowfishCBC.encryptor() used twice', () => once.convert(data));
  checkThrows<ArgumentError>(
      'BlowfishCBC: 7-byte IV', () => cbc.encrypt(data, iv: bytes(7)));

  bf.dispose();
  checkThrows<StateError>('Blowfish.dispose', () => cbc.encrypt(data, iv: iv));
  checkThrows<StateError>('Blowfish.dispose (ecb())', () => bf.ecb());
}

Future<void> _blowfishEcb(
  String label,
  BlowfishECB ecb,
  List<int> input, {
  bool strings = true,
}) =>
    modeApi(
      label,
      input,
      name: ecb.name,
      encrypt: ecb.encrypt,
      decrypt: ecb.decrypt,
      encryptor: ecb.encryptor,
      decryptor: ecb.decryptor,
      encryptString: strings ? ecb.encryptString : null,
      decryptString: strings ? ecb.decryptString : null,
    );

Future<void> _blowfishCbc(
  String label,
  BlowfishCBC cbc,
  List<int> iv,
  List<int> input, {
  bool strings = true,
}) =>
    modeApi(
      label,
      input,
      name: cbc.name,
      encrypt: (m) => cbc.encrypt(m, iv: iv),
      decrypt: (c) => cbc.decrypt(c, iv: iv),
      encryptor: () => cbc.encryptor(iv: iv),
      decryptor: () => cbc.decryptor(iv: iv),
      encryptString: strings ? (t) => cbc.encryptString(t, iv: iv) : null,
      decryptString: strings ? (c) => cbc.decryptString(c, iv: iv) : null,
    );

Future<void> _blowfishCtr(
  String label,
  BlowfishCTR ctr,
  List<int> iv,
  List<int> input,
) =>
    modeApi(
      label,
      input,
      name: ctr.name,
      encrypt: (m) => ctr.encrypt(m, iv: iv),
      decrypt: (c) => ctr.decrypt(c, iv: iv),
      encryptor: () => ctr.encryptor(iv: iv),
      decryptor: () => ctr.decryptor(iv: iv),
      encryptString: (t) => ctr.encryptString(t, iv: iv),
      decryptString: (c) => ctr.decryptString(c, iv: iv),
    );

/// Twofish: 128, 192 and 256-bit keys, 128-bit blocks, the 0.10 shape.
Future<void> twofishApi() async {
  section('Twofish');
  final key = bytes(32);
  final iv = bytes(16, 2);
  final tf = Twofish(key);

  for (final size in [16, 24, 32]) {
    await _twofishCbc(
        'Twofish-${size * 8}/CBC', Twofish(bytes(size)).cbc(), iv, data);
  }
  await _twofishEcb('Twofish/ECB', tf.ecb(), data);
  await _twofishCbc('Twofish/CBC', tf.cbc(), iv, data);
  await _twofishCtr('Twofish/CTR', tf.ctr(), iv, data);
  final ctr32 = tf.ctr(counterBits: 32);
  check('TwofishCTR.counterBits', ctr32.counterBits, 32);
  await _twofishCtr('Twofish/CTR/32-bit counter', ctr32, iv, data);
  await _twofishCtr(
      'Twofish/CTR/128-bit counter', tf.ctr(counterBits: 128), iv, data);

  final block = bytes(64, 6);
  // PKCS#5 is defined for 8-byte blocks only
  for (final padding in [
    Padding.none,
    Padding.zero,
    Padding.byte,
    Padding.ansi,
    Padding.pkcs7,
  ]) {
    final ecb = tf.ecb(padding: padding);
    check('TwofishECB.padding', ecb.padding, padding);
    await _twofishEcb('Twofish/ECB/${padding.name}', ecb, block,
        strings: padding != Padding.none);
    await _twofishCbc(
        'Twofish/CBC/${padding.name}', tf.cbc(padding: padding), iv, block,
        strings: padding != Padding.none);
  }

  final cbc = tf.cbc();
  final once = cbc.encryptor(iv: iv);
  once.convert(data);
  checkThrows<StateError>(
      'TwofishCBC.encryptor() used twice', () => once.convert(data));
  checkThrows<ArgumentError>(
      'TwofishCBC: 15-byte IV', () => cbc.encrypt(data, iv: bytes(15)));
  checkThrows<ArgumentError>('Twofish: 20-byte key', () => Twofish(bytes(20)));

  tf.dispose();
  checkThrows<StateError>('Twofish.dispose', () => cbc.encrypt(data, iv: iv));
  checkThrows<StateError>('Twofish.dispose (ecb())', () => tf.ecb());
}

Future<void> _twofishEcb(
  String label,
  TwofishECB ecb,
  List<int> input, {
  bool strings = true,
}) =>
    modeApi(
      label,
      input,
      name: ecb.name,
      encrypt: ecb.encrypt,
      decrypt: ecb.decrypt,
      encryptor: ecb.encryptor,
      decryptor: ecb.decryptor,
      encryptString: strings ? ecb.encryptString : null,
      decryptString: strings ? ecb.decryptString : null,
    );

Future<void> _twofishCbc(
  String label,
  TwofishCBC cbc,
  List<int> iv,
  List<int> input, {
  bool strings = true,
}) =>
    modeApi(
      label,
      input,
      name: cbc.name,
      encrypt: (m) => cbc.encrypt(m, iv: iv),
      decrypt: (c) => cbc.decrypt(c, iv: iv),
      encryptor: () => cbc.encryptor(iv: iv),
      decryptor: () => cbc.decryptor(iv: iv),
      encryptString: strings ? (t) => cbc.encryptString(t, iv: iv) : null,
      decryptString: strings ? (c) => cbc.decryptString(c, iv: iv) : null,
    );

Future<void> _twofishCtr(
  String label,
  TwofishCTR ctr,
  List<int> iv,
  List<int> input,
) =>
    modeApi(
      label,
      input,
      name: ctr.name,
      encrypt: (m) => ctr.encrypt(m, iv: iv),
      decrypt: (c) => ctr.decrypt(c, iv: iv),
      encryptor: () => ctr.encryptor(iv: iv),
      decryptor: () => ctr.decryptor(iv: iv),
      encryptString: (t) => ctr.encryptString(t, iv: iv),
      decryptString: (c) => ctr.decryptString(c, iv: iv),
    );
