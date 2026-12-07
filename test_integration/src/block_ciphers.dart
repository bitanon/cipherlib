import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';

import 'cipher_api.dart';
import 'harness.dart';

/// Blowfish: variable key length, 64-bit blocks.
Future<void> blowfishApi() async {
  section('Blowfish');
  final key = bytes(56);
  final iv = bytes(8, 2);
  final bf = Blowfish(key);
  check('Blowfish.key', bf.key, key);
  check('Blowfish.padding', bf.padding.name, Padding.pkcs7.name);

  for (final size in [4, 16, 56]) {
    await pairApi(
        'Blowfish-${size * 8}/CBC', Blowfish(bytes(size)).cbc(iv), data);
  }
  await pairApi('Blowfish/ECB', bf.ecb(), data);
  await pairApi('Blowfish/CBC', bf.cbc(iv), data);
  await pairApi('Blowfish/CTR', bf.ctr(iv), data);
  await pairApi('Blowfish/CTR/32-bit counter', bf.ctr(iv, 32), data);

  final block = bytes(64, 6);
  final paddings = <String, Blowfish>{
    'noPadding': Blowfish.noPadding(key),
    'byte': Blowfish.byte(key),
    'ansi': Blowfish.ansi(key),
    'pkcs7': Blowfish.pkcs7(key),
    'pkcs5': Blowfish(key, Padding.pkcs5),
  };
  for (final e in paddings.entries) {
    await pairApi('Blowfish.${e.key}/CBC', e.value.cbc(iv), block,
        strings: e.key != 'noPadding');
  }

  final ecb = BlowfishInECBMode(key, Padding.ansi);
  await pairApi('BlowfishInECBMode', ecb, data);
  final cbc = BlowfishInCBCMode(key, iv: iv, padding: Padding.byte);
  await pairApi('BlowfishInCBCMode', cbc, data);
  final ctr = BlowfishInCTRMode(key, iv, 32);
  await pairApi('BlowfishInCTRMode', ctr, data);

  final ecbCt = ecb.encrypt(data);
  await cipherApi(
      'BlowfishInECBModeEncrypt',
      BlowfishInECBModeEncrypt(ecb.encryptor.key, ecb.encryptor.padding),
      data,
      ecbCt);
  await cipherApi(
      'BlowfishInECBModeDecrypt',
      BlowfishInECBModeDecrypt(ecb.decryptor.key, ecb.decryptor.padding),
      ecbCt,
      data);
  final cbcCt = cbc.encrypt(data);
  final ce = cbc.encryptor;
  final cd = cbc.decryptor;
  await cipherApi('BlowfishInCBCModeEncrypt',
      BlowfishInCBCModeEncrypt(ce.key, ce.iv, ce.padding), data, cbcCt);
  await cipherApi('BlowfishInCBCModeDecrypt',
      BlowfishInCBCModeDecrypt(cd.key, cd.iv, cd.padding), cbcCt, data);
  final te = ctr.encryptor;
  check('BlowfishInCTRModeCipher.counterBits', te.counterBits, 32);
  await cipherApi(
      'BlowfishInCTRModeCipher',
      BlowfishInCTRModeCipher(te.key, te.iv, te.counterBits),
      data,
      ctr.encrypt(data));
}

/// Twofish: 128, 192 and 256-bit keys, 128-bit blocks.
Future<void> twofishApi() async {
  section('Twofish');
  final key = bytes(32);
  final iv = bytes(16, 2);
  final tf = Twofish(key);
  check('Twofish.key', tf.key, key);
  check('Twofish.padding', tf.padding.name, Padding.pkcs7.name);

  for (final size in [16, 24, 32]) {
    await pairApi(
        'Twofish-${size * 8}/CBC', Twofish(bytes(size)).cbc(iv), data);
  }
  await pairApi('Twofish/ECB', tf.ecb(), data);
  await pairApi('Twofish/CBC', tf.cbc(iv), data);
  await pairApi('Twofish/CTR', tf.ctr(iv), data);

  final block = bytes(64, 6);
  final paddings = <String, Twofish>{
    'noPadding': Twofish.noPadding(key),
    'byte': Twofish.byte(key),
    'ansi': Twofish.ansi(key),
    'pkcs7': Twofish.pkcs7(key),
  };
  for (final e in paddings.entries) {
    await pairApi('Twofish.${e.key}/CBC', e.value.cbc(iv), block,
        strings: e.key != 'noPadding');
  }

  final ecb = TwofishInECBMode(key, Padding.ansi);
  await pairApi('TwofishInECBMode', ecb, data);
  final cbc = TwofishInCBCMode(key, iv: iv, padding: Padding.byte);
  await pairApi('TwofishInCBCMode', cbc, data);
  final ctr = TwofishInCTRMode(key, iv, 32);
  await pairApi('TwofishInCTRMode', ctr, data);
  await pairApi(
    'TwofishInCTRMode.iv',
    TwofishInCTRMode.iv(key, nonce: Nonce64.random(), counter: Nonce64.zero()),
    data,
  );

  final ecbCt = ecb.encrypt(data);
  await cipherApi(
      'TwofishInECBModeEncrypt',
      TwofishInECBModeEncrypt(ecb.encryptor.key, ecb.encryptor.padding),
      data,
      ecbCt);
  await cipherApi(
      'TwofishInECBModeDecrypt',
      TwofishInECBModeDecrypt(ecb.decryptor.key, ecb.decryptor.padding),
      ecbCt,
      data);
  final cbcCt = cbc.encrypt(data);
  final ce = cbc.encryptor;
  final cd = cbc.decryptor;
  await cipherApi('TwofishInCBCModeEncrypt',
      TwofishInCBCModeEncrypt(ce.key, ce.iv, ce.padding), data, cbcCt);
  await cipherApi('TwofishInCBCModeDecrypt',
      TwofishInCBCModeDecrypt(cd.key, cd.iv, cd.padding), cbcCt, data);
  final te = ctr.encryptor;
  check('TwofishInCTRModeCipher.counterBits', te.counterBits, 32);
  await cipherApi(
      'TwofishInCTRModeCipher',
      TwofishInCTRModeCipher(te.key, te.iv, te.counterBits),
      data,
      Uint8List.fromList(ctr.encrypt(data)));
}
