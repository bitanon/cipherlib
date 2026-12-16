import 'package:cipherlib/cipherlib.dart';

import 'cipher_api.dart';
import 'harness.dart';

/// AES: every key size; ECB, CBC, PCBC, IGE, CTR, CFB, OFB and XTS; GCM
/// with its single-tag streams, and CCM and GCM-SIV through the `AEAD`
/// interface.
Future<void> aesApi() async {
  section('AES');
  final key = bytes(32);
  final iv = bytes(16, 2);
  final iv32 = bytes(32, 3);
  final aes = AES(key);

  for (final size in [16, 24, 32]) {
    await _aesCbc('AES-${size * 8}/CBC', AES(bytes(size)).cbc(), iv, data);
  }
  await _aesEcb('AES/ECB', aes.ecb(), data);
  await _aesCbc('AES/CBC', aes.cbc(), iv, data);
  await _aesPcbc('AES/PCBC', aes.pcbc(), iv, data);
  await _aesIge('AES/IGE', aes.ige(), iv32, data);
  await _aesIge('AES/IGE/16-byte IV', aes.ige(), iv, data);

  await _aesCtr('AES/CTR', aes.ctr(), iv, data);
  final ctr32 = aes.ctr(counterBits: 32);
  check('AESCTR.counterBits', ctr32.counterBits, 32);
  await _aesCtr('AES/CTR/32-bit counter', ctr32, iv, data);
  await _aesCtr('AES/CTR/128-bit counter', aes.ctr(counterBits: 128), iv, data);
  final cfbs = {
    'CFB': aes.cfb(),
    'CFB-4': aes.cfb(sbyte: 4),
    'CFB-8': aes.cfb8(),
    'CFB-64': aes.cfb64(),
    'CFB-128': aes.cfb128(),
  };
  for (final e in cfbs.entries) {
    await _aesCfb('AES/${e.key}', e.value, iv, data);
  }
  check('AESCFB.sbyte', aes.cfb(sbyte: 4).sbyte, 4);
  final ofbs = {
    'OFB': aes.ofb(),
    'OFB-4': aes.ofb(sbyte: 4),
    'OFB-8': aes.ofb8(),
    'OFB-64': aes.ofb64(),
    'OFB-128': aes.ofb128(),
  };
  for (final e in ofbs.entries) {
    await _aesOfb('AES/${e.key}', e.value, iv, data);
  }
  check('AESOFB.sbyte', aes.ofb(sbyte: 4).sbyte, 4);

  final xts = AES.xts(bytes(64));
  await _aesXts('AES.xts/tweak', xts, data, tweak: iv);
  await _aesXts('AES.xts/sector', xts, data, sector: 99);
  await _aesXts('AES-128.xts', AES.xts(bytes(32)), data, tweak: iv);

  final gcms = <String, AESGCM>{
    'GCM': aes.gcm(),
    'GCM/96-bit tag': aes.gcm(tagSize: 12),
    'GCM/16-byte nonce': aes.gcm(nonceSize: 16),
    'GCM/8-byte nonce': aes.gcm(nonceSize: 8),
  };
  for (final e in gcms.entries) {
    final label = 'AES/${e.key}';
    final gcm = e.value;
    final nonce = bytes(gcm.nonceSize, 9);
    aeadInterfaceApi(label, gcm, data, aad: aad, seals: gcm.nonceSize >= 12);
    await singleTagApi(
      label,
      gcm,
      data,
      nonce: nonce,
      aad: aad,
      encryptor: () => gcm.encryptor(nonce: nonce, aad: aad),
      unverifiedDecryptor: () =>
          gcm.unverifiedDecryptor(nonce: nonce, aad: aad),
    );
    await chunkedApi(label, gcm, large, aad: aad);
  }
  // With a 12-byte nonce, the message starts at counter 2 of the nonce
  final gcmNonce = bytes(12, 9);
  check(
    'AES/GCM ciphertext == AES/CTR from counter 2',
    aes.gcm().encrypt(data, nonce: gcmNonce).sublist(0, data.length),
    aes.ctr(counterBits: 32).encrypt(data, iv: [...gcmNonce, 0, 0, 0, 2]),
  );
  final ccms = <String, AESCCM>{
    'CCM': aes.ccm(),
    'CCM/13-byte nonce': aes.ccm(nonceSize: 13),
    'CCM/64-bit tag': aes.ccm(nonceSize: 7, tagSize: 8),
  };
  for (final e in ccms.entries) {
    final ccm = e.value;
    aeadInterfaceApi('AES/${e.key}', ccm, data,
        aad: aad, seals: ccm.nonceSize >= 12);
    await chunkedApi('AES/${e.key}', ccm, large, aad: aad);
  }
  aeadInterfaceApi('AES/GCM-SIV', aes.gcmSiv(), data, aad: aad);
  aeadInterfaceApi('AES-128/GCM-SIV', AES(bytes(16)).gcmSiv(), data, aad: aad);
  await chunkedApi('AES/GCM-SIV', aes.gcmSiv(), large, aad: aad);
  await chunkedApi('AES-128/GCM-SIV', AES(bytes(16)).gcmSiv(), large, aad: aad);

  // Padding: every scheme on the block modes. PKCS#5 is defined for 8-byte
  // blocks only.
  final block = bytes(64, 6);
  for (final padding in [
    Padding.none,
    Padding.zero,
    Padding.byte,
    Padding.ansi,
    Padding.pkcs7,
  ]) {
    final strings = padding != Padding.none;
    final ecb = aes.ecb(padding: padding);
    check('AESECB.padding', ecb.padding, padding);
    await _aesEcb('AES/ECB/${padding.name}', ecb, block, strings: strings);
    final cbc = aes.cbc(padding: padding);
    check('AESCBC.padding', cbc.padding, padding);
    await _aesCbc('AES/CBC/${padding.name}', cbc, iv, block, strings: strings);
    final pcbc = aes.pcbc(padding: padding);
    check('AESPCBC.padding', pcbc.padding, padding);
    await _aesPcbc('AES/PCBC/${padding.name}', pcbc, iv, block,
        strings: strings);
    final ige = aes.ige(padding: padding);
    check('AESIGE.padding', ige.padding, padding);
    await _aesIge('AES/IGE/${padding.name}', ige, iv32, block,
        strings: strings);
  }
  checkThrows<StateError>(
    'AES/ECB/NoPadding: partial block',
    () => aes.ecb(padding: Padding.none).encrypt(data),
  );
  final gcm = aes.gcm();
  final sealed = gcm.encrypt(data, nonce: gcmNonce, aad: aad);
  sealed[sealed.length - 1] ^= 1;
  checkThrows<AuthenticationException>(
      'AES/GCM: bad tag', () => gcm.decrypt(sealed, nonce: gcmNonce, aad: aad));
  checkThrows<ArgumentError>(
      'AESGCM: 11-byte nonce', () => gcm.encrypt(data, nonce: bytes(11)));
  checkThrows<RangeError>('AES.gcm: 11-byte tag', () => aes.gcm(tagSize: 11));
  checkThrows<RangeError>('AES.gcm: 0-byte nonce', () => aes.gcm(nonceSize: 0));
  checkThrows<RangeError>(
      'AES.ccm: 14-byte nonce', () => aes.ccm(nonceSize: 14));
  checkThrows<ArgumentError>('AES.ccm: 5-byte tag', () => aes.ccm(tagSize: 5));
  checkThrows<ArgumentError>(
    'AESCCM: past the length field',
    () => aes.ccm(nonceSize: 13).encrypt(bytes(65536), nonce: bytes(13)),
  );
  checkThrows<UnsupportedError>(
      'AES-192.gcmSiv', () => AES(bytes(24)).gcmSiv());
  checkThrows<ArgumentError>('AESGCMSIV: 16-byte nonce',
      () => aes.gcmSiv().encrypt(data, nonce: bytes(16)));

  final cbc = aes.cbc();
  final once = cbc.encryptor(iv: iv);
  once.convert(data);
  checkThrows<StateError>(
      'AESCBC.encryptor() used twice', () => once.convert(data));
  checkThrows<ArgumentError>(
      'AESCBC: 15-byte IV', () => cbc.encrypt(data, iv: bytes(15)));
  checkThrows<ArgumentError>(
      'AESIGE: 24-byte IV', () => aes.ige().encrypt(data, iv: bytes(24)));
  checkThrows<ArgumentError>(
      'AESCTR: 15-byte IV', () => aes.ctr().encrypt(data, iv: bytes(15)));
  checkThrows<ArgumentError>(
    'AESCTR: past 2^counterBits blocks',
    () => aes.ctr(counterBits: 2).encrypt(bytes(65), iv: iv),
  );
  checkThrows<RangeError>(
      'AES.ctr: 0 counter bits', () => aes.ctr(counterBits: 0));
  checkThrows<RangeError>(
      'AES.cfb: 17-byte segments', () => aes.cfb(sbyte: 17));
  checkThrows<RangeError>('AES.ofb: 0-byte segments', () => aes.ofb(sbyte: 0));
  final ofbOnce = aes.ofb().encryptor(iv: iv);
  ofbOnce.convert(data);
  checkThrows<StateError>(
      'AESOFB.encryptor() used twice', () => ofbOnce.convert(data));
  checkThrows<ArgumentError>('AES: 20-byte key', () => AES(bytes(20)));
  checkThrows<ArgumentError>('AES.xts: 48-byte key', () => AES.xts(bytes(48)));
  checkThrows<ArgumentError>(
    'AES.xts: equal halves',
    () => AES.xts([...bytes(16), ...bytes(16)]),
  );
  checkThrows<ArgumentError>(
    'AESXTS: tweak and sector',
    () => xts.encrypt(data, tweak: iv, sector: 1),
  );
  checkThrows<StateError>(
    'AESXTS: 15-byte unit',
    () => xts.encrypt(bytes(15), sector: 1),
  );

  final ctr = aes.ctr();
  final ccm = aes.ccm();
  final gcmSiv = aes.gcmSiv();
  aes.dispose();
  checkThrows<StateError>('AES.dispose', () => cbc.encrypt(data, iv: iv));
  checkThrows<StateError>('AES.dispose (ecb())', () => aes.ecb());
  checkThrows<StateError>(
      'AES.dispose (AESCTR)', () => ctr.encrypt(data, iv: iv));
  checkThrows<StateError>('AES.dispose (AESGCM)', () => gcm.seal(data));
  checkThrows<StateError>('AES.dispose (AESCCM)', () => ccm.seal(data));
  checkThrows<StateError>('AES.dispose (AESGCMSIV)', () => gcmSiv.seal(data));
  xts.dispose();
  checkThrows<StateError>('AESXTS.dispose', () => xts.encrypt(data, tweak: iv));
}

Future<void> _aesEcb(
  String label,
  AESECB ecb,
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

Future<void> _aesCbc(
  String label,
  AESCBC cbc,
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

Future<void> _aesPcbc(
  String label,
  AESPCBC pcbc,
  List<int> iv,
  List<int> input, {
  bool strings = true,
}) =>
    modeApi(
      label,
      input,
      name: pcbc.name,
      encrypt: (m) => pcbc.encrypt(m, iv: iv),
      decrypt: (c) => pcbc.decrypt(c, iv: iv),
      encryptor: () => pcbc.encryptor(iv: iv),
      decryptor: () => pcbc.decryptor(iv: iv),
      encryptString: strings ? (t) => pcbc.encryptString(t, iv: iv) : null,
      decryptString: strings ? (c) => pcbc.decryptString(c, iv: iv) : null,
    );

Future<void> _aesIge(
  String label,
  AESIGE ige,
  List<int> iv,
  List<int> input, {
  bool strings = true,
}) =>
    modeApi(
      label,
      input,
      name: ige.name,
      encrypt: (m) => ige.encrypt(m, iv: iv),
      decrypt: (c) => ige.decrypt(c, iv: iv),
      encryptor: () => ige.encryptor(iv: iv),
      decryptor: () => ige.decryptor(iv: iv),
      encryptString: strings ? (t) => ige.encryptString(t, iv: iv) : null,
      decryptString: strings ? (c) => ige.decryptString(c, iv: iv) : null,
    );

Future<void> _aesCtr(
  String label,
  AESCTR ctr,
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

Future<void> _aesCfb(
  String label,
  AESCFB cfb,
  List<int> iv,
  List<int> input,
) =>
    modeApi(
      label,
      input,
      name: cfb.name,
      encrypt: (m) => cfb.encrypt(m, iv: iv),
      decrypt: (c) => cfb.decrypt(c, iv: iv),
      encryptor: () => cfb.encryptor(iv: iv),
      decryptor: () => cfb.decryptor(iv: iv),
      encryptString: (t) => cfb.encryptString(t, iv: iv),
      decryptString: (c) => cfb.decryptString(c, iv: iv),
    );

Future<void> _aesOfb(
  String label,
  AESOFB ofb,
  List<int> iv,
  List<int> input,
) =>
    modeApi(
      label,
      input,
      name: ofb.name,
      encrypt: (m) => ofb.encrypt(m, iv: iv),
      decrypt: (c) => ofb.decrypt(c, iv: iv),
      encryptor: () => ofb.encryptor(iv: iv),
      decryptor: () => ofb.decryptor(iv: iv),
      encryptString: (t) => ofb.encryptString(t, iv: iv),
      decryptString: (c) => ofb.decryptString(c, iv: iv),
    );

Future<void> _aesXts(
  String label,
  AESXTS xts,
  List<int> input, {
  List<int>? tweak,
  int? sector,
}) =>
    modeApi(
      label,
      input,
      name: xts.name,
      encrypt: (m) => xts.encrypt(m, tweak: tweak, sector: sector),
      decrypt: (c) => xts.decrypt(c, tweak: tweak, sector: sector),
      encryptor: () => xts.encryptor(tweak: tweak, sector: sector),
      decryptor: () => xts.decryptor(tweak: tweak, sector: sector),
      encryptString: (t) => xts.encryptString(t, tweak: tweak, sector: sector),
      decryptString: (c) => xts.decryptString(c, tweak: tweak, sector: sector),
    );
