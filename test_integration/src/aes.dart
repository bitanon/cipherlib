import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';

import 'cipher_api.dart';
import 'harness.dart';

/// AES: every key size, every mode through the `AES` factory, each mode
/// class constructed directly, and each one-direction class on its own.
Future<void> aesApi() async {
  section('AES');
  final key = bytes(32);
  final iv = bytes(16, 2);
  final aes = AES(key);
  check('AES.key', aes.key, key);
  check('AES.padding', aes.padding.name, Padding.pkcs7.name);

  for (final size in [16, 24, 32]) {
    await pairApi('AES-${size * 8}/CBC', AES(bytes(size)).cbc(iv), data);
  }

  final modes = <String, CipherPair>{
    'ECB': aes.ecb(),
    'CBC': aes.cbc(iv),
    'CTR': aes.ctr(iv),
    'CTR/32-bit counter': aes.ctr(iv, 32),
    'CFB': aes.cfb(iv),
    'CFB-4': aes.cfb(iv, 4),
    'CFB-8': aes.cfb8(iv),
    'CFB-64': aes.cfb64(iv),
    'CFB-128': aes.cfb128(iv),
    'OFB': aes.ofb(iv),
    'OFB-4': aes.ofb(iv, 4),
    'OFB-8': aes.ofb8(iv),
    'OFB-64': aes.ofb64(iv),
    'OFB-128': aes.ofb128(iv),
    'PCBC': aes.pcbc(iv),
    'IGE': aes.ige(bytes(32, 3)),
    'GCM': aes.gcm(bytes(12, 4), aad: aad),
    'GCM/96-bit tag': aes.gcm(bytes(12, 4), tagSize: 12),
    'CCM': aes.ccm(bytes(13, 5), aad: aad),
    'CCM/64-bit tag': aes.ccm(bytes(7, 5), tagSize: 8),
    'XTS': aes.xts(iv),
  };
  for (final e in modes.entries) {
    await pairApi('AES/${e.key}', e.value, data);
  }

  // Padding: the factories and an explicit Padding.
  final block = bytes(64, 6);
  final paddings = <String, AES>{
    'noPadding': AES.noPadding(key),
    'byte': AES.byte(key),
    'ansi': AES.ansi(key),
    'pkcs7': AES.pkcs7(key),
    'zero': AES(key, Padding.zero),
  };
  for (final e in paddings.entries) {
    run('AES.${e.key}.padding', () => e.value.padding.name);
    await pairApi('AES.${e.key}/CBC', e.value.cbc(iv), block,
        strings: e.key != 'noPadding');
  }
  checkThrows<StateError>(
    'AES.noPadding: partial block',
    () => AES.noPadding(key).ecb().encrypt(data),
  );
  final gcm = aes.gcm(bytes(12, 4), aad: aad);
  final sealed = Uint8List.fromList(gcm.encrypt(data));
  sealed[sealed.length - 1] ^= 1;
  checkThrows<StateError>('AES/GCM: bad tag', () => gcm.decrypt(sealed));

  await _modeClasses(key, iv);
  await _directionClasses(key, iv);
  await _authenticatedCores(key);
}

/// Each mode class constructed directly, with its options.
Future<void> _modeClasses(Uint8List key, Uint8List iv) async {
  final ecb = AESInECBMode(key, Padding.ansi);
  check('AESInECBMode.padding', ecb.padding.name, Padding.ansi.name);
  await pairApi('AESInECBMode', ecb, data);

  final cbc = AESInCBCMode(key, iv: iv, padding: Padding.byte);
  check('AESInCBCMode.padding', cbc.padding.name, Padding.byte.name);
  check('AESInCBCMode.iv', cbc.iv, iv);
  await pairApi('AESInCBCMode', cbc, data);

  final ctr = AESInCTRMode(key, iv, 32);
  check('AESInCTRMode counterBits', ctr.encryptor.counterBits, 32);
  await pairApi('AESInCTRMode', ctr, data);
  await pairApi(
    'AESInCTRMode.iv',
    AESInCTRMode.iv(key, nonce: Nonce64.int64(1), counter: Nonce64.int64(9)),
    data,
  );

  final cfb = AESInCFBMode(key, iv: iv, sbyte: 8);
  check('AESInCFBMode sbyte', cfb.encryptor.sbyte, 8);
  await pairApi('AESInCFBMode', cfb, data);

  final ofb = AESInOFBMode(key, iv: iv, sbyte: 2);
  check('AESInOFBMode sbyte', ofb.encryptor.sbyte, 2);
  await pairApi('AESInOFBMode', ofb, data);

  final pcbc = AESInPCBCMode(key, iv: iv, padding: Padding.zero);
  check('AESInPCBCMode.padding', pcbc.padding.name, Padding.zero.name);
  await pairApi('AESInPCBCMode', pcbc, data);

  final ige = AESInIGEMode(key, iv: bytes(32, 3), padding: Padding.pkcs7);
  check('AESInIGEMode.padding', ige.padding.name, Padding.pkcs7.name);
  await pairApi('AESInIGEMode', ige, data);

  await pairApi(
    'AESInGCMMode',
    AESInGCMMode(key, iv: bytes(12, 4), aad: aad, tagSize: 16),
    data,
  );
  await pairApi(
    'AESInCCMMode',
    AESInCCMMode(key, iv: bytes(11, 5), aad: aad, tagSize: 10),
    data,
  );

  // XTS takes the two keys joined, and a 16-byte tweak or a sector number.
  await pairApi('AESInXTSMode', AESInXTSMode(bytes(64), iv), data);
  await pairApi(
    'AESInXTSMode.fromSector',
    AESInXTSMode.fromSector(key, Nonce64.int64(99)),
    data,
  );

  // Without an IV, a mode draws a random one.
  final random = AESInCBCMode(key);
  final before = Uint8List.fromList(random.iv);
  check('AESInCBCMode random iv length', random.iv.length, 16);
  random.resetIV();
  check('AESInCBCMode.resetIV changes iv', random.iv.length, 16);
  run('AESInCBCMode.resetIV', () => before.join() != random.iv.join());
}

/// Each one-direction class built from its mode's own fields: it must give
/// the same bytes as the pair, one-shot and streamed.
Future<void> _directionClasses(Uint8List key, Uint8List iv) async {
  final ecb = AES(key).ecb();
  final ecbCt = ecb.encrypt(data);
  await cipherApi(
    'AESInECBModeEncrypt',
    AESInECBModeEncrypt(ecb.encryptor.key, ecb.encryptor.padding),
    data,
    ecbCt,
  );
  await cipherApi(
    'AESInECBModeDecrypt',
    AESInECBModeDecrypt(ecb.decryptor.key, ecb.decryptor.padding),
    ecbCt,
    data,
  );

  final cbc = AES(key).cbc(iv);
  final cbcCt = cbc.encrypt(data);
  final ce = cbc.encryptor;
  final cd = cbc.decryptor;
  await cipherApi('AESInCBCModeEncrypt',
      AESInCBCModeEncrypt(ce.key, ce.iv, ce.padding), data, cbcCt);
  await cipherApi('AESInCBCModeDecrypt',
      AESInCBCModeDecrypt(cd.key, cd.iv, cd.padding), cbcCt, data);

  final pcbc = AES(key).pcbc(iv);
  final pcbcCt = pcbc.encrypt(data);
  final pe = pcbc.encryptor;
  final pd = pcbc.decryptor;
  await cipherApi('AESInPCBCModeEncrypt',
      AESInPCBCModeEncrypt(pe.key, pe.iv, pe.padding), data, pcbcCt);
  await cipherApi('AESInPCBCModeDecrypt',
      AESInPCBCModeDecrypt(pd.key, pd.iv, pd.padding), pcbcCt, data);

  final ige = AES(key).ige(bytes(32, 3));
  final igeCt = ige.encrypt(data);
  final ie = ige.encryptor;
  final id = ige.decryptor;
  await cipherApi('AESInIGEModeEncrypt',
      AESInIGEModeEncrypt(ie.key, ie.iv, ie.padding), data, igeCt);
  await cipherApi('AESInIGEModeDecrypt',
      AESInIGEModeDecrypt(id.key, id.iv, id.padding), igeCt, data);

  final ctr = AES(key).ctr(iv);
  final ctrCt = ctr.encrypt(data);
  final te = ctr.encryptor;
  await cipherApi('AESInCTRModeCipher',
      AESInCTRModeCipher(te.key, te.iv, te.counterBits), data, ctrCt);

  final cfb = AES(key).cfb(iv);
  final cfbCt = cfb.encrypt(data);
  final fe = cfb.encryptor;
  final fd = cfb.decryptor;
  check('AESInCFBModeCipher.forEncryption', fe.forEncryption, true);
  check(
      'AESInCFBModeCipher.forEncryption (decryptor)', fd.forEncryption, false);
  await cipherApi('AESInCFBModeCipher (encrypt)',
      AESInCFBModeCipher(true, fe.key, fe.iv, fe.sbyte), data, cfbCt);
  await cipherApi('AESInCFBModeCipher (decrypt)',
      AESInCFBModeCipher(false, fd.key, fd.iv, fd.sbyte), cfbCt, data);

  final ofb = AES(key).ofb(iv);
  final ofbCt = ofb.encrypt(data);
  final oe = ofb.encryptor;
  check('AESInOFBModeCipher.forEncryption', oe.forEncryption, true);
  await cipherApi('AESInOFBModeCipher',
      AESInOFBModeCipher(true, oe.key, oe.iv, oe.sbyte), data, ofbCt);
  await cipherApi('AESInOFBModeCipher (decrypt)',
      AESInOFBModeCipher(false, oe.key, oe.iv, oe.sbyte), ofbCt, data);

  final xts = AES(key).xts(iv);
  final xtsCt = xts.encrypt(data);
  final xe = xts.encryptor;
  final xd = xts.decryptor;
  check('AESInXTSModeEncrypt key1 + key2', xe.key1.length + xe.key2.length,
      key.length);
  await cipherApi('AESInXTSModeEncrypt',
      AESInXTSModeEncrypt(xe.key1, xe.key2, xe.iv), data, xtsCt);
  await cipherApi('AESInXTSModeDecrypt',
      AESInXTSModeDecrypt(xd.key1, xd.key2, xd.iv), xtsCt, data);

  final gcm = AES(key).gcm(bytes(12, 4), aad: aad);
  final gcmCt = gcm.encrypt(data);
  final ge = gcm.encryptor;
  await cipherApi(
    'AESInGCMModeEncrypt',
    AESInGCMModeEncrypt(ge.key, ge.iv, aad: ge.aad, tagSize: ge.tagSize),
    data,
    gcmCt,
  );
  await cipherApi(
    'AESInGCMModeDecrypt',
    AESInGCMModeDecrypt(ge.key, ge.iv, aad: ge.aad, tagSize: ge.tagSize),
    gcmCt,
    data,
  );

  final ccm = AES(key).ccm(bytes(13, 5), aad: aad);
  final ccmCt = ccm.encrypt(data);
  final me = ccm.encryptor;
  await cipherApi(
    'AESInCCMModeEncrypt',
    AESInCCMModeEncrypt(me.key, me.iv, aad: me.aad, tagSize: me.tagSize),
    data,
    ccmCt,
  );
  await cipherApi(
    'AESInCCMModeDecrypt',
    AESInCCMModeDecrypt(me.key, me.iv, aad: me.aad, tagSize: me.tagSize),
    ccmCt,
    data,
  );
}

/// The GCM and CCM cores, driven directly as the mode classes drive them.
/// A core keeps state, so each operation gets a fresh one.
Future<void> _authenticatedCores(Uint8List key) async {
  final g = AES(key).gcm(bytes(12, 4), aad: aad).encryptor;
  AESInGCMModeCipherCore gcmCore() =>
      AESInGCMModeCipherCore(g.key, g.iv, g.aad, g.tagSize)..initialize();
  final gcmCt = gcmCore().encrypt(data);
  check('AESInGCMModeCipherCore.encrypt', gcmCt, g.convert(data));
  check('AESInGCMModeCipherCore.decrypt', gcmCore().decrypt(gcmCt), data);
  check(
    'AESInGCMModeCipherCore.encryptStream',
    await collect(gcmCore().encryptStream(chunked(data))),
    gcmCt,
  );
  check(
    'AESInGCMModeCipherCore.decryptStream',
    await collect(gcmCore().decryptStream(chunked(gcmCt))),
    data,
  );

  final m = AES(key).ccm(bytes(13, 5), aad: aad).encryptor;
  AESInCCMModeCipherCore ccmCore() =>
      AESInCCMModeCipherCore(m.key, m.iv, m.aad, m.tagSize);
  final core = ccmCore();
  check('AESInCCMModeCipherCore.nonce', core.nonce, m.iv);
  check('AESInCCMModeCipherCore.tagSize', core.tagSize, m.tagSize);
  final ccmCt = core.encrypt(data);
  check('AESInCCMModeCipherCore.encrypt', ccmCt, m.convert(data));
  check('AESInCCMModeCipherCore.decrypt', ccmCore().decrypt(ccmCt), data);
}
