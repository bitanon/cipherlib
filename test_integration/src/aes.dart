import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';

import 'cipher_api.dart';
import 'harness.dart';

/// AES: every key size; ECB, CBC, PCBC, IGE, CTR, CFB, OFB and XTS; KW and
/// KWP key wrapping; FF1 format-preserving encryption; the CMAC message
/// authentication code; GCM and EAX with their single-tag streams, and CCM,
/// GCM-SIV, SIV and OCB through the `AEAD` interface.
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

  // Key wrap under every key size: KW for whole semiblocks, KWP for any
  // length, each unwrapped to the same bytes, with a changed byte refused
  final keyData = bytes(32, 8);
  for (final size in [16, 24, 32]) {
    final label = 'AES-${size * 8}';
    final kek = AES(bytes(size, 7));
    final kw = kek.kw();
    check('AESKW.name', kw.name, 'AES/KW');
    final wrapped = kw.wrap(keyData);
    check('$label/KW: 8 bytes longer', wrapped.length, 40);
    check('$label/KW: unwrap', kw.unwrap(wrapped), keyData);
    wrapped[5] ^= 1;
    checkThrows<AuthenticationException>(
        '$label/KW: changed', () => kw.unwrap(wrapped));
    final kwp = kek.kwp();
    check('AESKWP.name', kwp.name, 'AES/KWP');
    for (final n in [1, 8, 9, 20, 32]) {
      final padded = kwp.wrap(keyData.sublist(0, n));
      check('$label/KWP: $n bytes padded', padded.length, (n + 7) ~/ 8 * 8 + 8);
      check('$label/KWP: unwrap $n bytes', kwp.unwrap(padded),
          keyData.sublist(0, n));
      padded[padded.length - 1] ^= 1;
      checkThrows<AuthenticationException>(
          '$label/KWP: $n bytes changed', () => kwp.unwrap(padded));
    }
  }
  checkThrows<ArgumentError>(
      'AESKW: 20-byte key data', () => aes.kw().wrap(bytes(20)));
  checkThrows<ArgumentError>('AESKWP: no key data', () => aes.kwp().wrap([]));
  checkThrows<AuthenticationException>(
      'AESKW: 20-byte wrapped', () => aes.kw().unwrap(bytes(20)));

  // FF1: the middle digits of a card number into other digits, the digits
  // left in the clear as the tweak; bytes as numerals of radix 256 under
  // every key size; text of a 36-character alphabet
  final ff1 = aes.ff1();
  check('AESFF1.name', ff1.name, 'AES/FF1');
  check('AESFF1.radix', ff1.radix, 10);
  check('AESFF1.minLength', ff1.minLength, 6);
  check('AESFF1.maxLength', ff1.maxLength, 4096);
  const card = '4111111111111111';
  final clear = '${card.substring(0, 6)}${card.substring(12)}'.codeUnits;
  final middle = ff1.encryptString(card.substring(6, 12), tweak: clear);
  check('AES/FF1: 6 digits', RegExp(r'^[0-9]{6}$').hasMatch(middle), true);
  check('AES/FF1: decryptString', ff1.decryptString(middle, tweak: clear),
      card.substring(6, 12));
  for (final size in [16, 24, 32]) {
    final bytesFf1 = AES(bytes(size, 7)).ff1(radix: 256);
    final message = bytes(40, 5);
    final ct = bytesFf1.encrypt(message, tweak: iv);
    check('AES-${size * 8}/FF1: 40 bytes', ct.length, 40);
    check('AES-${size * 8}/FF1: decrypt', bytesFf1.decrypt(ct, tweak: iv),
        message);
  }
  final base36 = aes.ff1(alphabet: '0123456789abcdefghijklmnopqrstuvwxyz');
  final id = base36.encryptString('user0042', tweak: iv);
  check('AES/FF1/base 36: decryptString', base36.decryptString(id, tweak: iv),
      'user0042');
  checkThrows<ArgumentError>(
      'AESFF1: 5 digits', () => ff1.encryptString('12345'));
  checkThrows<ArgumentError>(
      'AESFF1: not a digit', () => ff1.encryptString('12345x'));
  checkThrows<ArgumentError>(
      'AES.ff1: radix and alphabet', () => aes.ff1(radix: 10, alphabet: '01'));
  checkThrows<RangeError>('AES.ff1: radix 257', () => aes.ff1(radix: 257));
  checkThrows<StateError>('AESFF1: text without an alphabet',
      () => aes.ff1(radix: 36).encryptString('user0042'));

  // CMAC under every key size: one call, a sink in chunks, a stream and a
  // string agree, a shorter tag is the start of the full one, and a
  // changed byte is refused
  for (final size in [16, 24, 32]) {
    final label = 'AES-${size * 8}/CMAC';
    final aesKey = AES(bytes(size, 7));
    final cmac = aesKey.cmac();
    check('AESCMAC.name', cmac.name, 'AES/CMAC');
    check('$label: tagSize', cmac.tagSize, 16);
    final tag = cmac.sign(data).bytes;
    check('$label: 16-byte tag', tag.length, 16);
    check('$label: verify', cmac.verify(tag, data), true);
    final sink = cmac.createSink();
    for (int i = 0; i < data.length; i += 7) {
      sink.add(data.sublist(i, i + 7 < data.length ? i + 7 : data.length));
    }
    check('$label: sink in 7-byte chunks', sink.digest().bytes, tag);
    final stream = Stream.fromIterable([data.sublist(0, 20), data.sublist(20)]);
    check('$label: bind', (await cmac.bind(stream).single).bytes, tag);
    check('$label: string', cmac.string(text).bytes,
        cmac.convert(text.codeUnits).bytes);
    final short = aesKey.cmac(tagSize: 4);
    check('$label/4-byte tag', short.sign(data).bytes, tag.sublist(0, 4));
    final changed = Uint8List.fromList(data)..[3] ^= 1;
    check('$label: changed refused', cmac.verify(tag, changed), false);
  }
  checkThrows<RangeError>('AES.cmac: 3-byte tag', () => aes.cmac(tagSize: 3));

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
  // AES-SIV takes a key of two halves, and its tag comes first
  for (final n in [32, 48, 64]) {
    final label = 'AES-${n * 4}/SIV';
    final siv = AES.siv(bytes(n, 11));
    aeadInterfaceApi(label, siv, data, aad: aad);
    await chunkedApi(label, siv, large, aad: aad);
    siv.dispose();
    checkThrows<StateError>('$label: AESSIV.dispose', () => siv.seal(data));
  }
  // AES-EAX takes a nonce of any length and a tag of 4 to 16 bytes
  final eaxs = <String, AESEAX>{
    'EAX': aes.eax(),
    'EAX/12-byte nonce, 96-bit tag': aes.eax(nonceSize: 12, tagSize: 12),
    'EAX/8-byte nonce, 32-bit tag': aes.eax(nonceSize: 8, tagSize: 4),
    'EAX/AES-192': AES(bytes(24)).eax(),
  };
  for (final e in eaxs.entries) {
    final label = 'AES/${e.key}';
    final eax = e.value;
    final nonce = bytes(eax.nonceSize, 9);
    aeadInterfaceApi(label, eax, data, aad: aad, seals: eax.nonceSize >= 12);
    await singleTagApi(
      label,
      eax,
      data,
      nonce: nonce,
      aad: aad,
      encryptor: () => eax.encryptor(nonce: nonce, aad: aad),
      unverifiedDecryptor: () =>
          eax.unverifiedDecryptor(nonce: nonce, aad: aad),
    );
    await chunkedApi(label, eax, large, aad: aad);
  }
  // AES-OCB takes a nonce of 1 to 15 bytes and a tag of 8 to 16 bytes
  final ocbs = <String, AESOCB>{
    'OCB': aes.ocb(),
    'OCB/12-byte nonce, 96-bit tag': aes.ocb(nonceSize: 12, tagSize: 12),
    'OCB/8-byte nonce, 64-bit tag': aes.ocb(nonceSize: 8, tagSize: 8),
    'OCB/AES-128': AES(bytes(16)).ocb(),
  };
  for (final e in ocbs.entries) {
    final ocb = e.value;
    aeadInterfaceApi('AES/${e.key}', ocb, data,
        aad: aad, seals: ocb.nonceSize >= 12);
    await chunkedApi('AES/${e.key}', ocb, large, aad: aad);
  }
  final noNonce = AES.siv(bytes(32, 11), nonceSize: 0);
  final firstSealed = aeadInterfaceApi('AES/SIV/no nonce', noNonce, data,
      aad: aad, seals: false);
  check('AES/SIV/no nonce: the same output again',
      noNonce.encrypt(data, nonce: const [], aad: aad), firstSealed);
  await chunkedApi('AES/SIV/no nonce', noNonce, large, aad: aad);
  noNonce.dispose();
  final siv1 = AES.siv(bytes(32, 11), nonceSize: 1);
  aeadInterfaceApi('AES/SIV/1-byte nonce', siv1, data, aad: aad, seals: false);
  siv1.dispose();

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
  checkThrows<ArgumentError>('AES.siv: 16-byte key', () => AES.siv(bytes(16)));
  checkThrows<RangeError>(
      'AES.siv: nonceSize -1', () => AES.siv(bytes(32), nonceSize: -1));
  checkThrows<ArgumentError>('AESSIV: 12-byte nonce',
      () => AES.siv(bytes(32)).encrypt(data, nonce: bytes(12)));
  checkThrows<RangeError>('AES.eax: 3-byte tag', () => aes.eax(tagSize: 3));
  checkThrows<RangeError>('AES.eax: 0-byte nonce', () => aes.eax(nonceSize: 0));
  checkThrows<ArgumentError>(
      'AESEAX: 12-byte nonce', () => aes.eax().encrypt(data, nonce: bytes(12)));
  final eaxSealed = aes.eax().encrypt(data, nonce: iv, aad: aad);
  eaxSealed[0] ^= 1;
  checkThrows<AuthenticationException>('AES/EAX: changed ciphertext',
      () => aes.eax().decrypt(eaxSealed, nonce: iv, aad: aad));
  checkThrows<RangeError>('AES.ocb: 7-byte tag', () => aes.ocb(tagSize: 7));
  checkThrows<RangeError>(
      'AES.ocb: 16-byte nonce', () => aes.ocb(nonceSize: 16));
  checkThrows<ArgumentError>(
      'AESOCB: 12-byte nonce', () => aes.ocb().encrypt(data, nonce: bytes(12)));
  final ocbNonce = bytes(15, 9);
  final ocbSealed = aes.ocb().encrypt(data, nonce: ocbNonce, aad: aad);
  ocbSealed[0] ^= 1;
  checkThrows<AuthenticationException>('AES/OCB: changed ciphertext',
      () => aes.ocb().decrypt(ocbSealed, nonce: ocbNonce, aad: aad));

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
  final eax = aes.eax();
  final ocb = aes.ocb();
  final kw = aes.kw();
  final kwp = aes.kwp();
  final ff1Mode = aes.ff1();
  final cmac = aes.cmac();
  final cmacSink = cmac.createSink()..add(data);
  cmac.dispose();
  check('AESCMAC.dispose leaves the AES key', cmac.sign(data).bytes.length, 16);
  aes.dispose();
  checkThrows<StateError>('AES.dispose', () => cbc.encrypt(data, iv: iv));
  checkThrows<StateError>('AES.dispose (ecb())', () => aes.ecb());
  checkThrows<StateError>(
      'AES.dispose (AESCTR)', () => ctr.encrypt(data, iv: iv));
  checkThrows<StateError>('AES.dispose (AESGCM)', () => gcm.seal(data));
  checkThrows<StateError>('AES.dispose (AESCCM)', () => ccm.seal(data));
  checkThrows<StateError>('AES.dispose (AESGCMSIV)', () => gcmSiv.seal(data));
  checkThrows<StateError>('AES.dispose (AESEAX)', () => eax.seal(data));
  checkThrows<StateError>('AES.dispose (eax())', () => aes.eax());
  checkThrows<StateError>('AES.dispose (AESOCB)', () => ocb.seal(data));
  checkThrows<StateError>('AES.dispose (ocb())', () => aes.ocb());
  checkThrows<StateError>('AES.dispose (AESKW)', () => kw.wrap(keyData));
  checkThrows<StateError>('AES.dispose (AESKWP)', () => kwp.wrap(keyData));
  checkThrows<StateError>('AES.dispose (kw())', () => aes.kw());
  checkThrows<StateError>(
      'AES.dispose (AESFF1)', () => ff1Mode.decryptString('123456'));
  checkThrows<StateError>('AES.dispose (ff1())', () => aes.ff1());
  checkThrows<StateError>('AES.dispose (AESCMAC)', () => cmac.sign(data));
  checkThrows<StateError>('AES.dispose (CMAC sink)', cmacSink.digest);
  checkThrows<StateError>('AES.dispose (cmac())', () => aes.cmac());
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
