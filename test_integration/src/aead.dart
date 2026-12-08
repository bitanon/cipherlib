import 'dart:async';
import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/hashlib.dart' show Poly1305;

import 'cipher_api.dart';
import 'harness.dart';

/// The Poly1305 AEADs: the `poly1305()` extension of each stream cipher,
/// the one-shot helpers (seal, then open with `mac:`), and the generic
/// `AEADCipher` / `AEADStreamCipher` built by hand.
Future<void> aeadsApi() async {
  section('AEAD');
  final key = bytes(32);
  final counter = Nonce64.int64(42);

  final n12 = bytes(12, 2);
  final n8 = bytes(8, 4);
  final n24 = bytes(24, 3);
  final chacha = await aeadApi(
      'ChaCha20Poly1305', () => ChaCha20(key, n12, counter).poly1305(), data);
  await aeadApi(
      'XChaCha20Poly1305', () => XChaCha20(key, n24, counter).poly1305(), data);
  await aeadApi(
      'Salsa20Poly1305', () => Salsa20(key, n8, counter).poly1305(), data);
  await aeadApi(
      'XSalsa20Poly1305', () => XSalsa20(key, n24, counter).poly1305(), data);

  // One-shot helpers: seal, then open by passing the tag as `mac:`.
  final helpers =
      <String, AEADResultWithIV Function(List<int> message, {List<int>? mac})>{
    'chacha20poly1305': (m, {mac}) => chacha20poly1305(m, key,
        nonce: n12, aad: aad, counter: counter, mac: mac),
    'xchacha20poly1305': (m, {mac}) => xchacha20poly1305(m, key,
        nonce: n24, aad: aad, counter: counter, mac: mac),
    'salsa20poly1305': (m, {mac}) => salsa20poly1305(m, key,
        nonce: n8, aad: aad, counter: counter, mac: mac),
    'xsalsa20poly1305': (m, {mac}) => xsalsa20poly1305(m, key,
        nonce: n24, aad: aad, counter: counter, mac: mac),
  };
  for (final e in helpers.entries) {
    final sealed = e.value(data);
    run('${e.key}().iv', () => sealed.iv);
    final opened = e.value(sealed.data, mac: sealed.mac.bytes);
    check('${e.key}(mac:) opens', opened.data, data);
    final bad = Uint8List.fromList(sealed.mac.bytes)..[0] ^= 1;
    checkThrows<StateError>(
        '${e.key}(bad mac)', () => e.value(sealed.data, mac: bad));
  }
  check(
    'chacha20poly1305() == ChaCha20Poly1305.sign',
    helpers['chacha20poly1305']!(data).mac.bytes,
    chacha?.mac.bytes,
  );

  // A random nonce, read back from the result, opens the message.
  final fresh = ChaCha20(key).poly1305();
  final sealed = fresh.sign(data, aad);
  final reopened = chacha20poly1305(sealed.data, key,
      nonce: sealed.iv, aad: aad, mac: sealed.mac.bytes);
  check('AEADResultWithIV.iv opens', reopened.data, data);
  final ivBefore = Uint8List.fromList(fresh.iv);
  fresh.resetIV();
  check('ChaCha20Poly1305.resetIV', ivBefore.join() == fresh.iv.join(), false);

  // The generic classes: any cipher with any MAC.
  final cipher = ChaCha20(key, n12);
  final generic = AEADCipher(cipher, Poly1305(cipher.$otk()));
  check('AEADCipher.cipher', generic.cipher.name, 'ChaCha20');
  run('AEADCipher.algo', () => generic.algo.name);
  final byHand = generic.sign(data, aad);
  check('AEADCipher == ChaCha20Poly1305', byHand.mac.bytes,
      cipher.poly1305().sign(data, aad).mac.bytes);
  final withIV = byHand.withIV(n12);
  check('AEADResult.withIV', withIV.iv, n12);
  check('AEADResultWithIV keeps data', withIV.data, byHand.data);

  final streamed = AEADStreamCipher(cipher, Poly1305(cipher.$otk()));
  final result = streamed.signStream(chunked(data), aad).withIV(n12);
  check('AEADStreamResult.withIV', result.iv, n12);
  final out = <int>[];
  final done = Completer<void>();
  result.listen(out.addAll, onDone: done.complete);
  await done.future;
  check('AEADStreamResultWithIV.listen', out, byHand.data);
  check(
      'AEADStreamResultWithIV.mac', (await result.mac).bytes, byHand.mac.bytes);

  // The generic classes transform through $convert / $bind, which the Salsa
  // family overrides so the message stays out of the Poly1305 key block.
  check(r'AEADCipher.$convert', generic.$convert(data), byHand.data);
  final bound = <int>[];
  await for (final chunk in streamed.$bind(chunked(data))) {
    bound.addAll(chunk);
  }
  check(r'AEADStreamCipher.$bind', bound, byHand.data);

  // ChaCha20 AEAD: a zero counter is bumped to block 1, so the message never
  // encrypts over block 0, which holds the Poly1305 one-time key.
  final zero = ChaCha20(key, n12, Nonce64.zero());
  final one = ChaCha20(key, n12, Nonce64.int64(1));
  run('ChaCha20.avoidBlockZero (plain)', () => zero.avoidBlockZero);
  check('ChaCha20.hasZeroCounter (zero)', zero.hasZeroCounter, true);
  check('ChaCha20.hasZeroCounter (one)', one.hasZeroCounter, false);
  check('ChaCha20.avoidBlockZero (AEAD)', zero.$aead().avoidBlockZero, true);
  check(r'ChaCha20.$aead keeps the one-time key', zero.$aead().$otk(),
      zero.$otk());
  check('ChaCha20 zero-counter AEAD seals with block 1',
      zero.poly1305().sign(data).data, one.convert(data));
  check(r'XChaCha20.$aead', XChaCha20(key, n24, Nonce64.zero()).$aead().$otk(),
      XChaCha20(key, n24, Nonce64.zero()).$otk());

  // Salsa20 AEAD: the message keystream starts at byte 32 of block 0.
  final salsa = Salsa20(key, n8, counter);
  final salsaSealed = salsa.poly1305().sign(data, aad);
  final keystream = salsa.convert(Uint8List(32 + data.length));
  check(r'Salsa20Poly1305.$convert',
      Salsa20(key, n8, counter).poly1305().$convert(data), salsaSealed.data);
  check(
      'Salsa20 AEAD ciphertext == keystream[32..] XOR message',
      salsaSealed.data,
      Uint8List.fromList(
          List<int>.generate(data.length, (i) => data[i] ^ keystream[32 + i])));
  check('Salsa20 AEAD one-time key == keystream[0..32]',
      salsa.poly1305().algo.keypair, keystream.sublist(0, 32));
  // The ciphertext must not share a buffer with the dropped key prefix.
  check('Salsa20 AEAD ciphertext owns its buffer',
      salsaSealed.data.buffer.lengthInBytes == salsaSealed.data.length, true);
  final salsaBound = <int>[];
  await for (final chunk
      in Salsa20(key, n8, counter).poly1305().$bind(chunked(data))) {
    salsaBound.addAll(chunk);
  }
  check(r'Salsa20Poly1305.$bind', salsaBound, salsaSealed.data);

  final xsalsa = XSalsa20(key, n24, counter);
  final xsalsaSealed = xsalsa.poly1305().sign(data, aad);
  check(r'XSalsa20Poly1305.$convert',
      XSalsa20(key, n24, counter).poly1305().$convert(data), xsalsaSealed.data);
  final xsalsaBound = <int>[];
  await for (final chunk
      in XSalsa20(key, n24, counter).poly1305().$bind(chunked(data))) {
    xsalsaBound.addAll(chunk);
  }
  check(r'XSalsa20Poly1305.$bind', xsalsaBound, xsalsaSealed.data);
}
