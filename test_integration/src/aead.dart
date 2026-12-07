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
}
