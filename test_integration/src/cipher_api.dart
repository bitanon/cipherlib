import 'dart:convert' show Converter;
import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart' show Charset, fromUtf8, toUtf8;

import 'harness.dart';

/// Every entry point of a [CipherPair]: one-shot, string and streamed
/// encryption must all agree, and decryption must return the input.
/// Returns the ciphertext of [input]. Pass `strings: false` for a block
/// mode without padding, which takes only whole blocks.
Future<Uint8List?> pairApi(
  String label,
  CipherPair pair,
  List<int> input, {
  bool strings = true,
}) async {
  run('$label.name', () => pair.name);
  if (pair is SaltedCipher) {
    run('$label.iv', () => (pair as SaltedCipher).iv);
  }
  final ct = run('$label.encrypt', () => pair.encrypt(input));
  if (ct == null) return null;
  check('$label.decrypt', run('', () => pair.decrypt(ct)), input);
  check('$label.encryptor.convert', pair.encryptor.convert(input), ct);
  check('$label.decryptor.convert', pair.decryptor.convert(ct), input);

  if (strings) _stringApi(label, pair);

  if (pair is StreamCipherPair) {
    final streamed = await runAsync(
      '$label.encryptor.bind',
      () => collect(pair.encryptor.bind(chunked(input))),
    );
    check('$label: streamed == one-shot', streamed, ct);
    final opened = await runAsync(
      '$label.decryptor.bind',
      () => collect(pair.decryptor.bind(chunked(ct))),
    );
    check('$label: streamed decrypt', opened, input);
  }
  return ct;
}

/// Every entry point of a mode with the 0.10 shape, the IV bound in the
/// closures: one-shot, converter and streamed encryption must all agree,
/// and decryption must return the input. [encryptString] and
/// [decryptString] take text and give it back. Returns the ciphertext of
/// [input].
Future<Uint8List?> modeApi(
  String label,
  List<int> input, {
  required String name,
  required Uint8List Function(List<int> message) encrypt,
  required Uint8List Function(List<int> cipherText) decrypt,
  required Converter<List<int>, Uint8List> Function() encryptor,
  required Converter<List<int>, Uint8List> Function() decryptor,
  Uint8List Function(String text)? encryptString,
  String Function(List<int> cipherText)? decryptString,
}) async {
  run('$label.name', () => name);
  final ct = run('$label.encrypt', () => encrypt(input));
  if (ct == null) return null;
  check('$label.decrypt', run('', () => decrypt(ct)), input);
  check('$label.encryptor().convert', encryptor().convert(input), ct);
  check('$label.decryptor().convert', decryptor().convert(ct), input);
  final streamed = await runAsync(
    '$label.encryptor() (stream)',
    () => collect(chunked(input).transform(encryptor())),
  );
  check('$label: streamed == one-shot', streamed, ct);
  final opened = await runAsync(
    '$label.decryptor() (stream)',
    () => collect(chunked(ct).transform(decryptor())),
  );
  check('$label: streamed decrypt', opened, input);

  if (encryptString != null && decryptString != null) {
    final st = encryptString(text);
    check('$label.encryptString (UTF-8)', decrypt(st), toUtf8(text));
    check('$label.decryptString', decryptString(st), text);
  }
  return ct;
}

/// Every member of an [AEAD]: encrypt and decrypt, with the tag joined and
/// apart, seal and open, and text. [aad] goes to every call. A changed box
/// must fail to open. Returns what `encrypt` gives for [input].
Uint8List? aeadInterfaceApi(
  String label,
  AEAD aead,
  List<int> input, {
  List<int>? aad,
}) {
  run('$label.name', () => aead.name);
  run('$label.nonceSize', () => aead.nonceSize);
  run('$label.tagSize', () => aead.tagSize);
  final nonce = bytes(aead.nonceSize, 9);
  final sealed =
      run('$label.encrypt', () => aead.encrypt(input, nonce: nonce, aad: aad));
  if (sealed == null) return null;
  check('$label.decrypt', aead.decrypt(sealed, nonce: nonce, aad: aad), input);
  final (:cipherText, :tag) =
      aead.encryptDetached(input, nonce: nonce, aad: aad);
  check('$label.encryptDetached tag length', tag.length, aead.tagSize);
  check(
    '$label.decrypt(tag:)',
    aead.decrypt(cipherText, nonce: nonce, aad: aad, tag: tag),
    input,
  );
  final box = aead.seal(input, aad: aad);
  check('$label.seal length', box.length,
      aead.nonceSize + input.length + aead.tagSize);
  check('$label.open', aead.open(box, aad: aad), input);
  final textBox = aead.sealString(text, aad: aad);
  check(
      '$label.sealString (UTF-8)', aead.open(textBox, aad: aad), toUtf8(text));
  check('$label.openString', aead.openString(textBox, aad: aad), text);
  final bad = Uint8List.fromList(box)..[box.length - 1] ^= 1;
  checkThrows<AuthenticationException>(
      '$label.open (changed)', () => aead.open(bad, aad: aad));
  return sealed;
}

/// Strings: UTF-8 by default, or any Charset.
void _stringApi(String label, CipherPair pair) {
  final st = pair.encryptString(text);
  check('$label.encryptString', fromUtf8(pair.decrypt(st)), text);
  final sl = pair.encryptString(text, Charset.latin1);
  check('$label.encryptString(latin1)', pair.decrypt(sl),
      Charset.latin1.encode(text));
  check(
    '$label.decryptString',
    pair.decryptString(String.fromCharCodes(st), Charset.latin1),
    toUtf8(text),
  );
}

/// One direction of a mode used directly: [cipher] must turn [input] into
/// [expected], one-shot and streamed alike.
Future<void> cipherApi(
  String label,
  StreamCipher cipher,
  List<int> input,
  List<int> expected,
) async {
  run('$label.name', () => cipher.name);
  check('$label.convert', cipher.convert(input), expected);
  check(
    '$label.bind',
    await collect(cipher.bind(chunked(input))),
    expected,
  );
}

/// A keystream cipher: applying it twice returns the input, and the
/// one-shot, chunked and byte-stream paths agree.
Future<Uint8List?> streamCipherApi(
  String label,
  StreamCipher Function() create,
  List<int> input,
) async {
  final cipher = create();
  run('$label.name', () => cipher.name);
  final ct = run('$label.convert', () => cipher.convert(input));
  if (ct == null) return null;
  check('$label: twice returns input', create().convert(ct), input);
  check(
    '$label.bind',
    await collect(create().bind(chunked(input))),
    ct,
  );
  final byteStream = create().stream(Stream<int>.fromIterable(input), 64);
  check(
    '$label.stream (bytes)',
    Uint8List.fromList(await byteStream.toList()),
    ct,
  );
  checkThrows<UnsupportedError>('$label.cast', () => cipher.cast<int, int>());
  return ct;
}

/// Every entry point of an [AEADStreamCipher]: sign and verify, one-shot and
/// streamed, with and without associated data. [create] builds a fresh
/// instance with the same key and nonce.
Future<AEADResult?> aeadApi(
  String label,
  AEADStreamCipher Function() create,
  List<int> input,
) async {
  final aead = create();
  run('$label.name', () => aead.name);
  final sealed = run('$label.sign', () => aead.sign(input, aad));
  if (sealed == null) return null;
  final tag = sealed.mac.bytes;
  check('$label.verify', aead.verify(sealed.data, tag, aad), true);
  check('$label.verify (no aad)', aead.verify(sealed.data, tag), false);
  check('AEADResult.verify', sealed.verify(tag), true);
  check(r'$mac', aead.$mac(sealed.data, aad).bytes, tag);
  check('$label.convert (decrypt)', create().convert(sealed.data), input);

  final bad = Uint8List.fromList(tag);
  bad[0] ^= 1;
  check('$label.verify (bad tag)', aead.verify(sealed.data, bad, aad), false);

  final result = create().signStream(chunked(input), aad);
  check(
    '$label.signStream data',
    await collect(result),
    sealed.data,
  );
  check('$label.signStream mac', (await result.mac).bytes, tag);
  check('AEADStreamResult.verify', await result.verify(tag), true);
  check(
    '$label.verifyStream',
    await create().verifyStream(chunked(sealed.data), tag, aad),
    true,
  );
  check(
    '$label.bind (decrypt)',
    await collect(create().bind(chunked(sealed.data))),
    input,
  );
  checkThrows<UnsupportedError>('$label.cast', () => aead.cast<int, int>());
  return sealed;
}
