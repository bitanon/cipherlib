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
/// must fail to open. With [seals] false the nonce is too short to pick at
/// random, and seal, open and their String forms must refuse. Returns what
/// `encrypt` gives for [input].
Uint8List? aeadInterfaceApi(
  String label,
  AEAD aead,
  List<int> input, {
  List<int>? aad,
  bool seals = true,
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
  if (!seals) {
    final box = [...nonce, ...sealed];
    checkThrows<UnsupportedError>(
        '$label.seal', () => aead.seal(input, aad: aad));
    checkThrows<UnsupportedError>(
        '$label.open', () => aead.open(box, aad: aad));
    checkThrows<UnsupportedError>(
        '$label.sealString', () => aead.sealString(text, aad: aad));
    checkThrows<UnsupportedError>(
        '$label.openString', () => aead.openString(box, aad: aad));
    return sealed;
  }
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

/// The chunked stream of an [AEAD]: what `sealer` makes, one-shot or
/// streamed, `opener` gives back, one-shot or streamed, and a changed stream
/// fails to open. [input] should be longer than one chunk of 64 KiB. With
/// [streams] false the AEAD has no chunked stream, and both must refuse.
Future<void> chunkedApi(
  String label,
  AEAD aead,
  List<int> input, {
  List<int>? aad,
  bool streams = true,
}) async {
  if (!streams) {
    checkThrows<UnsupportedError>('$label.sealer', () => aead.sealer(aad: aad));
    checkThrows<UnsupportedError>('$label.opener', () => aead.opener(aad: aad));
    return;
  }
  final sealer = aead.sealer(aad: aad);
  final opener = aead.opener(aad: aad);
  final sealed = sealer.convert(input);
  // The salt, then each chunk with a 16-byte tag
  check('$label.sealer().convert length', sealed.length,
      16 + input.length + 16 * ((input.length + 65535) ~/ 65536));
  check('$label.opener().convert', opener.convert(sealed), input);
  final streamed = await runAsync(
    '$label.sealer() (stream)',
    () => collect(chunked(input).transform(sealer)),
  );
  if (streamed != null) {
    check('$label.opener() of the streamed sealer', opener.convert(streamed),
        input);
  }
  check(
    '$label.opener() (stream)',
    await collect(chunked(sealed).transform(opener)),
    input,
  );
  final bad = Uint8List.fromList(sealed)..[sealed.length - 1] ^= 1;
  await checkThrowsAsync<AuthenticationException>(
    '$label.opener() (changed)',
    () => collect(chunked(bad).transform(opener)),
  );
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

/// The single-tag streams of an [AEAD] whose tag follows the ciphertext,
/// under the [nonce] and the [aad]: what [encryptor] makes gives what
/// `encrypt` gives, one-shot and streamed, and encrypts once; what
/// [unverifiedDecryptor] makes gives the [input] back, and a changed
/// stream ends with an [AuthenticationException]. Each function makes a
/// new converter.
Future<void> singleTagApi(
  String label,
  AEAD aead,
  List<int> input, {
  required List<int> nonce,
  required Converter<List<int>, Uint8List> Function() encryptor,
  required Converter<List<int>, Uint8List> Function() unverifiedDecryptor,
  List<int>? aad,
}) async {
  final sealed = aead.encrypt(input, nonce: nonce, aad: aad);
  check('$label.encryptor().convert', encryptor().convert(input), sealed);
  check(
    '$label.encryptor() (stream)',
    await collect(chunked(input).transform(encryptor())),
    sealed,
  );
  final once = encryptor()..convert(input);
  checkThrows<StateError>(
      '$label.encryptor() used twice', () => once.convert(input));
  check('$label.unverifiedDecryptor().convert',
      unverifiedDecryptor().convert(sealed), input);
  check(
    '$label.unverifiedDecryptor() (stream)',
    await collect(chunked(sealed).transform(unverifiedDecryptor())),
    input,
  );
  final bad = Uint8List.fromList(sealed)..[sealed.length - 1] ^= 1;
  await checkThrowsAsync<AuthenticationException>(
    '$label.unverifiedDecryptor() (changed)',
    () => collect(chunked(bad).transform(unverifiedDecryptor())),
  );
}
