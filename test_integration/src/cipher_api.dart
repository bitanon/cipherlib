import 'dart:convert';
import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';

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

/// Strings: code units by default, or any Encoding.
void _stringApi(String label, CipherPair pair) {
  final st = pair.encryptString(text);
  check('$label.encryptString', pair.decrypt(st), text.codeUnits);
  final su = pair.encryptString(text, utf8);
  check('$label.encryptString(utf8)', utf8.decode(pair.decrypt(su)), text);
  check(
    '$label.decryptString',
    pair.decryptString(String.fromCharCodes(st)),
    text.codeUnits,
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
