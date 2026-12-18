// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// Every converter is a `Converter<List<int>, List<int>>`, so its stream
// pipes into an `IOSink`, a `StreamConsumer<List<int>>`: as
// `Converter<List<int>, Uint8List>`, `pipe` did not compile. Each pipe below
// calls the converter inline, so a converter typed back to `Uint8List`
// output fails to compile here. Its lists are still `Uint8List`s.

import 'dart:async';
import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/random.dart';
import 'package:test/test.dart';

import '../utils.dart';

/// A consumer of `List<int>` chunks, as an `IOSink` is.
final class _Consumer implements StreamConsumer<List<int>> {
  final chunks = <List<int>>[];
  bool closed = false;

  List<int> get bytes => [for (final c in chunks) ...c];

  @override
  Future<void> addStream(Stream<List<int>> stream) =>
      stream.forEach(chunks.add);

  @override
  Future<void> close() async => closed = true;
}

/// Pipes [input] through a converter into [out].
typedef _Pipe = Future<void> Function(
  Stream<List<int>> input,
  StreamConsumer<List<int>> out,
);

void main() {
  final k16 = randomBytes(16);
  final k32 = randomBytes(32);
  final iv8 = randomBytes(8);
  final iv16 = randomBytes(16);
  final n12 = randomBytes(12);
  final n24 = randomBytes(24);
  final aes = AES(k16);
  final xts = AES.xts(randomBytes(32));
  final blowfish = Blowfish(k16);
  final twofish = Twofish(k16);
  final chachaAead = ChaCha20Poly1305(k32);
  final original = ChaCha20Poly1305.original(k32);
  final xchachaAead = XChaCha20Poly1305(k32);

  // Each cipher's encrypting pipe, then its decrypting pipe
  final pipes = <String, (_Pipe, _Pipe)>{
    'AESECB': (
      (s, out) => s.transform(aes.ecb().encryptor()).pipe(out),
      (s, out) => s.transform(aes.ecb().decryptor()).pipe(out),
    ),
    'AESCBC': (
      (s, out) => s.transform(aes.cbc().encryptor(iv: iv16)).pipe(out),
      (s, out) => s.transform(aes.cbc().decryptor(iv: iv16)).pipe(out),
    ),
    'AESPCBC': (
      (s, out) => s.transform(aes.pcbc().encryptor(iv: iv16)).pipe(out),
      (s, out) => s.transform(aes.pcbc().decryptor(iv: iv16)).pipe(out),
    ),
    'AESIGE': (
      (s, out) => s.transform(aes.ige().encryptor(iv: iv16)).pipe(out),
      (s, out) => s.transform(aes.ige().decryptor(iv: iv16)).pipe(out),
    ),
    'AESCTR': (
      (s, out) => s.transform(aes.ctr().encryptor(iv: iv16)).pipe(out),
      (s, out) => s.transform(aes.ctr().decryptor(iv: iv16)).pipe(out),
    ),
    'AESCFB': (
      (s, out) => s.transform(aes.cfb8().encryptor(iv: iv16)).pipe(out),
      (s, out) => s.transform(aes.cfb8().decryptor(iv: iv16)).pipe(out),
    ),
    'AESOFB': (
      (s, out) => s.transform(aes.ofb64().encryptor(iv: iv16)).pipe(out),
      (s, out) => s.transform(aes.ofb64().decryptor(iv: iv16)).pipe(out),
    ),
    'AESXTS': (
      (s, out) => s.transform(xts.encryptor(tweak: iv16)).pipe(out),
      (s, out) => s.transform(xts.decryptor(tweak: iv16)).pipe(out),
    ),
    'AESGCM single tag': (
      (s, out) => s.transform(aes.gcm().encryptor(nonce: n12)).pipe(out),
      (s, out) =>
          s.transform(aes.gcm().unverifiedDecryptor(nonce: n12)).pipe(out),
    ),
    'AESGCM chunked': (
      (s, out) => s.transform(aes.gcm().sealer()).pipe(out),
      (s, out) => s.transform(aes.gcm().opener()).pipe(out),
    ),
    'AESCCM chunked': (
      (s, out) => s.transform(aes.ccm().sealer()).pipe(out),
      (s, out) => s.transform(aes.ccm().opener()).pipe(out),
    ),
    'AESGCMSIV chunked': (
      (s, out) => s.transform(aes.gcmSiv().sealer()).pipe(out),
      (s, out) => s.transform(aes.gcmSiv().opener()).pipe(out),
    ),
    'AESEAX single tag': (
      (s, out) => s.transform(aes.eax().encryptor(nonce: iv16)).pipe(out),
      (s, out) =>
          s.transform(aes.eax().unverifiedDecryptor(nonce: iv16)).pipe(out),
    ),
    'AESEAX chunked': (
      (s, out) => s.transform(aes.eax().sealer()).pipe(out),
      (s, out) => s.transform(aes.eax().opener()).pipe(out),
    ),
    'AESOCB chunked': (
      (s, out) => s.transform(aes.ocb().sealer()).pipe(out),
      (s, out) => s.transform(aes.ocb().opener()).pipe(out),
    ),
    'BlowfishECB': (
      (s, out) => s.transform(blowfish.ecb().encryptor()).pipe(out),
      (s, out) => s.transform(blowfish.ecb().decryptor()).pipe(out),
    ),
    'BlowfishCBC': (
      (s, out) => s.transform(blowfish.cbc().encryptor(iv: iv8)).pipe(out),
      (s, out) => s.transform(blowfish.cbc().decryptor(iv: iv8)).pipe(out),
    ),
    'BlowfishCTR': (
      (s, out) => s.transform(blowfish.ctr().encryptor(iv: iv8)).pipe(out),
      (s, out) => s.transform(blowfish.ctr().decryptor(iv: iv8)).pipe(out),
    ),
    'TwofishECB': (
      (s, out) => s.transform(twofish.ecb().encryptor()).pipe(out),
      (s, out) => s.transform(twofish.ecb().decryptor()).pipe(out),
    ),
    'TwofishCBC': (
      (s, out) => s.transform(twofish.cbc().encryptor(iv: iv16)).pipe(out),
      (s, out) => s.transform(twofish.cbc().decryptor(iv: iv16)).pipe(out),
    ),
    'TwofishCTR': (
      (s, out) => s.transform(twofish.ctr().encryptor(iv: iv16)).pipe(out),
      (s, out) => s.transform(twofish.ctr().decryptor(iv: iv16)).pipe(out),
    ),
    'ChaCha20': (
      (s, out) => s.transform(ChaCha20(k32).encryptor(nonce: n12)).pipe(out),
      (s, out) => s.transform(ChaCha20(k32).decryptor(nonce: n12)).pipe(out),
    ),
    'XChaCha20': (
      (s, out) => s.transform(XChaCha20(k32).encryptor(nonce: n24)).pipe(out),
      (s, out) => s.transform(XChaCha20(k32).decryptor(nonce: n24)).pipe(out),
    ),
    'Salsa20': (
      (s, out) => s.transform(Salsa20(k32).encryptor(nonce: iv8)).pipe(out),
      (s, out) => s.transform(Salsa20(k32).decryptor(nonce: iv8)).pipe(out),
    ),
    'XSalsa20': (
      (s, out) => s.transform(XSalsa20(k32).encryptor(nonce: n24)).pipe(out),
      (s, out) => s.transform(XSalsa20(k32).decryptor(nonce: n24)).pipe(out),
    ),
    'XOR': (
      (s, out) => s.transform(XOR(k16).encryptor()).pipe(out),
      (s, out) => s.transform(XOR(k16).decryptor()).pipe(out),
    ),
    'ChaCha20Poly1305 single tag': (
      (s, out) => s.transform(chachaAead.encryptor(nonce: n12)).pipe(out),
      (s, out) =>
          s.transform(chachaAead.unverifiedDecryptor(nonce: n12)).pipe(out),
    ),
    'ChaCha20Poly1305.original single tag': (
      (s, out) => s.transform(original.encryptor(nonce: iv8)).pipe(out),
      (s, out) =>
          s.transform(original.unverifiedDecryptor(nonce: iv8)).pipe(out),
    ),
    'ChaCha20Poly1305 chunked': (
      (s, out) => s.transform(chachaAead.sealer()).pipe(out),
      (s, out) => s.transform(chachaAead.opener()).pipe(out),
    ),
    'XChaCha20Poly1305 single tag': (
      (s, out) => s.transform(xchachaAead.encryptor(nonce: n24)).pipe(out),
      (s, out) =>
          s.transform(xchachaAead.unverifiedDecryptor(nonce: n24)).pipe(out),
    ),
    'XChaCha20Poly1305 chunked': (
      (s, out) => s.transform(xchachaAead.sealer()).pipe(out),
      (s, out) => s.transform(xchachaAead.opener()).pipe(out),
    ),
    'XSalsa20Poly1305 chunked': (
      (s, out) => s.transform(XSalsa20Poly1305(k32).sealer()).pipe(out),
      (s, out) => s.transform(XSalsa20Poly1305(k32).opener()).pipe(out),
    ),
  };

  group('Converter output', () {
    final message = randomBytes(1000);
    pipes.forEach((name, pipe) {
      final (encrypt, decrypt) = pipe;
      test('$name pipes Uint8List chunks into a List<int> consumer', () async {
        final sealed = _Consumer();
        await encrypt(Stream.fromIterable(chunked(message, [100])), sealed);
        expect(sealed.closed, isTrue);
        expect(sealed.chunks, isNotEmpty);
        expect(sealed.chunks, everyElement(isA<Uint8List>()));
        final opened = _Consumer();
        await decrypt(Stream.fromIterable(chunked(sealed.bytes, [77])), opened);
        expect(opened.closed, isTrue);
        expect(opened.chunks, everyElement(isA<Uint8List>()));
        expect(opened.bytes, equals(message));
      });
    });

    test('convert gives a Uint8List', () {
      // The two converter classes: CipherConverter and XOR's own
      expect(aes.cbc().encryptor(iv: iv16).convert(message), isA<Uint8List>());
      expect(chachaAead.sealer().convert(message), isA<Uint8List>());
      expect(XOR(k16).encryptor().convert(message), isA<Uint8List>());
    });
  });
}
