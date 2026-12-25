import 'dart:convert';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/random.dart';

void main() {
  // A suite is three choices that both sides share
  const hpke = HPKE(
    kem: HPKEKEM.x25519,
    kdf: HPKEKDF.sha256,
    aead: HPKEAEAD.chacha20poly1305,
  );
  print(hpke.name);

  // 1. Bob makes a key pair and publishes the public key
  final bob = hpke.keygen();
  print('Bob publishes a public key of ${bob.publicKey.length} bytes');

  // 2. Alice seals a message to Bob's public key, and sends him both
  //    parts. The info binds the message to its use.
  final info = utf8.encode('example.com mail v1');
  final message = utf8.encode('hello Bob');
  final sealed = hpke.seal(bob.publicKey, message, info: info);
  print('Alice sends an encapsulated key of ${sealed.enc.length} bytes');
  print('  and a cipher text of ${sealed.cipherText.length} bytes');

  // 3. Bob opens it with his private key
  final opened = hpke.open(
    sealed.enc,
    bob.privateKey,
    sealed.cipherText,
    info: info,
  );
  print('Bob opens it: ${utf8.decode(opened)}'); // hello Bob

  // 4. Another info, another key or a changed byte opens nothing
  try {
    hpke.open(sealed.enc, bob.privateKey, sealed.cipherText);
  } on AuthenticationException {
    print('  without the info: refused');
  }

  // 5. For several messages, each side keeps a context. Alice sends `enc`
  //    once, and Bob opens the messages in the order she sealed them.
  final alice = hpke.sender(bob.publicKey, info: info);
  final first = alice.seal(utf8.encode('one'));
  final second = alice.seal(utf8.encode('two'), aad: [2]);

  final atBob = hpke.recipient(alice.enc, bob.privateKey, info: info);
  print('A context of several messages');
  try {
    atBob.open(second, aad: [2]);
  } on AuthenticationException {
    print('  the second message first: refused');
  }
  print('  the first: ${utf8.decode(atBob.open(first))}'); // one
  print('  the second: ${utf8.decode(atBob.open(second, aad: [2]))}'); // two

  // 6. Both sides can also derive the same secrets for other uses
  final a = alice.export(utf8.encode('session id'), 16);
  final b = atBob.export(utf8.encode('session id'), 16);
  print('  an exported secret: ${a.hex()}');
  print('  the same at Bob: ${a.isEqual(b)}'); // true

  alice.dispose();
  atBob.dispose();

  // 7. Anyone can seal to a public key. With a pre-shared key of 32 random
  //    bytes or more, a message also proves that its sender holds that key.
  final psk = randomBytes(32);
  final pskId = utf8.encode('key 7');
  final proven = hpke.seal(
    bob.publicKey,
    message,
    psk: psk,
    pskId: pskId,
  );
  final checked = hpke.open(
    proven.enc,
    bob.privateKey,
    proven.cipherText,
    psk: psk,
    pskId: pskId,
  );
  print('With a pre-shared key: ${utf8.decode(checked)}'); // hello Bob
  try {
    hpke.open(proven.enc, bob.privateKey, proven.cipherText);
  } on AuthenticationException {
    print('  without the key: refused');
  }
}
