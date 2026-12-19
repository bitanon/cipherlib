// Cipherlib examples: authenticated encryption, tamper detection, and
// post-quantum key exchange.
//
// Each AEAD example encrypts a short message, decrypts it back, and verifies
// the round-trip. The tamper example shows how a modified ciphertext is
// rejected, and the ML-KEM example performs a post-quantum key exchange.
//
// Run with: dart run example/cipherlib_example.dart

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/random.dart';

void main() {
  mlkemExample();
  xchacha20Poly1305Example();
  aesGcmExample();
  chacha20Poly1305Example();
  tamperedMessageExample();
}

// ML-KEM (FIPS 203) post-quantum key encapsulation: Alice publishes an
// encapsulation key; Bob derives a shared secret and a ciphertext from it;
// Alice recovers the same secret from that ciphertext.
void mlkemExample() {
  print('----- ML-KEM-768 (post-quantum key exchange) -----');
  final kem = MLKEM.kem768();

  final alice = kem.keygen(); // Alice's key pair
  final bob = kem.encaps(alice.encapsulationKey); // Bob encapsulates a secret
  final shared = kem.decaps(alice.decapsulationKey, bob.cipherText);

  print('   Bob: ${bob.sharedSecret.hex()}');
  print(' Alice: ${shared.hex()}');
  // isEqual scans equal-length byte lists without stopping at a mismatch.
  print(' Match: ${shared.isEqual(bob.sharedSecret)}');
  print('');
}

// AES-256-GCM via the object API: the AES object holds the key, and seal
// draws a fresh nonce for every message. The choice where a standard or the
// other side requires AES.
void aesGcmExample() {
  print('----- AES-256-GCM (where AES is required) -----');
  final text = 'A practical message payload';
  final key = randomBytes(32); // 256-bit key
  final aad = toUtf8('request-id=42'); // authenticated, but not encrypted

  final aes = AES(key);
  final gcm = aes.gcm();
  final sealed = gcm.seal(toUtf8(text), aad: aad); // nonce, ciphertext, tag
  final opened = gcm.open(sealed, aad: aad);

  print('   Key: ${toHex(key)}');
  print(' Nonce: ${toHex(sealed.sublist(0, gcm.nonceSize))}');
  print('   AAD: ${fromUtf8(aad)}');
  print('Sealed: ${toHex(sealed)}');
  print(' Plain: ${fromUtf8(opened)}');
  print(' Match: ${fromUtf8(opened) == text}');
  print('');
  aes.dispose();
}

// ChaCha20-Poly1305 with a nonce the protocol fixes: encryptDetached returns
// the ciphertext and the authentication tag apart.
void chacha20Poly1305Example() {
  print('----- ChaCha20-Poly1305 (mobile/network friendly) -----');
  final text = 'Hide me with ChaCha20';
  final key = randomBytes(32);
  final nonce = randomBytes(12); // fresh per message; never reuse (key, nonce)
  final aad = toUtf8('content-type:text');

  final aead = ChaCha20Poly1305(key);
  final sealed = aead.encryptDetached(toUtf8(text), nonce: nonce, aad: aad);
  // Decrypt by passing the tag back in via `tag:`; a mismatch throws.
  final opened = aead.decrypt(
    sealed.cipherText,
    nonce: nonce,
    aad: aad,
    tag: sealed.tag,
  );

  print('  Text: $text');
  print('   Key: ${toHex(key)}');
  print(' Nonce: ${toHex(nonce)}');
  print('Cipher: ${toHex(sealed.cipherText)}');
  print('   Tag: ${toHex(sealed.tag)}');
  print(' Plain: ${fromUtf8(opened)}');
  print(' Match: ${fromUtf8(opened) == text}');
  print('');
  aead.dispose();
}

// XChaCha20-Poly1305 takes a 24-byte nonce, large enough to choose at random
// for every message: sealString draws one and puts it in front of the
// ciphertext and the tag. The cipher to start with.
void xchacha20Poly1305Example() {
  print('----- XChaCha20-Poly1305 (recommended for most apps) -----');
  final text = 'Hide me!';
  final key = randomBytes(32);
  final aad = toUtf8('demo-aad');

  final aead = XChaCha20Poly1305(key);
  final sealed = aead.sealString(text, aad: aad);
  final opened = aead.openString(sealed, aad: aad);

  print('  Text: $text');
  print('   Key: ${toHex(key)}');
  print('Sealed: ${toHex(sealed)}');
  print(' Plain: $opened');
  print(' Match: ${opened == text}');
  print('');
  aead.dispose();
}

// Flipping a single tag bit makes decryption fail: authenticated ciphers
// reject tampered input instead of returning corrupted plaintext.
void tamperedMessageExample() {
  print('----- Tamper detection -----');
  final aead = XChaCha20Poly1305(randomBytes(32));
  final sealed = aead.seal(toUtf8('integrity protected'));
  sealed[sealed.length - 1] ^= 0xff; // the tag is last

  try {
    aead.open(sealed);
    print('Unexpected: tampered message accepted');
  } on AuthenticationException catch (e) {
    print('Rejected tampered message: ${e.message}');
  }
  print('');
  aead.dispose();
}
