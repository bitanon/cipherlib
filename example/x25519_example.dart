import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/hashlib.dart' show hkdf;

void main() {
  const x25519 = X25519();

  // Alice and Bob each make a key pair and send the public key to the other
  final alice = x25519.keygen();
  final bob = x25519.keygen();

  // Each combines their private key with the other's public key
  final atAlice = x25519.sharedSecret(alice.privateKey, bob.publicKey);
  final atBob = x25519.sharedSecret(bob.privateKey, alice.publicKey);

  // Compare with isEqual; never print or log a secret
  print(x25519.name);
  print('match : ${atAlice.isEqual(atBob)}');

  // Derive the key of a cipher with HKDF, over both public keys
  final info = [...alice.publicKey, ...bob.publicKey];
  final aliceKey = hkdf(atAlice.bytes, info: info).bytes;
  final bobKey = hkdf(atBob.bytes, info: info).bytes;

  final box = XChaCha20Poly1305(aliceKey).sealString('hello Bob');
  print('opened: ${XChaCha20Poly1305(bobKey).openString(box)}');
}
