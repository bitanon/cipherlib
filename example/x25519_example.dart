import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/hashlib.dart' show hkdf;

void main() {
  const x25519 = X25519();

  // 1. Alice and Bob each make a key pair, and send each other only the
  //    public key
  final alice = x25519.keygen();
  final bob = x25519.keygen();

  // 2. Each side combines its own private key with the other's public
  //    key, and both get the same secret
  final atAlice = x25519.sharedSecret(alice.privateKey, bob.publicKey);
  final atBob = x25519.sharedSecret(bob.privateKey, alice.publicKey);

  // 3. HKDF turns the secret into a cipher key, over both public keys
  final info = [...alice.publicKey, ...bob.publicKey];
  final aliceKey = hkdf(atAlice.bytes, info: info).bytes;
  final bobKey = hkdf(atBob.bytes, info: info).bytes;

  // 4. Now only Bob can read what Alice sends him
  final box = XChaCha20Poly1305(aliceKey).sealString('hello Bob');
  print(XChaCha20Poly1305(bobKey).openString(box)); // hello Bob
}
