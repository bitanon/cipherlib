import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/hashlib.dart' show hkdf;

void main() {
  // FrodoKEM-976 with its matrix from AES-128, security category 3
  final kem = FrodoKEM.aes976();

  // 1. Alice makes a key pair and publishes the encapsulation key
  final alice = kem.keygen();

  // 2. Bob makes a shared secret and a cipher text from Alice's
  //    encapsulation key, and sends her the cipher text
  final bob = kem.encaps(alice.encapsulationKey);

  // 3. Alice gets the same secret from the cipher text
  final atAlice = kem.decaps(alice.decapsulationKey, bob.cipherText);
  print(atAlice.isEqual(bob.sharedSecret)); // true

  // 4. The secret is 24 bytes: derive the 32-byte key of a cipher from it
  final info = 'FrodoKEM example'.codeUnits;
  final atBobKey = hkdf(bob.sharedSecret.bytes, info: info, keyLength: 32);
  final atAliceKey = hkdf(atAlice.bytes, info: info, keyLength: 32);
  final box = XChaCha20Poly1305(atBobKey.bytes).sealString('hi Alice');
  print(XChaCha20Poly1305(atAliceKey.bytes).openString(box)); // hi Alice

  // The sizes: 15632, 31296 and 15792 bytes
  print(kem.encapsulationKeySize);
  print(kem.decapsulationKeySize);
  print(kem.cipherTextSize);
}
