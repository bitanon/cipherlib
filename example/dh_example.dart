import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/hashlib.dart' show hkdf;

void main() {
  // The 3072-bit group that TLS 1.3 names ffdhe3072
  const dh = DH.ffdhe3072();

  // 1. Alice and Bob each make a key pair in the group, and send each
  //    other only the public key
  final alice = dh.keygen();
  final bob = dh.keygen();

  // 2. Each side checks that the other's public key is in the group and
  //    raises it to its own private key: both get the same secret
  final atAlice = dh.sharedSecret(alice.privateKey, bob.publicKey);
  final atBob = dh.sharedSecret(bob.privateKey, alice.publicKey);

  // 3. HKDF turns the secret into an AES-256 key, over both public keys
  final info = [...alice.publicKey, ...bob.publicKey];
  final aliceKey = hkdf(atAlice.bytes, info: info).bytes;
  final bobKey = hkdf(atBob.bytes, info: info).bytes;

  // 4. Now only Bob can read what Alice sends him
  final box = AES(aliceKey).gcm().sealString('hello Bob');
  print(AES(bobKey).gcm().openString(box)); // hello Bob

  // 5. The MODP groups of SSH and IKE take the same calls
  const group14 = DH.modp2048();
  final carol = group14.keygen();
  final dave = group14.keygen();
  final atCarol = group14.sharedSecret(carol.privateKey, dave.publicKey);
  final atDave = group14.sharedSecret(dave.privateKey, carol.publicKey);
  print('${group14.name}, a ${atCarol.length}-byte secret');
  print('  both sides agree: ${atCarol.isEqual(atDave)}'); // true
}
