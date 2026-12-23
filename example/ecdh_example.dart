import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/hashlib.dart' show hkdf;

void main() {
  const ecdh = ECDH.p384();

  // 1. Alice and Bob each make a key pair on the curve P-384, and send
  //    each other only the public key
  final alice = ecdh.keygen();
  final bob = ecdh.keygen();

  // 2. Each side checks that the other's public key is on the curve and
  //    combines it with its own private key: both get the same secret
  final atAlice = ecdh.sharedSecret(alice.privateKey, bob.publicKey);
  final atBob = ecdh.sharedSecret(bob.privateKey, alice.publicKey);

  // 3. HKDF turns the secret into an AES-256 key, over both public keys
  final info = [...alice.publicKey, ...bob.publicKey];
  final aliceKey = hkdf(atAlice.bytes, info: info).bytes;
  final bobKey = hkdf(atBob.bytes, info: info).bytes;

  // 4. Now only Bob can read what Alice sends him
  final box = AES(aliceKey).gcm().sealString('hello Bob');
  print(AES(bobKey).gcm().openString(box)); // hello Bob

  // 5. P-256 and P-521 take the same calls, each with keys of its own curve
  for (final curve in const [ECDH.p256(), ECDH.p521()]) {
    final carol = curve.keygen();
    final dave = curve.keygen();
    final atCarol = curve.sharedSecret(carol.privateKey, dave.publicKey);
    final atDave = curve.sharedSecret(dave.privateKey, carol.publicKey);
    final same = atCarol.isEqual(atDave);
    print('${curve.name}, a ${atCarol.length}-byte secret');
    print('  both sides agree: $same'); // true
  }
}
