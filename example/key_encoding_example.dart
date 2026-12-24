import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';

void main() {
  // 1. A key pair is raw bytes: a 32-byte scalar and a 65-byte point
  const ecdsa = ECDSA.p256();
  final keys = ecdsa.keygen();

  // 2. Publish the public key as PEM: a SubjectPublicKeyInfo, which
  //    OpenSSL and every other library read
  final publicPem = ecdsa.publicKeyToPem(keys.publicKey);
  print(publicPem); // -----BEGIN PUBLIC KEY-----

  // 3. Keep the private key as PKCS #8, in a place only its owner reads
  final privatePem = ecdsa.privateKeyToPem(keys.privateKey);
  print(privatePem); // -----BEGIN PRIVATE KEY-----

  // 4. Read them back to the raw bytes that sign and verify take. A key is
  //    checked as it is read: one of another curve or algorithm, a point
  //    off the curve, or a public key that is not the private key's throws
  final privateKey = ecdsa.privateKeyFromPem(privatePem);
  final publicKey = ecdsa.publicKeyFromPem(publicPem);
  final message = toUtf8('Pay 100 to Bob');
  final signature = ecdsa.sign(privateKey, message);
  final ok = ecdsa.verify(publicKey, message, signature);
  print('${ecdsa.name}: the message verifies: $ok'); // true

  // 5. The older `EC PRIVATE KEY` form of SEC 1, which `openssl ec` and
  //    many tools still write, is read by the same call
  final sec1 = ecdsa.privateKeyToPem(keys.privateKey, sec1: true);
  final same = toHex(ecdsa.privateKeyFromPem(sec1)) == toHex(privateKey);
  print('  read from an EC PRIVATE KEY block: $same'); // true

  // 6. DER, the bytes inside a PEM block, for a certificate or a protocol
  final spki = ecdsa.publicKeyToDer(keys.publicKey);
  final pkcs8 = ecdsa.privateKeyToDer(keys.privateKey);
  print('  ${spki.length} bytes of SubjectPublicKeyInfo, '
      '${pkcs8.length} of PKCS #8');

  // 7. ECDH, Ed25519 and X25519 take the same calls
  const ed25519 = Ed25519();
  final signer = ed25519.keygen();
  print(ed25519.publicKeyToPem(signer.publicKey));
  const x25519 = X25519();
  final peer = x25519.keygen();
  final der = x25519.publicKeyToDer(peer.publicKey);
  print('X25519: a ${der.length}-byte SubjectPublicKeyInfo');

  // 8. A key of one algorithm is not read as another
  try {
    x25519.publicKeyFromPem(ed25519.publicKeyToPem(signer.publicKey));
  } on ArgumentError catch (e) {
    print('  refused: ${e.message}'); // not a key of X25519
  }
}
