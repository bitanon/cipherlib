import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';

void main() {
  const ecdsa = ECDSA.p384();

  // 1. The signer makes a key pair once, keeps the private key secret,
  //    and publishes the public key
  final keys = ecdsa.keygen();

  // 2. The signer signs a message: 96 bytes, r then s
  final message = toUtf8('Pay 100 to Bob');
  final signature = ecdsa.sign(keys.privateKey, message);

  // 3. Anyone with the public key checks that the message comes from the
  //    signer, unchanged
  print(ecdsa.verify(keys.publicKey, message, signature)); // true

  // 4. A changed message fails, as does a changed signature
  final changed = toUtf8('Pay 900 to Bob');
  print(ecdsa.verify(keys.publicKey, changed, signature)); // false

  // 5. Where X.509, TLS or OpenSSL reads the signature, sign in DER
  const der = ECDSA.p384(der: true);
  final encoded = der.sign(keys.privateKey, message);
  print(der.verify(keys.publicKey, message, encoded)); // true
}
