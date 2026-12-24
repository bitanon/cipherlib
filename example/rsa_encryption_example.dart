import 'dart:convert';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/hashlib.dart' show sha256;
import 'package:cipherlib/random.dart';

void main() {
  // 1. The receiver makes a key pair once, and publishes the public key
  final keys = RSA.keygen(bits: 2048);
  final publicKey = RSAPublicKey.fromPem(keys.publicKey.toPem());

  // 2. RSAES-OAEP carries a short message, so the sender encrypts the data
  //    with an AEAD under a new key, and that key with RSA
  const oaep = RSAOAEP(sha256);
  print('${oaep.name}: up to ${oaep.maxMessageSize(publicKey)} bytes');
  final dataKey = randomBytes(32);
  final sealed = ChaCha20Poly1305(dataKey).seal(utf8.encode('Hello, RSA!'));
  // the label ties the key to its use; it is not secret and not sent
  final label = utf8.encode('example.com/mail/v1');
  final wrapped = oaep.encrypt(publicKey, dataKey, label: label);
  print('  a wrapped key of ${wrapped.length} bytes');

  // 3. The receiver opens the key, then the data
  final opened = oaep.decrypt(keys.privateKey, wrapped, label: label);
  print('  ${utf8.decode(ChaCha20Poly1305(opened).open(sealed))}');

  // 4. A changed ciphertext, or another label, fails with one error
  try {
    oaep.decrypt(keys.privateKey, wrapped);
  } on AuthenticationException {
    print('  without the label: refused');
  }

  // 5. RSA-KEM sends a random number and derives the key from it: there
  //    is no padding to check, and the sender does not pick the key
  const kem = RSAKEM(sha256);
  final sent = kem.encaps(publicKey);
  final secret = kem.decaps(keys.privateKey, sent.cipherText);
  print('${kem.name}: a secret of ${secret.length} bytes');
  print('  both sides agree: ${secret.isEqual(sent.sharedSecret)}'); // true

  // 6. Zero the secrets of the private key when it is no longer needed
  keys.privateKey.dispose();
}
