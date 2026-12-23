import 'dart:typed_data';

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
  print('${ecdsa.name}, a ${signature.length}-byte signature');

  // 3. Anyone with the public key checks that the message comes from the
  //    signer, unchanged
  final ok = ecdsa.verify(keys.publicKey, message, signature);
  print('  the message verifies: $ok'); // true

  // 4. A changed message fails, as does a changed signature
  final changed = toUtf8('Pay 900 to Bob');
  final forged = ecdsa.verify(keys.publicKey, changed, signature);
  print('  a changed message verifies: $forged'); // false
  final flipped = Uint8List.fromList(signature)..[0] ^= 1;
  final broken = ecdsa.verify(keys.publicKey, message, flipped);
  print('  a changed signature verifies: $broken'); // false

  // 5. Where X.509, TLS or OpenSSL reads the signature, sign in DER
  const der = ECDSA.p384(der: true);
  final encoded = der.sign(keys.privateKey, message);
  print('DER, a ${encoded.length}-byte signature');
  final okDer = der.verify(keys.publicKey, message, encoded);
  print('  the message verifies: $okDer'); // true

  // 6. P-256 with SHA-256 (ES256 in JOSE and WebAuthn) and P-521 with
  //    SHA-512 take the same calls, each with keys of its own curve
  for (final curve in const [ECDSA.p256(), ECDSA.p521()]) {
    final pair = curve.keygen();
    final sig = curve.sign(pair.privateKey, message);
    final good = curve.verify(pair.publicKey, message, sig);
    print('${curve.name}, a ${sig.length}-byte signature');
    print('  the message verifies: $good'); // true
  }
}
