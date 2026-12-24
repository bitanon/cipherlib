import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart' show keccak256, sha256;

void main() {
  // 1. ECDSA on secp256k1, the curve of Bitcoin and Ethereum. A signature
  //    is r then s, and its s is never above half the order (low-S)
  const ecdsa = ECDSA.secp256k1();
  final keys = ecdsa.keygen();
  final message = toUtf8('Pay 100 to Bob');
  final signature = ecdsa.sign(keys.privateKey, message);
  print('${ecdsa.name}, a ${signature.length}-byte signature');
  final ok = ecdsa.verify(keys.publicKey, message, signature);
  print('  the message verifies: $ok'); // true

  // 2. Bitcoin signs the double SHA-256 of a transaction, in DER, and
  //    takes only a low s: sign and verify the digest
  const bitcoin = ECDSA.secp256k1(der: true, lowS: true);
  final txid = sha256.convert(sha256.convert(message).bytes).bytes;
  final der = bitcoin.signDigest(keys.privateKey, txid);
  final okDer = bitcoin.verifyDigest(keys.publicKey, txid, der);
  print('Double SHA-256 in DER, ${der.length} bytes');
  print('  the digest verifies: $okDer'); // true

  // 3. Ethereum signs a Keccak-256 digest and sends no public key: the
  //    signature ends in a recovery id, which gives the key back
  const ethereum = ECDSA.secp256k1(lowS: true, recoverable: true);
  final digest = keccak256.convert(message).bytes;
  final withId = ethereum.signDigest(keys.privateKey, digest);
  final recovered = ethereum.recoverPublicKeyFromDigest(digest, withId)!;
  print('Keccak-256 with a recovery id of ${withId.last}');
  print('  the key is recovered: ${toHex(recovered) == toHex(keys.publicKey)}');
  // An address is the last 20 bytes of the Keccak-256 of x and y
  final address = keccak256.convert(recovered.sublist(1)).bytes.sublist(12);
  print('  address: 0x${toHex(address)}');

  // 4. Schnorr signatures of BIP 340, as in Bitcoin's Taproot: a public
  //    key is the x of the point alone, 32 bytes
  const schnorr = Schnorr();
  final xOnly = schnorr.publicKey(keys.privateKey);
  final sig = schnorr.sign(keys.privateKey, txid);
  print('${schnorr.name}, a ${xOnly.length}-byte public key');
  print('  the message verifies: ${schnorr.verify(xOnly, txid, sig)}'); // true

  // 5. ECDH on the same curve agrees on a secret, as on the NIST curves
  const ecdh = ECDH.secp256k1();
  final bob = ecdh.keygen();
  final atAlice = ecdh.sharedSecret(keys.privateKey, bob.publicKey);
  final atBob = ecdh.sharedSecret(bob.privateKey, keys.publicKey);
  print('${ecdh.name}, the same secret: ${atAlice.isEqual(atBob)}'); // true
}
