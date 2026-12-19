// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';

Future<void> main() async {
  // Demo only: fixed keys and nonces keep the output the same on every run.
  // For real data: keys from randomBytes, and seal, which picks the nonce.
  final key = List.generate(32, (i) => i);
  final message = toUtf8('Meet me at dawn');

  print('A message encrypted with XChaCha20-Poly1305');
  final box = XChaCha20Poly1305(key);
  final nonce = List.generate(24, (i) => 0x40 + i);
  final encrypted = box.encrypt(message, nonce: nonce);
  print('  encrypted  ${_hex(encrypted)}');
  print('  decrypted  ${fromUtf8(box.decrypt(encrypted, nonce: nonce))}');
  encrypted[0] ^= 1;
  try {
    box.decrypt(encrypted, nonce: nonce);
  } on AuthenticationException {
    print('  changed    rejected before any byte is returned');
  }
  box.dispose();
  print('');

  print('The same message with AES');
  final aes = AES(key);
  final iv = List.generate(12, (i) => 0x60 + i);
  print('  gcm        ${_hex(aes.gcm().encrypt(message, nonce: iv))}');
  print('  gcm-siv    ${_hex(aes.gcmSiv().encrypt(message, nonce: iv))}');
  final cbc = aes.cbc().encrypt(message, iv: List.generate(16, (i) => i));
  print('  cbc        ${_hex(cbc)}  (no tag)');
  print('');

  print('A large file, sealed and checked in chunks');
  final data = List.generate(200 * 1024, (i) => i & 0xFF);
  final chunks = [
    for (int i = 0; i < data.length; i += 65536)
      data.sublist(i, i + 65536 < data.length ? i + 65536 : data.length),
  ];
  final gcm = aes.gcm();
  final stream = await Stream.fromIterable(chunks)
      .transform(gcm.sealer())
      .expand((chunk) => chunk)
      .toList();
  final back = gcm.opener().convert(stream);
  print('  sealer     ${data.length} bytes -> ${stream.length} bytes');
  print('  opener     ${toHex(back) == toHex(data)}');
  aes.dispose();
  print('');

  print('A shared key agreed with ML-KEM-768');
  final kem = MLKEM.kem768();
  final alice = kem.keygen(seed: List.generate(64, (i) => i));
  final bob = kem.encaps(alice.encapsulationKey);
  final secret = kem.decaps(alice.decapsulationKey, bob.cipherText);
  print('  public key ${alice.encapsulationKey.length} bytes');
  print('  ciphertext ${bob.cipherText.length} bytes');
  print('  same key   ${secret.isEqual(bob.sharedSecret)}');
  print('');

  print('A message signed with Ed25519');
  const ed = Ed25519();
  final signer = ed.keygen(seed: List.generate(32, (i) => 0xA0 + i));
  final signature = ed.sign(signer.privateKey, message);
  final changed = [...message]..[0] ^= 1;
  print('  signature  ${signature.length} bytes');
  print('  verified   ${ed.verify(signer.publicKey, message, signature)}');
  print('  changed    ${ed.verify(signer.publicKey, changed, signature)}');
}

/// The [bytes] in hex, 16 bytes a line, each line after the first lined up
/// under the first.
String _hex(List<int> bytes) {
  final hex = toHex(bytes);
  return [
    for (int i = 0; i < hex.length; i += 32)
      hex.substring(i, i + 32 < hex.length ? i + 32 : hex.length),
  ].join('\n${' ' * 13}');
}
