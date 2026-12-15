import 'dart:io';
import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart' show pbkdf2;
import 'package:cipherlib/random.dart';

import 'harness.dart';

/// End-to-end flows an application writes with cipherlib.
Future<void> scenarios() async {
  _sealedEnvelope();
  await _passwordProtectedFile();
  _postQuantumKeyExchange();
  await _authenticatedUpload();
  _diskSectors();
  _requestBoundToId();
  _legacyBlowfish();
}

/// A message sealed for storage or transport: a random nonce, the cipher
/// text and the tag travel together as one base64 string.
void _sealedEnvelope() {
  section('Scenario: sealed envelope (XChaCha20-Poly1305)');
  final key = randomBytes(32);
  final sealed = XChaCha20(key).poly1305().sign(toUtf8(text));
  final envelope =
      toBase64([...sealed.iv, ...sealed.data, ...sealed.mac.bytes]);
  run('envelope', () => envelope);

  Uint8List open(String envelope) {
    final raw = fromBase64(envelope);
    final nonce = raw.sublist(0, 24);
    final body = raw.sublist(24, raw.length - 16);
    final tag = raw.sublist(raw.length - 16);
    return xchacha20poly1305(body, key, nonce: nonce, mac: tag).data;
  }

  check('open(envelope)', fromUtf8(open(envelope)), text);
  final raw = fromBase64(envelope)..[30] ^= 1;
  checkThrows<StateError>('open(tampered)', () => open(toBase64(raw)));
}

/// A file encrypted under a password: PBKDF2 derives the key, AES-GCM
/// streams the file through, and the salt and IV are stored in front.
Future<void> _passwordProtectedFile() async {
  section('Scenario: password-protected file (PBKDF2 + AES-GCM)');
  final dir = Directory.systemTemp.createTempSync('cipherlib_');
  try {
    final plain = File('${dir.path}/report.txt');
    final locked = File('${dir.path}/report.txt.enc');
    final content = List<int>.generate(50000, (i) => (i * 7) & 0xFF);
    plain.writeAsBytesSync(content);

    final salt = randomBytes(16);
    final iv = randomBytes(12);
    final key = pbkdf2(toUtf8('correct horse'), salt, 1000, 32).bytes;

    final sink = locked.openWrite()
      ..add(salt)
      ..add(iv);
    await sink.addStream(AES(key).gcm(iv).encryptor.bind(plain.openRead()));
    await sink.close();

    final stored = locked.readAsBytesSync();
    final key2 =
        pbkdf2(toUtf8('correct horse'), stored.sublist(0, 16), 1000, 32).bytes;
    final opened = await collect(AES(key2)
        .gcm(stored.sublist(16, 28))
        .decryptor
        .bind(locked.openRead(28)));
    check('decrypted file', opened, content);
  } finally {
    dir.deleteSync(recursive: true);
  }
}

/// Post-quantum key exchange: the recipient publishes an ML-KEM key, the
/// sender encapsulates a shared secret and seals a message under it.
void _postQuantumKeyExchange() {
  section('Scenario: ML-KEM key exchange + ChaCha20-Poly1305');
  final kem = MLKEM.kem768();
  final recipient = kem.keygen();

  final sent = kem.encaps(recipient.encapsulationKey);
  final message =
      chacha20poly1305(toUtf8(text), sent.sharedSecret.bytes, aad: aad);

  final secret = kem.decaps(recipient.decapsulationKey, sent.cipherText);
  final opened = chacha20poly1305(message.data, secret.bytes,
      nonce: message.iv, aad: aad, mac: message.mac.bytes);
  check('opened with the decapsulated secret', fromUtf8(opened.data), text);
}

/// A large upload sealed while it streams: the receiver checks the tag over
/// the stream before decrypting it.
Future<void> _authenticatedUpload() async {
  section('Scenario: authenticated upload (streamed ChaCha20-Poly1305)');
  final key = randomBytes(32);
  final nonce = randomBytes(12);
  final upload = List<int>.generate(20000, (i) => i & 0xFF);

  final sender = ChaCha20(key, nonce).poly1305().signStream(chunked(upload));
  final body = await collect(sender);
  final tag = (await sender.mac).bytes;

  final receiver = ChaCha20(key, nonce).poly1305();
  check('verifyStream', await receiver.verifyStream(chunked(body), tag), true);
  check(
      'decrypted upload', await collect(receiver.bind(chunked(body))), upload);
}

/// Disk encryption: each 512-byte sector is encrypted with AES-XTS under its
/// own sector number, so any sector decrypts on its own.
void _diskSectors() {
  section('Scenario: disk sectors (AES-XTS)');
  final key = randomBytes(64);
  final disk = List.generate(4, (s) => bytes(512, s));
  final encrypted = [
    for (var s = 0; s < disk.length; s++)
      AESInXTSMode.fromSector(key, Nonce64.int64(s)).encrypt(disk[s]),
  ];
  check(
    'sector 2 alone',
    AESInXTSMode.fromSector(key, Nonce64.int64(2)).decrypt(encrypted[2]),
    disk[2],
  );
  check('same content, different sectors',
      toHex(encrypted[0]) == toHex(encrypted[1]), false);
}

/// A request body bound to its request ID: the ID is the associated data,
/// so a body replayed under another ID fails to open.
void _requestBoundToId() {
  section('Scenario: request bound to its ID (AES-GCM + AAD)');
  final key = randomBytes(32);
  final iv = randomBytes(12);
  final requestId = uuid.v4();
  run('request id', () => requestId);
  final body = AES(key).gcm(iv, aad: toUtf8(requestId)).encryptString(text);
  check(
    'opens under its ID',
    fromUtf8(AES(key).gcm(iv, aad: toUtf8(requestId)).decrypt(body)),
    text,
  );
  checkThrows<StateError>(
    'fails under another ID',
    () => AES(key).gcm(iv, aad: toUtf8(uuid.v4())).decrypt(body),
  );
}

/// Data from an older system: Blowfish-CBC with PKCS#5 padding.
void _legacyBlowfish() {
  section('Scenario: legacy Blowfish-CBC / PKCS#5');
  final key = toUtf8('legacy-secret');
  final iv = fromHex('0102030405060708');
  final legacy = Blowfish(key).cbc(padding: Padding.pkcs5);
  final stored = toBase64(legacy.encryptString(text, iv: iv));
  check('decrypt stored record',
      legacy.decryptString(fromBase64(stored), iv: iv), text);
}
