import 'dart:io';
import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/codecs.dart';
import 'package:cipherlib/hashlib.dart' show HashDigest, hkdf, pbkdf2;
import 'package:cipherlib/random.dart';

import 'harness.dart';

/// End-to-end flows an application writes with cipherlib.
Future<void> scenarios() async {
  _sealedEnvelope();
  _wrappedDataKey();
  await _passwordProtectedFile();
  await _encryptedBackup();
  _postQuantumKeyExchange();
  _hybridKeyExchange();
  _keyAgreement();
  _signedRelease();
  await _authenticatedUpload();
  _diskSectors();
  _requestBoundToId();
  _searchableColumn();
  _sensorFrames();
  _legacyBlowfish();
}

/// A message sealed for storage or transport: a random nonce, the cipher
/// text and the tag travel together as one base64 string.
void _sealedEnvelope() {
  section('Scenario: sealed envelope (XChaCha20-Poly1305)');
  final aead = XChaCha20Poly1305(randomBytes(32));
  final envelope = toBase64(aead.sealString(text));
  run('envelope', () => envelope);

  String open(String envelope) => aead.openString(fromBase64(envelope));

  check('open(envelope)', open(envelope), text);
  final raw = fromBase64(envelope)..[30] ^= 1;
  checkThrows<AuthenticationException>(
      'open(tampered)', () => open(toBase64(raw)));
  aead.dispose();
}

/// Envelope encryption: each record gets its own random data key, stored
/// wrapped with AES-KW under a long-lived master key beside the record.
/// Rotating the master key rewraps the data keys without touching the
/// records.
void _wrappedDataKey() {
  section('Scenario: data key wrapped with AES-KW + AES-256-GCM');
  final master = AES(randomBytes(32));
  final dataKey = randomBytes(32);
  final record = AES(dataKey).gcm().sealString(text, aad: aad);
  final stored = master.kw().wrap(dataKey);
  check('stored key: 40 bytes', stored.length, 40);

  final rotated = AES(randomBytes(32));
  final rewrapped = rotated.kw().wrap(master.kw().unwrap(stored));
  master.dispose();
  final opened =
      AES(rotated.kw().unwrap(rewrapped)).gcm().openString(record, aad: aad);
  check('record opened with the rewrapped key', opened, text);
  checkThrows<AuthenticationException>(
      'stored key under the new master', () => rotated.kw().unwrap(stored));
  rotated.dispose();
}

/// A file encrypted under a password: PBKDF2 derives the key, AES-GCM
/// streams the file through, and the salt and nonce are stored in front.
/// The reader keeps the decrypted file only when its stream ends cleanly,
/// which checks the tag.
Future<void> _passwordProtectedFile() async {
  section('Scenario: password-protected file (PBKDF2 + AES-GCM)');
  final dir = Directory.systemTemp.createTempSync('cipherlib_');
  try {
    final plain = File('${dir.path}/report.txt');
    final locked = File('${dir.path}/report.txt.enc');
    final content = List<int>.generate(50000, (i) => (i * 7) & 0xFF);
    plain.writeAsBytesSync(content);

    final salt = randomBytes(16);
    final nonce = randomBytes(12);
    final key = pbkdf2(toUtf8('correct horse'), salt, 1000, 32).bytes;

    final sink = locked.openWrite()
      ..add(salt)
      ..add(nonce);
    await sink.addStream(
        plain.openRead().transform(AES(key).gcm().encryptor(nonce: nonce)));
    await sink.close();

    final stored = locked.readAsBytesSync();
    final key2 =
        pbkdf2(toUtf8('correct horse'), stored.sublist(0, 16), 1000, 32).bytes;
    final gcm = AES(key2).gcm();
    final opened = await collect(locked
        .openRead(28)
        .transform(gcm.unverifiedDecryptor(nonce: stored.sublist(16, 28))));
    check('decrypted file', opened, content);

    stored[stored.length - 1] ^= 1;
    locked.writeAsBytesSync(stored);
    await checkThrowsAsync<AuthenticationException>(
      'decrypted file (changed)',
      () => collect(locked
          .openRead(28)
          .transform(gcm.unverifiedDecryptor(nonce: stored.sublist(16, 28)))),
    );
  } finally {
    dir.deleteSync(recursive: true);
  }
}

/// A backup too large for memory: the file pipes through the chunked
/// sealer straight into the encrypted file, and back through the opener,
/// which checks each 64 KiB chunk before it writes it.
Future<void> _encryptedBackup() async {
  section('Scenario: encrypted backup (XChaCha20-Poly1305 sealer and opener)');
  final dir = Directory.systemTemp.createTempSync('cipherlib_');
  try {
    final aead = XChaCha20Poly1305(randomBytes(32));
    final backup = File('${dir.path}/backup.tar');
    final sealed = File('${dir.path}/backup.tar.enc');
    final restored = File('${dir.path}/restored.tar');
    final content = List<int>.generate(200000, (i) => (i * 13) & 0xFF);
    backup.writeAsBytesSync(content);

    await backup
        .openRead()
        .transform(aead.sealer(aad: aad))
        .pipe(sealed.openWrite());
    await sealed
        .openRead()
        .transform(aead.opener(aad: aad))
        .pipe(restored.openWrite());
    check('restored backup', restored.readAsBytesSync(), content);

    final stored = sealed.readAsBytesSync()..[100000] ^= 1;
    sealed.writeAsBytesSync(stored);
    await checkThrowsAsync<AuthenticationException>(
      'restored backup (changed)',
      () => collect(sealed.openRead().transform(aead.opener(aad: aad))),
    );
    aead.dispose();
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
  final box =
      ChaCha20Poly1305(sent.sharedSecret.bytes).sealString(text, aad: aad);

  final secret = kem.decaps(recipient.decapsulationKey, sent.cipherText);
  final opened = ChaCha20Poly1305(secret.bytes).openString(box, aad: aad);
  check('opened with the decapsulated secret', opened, text);
}

/// Hybrid encryption to a recipient who stores only a 32-byte X-Wing seed:
/// the sender sends the KEM cipher text ahead of the box, and the recipient
/// decapsulates with the seed itself.
void _hybridKeyExchange() {
  section('Scenario: X-Wing hybrid key exchange + AES-256-GCM');
  const kem = XWing();
  final seed = randomBytes(kem.seedSize);
  final published = kem.keygen(seed: seed).encapsulationKey;

  final sent = kem.encaps(published);
  final box = AES(sent.sharedSecret.bytes).gcm().sealString(text, aad: aad);
  final message = [...sent.cipherText, ...box];

  final n = kem.cipherTextSize;
  final secret = kem.decaps(seed, message.sublist(0, n));
  final opened =
      AES(secret.bytes).gcm().openString(message.sublist(n), aad: aad);
  check('opened with the secret of the stored seed', opened, text);
}

/// Key agreement for one message: the sender makes a key pair for it,
/// agrees a secret with the recipient's public key, derives the key with
/// HKDF over both public keys, and sends its public key with the box.
/// A release signed with ECDSA on P-384 in DER, as X.509 tools write it:
/// the client keeps the publisher's public key pinned, and installs only a
/// file whose signature verifies under it.
void _signedRelease() {
  section('Scenario: signed release (ECDSA P-384, DER)');
  const ecdsa = ECDSA.p384(der: true);
  final publisher = ecdsa.keygen();
  final release = bytes(4000, 9);
  final signature = ecdsa.sign(publisher.privateKey, release);
  final download = {'file': release, 'sig': toBase64(signature)};

  final pinned = Uint8List.fromList(publisher.publicKey);
  bool install(Map<String, Object> d) => ecdsa.verify(
      pinned, d['file'] as List<int>, fromBase64(d['sig'] as String));
  check('a signed release installs', install(download), true);
  final changed = Uint8List.fromList(release)..[1234] ^= 1;
  check('a changed file does not',
      install({'file': changed, 'sig': download['sig']!}), false);
  final other = ecdsa.keygen();
  final forged = toBase64(ecdsa.sign(other.privateKey, release));
  check('a file signed by another key does not',
      install({'file': release, 'sig': forged}), false);
}

void _keyAgreement() {
  section('Scenario: X25519 key agreement + HKDF + XChaCha20-Poly1305');
  const x = X25519();
  final recipient = x.keygen();

  Uint8List keyFor(HashDigest secret, List<int> sender, List<int> to) =>
      hkdf(secret.bytes, info: [...sender, ...to]).bytes;

  final ephemeral = x.keygen();
  final sendKey = keyFor(
    x.sharedSecret(ephemeral.privateKey, recipient.publicKey),
    ephemeral.publicKey,
    recipient.publicKey,
  );
  final box = XChaCha20Poly1305(sendKey).sealString(text);
  final message = [...ephemeral.publicKey, ...box];

  final senderPublic = message.sublist(0, 32);
  final readKey = keyFor(
    x.sharedSecret(recipient.privateKey, senderPublic),
    senderPublic,
    recipient.publicKey,
  );
  final opened = XChaCha20Poly1305(readKey).openString(message.sublist(32));
  check('opened with the agreed key', opened, text);
}

/// A large upload encrypted while it streams, in the one-tag format other
/// programs read: the receiver decrypts as it goes, and keeps the result
/// only when the stream ends cleanly, which checks the tag.
Future<void> _authenticatedUpload() async {
  section('Scenario: authenticated upload (streamed ChaCha20-Poly1305)');
  final aead = ChaCha20Poly1305(randomBytes(32));
  final nonce = randomBytes(12);
  final upload = List<int>.generate(20000, (i) => i & 0xFF);

  final body = await collect(
      chunked(upload).transform(aead.encryptor(nonce: nonce, aad: aad)));
  final received = await collect(chunked(body)
      .transform(aead.unverifiedDecryptor(nonce: nonce, aad: aad)));
  check('decrypted upload', received, upload);

  final tampered = Uint8List.fromList(body)..[100] ^= 1;
  await checkThrowsAsync<AuthenticationException>(
    'tampered upload',
    () => collect(chunked(tampered)
        .transform(aead.unverifiedDecryptor(nonce: nonce, aad: aad))),
  );
}

/// Disk encryption: each 512-byte sector is encrypted with AES-XTS under its
/// own sector number, so any sector decrypts on its own.
void _diskSectors() {
  section('Scenario: disk sectors (AES-XTS)');
  final xts = AES.xts(randomBytes(64));
  final disk = List.generate(4, (s) => bytes(512, s));
  final encrypted = [
    for (var s = 0; s < disk.length; s++) xts.encrypt(disk[s], sector: s),
  ];
  check('sector 2 alone', xts.decrypt(encrypted[2], sector: 2), disk[2]);
  check(
    'same content, different sectors',
    toHex(xts.encrypt(disk[0], sector: 0)) ==
        toHex(xts.encrypt(disk[0], sector: 1)),
    false,
  );
}

/// A request body bound to its request ID: the ID is the associated data,
/// so a body replayed under another ID fails to open.
void _requestBoundToId() {
  section('Scenario: request bound to its ID (AES-GCM + AAD)');
  final gcm = AES(randomBytes(32)).gcm();
  final requestId = uuid.v4();
  run('request id', () => requestId);
  final body = gcm.sealString(text, aad: toUtf8(requestId));
  check(
    'opens under its ID',
    gcm.openString(body, aad: toUtf8(requestId)),
    text,
  );
  checkThrows<AuthenticationException>(
    'fails under another ID',
    () => gcm.open(body, aad: toUtf8(uuid.v4())),
  );
}

/// A searchable encrypted column: AES-SIV with no nonce gives the same
/// ciphertext for the same email, so the database finds a row by the
/// ciphertext of the email it looks for. The column name is the additional
/// data, so a value copied to another column fails to open. Equal
/// ciphertexts show equal emails, and nothing more.
void _searchableColumn() {
  section('Scenario: searchable encrypted column (AES-SIV, no nonce)');
  final siv = AES.siv(randomBytes(64), nonceSize: 0);
  final column = toUtf8('users.email');
  String seal(String email) =>
      toBase64(siv.encrypt(toUtf8(email), nonce: const [], aad: column));
  final rows = {
    seal('ada@example.com'): 1,
    seal('alan@example.com'): 2,
  };
  check('row found by its email', rows[seal('alan@example.com')], 2);
  check('no row for another email', rows[seal('grace@example.com')], null);
  final stored = fromBase64(rows.keys.first);
  check(
    'stored email opens',
    fromUtf8(siv.decrypt(stored, nonce: const [], aad: column)),
    'ada@example.com',
  );
  checkThrows<AuthenticationException>(
    'fails under another column',
    () => siv.decrypt(stored, nonce: const [], aad: toUtf8('users.name')),
  );
  siv.dispose();
}

/// Short radio frames from a sensor, as LoRaWAN sends them: a header, a
/// frame counter and the payload, then a 4-byte code, the start of the
/// AES-CMAC of the rest under the key the sensor shares with the server.
/// The server checks the code before it reads the payload.
void _sensorFrames() {
  section('Scenario: sensor frames with a 4-byte AES-CMAC code');
  final key = randomBytes(16);
  final sensor = AES(key).cmac(tagSize: 4);
  Uint8List frame(int counter, List<int> payload) {
    final body = [0x40, counter >>> 8, counter & 0xFF, ...payload];
    return Uint8List.fromList([...body, ...sensor.sign(body).bytes]);
  }

  final server = AES(key).cmac(tagSize: 4);
  List<int>? read(Uint8List frame) {
    final body = frame.sublist(0, frame.length - 4);
    if (!server.verify(frame.sublist(body.length), body)) return null;
    return body.sublist(3);
  }

  final sent = frame(7, [21, 5, 0x9C]);
  check('frame: 3 + 3 + 4 bytes', sent.length, 10);
  check('payload read', read(sent), [21, 5, 0x9C]);
  sent[4] ^= 1;
  check('changed frame refused', read(sent), null);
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
