// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

part of '../../hpke.dart';

/// `psk_id_hash`, the label of the extract of the id of a pre-shared key
const _pskIdHash = [
  0x70, 0x73, 0x6b, 0x5f, 0x69, 0x64, //
  0x5f, 0x68, 0x61, 0x73, 0x68,
];

/// `info_hash`, the label of the extract of the info
const _infoHash = [0x69, 0x6e, 0x66, 0x6f, 0x5f, 0x68, 0x61, 0x73, 0x68];

/// `secret`, the label of the extract of the shared secret
const _secret = [0x73, 0x65, 0x63, 0x72, 0x65, 0x74];

/// `key`, the label of the expand to the AEAD key
const _key = [0x6b, 0x65, 0x79];

/// `base_nonce`, the label of the expand to the base nonce
const _baseNonce = [
  0x62, 0x61, 0x73, 0x65, 0x5f, //
  0x6e, 0x6f, 0x6e, 0x63, 0x65,
];

/// `exp`, the label of the expand to the exporter secret
const _exp = [0x65, 0x78, 0x70];

/// `sec`, the label of the expand to an exported secret
const _sec = [0x73, 0x65, 0x63];

/// The AEAD of a context under its key: the cipher a [HPKEAEAD] makes.
abstract class _AeadKey {
  /// Seal(key, nonce, aad, pt) of RFC 9180, section 4: the cipher text,
  /// then its tag.
  Uint8List seal(List<int> message, Uint8List nonce, List<int>? aad);

  /// Open(key, nonce, aad, ct).
  ///
  /// Throws [AuthenticationException] if the tag does not match.
  Uint8List open(List<int> cipherText, Uint8List nonce, List<int>? aad);

  /// Zeroes the key.
  void dispose();
}

/// AES-128-GCM and AES-256-GCM, by the length of the key
final class _GcmKey implements _AeadKey {
  _GcmKey(Uint8List key) : this._(AES(key));

  _GcmKey._(this._aes) : _gcm = _aes.gcm();

  final AES _aes;
  final AESGCM _gcm;

  @override
  Uint8List seal(List<int> message, Uint8List nonce, List<int>? aad) =>
      _gcm.encrypt(message, nonce: nonce, aad: aad);

  @override
  Uint8List open(List<int> cipherText, Uint8List nonce, List<int>? aad) =>
      _gcm.decrypt(cipherText, nonce: nonce, aad: aad);

  @override
  void dispose() => _aes.dispose();
}

/// ChaCha20-Poly1305 of RFC 8439
final class _ChaChaKey implements _AeadKey {
  _ChaChaKey(Uint8List key) : _cipher = ChaCha20Poly1305(key);

  final ChaCha20Poly1305 _cipher;

  @override
  Uint8List seal(List<int> message, Uint8List nonce, List<int>? aad) =>
      _cipher.encrypt(message, nonce: nonce, aad: aad);

  @override
  Uint8List open(List<int> cipherText, Uint8List nonce, List<int>? aad) =>
      _cipher.decrypt(cipherText, nonce: nonce, aad: aad);

  @override
  void dispose() => _cipher.dispose();
}

/// The state of a context of RFC 9180, section 5.2, which [HPKESender] and
/// [HPKERecipient] share: the AEAD under its key, the base nonce, the
/// message counter and the exporter secret.
final class _Context {
  _Context(this.mac, this.suite, this.cipher, this.base, this.exporter);

  /// The KDF of the suite
  final HMAC mac;

  /// The suite id: `HPKE`, then the ids of the KEM, the KDF and the AEAD
  final Uint8List suite;

  /// The AEAD under its key, or `null` in an export-only suite
  final _AeadKey? cipher;

  /// The base nonce, 12 bytes
  final Uint8List base;

  /// The exporter secret, Nh bytes
  final Uint8List exporter;

  /// The number of messages so far: 12 bytes, big-endian
  final Uint8List seq = Uint8List(12);

  /// The nonce of the message under way
  final Uint8List nonce = Uint8List(12);

  /// 1 after [dispose]
  int disposed = 0;

  /// ComputeNonce(seq) of section 5.2 into [nonce]: the base nonce XORed
  /// with the message counter.
  ///
  /// Throws [StateError] after [dispose], or when the counter is at its
  /// last value, 2^96 - 1, which no message takes; and
  /// [UnsupportedError] in an export-only suite.
  ///
  /// No index here needs a check: [seq] and [nonce] are made 12 bytes long
  /// above, and with a cipher the [base] nonce is the 12 bytes that
  /// [_schedule] expands.
  @pragma('vm:unsafe:no-bounds-checks')
  _AeadKey next() {
    if (disposed != 0) disposedError();
    final c = cipher;
    if (c == null) _exportOnly();
    final s = seq, n = nonce, b = base;
    final int s0 = s[0], s1 = s[1], s2 = s[2], s3 = s[3];
    final int s4 = s[4], s5 = s[5], s6 = s[6], s7 = s[7];
    final int s8 = s[8], s9 = s[9], s10 = s[10], s11 = s[11];
    n[0] = b[0] ^ s0;
    n[1] = b[1] ^ s1;
    n[2] = b[2] ^ s2;
    n[3] = b[3] ^ s3;
    n[4] = b[4] ^ s4;
    n[5] = b[5] ^ s5;
    n[6] = b[6] ^ s6;
    n[7] = b[7] ^ s7;
    n[8] = b[8] ^ s8;
    n[9] = b[9] ^ s9;
    n[10] = b[10] ^ s10;
    n[11] = b[11] ^ s11;
    if ((s0 & s1 & s2 & s3 & s4 & s5 & s6 & s7 & s8 & s9 & s10 & s11) == 0xFF) {
      _limitReached();
    }
    return c;
  }

  /// IncrementSeq() of section 5.2, after a message is sealed or opened.
  ///
  /// [seq] is made 12 bytes long above, so no index needs a check.
  @pragma('vm:unsafe:no-bounds-checks')
  void increment() {
    for (int i = 11; i >= 0; --i) {
      final int v = (seq[i] + 1) & 0xFF;
      seq[i] = v;
      if (v != 0) break;
    }
  }

  Uint8List seal(List<int> message, List<int>? aad) {
    final out = next().seal(message, nonce, aad);
    increment();
    return out;
  }

  Uint8List open(List<int> cipherText, List<int>? aad) {
    final out = next().open(cipherText, nonce, aad);
    increment();
    return out;
  }

  /// Context.Export(exporter_context, L) of section 5.3.
  HashDigest export(List<int> context, int length) {
    if (disposed != 0) disposedError();
    final int max = 255 * exporter.length;
    if (length < 1 || length > max) {
      throw RangeError.range(length, 1, max, 'length');
    }
    return HashDigest(_labeledExpand(
        mac, suite, exporter, _sec, toUint8List(context), length));
  }

  void dispose() {
    disposed = 1;
    cipher?.dispose();
    wipe(base);
    wipe(exporter);
    wipe(nonce);
  }
}

@pragma('vm:never-inline')
Never _exportOnly() => throw UnsupportedError(
    'An export-only suite seals and opens no message: use export');

@pragma('vm:never-inline')
Never _limitReached() =>
    throw StateError('The context has reached its message limit');

/// VerifyPSKInputs of RFC 9180, section 5.1, and the length that section
/// 9.5 asks of a pre-shared key: returns whether one is given.
///
/// Throws [ArgumentError] if only one of [psk] and [pskId] is given, where
/// an empty one is not given, or if the [psk] is under 32 bytes.
bool _hasPsk(List<int>? psk, List<int>? pskId) {
  final bool key = psk != null && psk.isNotEmpty;
  final bool id = pskId != null && pskId.isNotEmpty;
  if (key != id) {
    throw ArgumentError('psk and pskId go together: this one is missing',
        key ? 'pskId' : 'psk');
  }
  if (key && psk.length < 32) {
    throw ArgumentError.value(
        psk.length, 'psk', 'length must be at least 32 bytes');
  }
  return key;
}

/// KeySchedule(mode, shared_secret, info, psk, psk_id) of RFC 9180, section
/// 5.1, for the [hpke] suite. Zeroes the [shared] secret and every secret
/// it makes on the way.
_Context _schedule(HPKE hpke, Uint8List shared, List<int>? info, List<int>? psk,
    List<int>? pskId, bool hasPsk) {
  final mac = hpke.kdf._mac;
  final int nh = hpke.kdf._size;
  final int kem = hpke.kem.id, kdf = hpke.kdf.id, aead = hpke.aead.id;
  // `HPKE`, then the three ids, each in two bytes
  final suite = Uint8List(10);
  suite[0] = 0x48;
  suite[1] = 0x50;
  suite[2] = 0x4b;
  suite[3] = 0x45;
  suite[4] = kem >>> 8;
  suite[5] = kem & 0xFF;
  suite[6] = kdf >>> 8;
  suite[7] = kdf & 0xFF;
  suite[8] = aead >>> 8;
  suite[9] = aead & 0xFF;
  final key = hasPsk ? toUint8List(psk!) : Uint8List(0);
  Uint8List? secret;
  try {
    // key_schedule_context: the mode, psk_id_hash and info_hash
    final context = Uint8List(1 + 2 * nh);
    context[0] = hasPsk ? 1 : 0;
    final idHash = _labeledExtract(mac, suite, const [], _pskIdHash,
        hasPsk ? toUint8List(pskId!) : const []);
    final infoHash = _labeledExtract(mac, suite, const [], _infoHash,
        info == null ? const [] : toUint8List(info));
    context
      ..setRange(1, 1 + nh, idHash)
      ..setRange(1 + nh, 1 + 2 * nh, infoHash);
    secret = _labeledExtract(mac, suite, shared, _secret, key);
    final make = hpke.aead._make;
    _AeadKey? cipher;
    Uint8List base;
    if (make == null) {
      base = Uint8List(0);
    } else {
      final k =
          _labeledExpand(mac, suite, secret, _key, context, hpke.aead._keySize);
      try {
        cipher = make(k);
      } finally {
        wipe(k);
      }
      base = _labeledExpand(mac, suite, secret, _baseNonce, context, 12);
    }
    final exporter = _labeledExpand(mac, suite, secret, _exp, context, nh);
    return _Context(mac, suite, cipher, base, exporter);
  } finally {
    wipe(shared);
    wipe(key);
    if (secret != null) wipe(secret);
  }
}
