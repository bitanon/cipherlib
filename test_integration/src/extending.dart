import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/hashlib.dart' show HashDigest;
import 'package:cipherlib/random.dart';

import 'cipher_api.dart';
import 'harness.dart';

/// User-defined types on cipherlib's open classes and primitives.
Future<void> extending() async {
  section('Extending: block primitives');
  _aesPrimitives();
  _blowfishPrimitives();
  _twofishPrimitives();

  section('Extending: user-defined types');
  await _customPadding();
  await _customMode();
  _customKem();
}

/// One AES block through `AESCore`: the little-endian entry points match
/// the big-endian ones on byte-swapped words, and ECB without padding.
void _aesPrimitives() {
  final key = bytes(32);
  final block = bytes(16, 2);
  final rk = AESCore.$expandEncryptionKey(Uint32List.view(key.buffer));

  final le = Uint32List.fromList(Uint32List.view(block.buffer));
  AESCore.$encryptLE(le, rk);
  check(r'AESCore.$encryptLE == ECB', Uint8List.view(le.buffer),
      AES.noPadding(key).ecb().encrypt(block));

  final be = Uint32List.fromList(
      Uint32List.view(block.buffer).map(AESCore.$swap32).toList());
  AESCore.$encrypt(be, rk);
  check(r'AESCore.$encrypt == $encryptLE (swapped)',
      be.map(AESCore.$swap32).toList(), le.toList());

  final dk = AESCore.$expandDecryptionKey(Uint32List.view(key.buffer));
  final back = Uint32List.fromList(le);
  AESCore.$decryptLE(back, dk);
  check(r'AESCore.$decryptLE', Uint8List.view(back.buffer), block);
  final backBe = Uint32List.fromList(be);
  AESCore.$decrypt(backBe, dk);
  check(r'AESCore.$decrypt', backBe.map(AESCore.$swap32).toList(),
      Uint32List.view(block.buffer).toList());
}

void _blowfishPrimitives() {
  final key = bytes(16);
  final block = bytes(8, 2);
  final s = BlowfishCore.$expandKey(key);

  final le = Uint32List.fromList(Uint32List.view(block.buffer));
  BlowfishCore.$encryptLE(le, s);
  check(r'BlowfishCore.$encryptLE == ECB', Uint8List.view(le.buffer),
      Blowfish.noPadding(key).ecb().encrypt(block));

  final be = Uint32List.fromList(
      Uint32List.view(block.buffer).map(BlowfishCore.$swap32).toList());
  BlowfishCore.$encrypt(be, s);
  check(r'BlowfishCore.$encrypt == $encryptLE (swapped)',
      be.map(BlowfishCore.$swap32).toList(), le.toList());

  BlowfishCore.$decryptLE(le, s);
  check(r'BlowfishCore.$decryptLE', Uint8List.view(le.buffer), block);
  BlowfishCore.$decrypt(be, s);
  check(r'BlowfishCore.$decrypt', be.map(BlowfishCore.$swap32).toList(),
      Uint32List.view(block.buffer).toList());
}

void _twofishPrimitives() {
  final key = bytes(32);
  final block = bytes(16, 2);
  final w = TwofishCore.$expandKey(key);

  final words = Uint32List.fromList(Uint32List.view(block.buffer));
  TwofishCore.$encrypt(words, w);
  check(r'TwofishCore.$encrypt == ECB', Uint8List.view(words.buffer),
      Twofish.noPadding(key).ecb().encrypt(block));
  TwofishCore.$decrypt(words, w);
  check(r'TwofishCore.$decrypt', Uint8List.view(words.buffer), block);
  check(r'TwofishCore.$swap32', TwofishCore.$swap32(0x01020304), 0x04030201);
}

/// Trailing bit complement padding: fill with 0x00 if the last data bit is
/// 1, else with 0xFF, so the pad never looks like data.
class TrailingBitPadding extends Padding {
  const TrailingBitPadding();

  @override
  String get name => 'TBC';

  @override
  bool pad(Uint8List block, int pos, [int? size]) {
    size ??= block.length;
    final last = pos > 0 ? block[pos - 1] : 0;
    block.fillRange(pos, size, (last & 1) == 1 ? 0x00 : 0xFF);
    return true;
  }

  @override
  int getPadLength(Uint8List block, [int? size]) {
    size ??= block.length;
    final fill = block[size - 1];
    if (fill != 0x00 && fill != 0xFF) throw StateError('Invalid padding');
    var n = 0;
    while (n < size && block[size - 1 - n] == fill) {
      n++;
    }
    return n;
  }
}

Future<void> _customPadding() async {
  const padding = TrailingBitPadding();
  await pairApi('AES/CBC/TBC', AES(bytes(32), padding).cbc(bytes(16)), data);
  await pairApi('Twofish/ECB/TBC', Twofish(bytes(16), padding).ecb(), data);
}

/// A user-defined mode: AES in a 128-bit counter mode built from the
/// `AESCore` primitive, as a stream cipher pair with a random IV.
class AesCounter128 extends StreamCipher with SaltedCipher {
  AesCounter128(List<int> key, this.iv)
      : _rk = AESCore.$expandEncryptionKey(
            Uint32List.view(Uint8List.fromList(key).buffer));

  final Uint32List _rk;

  @override
  final Uint8List iv;

  @override
  String get name => 'AES/CTR128';

  @override
  Uint8List convert(List<int> message) {
    final out = Uint8List.fromList(message);
    final counter = Uint8List.fromList(iv);
    final stream32 = Uint32List(4);
    final stream = Uint8List.view(stream32.buffer);
    for (var i = 0; i < out.length; i++) {
      if (i & 15 == 0) {
        stream.setAll(0, counter);
        AESCore.$encryptLE(stream32, _rk);
        for (var j = 15; j >= 0 && ++counter[j] == 0; j--) {}
      }
      out[i] ^= stream[i & 15];
    }
    return out;
  }

  @override
  Stream<Uint8List> bind(Stream<List<int>> stream) async* {
    // The keystream position runs across chunks, so collect first.
    yield convert(await collect(stream));
  }
}

class AesCounter128Pair extends StreamCipherPair<AesCounter128, AesCounter128>
    with SaltedCipher {
  AesCounter128Pair(List<int> key, [List<int>? iv])
      : encryptor =
            AesCounter128(key, Uint8List.fromList(iv ?? randomBytes(16))) {
    decryptor = AesCounter128(key, encryptor.iv);
  }

  @override
  final AesCounter128 encryptor;

  @override
  late final AesCounter128 decryptor;

  @override
  Uint8List get iv => encryptor.iv;

  @override
  String get name => encryptor.name;
}

Future<void> _customMode() async {
  final key = bytes(32);
  final iv = bytes(16, 2);
  final mode = AesCounter128Pair(key, iv);
  await pairApi('AesCounter128Pair', mode, data);
  check('AesCounter128 == AES/CTR (128-bit counter)', mode.encrypt(data),
      AES(key).ctr(iv, 128).encrypt(data));

  final random = AesCounter128Pair(key);
  final before = Uint8List.fromList(random.iv);
  random.resetIV();
  check('SaltedCipher.resetIV on a user type',
      before.join() == random.iv.join(), false);
  final CipherBase base = random;
  final Cipher cipher = random.encryptor;
  run('CipherBase.name', () => base.name);
  run('Cipher.convert', () => cipher.convert([1, 2, 3]));
}

/// A user-defined KEM: wraps ML-KEM and binds the shared secret to a
/// context string, through the same `KEMBase` interface.
class ContextKem extends KEMBase {
  ContextKem(this.inner, this.context);

  final KEMBase inner;
  final String context;

  @override
  String get name => '${inner.name}+context';
  @override
  int get encapsulationKeySize => inner.encapsulationKeySize;
  @override
  int get decapsulationKeySize => inner.decapsulationKeySize;
  @override
  int get cipherTextSize => inner.cipherTextSize;
  @override
  int get sharedSecretSize => inner.sharedSecretSize;
  @override
  int get seedSize => inner.seedSize;

  HashDigest _bind(HashDigest secret) => HashDigest(
      Uint8List.fromList(XOR(context.codeUnits).encrypt(secret.bytes)));

  @override
  KEMKeyPair keygen({List<int>? seed}) {
    final keys = inner.keygen(seed: seed);
    return KEMKeyPair(keys.encapsulationKey, keys.decapsulationKey);
  }

  @override
  KEMSecret encaps(List<int> encapsulationKey) {
    final s = inner.encaps(encapsulationKey);
    return KEMSecret(s.cipherText, _bind(s.sharedSecret));
  }

  @override
  HashDigest decaps(List<int> decapsulationKey, List<int> cipherText) =>
      _bind(inner.decaps(decapsulationKey, cipherText));
}

void _customKem() {
  final KEMBase kem = ContextKem(MLKEM.kem512(), 'app-v1');
  final keys = kem.keygen();
  final sent = kem.encaps(keys.encapsulationKey);
  check(
      '${kem.name}: decaps == encaps',
      kem.decaps(keys.decapsulationKey, sent.cipherText).bytes,
      sent.sharedSecret.bytes);
}
