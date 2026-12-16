import 'dart:convert' show Converter;
import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/hashlib.dart' show HashDigest;

import 'cipher_api.dart';
import 'harness.dart';

/// User-defined types on cipherlib's open classes and primitives.
Future<void> extending() async {
  section('Extending: user-defined types');
  await _customPadding();
  await _customMode();
  _customKem();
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
  final cbc = AES(bytes(32)).cbc(padding: padding);
  final iv = bytes(16);
  await modeApi(
    'AES/CBC/TBC',
    data,
    name: cbc.name,
    encrypt: (m) => cbc.encrypt(m, iv: iv),
    decrypt: (c) => cbc.decrypt(c, iv: iv),
    encryptor: () => cbc.encryptor(iv: iv),
    decryptor: () => cbc.decryptor(iv: iv),
    encryptString: (t) => cbc.encryptString(t, iv: iv),
    decryptString: (c) => cbc.decryptString(c, iv: iv),
  );
  final ecb = Twofish(bytes(16)).ecb(padding: padding);
  await modeApi(
    'Twofish/ECB/TBC',
    data,
    name: ecb.name,
    encrypt: ecb.encrypt,
    decrypt: ecb.decrypt,
    encryptor: ecb.encryptor,
    decryptor: ecb.decryptor,
    encryptString: ecb.encryptString,
    decryptString: ecb.decryptString,
  );
}

/// A user-defined mode: AES in a 128-bit counter mode built from AES in
/// ECB mode without padding. A cipher of one's own is a `Converter`, as
/// every cipherlib converter is, so it streams with `transform`.
class AesCounter128 extends Converter<List<int>, List<int>> {
  AesCounter128(List<int> key, List<int> iv)
      : _ecb = AES(key).ecb(padding: Padding.none),
        _iv = Uint8List.fromList(iv);

  final AESECB _ecb;
  final Uint8List _iv;

  String get name => 'AES/CTR128';

  @override
  Uint8List convert(List<int> input) => _CounterSink(_ecb, _iv).xor(input);

  @override
  Sink<List<int>> startChunkedConversion(Sink<List<int>> sink) =>
      _CounterSink(_ecb, _iv, sink);
}

/// The keystream of one message, its position kept across chunks.
class _CounterSink implements Sink<List<int>> {
  _CounterSink(this._ecb, List<int> iv, [this._out])
      : _counter = Uint8List.fromList(iv);

  final AESECB _ecb;
  final Uint8List _counter;
  final Sink<List<int>>? _out;
  Uint8List _block = Uint8List(16);
  int _pos = 16;

  Uint8List xor(List<int> chunk) {
    final out = Uint8List.fromList(chunk);
    for (var i = 0; i < out.length; i++) {
      if (_pos == 16) {
        _block = _ecb.encrypt(_counter);
        for (var j = 15; j >= 0; j--) {
          _counter[j] = (_counter[j] + 1) & 0xFF;
          if (_counter[j] != 0) break;
        }
        _pos = 0;
      }
      out[i] ^= _block[_pos++];
    }
    return out;
  }

  @override
  void add(List<int> chunk) => _out!.add(xor(chunk));

  @override
  void close() => _out!.close();
}

Future<void> _customMode() async {
  final key = bytes(32);
  final iv = bytes(16, 2);
  final mode = AesCounter128(key, iv);
  await modeApi(
    'AesCounter128',
    data,
    name: mode.name,
    encrypt: mode.convert,
    decrypt: mode.convert,
    encryptor: () => mode,
    decryptor: () => mode,
  );
  check('AesCounter128 == AES/CTR (128-bit counter)', mode.convert(data),
      AES(key).ctr(counterBits: 128).encrypt(data, iv: iv));
  // the counter carries across every byte
  final edge = Uint8List(16)..fillRange(4, 16, 0xFF);
  check(
      'AesCounter128 == AES/CTR across a carry',
      AesCounter128(key, edge).convert(data),
      AES(key).ctr(counterBits: 128).encrypt(data, iv: edge));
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
