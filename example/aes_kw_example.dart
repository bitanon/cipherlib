import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/random.dart';

void main() {
  // A long-lived master key, the key-encryption key, protects many data
  // keys: each record is sealed under its own random data key
  final master = AES(randomBytes(32));
  final dataKey = randomBytes(32);
  final record = AES(dataKey).gcm().sealString('a record');

  // Store the data key wrapped beside the record: 8 bytes longer, and
  // nothing to keep besides it, as there is no nonce
  final kw = master.kw();
  final stored = kw.wrap(dataKey);
  print('${kw.name}: ${dataKey.length} -> ${stored.length} bytes');

  // Unwrap it to open the record; never print or log a key
  print('opened: ${AES(kw.unwrap(stored)).gcm().openString(record)}');

  // A changed byte, or another master key, is refused
  stored[0] ^= 1;
  try {
    kw.unwrap(stored);
  } on AuthenticationException {
    print('changed: refused');
  }

  // KWP takes any length, such as a 20-byte secret, and gives it back exact
  final kwp = master.kwp();
  final secret = randomBytes(20);
  final padded = kwp.wrap(secret);
  print('${kwp.name}: ${secret.length} -> ${padded.length} bytes');
  print('same length back: ${kwp.unwrap(padded).length}');

  master.dispose();
}
