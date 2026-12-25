import 'src/aead.dart';
import 'src/aes.dart';
import 'src/block_ciphers.dart';
import 'src/extending.dart';
import 'src/harness.dart';
import 'src/kem.dart';
import 'src/scenarios.dart';
import 'src/signatures.dart';
import 'src/stream_ciphers.dart';
import 'src/utilities.dart';

// Integration test: a plain Dart application that depends on cipherlib like a
// user's project does, and runs every public feature of
// package:cipherlib/cipherlib.dart. It proves the package resolves, compiles
// and works; it does not prove the ciphers correct (the unit tests in ../test
// do). The run throws at the end if any call threw, a decryption did not
// return its input, or two paths that must agree did not.
//
//   dart pub get && dart run main.dart

Future<void> main() async {
  final watch = Stopwatch()..start();

  // features, in README order
  await aesApi();
  await blowfishApi();
  await twofishApi();
  await streamCiphersApi();
  await aeadsApi();
  kemApi();
  x25519Api();
  ecdhApi();
  dhApi();
  hpkeApi();
  rsaEncryptionApi();
  signaturesApi();
  ecvrfApi();
  await utilitiesApi();

  // how applications combine and extend them
  await scenarios();
  await extending();

  print('');
  print('$checkCount checks in ${watch.elapsedMilliseconds} ms');
  if (failures.isNotEmpty) {
    throw StateError('${failures.length} checks failed: $failures');
  }
  print('All checks passed.');
}
