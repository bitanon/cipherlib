import 'dart:io';

import 'package:cipherlib/cipherlib.dart';
import 'package:cipherlib/random.dart';

Future<void> main() async {
  final dir = Directory.systemTemp.createTempSync('cipherlib_');
  final plain = File('${dir.path}/backup.tar')
    ..writeAsBytesSync(randomBytes(200 * 1024));
  final sealed = File('${dir.path}/backup.tar.sealed');
  final opened = File('${dir.path}/backup.opened.tar');
  final cipher = XChaCha20Poly1305(randomBytes(32));

  // 1. Encrypt the file in chunks of 64 KiB, each with its own tag, so
  //    memory use stays small however large the file is
  await plain.openRead().transform(cipher.sealer()).pipe(sealed.openWrite());

  // 2. Decrypt: each chunk is checked before it is written. A changed,
  //    missing or cut chunk throws an AuthenticationException; then
  //    delete the output, which is whole only when no error came
  await sealed.openRead().transform(cipher.opener()).pipe(opened.openWrite());

  print('${plain.lengthSync()} bytes, sealed ${sealed.lengthSync()}, '
      'opened ${opened.lengthSync()}');
  cipher.dispose();
  dir.deleteSync(recursive: true);
}
