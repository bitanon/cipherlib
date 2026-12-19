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

  // 1. Encrypt the file in 64 KiB chunks, each with its own tag.
  await plain.openRead().transform(cipher.sealer()).pipe(sealed.openWrite());

  // 2. Decrypt and check each chunk before writing it.
  // If the stream fails, close the output file and delete the partial copy.
  await sealed.openRead().transform(cipher.opener()).pipe(opened.openWrite());

  print('${plain.lengthSync()} bytes, sealed ${sealed.lengthSync()}, '
      'opened ${opened.lengthSync()}');
  cipher.dispose();
  dir.deleteSync(recursive: true);
}
