// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// Lists every public API element that test_integration/ never names, and
// exits 1 if there is any. The element list is the index `dart doc` writes,
// so it is exactly what pub.dev documents.
//
//   dart run tool/check_integration_api.dart

import 'dart:convert';
import 'dart:io';

/// Dartdoc index kinds that are never named in code: the library itself and
/// extensions, whose members are used through the extended type.
const _skipKinds = {6, 9};

/// Names that are used without being written: unnamed constructors (the
/// class name is), and members every object has.
const _implicit = {
  'new', 'values', 'name', 'toString', 'hashCode', 'operator ==', //
};

/// Elements a consumer never names, with the reason.
const _allowed = {
  // working state of the GCM and CCM cores: the core reads and writes them
  // while it runs; a consumer only constructs a core and calls its methods
  'AESInCCMModeCipherCore.block32', 'AESInCCMModeCipherCore.x', //
  'AESInCCMModeCipherCore.x32', //
  'AESInCCMModeCipherCore.xkey32', 'AESInGCMModeCipherCore.aadLength', //
  'AESInGCMModeCipherCore.block32', 'AESInGCMModeCipherCore.counter32', //
  'AESInGCMModeCipherCore.first32', 'AESInGCMModeCipherCore.hcache32', //
  'AESInGCMModeCipherCore.iv32', 'AESInGCMModeCipherCore.key32', //
  'AESInGCMModeCipherCore.tag32', 'AESInGCMModeCipherCore.xkey32', //
  // the Object member, listed on the mixin by dartdoc
  'SaltedCipher.noSuchMethod',
};

Future<void> main() async {
  final out = Directory.systemTemp.createTempSync('api_index_');
  try {
    final doc = await Process.run(
      Platform.resolvedExecutable,
      ['doc', '--output', out.path],
    );
    if (doc.exitCode != 0) {
      stderr
        ..writeln(doc.stdout)
        ..writeln(doc.stderr);
      exit(2);
    }
    final index = jsonDecode(
      File('${out.path}/index.json').readAsStringSync(),
    ) as List<dynamic>;

    final used = <String>{};
    final words = RegExp(r'[$A-Za-z_][$A-Za-z0-9_]*');
    for (final f in Directory('test_integration').listSync(recursive: true)) {
      if (f is! File || !f.path.endsWith('.dart')) continue;
      if (f.path.contains('.dart_tool')) continue;
      used.addAll(
        words.allMatches(f.readAsStringSync()).map((m) => m.group(0)!),
      );
    }

    final missing = <String>[];
    for (final e in index.cast<Map<String, dynamic>>()) {
      if (_skipKinds.contains(e['kind'])) continue;
      final parts = (e['qualifiedName'] as String).split('.');
      final name = parts.last;
      final owner = parts.length > 2 ? parts[parts.length - 2] : '';
      if (_implicit.contains(name)) continue;
      if (_allowed.contains('$owner.$name')) continue;
      if (!used.contains(name)) missing.add(parts.skip(1).join('.'));
    }

    if (missing.isEmpty) {
      print('test_integration names all ${index.length} API elements.');
      return;
    }
    print('Not used by test_integration (${missing.length}):');
    for (final m in missing..sort()) {
      print('  $m');
    }
    exitCode = 1;
  } finally {
    out.deleteSync(recursive: true);
  }
}
