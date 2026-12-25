// Prints the test files of one of N groups, for a CI job that runs a part
// of the suite on node or wasm, where each file is compiled on its own and
// the whole suite takes one job ten minutes or more.
//
// Every `*_test.dart` file under test/ is in exactly one group, so a new
// file is never left out. The files are dealt out heaviest first, each to
// the lightest group so far, by the seconds in [_heavy]; a file not listed
// there counts as [_usual].
//
// Run with: dart test -p node $(dart run tool/test_shard.dart 4 0)
// Check with: dart run tool/test_shard.dart 4

import 'dart:io';

/// The seconds a file takes on node, to compile and to run, where that is
/// well over [_usual]. Measured with `dart test -p node --reporter json`:
/// the time from a file's `loading` test to its last. A wrong or missing
/// number only makes the groups less even.
const _heavy = <String, int>{
  'test/ecdsa_test.dart': 166,
  'test/dh_test.dart': 91,
  'test/slhdsa_test.dart': 70,
  'test/rsa_encryption_test.dart': 55,
  'test/ecdh_test.dart': 53,
  'test/rsa_test.dart': 49,
  'test/aes_siv_test.dart': 39,
  'test/key_encoding_test.dart': 37,
  'test/regression/correctness_test.dart': 33,
  'test/rsa_signature_test.dart': 25,
  'test/frodokem_test.dart': 22,
  'test/aes_eax_test.dart': 19,
  'test/aes_gcm_siv_test.dart': 18,
  'test/aes_gcm_test.dart': 18,
  'test/mlkem_test.dart': 18,
};

/// The seconds of a file that is not in [_heavy]: most of it is compiling
const _usual = 9;

/// Whether the [file] runs on the VM only, by its `@TestOn` or its tag: it
/// is in a group as every file is, and takes no time there
bool _vmOnly(String file) {
  final text = File(file).readAsStringSync();
  return text.contains("@TestOn('vm')") ||
      RegExp(r"@Tags\(\[[^\]]*'vm-only'").hasMatch(text);
}

void main(List<String> args) {
  final count = args.isEmpty ? null : int.tryParse(args[0]);
  final index = args.length < 2 ? null : int.tryParse(args[1]);
  if (count == null ||
      count < 1 ||
      args.length > 2 ||
      (args.length == 2 && (index == null || index < 0 || index >= count))) {
    stderr.writeln('usage: dart run tool/test_shard.dart <groups> [<index>]');
    exit(64);
  }

  final files = [
    for (final f in Directory('test').listSync(recursive: true))
      if (f is File && f.path.endsWith('_test.dart'))
        f.path.replaceAll('\\', '/'),
  ]..sort();
  final unknown = [
    for (final name in _heavy.keys)
      if (!files.contains(name)) name,
  ];
  if (files.isEmpty || unknown.isNotEmpty) {
    stderr.writeln(files.isEmpty
        ? 'test_shard: no test files; run from the package root'
        : 'test_shard: not in test/: ${unknown.join(', ')}');
    exit(1);
  }

  final weights = {
    for (final file in files)
      file: _heavy[file] ?? (_vmOnly(file) ? 0 : _usual),
  };
  int weight(String file) => weights[file]!;
  final order = [...files]..sort((a, b) {
      final d = weight(b) - weight(a);
      return d != 0 ? d : a.compareTo(b);
    });
  final groups = [for (int i = 0; i < count; ++i) <String>[]];
  final totals = List.filled(count, 0);
  for (final file in order) {
    int least = 0;
    for (int i = 1; i < count; ++i) {
      if (totals[i] < totals[least]) least = i;
    }
    groups[least].add(file);
    totals[least] += weight(file);
  }

  if (index != null) {
    stdout.writeln(groups[index].join(' '));
    return;
  }
  for (int i = 0; i < count; ++i) {
    stdout.writeln('group $i: ${groups[i].length} files, ${totals[i]} s');
    for (final file in groups[i]) {
      stdout.writeln('  ${weight(file).toString().padLeft(4)}  $file');
    }
  }
}
