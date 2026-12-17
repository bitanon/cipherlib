// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'dart:convert';
import 'dart:typed_data';

import 'package:cipherlib/cipherlib.dart';
import 'package:microbench/microbench.dart';

/// The message size: 1 MiB.
const messageSize = 1 << 20;

/// The chunk size of a stream: 64 KiB, as `File.openRead` reads.
const chunkSize = 64 << 10;

/// The message of [size] bytes.
Uint8List message(int size) => Uint8List.fromList(List.filled(size, 0x3f));

/// The [output] of a run, given to [open] only when `--verify` compares it,
/// so that a row that seals and one that opens can both return the message.
Iterable<int> openLater(
  Iterable<int> output,
  List<int> Function(Uint8List output) open,
) sync* {
  yield* open(Uint8List.fromList(output.toList()));
}

/// A cipher over the whole message in one call: the baseline row. With
/// [open], a run returns what it gives for the output.
class OneShotBenchmark extends SyncBenchmark {
  final Uint8List Function(Uint8List message) encrypt;
  final List<int> Function(Uint8List output)? open;
  final Uint8List input;

  OneShotBenchmark(this.encrypt, int size, {this.open})
      : input = message(size),
        super('one-shot', size);

  @override
  Object? run() {
    final out = encrypt(input);
    final open = this.open;
    return open == null ? out : openLater(out, open);
  }
}

/// The same message through `Stream.transform`, in [chunkSize] chunks, or
/// the `input` given. With [open], a run returns what it gives for the
/// output.
class StreamBenchmark extends AsyncBenchmark {
  final Converter<List<int>, List<int>> Function() encryptor;
  final List<int> Function(Uint8List output)? open;
  final List<Uint8List> chunks;

  StreamBenchmark(
    this.encryptor,
    int size, {
    String name = 'stream',
    Uint8List? input,
    this.open,
  })  : chunks = _chunks(input ?? message(size)),
        super(name, size);

  static List<Uint8List> _chunks(Uint8List input) => [
        for (int i = 0; i < input.length; i += chunkSize)
          Uint8List.sublistView(
            input,
            i,
            i + chunkSize < input.length ? i + chunkSize : input.length,
          ),
      ];

  @override
  Future<Object?> run() async {
    final out = await Stream<List<int>>.fromIterable(chunks)
        .transform(encryptor())
        .toList();
    // Joined only when `--verify` compares it with the one-shot row
    final joined = out.expand((c) => c);
    final open = this.open;
    return open == null ? joined : openLater(joined, open);
  }
}

/// The rows of the chunked stream of the AEAD [make] gives: one-shot
/// `encrypt` as the baseline, then `sealer` and `opener` in a stream. Each
/// row returns the message.
List<Benchmark> chunkedRows(AEAD Function() make, int size) {
  final nonce = Uint8List.fromList(List.filled(make().nonceSize, 0x87));
  return [
    OneShotBenchmark(
      (m) => make().encrypt(m, nonce: nonce),
      size,
      open: (c) => make().decrypt(c, nonce: nonce),
    ),
    StreamBenchmark(
      () => make().sealer(),
      size,
      name: 'sealer',
      open: (s) => make().opener().convert(s),
    ),
    StreamBenchmark(
      () => make().opener(),
      size,
      name: 'opener',
      input: Uint8List.fromList(make().sealer().convert(message(size))),
    ),
  ];
}

/// Each AEAD's chunked stream, making a new keyed object per run.
final chunked = <String, List<Benchmark> Function(int size)>{
  "AES-128 / GCM": (size) {
    final key = Uint8List.fromList(List.filled(16, 0x9f));
    return chunkedRows(() => AES(key).gcm(), size);
  },
  "AES-128 / CCM": (size) {
    final key = Uint8List.fromList(List.filled(16, 0x9f));
    return chunkedRows(() => AES(key).ccm(), size);
  },
  "AES-128 / GCM-SIV": (size) {
    final key = Uint8List.fromList(List.filled(16, 0x9f));
    return chunkedRows(() => AES(key).gcmSiv(), size);
  },
  "AES-128 / SIV": (size) {
    final key = Uint8List.fromList(List.filled(32, 0x9f));
    return chunkedRows(() => AES.siv(key), size);
  },
  "ChaCha20 / Poly1305": (size) {
    final key = Uint8List.fromList(List.filled(32, 0x9f));
    return chunkedRows(() => ChaCha20Poly1305(key), size);
  },
  "XChaCha20 / Poly1305": (size) {
    final key = Uint8List.fromList(List.filled(32, 0x9f));
    return chunkedRows(() => XChaCha20Poly1305(key), size);
  },
  "XSalsa20 / Poly1305": (size) {
    final key = Uint8List.fromList(List.filled(32, 0x9f));
    return chunkedRows(() => XSalsa20Poly1305(key), size);
  },
};

/// Each cipher with a stream engine: its one-shot call and its stream, both
/// making a new keyed object per run, as the other tables do.
final streams = <String, List<Benchmark> Function(int size)>{
  "AES-128 / CBC": (size) {
    final key = Uint8List.fromList(List.filled(16, 0x9f));
    final iv = Uint8List.fromList(List.filled(16, 0x87));
    return [
      OneShotBenchmark((m) => AES(key).cbc().encrypt(m, iv: iv), size),
      StreamBenchmark(() => AES(key).cbc().encryptor(iv: iv), size),
    ];
  },
  "AES-128 / CTR": (size) {
    final key = Uint8List.fromList(List.filled(16, 0x9f));
    final iv = Uint8List.fromList(List.filled(16, 0x87));
    return [
      OneShotBenchmark((m) => AES(key).ctr().encrypt(m, iv: iv), size),
      StreamBenchmark(() => AES(key).ctr().encryptor(iv: iv), size),
    ];
  },
  "AES-128 / CFB-64": (size) {
    final key = Uint8List.fromList(List.filled(16, 0x9f));
    final iv = Uint8List.fromList(List.filled(16, 0x87));
    return [
      OneShotBenchmark((m) => AES(key).cfb64().encrypt(m, iv: iv), size),
      StreamBenchmark(() => AES(key).cfb64().encryptor(iv: iv), size),
    ];
  },
  "AES-128 / OFB-64": (size) {
    final key = Uint8List.fromList(List.filled(16, 0x9f));
    final iv = Uint8List.fromList(List.filled(16, 0x87));
    return [
      OneShotBenchmark((m) => AES(key).ofb64().encrypt(m, iv: iv), size),
      StreamBenchmark(() => AES(key).ofb64().encryptor(iv: iv), size),
    ];
  },
  "AES-128 / GCM": (size) {
    final key = Uint8List.fromList(List.filled(16, 0x9f));
    final nonce = Uint8List.fromList(List.filled(12, 0x87));
    return [
      OneShotBenchmark((m) => AES(key).gcm().encrypt(m, nonce: nonce), size),
      StreamBenchmark(() => AES(key).gcm().encryptor(nonce: nonce), size),
    ];
  },
  "AES-128 / XTS": (size) {
    final key = Uint8List.fromList(List.generate(32, (i) => 0x9f ^ i));
    final iv = Uint8List.fromList(List.filled(16, 0x87));
    return [
      OneShotBenchmark((m) => AES.xts(key).encrypt(m, tweak: iv), size),
      StreamBenchmark(() => AES.xts(key).encryptor(tweak: iv), size),
    ];
  },
  "Blowfish-128 / CBC": (size) {
    final key = Uint8List.fromList(List.filled(16, 0x9f));
    final iv = Uint8List.fromList(List.filled(8, 0x87));
    return [
      OneShotBenchmark((m) => Blowfish(key).cbc().encrypt(m, iv: iv), size),
      StreamBenchmark(() => Blowfish(key).cbc().encryptor(iv: iv), size),
    ];
  },
  "Blowfish-128 / CTR": (size) {
    final key = Uint8List.fromList(List.filled(16, 0x9f));
    final iv = Uint8List.fromList(List.filled(8, 0x87));
    return [
      OneShotBenchmark((m) => Blowfish(key).ctr().encrypt(m, iv: iv), size),
      StreamBenchmark(() => Blowfish(key).ctr().encryptor(iv: iv), size),
    ];
  },
  "Twofish-128 / CBC": (size) {
    final key = Uint8List.fromList(List.filled(16, 0x9f));
    final iv = Uint8List.fromList(List.filled(16, 0x87));
    return [
      OneShotBenchmark((m) => Twofish(key).cbc().encrypt(m, iv: iv), size),
      StreamBenchmark(() => Twofish(key).cbc().encryptor(iv: iv), size),
    ];
  },
  "Twofish-128 / CTR": (size) {
    final key = Uint8List.fromList(List.filled(16, 0x9f));
    final iv = Uint8List.fromList(List.filled(16, 0x87));
    return [
      OneShotBenchmark((m) => Twofish(key).ctr().encrypt(m, iv: iv), size),
      StreamBenchmark(() => Twofish(key).ctr().encryptor(iv: iv), size),
    ];
  },
  "ChaCha20": (size) {
    final key = Uint8List.fromList(List.filled(32, 0x9f));
    final nonce = Uint8List.fromList(List.filled(12, 0x87));
    return [
      OneShotBenchmark((m) => ChaCha20(key).encrypt(m, nonce: nonce), size),
      StreamBenchmark(() => ChaCha20(key).encryptor(nonce: nonce), size),
    ];
  },
  "ChaCha20 / Poly1305": (size) {
    final key = Uint8List.fromList(List.filled(32, 0x9f));
    final nonce = Uint8List.fromList(List.filled(12, 0x87));
    return [
      OneShotBenchmark(
          (m) => ChaCha20Poly1305(key).encrypt(m, nonce: nonce), size),
      StreamBenchmark(
          () => ChaCha20Poly1305(key).encryptor(nonce: nonce), size),
    ];
  },
  "XChaCha20": (size) {
    final key = Uint8List.fromList(List.filled(32, 0x9f));
    final nonce = Uint8List.fromList(List.filled(24, 0x87));
    return [
      OneShotBenchmark((m) => XChaCha20(key).encrypt(m, nonce: nonce), size),
      StreamBenchmark(() => XChaCha20(key).encryptor(nonce: nonce), size),
    ];
  },
  "XChaCha20 / Poly1305": (size) {
    final key = Uint8List.fromList(List.filled(32, 0x9f));
    final nonce = Uint8List.fromList(List.filled(24, 0x87));
    return [
      OneShotBenchmark(
          (m) => XChaCha20Poly1305(key).encrypt(m, nonce: nonce), size),
      StreamBenchmark(
          () => XChaCha20Poly1305(key).encryptor(nonce: nonce), size),
    ];
  },
  "Salsa20": (size) {
    final key = Uint8List.fromList(List.filled(32, 0x9f));
    final nonce = Uint8List.fromList(List.filled(8, 0x87));
    return [
      OneShotBenchmark((m) => Salsa20(key).encrypt(m, nonce: nonce), size),
      StreamBenchmark(() => Salsa20(key).encryptor(nonce: nonce), size),
    ];
  },
  "XSalsa20": (size) {
    final key = Uint8List.fromList(List.filled(32, 0x9f));
    final nonce = Uint8List.fromList(List.filled(24, 0x87));
    return [
      OneShotBenchmark((m) => XSalsa20(key).encrypt(m, nonce: nonce), size),
      StreamBenchmark(() => XSalsa20(key).encryptor(nonce: nonce), size),
    ];
  },
  "XOR": (size) {
    final key = Uint8List.fromList(List.filled(100, 0x9f));
    return [
      OneShotBenchmark((m) => XOR(key).encrypt(m), size),
      StreamBenchmark(() => XOR(key).encryptor(), size),
    ];
  },
};

/// Stream throughput against one-shot, one suite per cipher. The ratio of
/// the stream row is the cost of streaming; in the second table, of the
/// chunked stream. Try `dart run benchmark/streams.dart --quick`.
Future<void> main(List<String> args) => microbench(args, () async {
      await compareTable(
        title: 'Streams',
        suiteHeader: 'Algorithm',
        rowHeader: 'Path',
        metric: Metric.throughput,
        columns: ['1 MiB message, 64 KiB chunks'],
        suites: {
          for (final entry in streams.entries)
            entry.key: (c) => entry.value(messageSize),
        },
      );
      await compareTable(
        title: 'Chunked streams',
        suiteHeader: 'AEAD',
        rowHeader: 'Path',
        metric: Metric.throughput,
        columns: ['1 MiB message, 64 KiB chunks'],
        suites: {
          for (final entry in chunked.entries)
            entry.key: (c) => entry.value(messageSize),
        },
      );
    });
