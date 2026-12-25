// Copyright (c) 2023, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

import 'package:microbench/microbench.dart';

import '_common.dart';
import 'aes_cbc.dart' as aes_cbc;
import 'aes_ccm.dart' as aes_ccm;
import 'aes_cfb.dart' as aes_cfb;
import 'aes_cmac.dart' as aes_cmac;
import 'aes_ctr.dart' as aes_ctr;
import 'aes_eax.dart' as aes_eax;
import 'aes_ecb.dart' as aes_ecb;
import 'aes_ff1.dart' as aes_ff1;
import 'aes_gcm.dart' as aes_gcm;
import 'aes_gcm_siv.dart' as aes_gcm_siv;
import 'aes_ige.dart' as aes_ige;
import 'aes_kw.dart' as aes_kw;
import 'aes_ocb.dart' as aes_ocb;
import 'aes_ofb.dart' as aes_ofb;
import 'aes_pcbc.dart' as aes_pcbc;
import 'aes_siv.dart' as aes_siv;
import 'aes_xts.dart' as aes_xts;
import 'blowfish_ecb.dart' as blowfish_ecb;
import 'blowfish_cbc.dart' as blowfish_cbc;
import 'blowfish_ctr.dart' as blowfish_ctr;
import 'chacha20.dart' as chacha20;
import 'chacha20_poly1305.dart' as chacha20poly1305;
import 'dh.dart' as dh;
import 'ecdh.dart' as ecdh;
import 'ecdsa.dart' as ecdsa;
import 'ecvrf.dart' as ecvrf;
import 'ed25519.dart' as ed25519;
import 'frodokem.dart' as frodokem;
import 'hpke.dart' as hpke;
import 'lms.dart' as lms;
import 'mldsa.dart' as mldsa;
import 'mlkem.dart' as mlkem;
import 'mlkem1024p384.dart' as mlkem1024p384;
import 'rsa.dart' as rsa;
import 'salsa20.dart' as salsa20;
import 'schnorr.dart' as schnorr;
import 'slhdsa.dart' as slhdsa;
import 'twofish_ecb.dart' as twofish_ecb;
import 'twofish_cbc.dart' as twofish_cbc;
import 'twofish_ctr.dart' as twofish_ctr;
import 'xchacha20.dart' as xchacha20;
import 'xchacha20_poly1305.dart' as xchacha20poly1305;
import 'x25519.dart' as x25519;
import 'xmss.dart' as xmss;
import 'xor.dart' as xor;
import 'xsalsa20.dart' as xsalsa20;
import 'xsalsa20_poly1305.dart' as xsalsa20poly1305;
import 'xwing.dart' as xwing;

// ---------------------------------------------------------------------
// Symmetric Cipher benchmarks
// ---------------------------------------------------------------------

/// The stream ciphers and their Poly1305 AEAD variants, each suite with its
/// rows for a message of `size` bytes. cipherlib comes first in each, so it is
/// the baseline of the ratios. A suite is built only when its column is
/// measured, so other suites' inputs do not stay live.
final streamCiphers = <String, List<Benchmark> Function(int size)>{
  "XOR": (size) => [
        xor.CipherlibBenchmark(size),
      ],
  "ChaCha20": (size) => [
        chacha20.CipherlibBenchmark(size),
        chacha20.CryptographyBenchmark(size),
        chacha20.PointyCastleBenchmark(size),
      ],
  "ChaCha20 / Poly1305": (size) => [
        chacha20poly1305.CipherlibBenchmark(size),
        chacha20poly1305.CryptographyBenchmark(size),
        chacha20poly1305.PointyCastleBenchmark(size),
      ],
  "XChaCha20": (size) => [
        xchacha20.CipherlibBenchmark(size),
        xchacha20.CryptographyBenchmark(size),
      ],
  "XChaCha20 / Poly1305": (size) => [
        xchacha20poly1305.CipherlibBenchmark(size),
        xchacha20poly1305.CryptographyBenchmark(size),
      ],
  "Salsa20": (size) => [
        salsa20.CipherlibBenchmark(size),
        salsa20.PointyCastleBenchmark(size),
      ],
  "XSalsa20": (size) => [
        xsalsa20.CipherlibBenchmark(size),
      ],
  "XSalsa20 / Poly1305": (size) => [
        xsalsa20poly1305.CipherlibBenchmark(size),
      ],
};

/// The AES modes, one suite per key size, rows for a message of `size` bytes.
final aesModes = <String, List<Benchmark> Function(int size)>{
  "AES-128 / GCM": (size) => [
        aes_gcm.CipherlibBenchmark(size, 16),
        aes_gcm.CryptographyBenchmark(size, 16),
        aes_gcm.PointyCastleBenchmark(size, 16),
      ],
  "AES-192 / GCM": (size) => [
        aes_gcm.CipherlibBenchmark(size, 24),
        aes_gcm.CryptographyBenchmark(size, 24),
        aes_gcm.PointyCastleBenchmark(size, 24),
      ],
  "AES-256 / GCM": (size) => [
        aes_gcm.CipherlibBenchmark(size, 32),
        aes_gcm.CryptographyBenchmark(size, 32),
        aes_gcm.PointyCastleBenchmark(size, 32),
      ],
  "AES-128 / GCM-SIV": (size) => [
        aes_gcm_siv.CipherlibBenchmark(size, 16),
      ],
  "AES-256 / GCM-SIV": (size) => [
        aes_gcm_siv.CipherlibBenchmark(size, 32),
      ],
  "AES-128 / CBC": (size) => [
        aes_cbc.CipherlibBenchmark(size, 16),
        aes_cbc.CryptographyBenchmark(size, 16),
        aes_cbc.PointyCastleBenchmark(size, 16),
      ],
  "AES-192 / CBC": (size) => [
        aes_cbc.CipherlibBenchmark(size, 24),
        aes_cbc.CryptographyBenchmark(size, 24),
        aes_cbc.PointyCastleBenchmark(size, 24),
      ],
  "AES-256 / CBC": (size) => [
        aes_cbc.CipherlibBenchmark(size, 32),
        aes_cbc.CryptographyBenchmark(size, 32),
        aes_cbc.PointyCastleBenchmark(size, 32),
      ],
  "AES-128 / CCM": (size) => [
        aes_ccm.CipherlibBenchmark(size, 16),
        aes_ccm.PointyCastleBenchmark(size, 16),
      ],
  "AES-192 / CCM": (size) => [
        aes_ccm.CipherlibBenchmark(size, 24),
        aes_ccm.PointyCastleBenchmark(size, 24),
      ],
  "AES-256 / CCM": (size) => [
        aes_ccm.CipherlibBenchmark(size, 32),
        aes_ccm.PointyCastleBenchmark(size, 32),
      ],
  "AES-128 / CFB": (size) => [
        aes_cfb.CipherlibBenchmark(size, 16),
        aes_cfb.PointyCastleBenchmark(size, 16),
      ],
  "AES-192 / CFB": (size) => [
        aes_cfb.CipherlibBenchmark(size, 24),
        aes_cfb.PointyCastleBenchmark(size, 24),
      ],
  "AES-256 / CFB": (size) => [
        aes_cfb.CipherlibBenchmark(size, 32),
        aes_cfb.PointyCastleBenchmark(size, 32),
      ],
  "AES-128 / OFB": (size) => [
        aes_ofb.CipherlibBenchmark(size, 16),
        aes_ofb.PointyCastleBenchmark(size, 16),
      ],
  "AES-192 / OFB": (size) => [
        aes_ofb.CipherlibBenchmark(size, 24),
        aes_ofb.PointyCastleBenchmark(size, 24),
      ],
  "AES-256 / OFB": (size) => [
        aes_ofb.CipherlibBenchmark(size, 32),
        aes_ofb.PointyCastleBenchmark(size, 32),
      ],
  "AES-128 / CTR": (size) => [
        aes_ctr.CipherlibBenchmark(size, 16),
        aes_ctr.CryptographyBenchmark(size, 16),
        aes_ctr.PointyCastleBenchmark(size, 16),
      ],
  "AES-192 / CTR": (size) => [
        aes_ctr.CipherlibBenchmark(size, 24),
        aes_ctr.CryptographyBenchmark(size, 24),
        aes_ctr.PointyCastleBenchmark(size, 24),
      ],
  "AES-256 / CTR": (size) => [
        aes_ctr.CipherlibBenchmark(size, 32),
        aes_ctr.CryptographyBenchmark(size, 32),
        aes_ctr.PointyCastleBenchmark(size, 32),
      ],
  "AES-128 / XTS": (size) => [
        aes_xts.CipherlibBenchmark(size, 16),
      ],
  "AES-256 / XTS": (size) => [
        aes_xts.CipherlibBenchmark(size, 32),
      ],
  "AES-128 / ECB": (size) => [
        aes_ecb.CipherlibBenchmark(size, 16),
        aes_ecb.PointyCastleBenchmark(size, 16),
      ],
  "AES-192 / ECB": (size) => [
        aes_ecb.CipherlibBenchmark(size, 24),
        aes_ecb.PointyCastleBenchmark(size, 24),
      ],
  "AES-256 / ECB": (size) => [
        aes_ecb.CipherlibBenchmark(size, 32),
        aes_ecb.PointyCastleBenchmark(size, 32),
      ],
  "AES-128 / IGE": (size) => [
        aes_ige.CipherlibBenchmark(size, 16),
        aes_ige.PointyCastleBenchmark(size, 16),
      ],
  "AES-192 / IGE": (size) => [
        aes_ige.CipherlibBenchmark(size, 24),
        aes_ige.PointyCastleBenchmark(size, 24),
      ],
  "AES-256 / IGE": (size) => [
        aes_ige.CipherlibBenchmark(size, 32),
        aes_ige.PointyCastleBenchmark(size, 32),
      ],
  "AES-128 / PCBC": (size) => [
        aes_pcbc.CipherlibBenchmark(size, 16),
      ],
  "AES-192 / PCBC": (size) => [
        aes_pcbc.CipherlibBenchmark(size, 24),
      ],
  "AES-256 / PCBC": (size) => [
        aes_pcbc.CipherlibBenchmark(size, 32),
      ],
  "AES-128 / CMAC": (size) => [
        aes_cmac.CipherlibBenchmark(size, 16),
        aes_cmac.PointyCastleBenchmark(size, 16),
      ],
  "AES-256 / CMAC": (size) => [
        aes_cmac.CipherlibBenchmark(size, 32),
      ],
  "AES-128 / SIV": (size) => [
        aes_siv.CipherlibBenchmark(size, 32),
      ],
  "AES-256 / SIV": (size) => [
        aes_siv.CipherlibBenchmark(size, 64),
      ],
  "AES-128 / EAX": (size) => [
        aes_eax.CipherlibBenchmark(size, 16),
        aes_eax.PointyCastleBenchmark(size, 16),
      ],
  "AES-256 / EAX": (size) => [
        aes_eax.CipherlibBenchmark(size, 32),
      ],
  "AES-128 / OCB": (size) => [
        aes_ocb.CipherlibBenchmark(size, 16),
      ],
  "AES-256 / OCB": (size) => [
        aes_ocb.CipherlibBenchmark(size, 32),
      ],
};

/// Blowfish and Twofish, one suite per key size and mode.
final blockCiphers = <String, List<Benchmark> Function(int size)>{
  "Blowfish-128 / ECB": (size) => [
        blowfish_ecb.CipherlibBenchmark(size, 16),
        blowfish_ecb.PointyCastleBenchmark(size, 16),
      ],
  "Blowfish-256 / ECB": (size) => [
        blowfish_ecb.CipherlibBenchmark(size, 32),
        blowfish_ecb.PointyCastleBenchmark(size, 32),
      ],
  "Blowfish-448 / ECB": (size) => [
        blowfish_ecb.CipherlibBenchmark(size, 56),
        blowfish_ecb.PointyCastleBenchmark(size, 56),
      ],
  "Blowfish-128 / CBC": (size) => [
        blowfish_cbc.CipherlibBenchmark(size, 16),
        blowfish_cbc.PointyCastleBenchmark(size, 16),
      ],
  "Blowfish-256 / CBC": (size) => [
        blowfish_cbc.CipherlibBenchmark(size, 32),
        blowfish_cbc.PointyCastleBenchmark(size, 32),
      ],
  "Blowfish-448 / CBC": (size) => [
        blowfish_cbc.CipherlibBenchmark(size, 56),
        blowfish_cbc.PointyCastleBenchmark(size, 56),
      ],
  "Blowfish-128 / CTR": (size) => [
        blowfish_ctr.CipherlibBenchmark(size, 16),
        blowfish_ctr.PointyCastleBenchmark(size, 16),
      ],
  "Blowfish-256 / CTR": (size) => [
        blowfish_ctr.CipherlibBenchmark(size, 32),
        blowfish_ctr.PointyCastleBenchmark(size, 32),
      ],
  "Blowfish-448 / CTR": (size) => [
        blowfish_ctr.CipherlibBenchmark(size, 56),
        blowfish_ctr.PointyCastleBenchmark(size, 56),
      ],
  "Twofish-128 / ECB": (size) => [
        twofish_ecb.CipherlibBenchmark(size, 16),
        twofish_ecb.PointyCastleBenchmark(size, 16),
      ],
  "Twofish-192 / ECB": (size) => [
        twofish_ecb.CipherlibBenchmark(size, 24),
        twofish_ecb.PointyCastleBenchmark(size, 24),
      ],
  "Twofish-256 / ECB": (size) => [
        twofish_ecb.CipherlibBenchmark(size, 32),
        twofish_ecb.PointyCastleBenchmark(size, 32),
      ],
  "Twofish-128 / CBC": (size) => [
        twofish_cbc.CipherlibBenchmark(size, 16),
        twofish_cbc.PointyCastleBenchmark(size, 16),
      ],
  "Twofish-192 / CBC": (size) => [
        twofish_cbc.CipherlibBenchmark(size, 24),
        twofish_cbc.PointyCastleBenchmark(size, 24),
      ],
  "Twofish-256 / CBC": (size) => [
        twofish_cbc.CipherlibBenchmark(size, 32),
        twofish_cbc.PointyCastleBenchmark(size, 32),
      ],
  "Twofish-128 / CTR": (size) => [
        twofish_ctr.CipherlibBenchmark(size, 16),
        twofish_ctr.PointyCastleBenchmark(size, 16),
      ],
  "Twofish-192 / CTR": (size) => [
        twofish_ctr.CipherlibBenchmark(size, 24),
        twofish_ctr.PointyCastleBenchmark(size, 24),
      ],
  "Twofish-256 / CTR": (size) => [
        twofish_ctr.CipherlibBenchmark(size, 32),
        twofish_ctr.PointyCastleBenchmark(size, 32),
      ],
};

// ---------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------

void writeHeaders(StringSink out) {
  out.writeln("## 🚀 Benchmarks");
  out.writeln();
  out.writeln("### Libraries");
  out.writeln();
  out.writeln("- **Cipherlib** : https://pub.dev/packages/cipherlib");
  out.writeln("- **PointyCastle** : https://pub.dev/packages/pointycastle");
  out.writeln("- **Cryptography** : https://pub.dev/packages/cryptography");
  out.writeln("- **PQCrypto** : https://pub.dev/packages/pqcrypto");
  out.writeln();
  out.writeln(
      "> RSA signing, decryption and decapsulation in cipherlib run in a "
      "time that does not depend on the key, with blinding and a check of "
      "the result against the public key. PointyCastle calls "
      "`BigInt.modPow`, whose time depends on the key and the input, and "
      "does neither.");
  out.writeln();
}

/// Writes every table. `scripts/benchmark.sh` runs it compiled, as
/// `benchmark --full --format=html --out=BENCHMARK.md`; while developing,
/// try `dart run benchmark/benchmark.dart --quick --filter=ChaCha20`, and
/// `--verify` to check that the rows of each suite return the same bytes.
Future<void> main(List<String> args) => microbench(args, () async {
      writeHeaders(RunSettings.current.out!);
      await measureSizes('Stream Ciphers', streamCiphers);
      await measureSizes('AES', aesModes);
      await measureTable<int>(
        'Key Wrap',
        [0, 1],
        (op) => aes_kw.operations[op],
        aes_kw.wrapSuites,
        metric: Metric.rate,
      );
      await measureTable<int>(
        'Format-Preserving Encryption',
        [0, 1],
        (op) => aes_ff1.operations[op],
        aes_ff1.ff1Suites,
        metric: Metric.rate,
      );
      await measureSizes('Blowfish & Twofish', blockCiphers);
      await measureTable<int>(
        'Key Encapsulation',
        [0, 1, 2],
        (op) => mlkem.operations[op],
        {
          ...mlkem.kemSuites,
          ...xwing.kemSuites,
          ...mlkem1024p384.kemSuites,
          ...frodokem.kemSuites,
        },
        metric: Metric.rate,
      );
      await measureTable<int>(
        'Key Agreement',
        [0, 1],
        (op) => x25519.operations[op],
        {
          ...x25519.agreementSuites,
          ...ecdh.agreementSuites,
          ...dh.agreementSuites,
        },
        metric: Metric.rate,
      );
      await measureTable<int>(
        'HPKE',
        [0, 1, 2],
        (op) => hpke.operations[op],
        hpke.hpkeSuites,
        metric: Metric.rate,
      );
      await measureTable<int>(
        'Signatures',
        [0, 1, 2],
        (op) => ecdsa.operations[op],
        {
          ...ecdsa.signatureSuites,
          ...schnorr.signatureSuites,
          ...ed25519.signatureSuites,
          ...mldsa.signatureSuites,
          ...slhdsa.signatureSuites,
        },
        metric: Metric.rate,
      );
      await measureTable<int>(
        'LMS Verification',
        [0, 1, 2, 3],
        (wi) => 'W = ${lms.widths[wi]}',
        lms.lmsSuites,
        metric: Metric.rate,
      );
      await measureTable<int>(
        'XMSS Verification',
        [0, 1, 2, 3],
        xmss.shapeName,
        xmss.xmssSuites,
        metric: Metric.rate,
      );
      await measureTable<int>(
        'ECVRF',
        [0, 1],
        (op) => ecvrf.operations[op],
        ecvrf.vrfSuites,
        metric: Metric.rate,
      );
      await measureTable<int>(
        'RSA',
        [0, 1],
        (op) => rsa.operations[op],
        rsa.rsaSuites,
        metric: Metric.rate,
      );
      await measureTable<int>(
        'RSA Encryption',
        [0, 1],
        (op) => rsa.encryptionOperations[op],
        rsa.rsaEncryptionSuites,
        metric: Metric.rate,
      );
    });
