// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// ECVRF (RFC 9381) as one library: the verifiable random function of the
// four suites of the RFC. The P-256 suites are hooks of `ec.dart`, on its
// curve, and the edwards25519 suites hooks of `ed25519.dart`, on the X25519
// twins; this library names the suites and shows one class for them. The
// barrel shows only [ECVRF].

import 'dart:typed_data';

import 'core/key_pair.dart';
import 'ec.dart'
    show
        $p256VrfHash,
        $p256VrfKeygen,
        $p256VrfProve,
        $p256VrfPublic,
        $p256VrfVerify;
import 'ed25519.dart'
    show $edVrfHash, $edVrfKeygen, $edVrfProve, $edVrfPublic, $edVrfVerify;

part 'algorithms/ecvrf/ecvrf.dart';
