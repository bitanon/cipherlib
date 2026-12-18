// Copyright (c) 2026, Sudipto Chandra
// All rights reserved. Check LICENSE file for details.

// ML-DSA (FIPS 204) vectors from Project Wycheproof, at commit cb2308fa39a7451e03405ef4796d62dc9924d82d:
// https://github.com/C2SP/wycheproof/tree/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1
//
// Every case of the sign_seed files but those that sign mu (flag Internal).
// Of the sign_noseed files, the kinds of case that sign_seed lacks, but for
// keys of a wrong length. Of the verify files, one case of each kind (the
// comment with its numbers taken out, the result and the flags), but for the
// valid kinds the sign files have, the keys, signatures and contexts of a
// wrong length, the bit flips that ACVP's modified signatures cover, the
// norm violations away from the bound, and the private keys out of range,
// which verification does not read. The tests make the wrong lengths
// themselves. The signatures of the sign files are their SHA-256, but for
// the randomized one, whose public key and signature are whole. Every pure
// case of the files passed on the VM and node when the sample was taken.
//
// Cases taken:
// - mldsa_44_sign_seed_test.json: 78 of 86
// - mldsa_44_sign_noseed_test.json: 4 of 73
// - mldsa_44_verify_test.json: 16 of 180
// - mldsa_65_sign_seed_test.json: 88 of 105
// - mldsa_65_sign_noseed_test.json: 2 of 78
// - mldsa_65_verify_test.json: 17 of 210
// - mldsa_87_sign_seed_test.json: 79 of 96
// - mldsa_87_sign_noseed_test.json: 2 of 69
// - mldsa_87_verify_test.json: 19 of 241

/// sign_seed: a key pair from privateSeed, then a deterministic signature
final List<Map<String, String>> mldsaWycheproofSignSeedTests = [
  {
    'set': '44',
    'tcId': '1',
    'comment': 'baseline',
    'flags': 'ValidSignature',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        '8cd6fc03daa72e87210a4e721523e84c14f27733789075e65736744d4787fdd5'
  },
  {
    'set': '44',
    'tcId': '2',
    'comment': 'empty provided context',
    'flags': 'ValidSignature',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        '8cd6fc03daa72e87210a4e721523e84c14f27733789075e65736744d4787fdd5'
  },
  {
    'set': '44',
    'tcId': '3',
    'comment': 'non-empty context',
    'flags': 'ValidSignature',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '436f6e74657874',
    'sigSha256':
        '17749906eeb78bc6c57e549c237b4d2a27a011edac02bd1ad7e6534795e8ceff'
  },
  {
    'set': '44',
    'tcId': '4',
    'comment': 'longest context',
    'flags': 'ValidSignature',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '48656c6c6f20776f726c64',
    'ctx':
        '414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141',
    'sigSha256':
        'dae231581c2a12a8919dc67bc1c0315ea0d20ef5e7ccb643ca261f7d1d186be9'
  },
  {
    'set': '44',
    'tcId': '5',
    'comment': 'context too long',
    'flags': 'InvalidContext',
    'result': 'invalid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '48656c6c6f20776f726c64',
    'ctx':
        '41414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141'
  },
  {
    'set': '44',
    'tcId': '6',
    'comment': 'signature that takes 1 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '0500000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'abbc313b9c81e6a372a5a3502fc329ef278a2b34df1308194e005048581957d7'
  },
  {
    'set': '44',
    'tcId': '7',
    'comment': 'signature that takes 2 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '0100000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'ee6dc4ca0a907cb63a51d62f0e588871a96ad0b2f3dd309c9c1b55c09094197c'
  },
  {
    'set': '44',
    'tcId': '8',
    'comment': 'signature that takes 3 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '0e00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'ac7f37b216e86e6478db2b9ca83f1b7e2c3dd202031ab018a225fec8334f8c2d'
  },
  {
    'set': '44',
    'tcId': '9',
    'comment': 'signature that takes 4 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '0600000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '2216629bf4e8ef7d143197c431f579a1e5252605170aecc315baa3fcbf7cfae9'
  },
  {
    'set': '44',
    'tcId': '10',
    'comment': 'signature that takes 5 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '0300000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '3223e04eef80913d63b76e296bb0bae7fd9c7b42d997ac7c98bd60f49088c6b4'
  },
  {
    'set': '44',
    'tcId': '11',
    'comment': 'signature that takes 6 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '1f00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '0c6bbdf4a1fafe4ea9e9cc8dd98d0310d9fc43fdd15c1a268abd3c6856128f53'
  },
  {
    'set': '44',
    'tcId': '12',
    'comment': 'signature that takes 7 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '0b00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'b30bf185abd9e60efb994f9c3e615e18e56bb6cdcccc8bc710cead7f23021a3c'
  },
  {
    'set': '44',
    'tcId': '13',
    'comment': 'signature that takes 8 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '1e00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '8bd7b817cfa0c4516e5209516c70a407491ce4d4ab5303e6d771b0b65c276f1d'
  },
  {
    'set': '44',
    'tcId': '14',
    'comment': 'signature that takes 9 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '2a00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'b0a7263c912302a06b6ed76ca2a805df49da905be5d52af5dac78f45034155b6'
  },
  {
    'set': '44',
    'tcId': '15',
    'comment': 'signature that takes 10 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '3600000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '0df9a2dadd8eeded2eb424a10e59bd31fda9bb2c44819a038f3254f6228e4dbe'
  },
  {
    'set': '44',
    'tcId': '16',
    'comment': 'signature that takes 11 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '7a00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '06bf92e2ca83942ed5bf97b9c72817afcc3d95cc5f49cfc8bf013dad1ffbddf0'
  },
  {
    'set': '44',
    'tcId': '17',
    'comment': 'signature that takes 12 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '1d00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '08e4abdb2f4a66d821368bd1a5fbb0ae0aa19ab4ff7a59a053aabfe5f2a460fb'
  },
  {
    'set': '44',
    'tcId': '18',
    'comment': 'signature that takes 13 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '9e00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'c6e29362618e01de3e7563359ff606297e76d4adc029e48eb73faade4d613bc3'
  },
  {
    'set': '44',
    'tcId': '19',
    'comment': 'signature that takes 14 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '6e00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'f77466de6aed8b25ba64648e8f824c7185d3b9678dc28d79d4dbb4fbf1e1395e'
  },
  {
    'set': '44',
    'tcId': '20',
    'comment': 'signature that takes 15 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '8501000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '5707d6aaf698ea09c1929a8cf3d30244619b6145c70f41ed32b49c079607e83c'
  },
  {
    'set': '44',
    'tcId': '21',
    'comment': 'signature that takes 16 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '0c00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '1554afd3a00e5afe10521ffc771e202d8992fcdf08bce01ec88f6952dc8dba74'
  },
  {
    'set': '44',
    'tcId': '22',
    'comment': 'signature that takes 17 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '1c00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '36a48e2ffd6b5f214ca6a5468dd90ac98dc535dc262f34a0ebcbcac64e99f4c1'
  },
  {
    'set': '44',
    'tcId': '23',
    'comment': 'signature that takes 18 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': 'f202000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '83fc9538ae6d551786fcdc2b6780b5b28f8c80730728b6666e35c5d1eed7a4fc'
  },
  {
    'set': '44',
    'tcId': '24',
    'comment': 'signature that takes 19 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '3300000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '51507a2432481ad0d9c52d8120d003f62b4c8b0bf41cc9d48b84957f5ae91c9e'
  },
  {
    'set': '44',
    'tcId': '25',
    'comment': 'signature that takes 20 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '1601000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '78e459e78f533708cdd2ee268492f283aef9383c93c2ece8fffbbdf266b7c76e'
  },
  {
    'set': '44',
    'tcId': '26',
    'comment': 'signature that takes 21 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': 'b600000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'f79ef305452e375fe49c9ad8fbd8da69ceb5d264d23adc24802622404c57cdf8'
  },
  {
    'set': '44',
    'tcId': '27',
    'comment': 'signature that takes 22 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '5c01000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '62f9293eeb57e7aa979a10c8af3a85da9d81f3e8b87c8d5ed9429e9d88cbfdad'
  },
  {
    'set': '44',
    'tcId': '28',
    'comment': 'signature that takes 23 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': 'a707000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '29b97383980c610818ac7ab964e725ac538085cef7d2fa051d3b045c1933c253'
  },
  {
    'set': '44',
    'tcId': '29',
    'comment': 'signature that takes 24 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '6006000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'e1bab01c4986cc74f5db261d00216dce52f766fbc94cf2546af07f9c1c9dfa7b'
  },
  {
    'set': '44',
    'tcId': '30',
    'comment': 'signature that takes 25 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '6f07000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'cf2a2d2266ae625449a9d3a65e36be85645f039ed6afa630233ab4833878494d'
  },
  {
    'set': '44',
    'tcId': '31',
    'comment': 'signature that takes 26 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '0e12000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'cb918cdc6e5dae79e3efe28e73dc5f8a4f6020bbf5f8ee57f3503c5839db090e'
  },
  {
    'set': '44',
    'tcId': '32',
    'comment': 'signature that takes 27 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': 'a306000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '39082b15624d6da265038801edfbfce537a52b0fdad54c5735c901920bac872f'
  },
  {
    'set': '44',
    'tcId': '33',
    'comment': 'signature that takes 28 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '4408000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '2e7b5c2d17a1b8424f3a943b7729ca9a9bffb149238555e165d27ce21937d5a4'
  },
  {
    'set': '44',
    'tcId': '34',
    'comment': 'signature that takes 29 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': 'd420000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'bfb82c8ae931fba7283336189ed142db4ea7aa13277b41043bd619058c19ab68'
  },
  {
    'set': '44',
    'tcId': '35',
    'comment': 'signature that takes 30 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': 'ca1b000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '155cf2752431c00ba0aaf45b66d7bd7d4b450eb635ff632515eb71876884c51f'
  },
  {
    'set': '44',
    'tcId': '36',
    'comment': 'signature that takes 31 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': 'd308000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'b7283fba08223af9e31e8a0f4be43be280b767c5e87c2ffbf0542dab08b8411e'
  },
  {
    'set': '44',
    'tcId': '37',
    'comment': 'signature that takes 32 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': 'bb10000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '23794d0e735e2e05cff87c3ed5c7e1c283c4ff924220e0c45b42b3d8375933ee'
  },
  {
    'set': '44',
    'tcId': '38',
    'comment': 'signature that takes 34 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '1611000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'da0f8f2ef176bfaf74ea13826cf509436d91137837b37d6176e303a9e751d5cc'
  },
  {
    'set': '44',
    'tcId': '39',
    'comment': 'signature that takes 39 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '3216000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '27819dc79244cc9746c4cad5dd0ac98035be881df324596462e7de1953c222de'
  },
  {
    'set': '44',
    'tcId': '40',
    'comment': 'sample_in_ball requires 1 SHAKE blocks',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '0100000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'ee6dc4ca0a907cb63a51d62f0e588871a96ad0b2f3dd309c9c1b55c09094197c'
  },
  {
    'set': '44',
    'tcId': '41',
    'comment': 'sample_in_ball requires 61 SHAKE bytes',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': 'a53e000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '22d1c869ab8d882a5383fad3636d7ca2a19b01cf709d800d2386eed0fbd4c336'
  },
  {
    'set': '44',
    'tcId': '42',
    'comment': 'z_max below the limit',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '4800000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '8cf3e8f30bd049e5dc1d0b199b1efbaa265f42439792eee83d524e43575f3259'
  },
  {
    'set': '44',
    'tcId': '43',
    'comment': 'z_max above the limit',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '8100000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '7ae4e04f7f8c54a9000d4b2fe4800cedbd812af0509b8b9e3f6c18c4a40532b9'
  },
  {
    'set': '44',
    'tcId': '44',
    'comment': 'r0_max below the limit',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '8600000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'c969f62fa46b4be27f2d7e576f361ffe4dc2ab3ae36f7a9df6fc314cbb8729a8'
  },
  {
    'set': '44',
    'tcId': '45',
    'comment': 'r0_max above the limit',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '8000000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'c01d2b98d94cc324680ffbb247c8c60a1cf667fc895e0bbe3b999923ab534dad'
  },
  {
    'set': '44',
    'tcId': '46',
    'comment': 'h_ones below the limit',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '1300000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '7c1db920e08cc9e58783c48ce3f093735de62b3686c4bda001cadda440dae28e'
  },
  {
    'set': '44',
    'tcId': '47',
    'comment': 'h_ones above the limit',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '9201000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'f4fc8715094c4c94ec219e1041b5cd88c7d96656b19dae48da69c4b907c7c006'
  },
  {
    'set': '44',
    'tcId': '48',
    'comment': 'high_bits called on the edge case',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': 'a901000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'a7a8206fb7baf152b80e4eb2a8f5846edba0965da4feb6d3b663b2ad8a999add'
  },
  {
    'set': '44',
    'tcId': '49',
    'comment': 'low_bits called on the edge case',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '7205000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '916017601d6d5c6d0828686016ebd3ced8bbc16c40b066bcf928ba2d45f1d96b'
  },
  {
    'set': '44',
    'tcId': '54',
    'comment': 'rej_ntt_poly (sample_uniform) requires 5 SHAKE blocks',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '0100000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '86149ae2b8bffb0615d48701b83523d478687ed223ecdc307b59422f6e2041d8',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        'f59942f4eeacf9c7e53b0645abda25b923cec79f823b32d7acf0dc92ff2e82e5'
  },
  {
    'set': '44',
    'tcId': '55',
    'comment': 'expand_a requires 80 SHAKE blocks',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '0100000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '86149ae2b8bffb0615d48701b83523d478687ed223ecdc307b59422f6e2041d8',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        'f59942f4eeacf9c7e53b0645abda25b923cec79f823b32d7acf0dc92ff2e82e5'
  },
  {
    'set': '44',
    'tcId': '56',
    'comment': 'rej_bounded_poly (sample_uniform_eta) requires 2 SHAKE blocks',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '0100000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '86149ae2b8bffb0615d48701b83523d478687ed223ecdc307b59422f6e2041d8',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        'f59942f4eeacf9c7e53b0645abda25b923cec79f823b32d7acf0dc92ff2e82e5'
  },
  {
    'set': '44',
    'tcId': '57',
    'comment': 'rej_ntt_poly (sample_uniform) requires 783 SHAKE bytes',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': 'a60b000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '7eb9795e5a83b773260a92cf8d426da9cb2a131ed1b54112f46f8f38d6c538d7',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        '92d7aac9aa3125ee074c70c9dbff5b11f0fb4f773d2f579684e5ab3fcf825c24'
  },
  {
    'set': '44',
    'tcId': '58',
    'comment': 'expand_a requires 12330 SHAKE bytes',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': 'ac8c000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        'fc82cf34d3709584d373fdb07775a456be6327ac2741f9705a4118de28c6e39d',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        '81d15f26717866f918af1297536096a4a1b7123af43b11a639d358223838749a'
  },
  {
    'set': '44',
    'tcId': '59',
    'comment': 'expand_s requires 16 SHAKE blocks',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': 'cb00000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        'ffa68ba54c72fbafa5e77842b05ce1373f0952b976cdd78316b179e1f483461e',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        '0a6d1709fc7ef630e4959b0785228a0f4737846b45d9cd5e20f0e599c97da5e6'
  },
  {
    'set': '44',
    'tcId': '60',
    'comment': 'rej_bounded_poly (sample_uniform_eta) requires 149 SHAKE bytes',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '8c55060000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '00b645a460f9b24e90995c8f78ddc7923b9ba39c73b4dd8ba86ef256fbe3d32d',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        '668b73382020d231dcdeac5aa8fe88a658aea2b0aff70cff9091c5204d5f6cb7'
  },
  {
    'set': '44',
    'tcId': '61',
    'comment': 'expand_s requires 1125 SHAKE bytes',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '227e0e0000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        'b5bdb020b0f4ab30c380589ffc962f4213d8288f432a35253092f9855b4b8392',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        '1edf3ad3b638e805d3d62e82d166967ae92974093f904879363ff3086d0db76b'
  },
  {
    'set': '44',
    'tcId': '62',
    'comment': 'power_2_round returns a remainder of 4096',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '0300000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '08fbf684a5026affb1cdecf4e7c86265f3a361535a43b8f6257e3c6007862332',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        'e2632c1ef37670bd1f8caeb8349edce16e479c5fac1989bf5ef01cd371402c31'
  },
  {
    'set': '44',
    'tcId': '63',
    'comment': 'power_2_round returns a remainder of -4095',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '0600000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '8cac670bbb2367362b35a75bc7c99e854f0528b12d131329e028e8a7135d2d50',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        '4ca2a6bdd74dd56f8cb4d9be1836878a02dfc6ce988264cd1b1d328e5e330cda'
  },
  {
    'set': '44',
    'tcId': '71',
    'comment': 'sampleNTT samples the value 0 during matrix A expansion',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '7514000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '98514db7557f803c94225cfee2f556095b5f2db7fd34d820a8638e70319d7dd0',
    'msg': '',
    'ctx': '',
    'sigSha256':
        'e6e867de89881c68bf5c011655eef41b4717ac54c9990466c41e76df31c426de'
  },
  {
    'set': '44',
    'tcId': '72',
    'comment': 'sampleNTT samples the value q-1 during matrix A expansion',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '7a00000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '32091e1b76c8dd8ee0c567555d1bdbaeeb46b31c1459a8431cd4b841e5d315db',
    'msg': '',
    'ctx': '',
    'sigSha256':
        '02b79d0b67f0381884f647b9df4fe283e39c610f015b40b6b1dbf4d2b30fece6'
  },
  {
    'set': '44',
    'tcId': '73',
    'comment':
        'sampleNTT encounters the value q (rejected) during matrix A expansion',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '350b000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '6b36989c4ad830d16379e96494bded86b1b6c9993212b9d879c3bf7fe411a369',
    'msg': '',
    'ctx': '',
    'sigSha256':
        '35e48cac288a253bdd01e3d8aed741d6b07e8d32bde38b1fae171971b131c38a'
  },
  {
    'set': '44',
    'tcId': '74',
    'comment':
        'decompose coefficient mod 2*gamma2 = gamma2+1 during verification',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        'eb4e7302842153b0fa19e8620739ad258af4929c26dd89079a7ec7d4282208e1',
    'msg': '000000000000001a',
    'ctx': '',
    'sigSha256':
        '7c87999b75dec4c907fc817f026de8890b7b3075eddfb2b5cbebf1dc86181314'
  },
  {
    'set': '44',
    'tcId': '75',
    'comment':
        'decompose coefficient mod 2*gamma2 = gamma2+2 during verification',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        'eb4e7302842153b0fa19e8620739ad258af4929c26dd89079a7ec7d4282208e1',
    'msg': '0000000000000040',
    'ctx': '',
    'sigSha256':
        '88b755ce0658d7798a4d21760639bbd19fe410b33f8f1a2629e5d270903b174e'
  },
  {
    'set': '44',
    'tcId': '76',
    'comment':
        'centered_mod output is 0 (coefficient is multiple of 2*gamma2) during verification',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        'eb4e7302842153b0fa19e8620739ad258af4929c26dd89079a7ec7d4282208e1',
    'msg': '0000000000000063',
    'ctx': '',
    'sigSha256':
        '42f2319333257b7ee804e1e449e39bdbd6358be44139bef3dc4dfe23b852afeb'
  },
  {
    'set': '44',
    'tcId': '77',
    'comment': 'centered_mod output is 1 during verification',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        'eb4e7302842153b0fa19e8620739ad258af4929c26dd89079a7ec7d4282208e1',
    'msg': '00000000000000bc',
    'ctx': '',
    'sigSha256':
        'f906018277db5cd1772125c5d70c1f1464982278ed9835d158c7e8d1edd197e1'
  },
  {
    'set': '44',
    'tcId': '78',
    'comment': 'centered_mod output is -1 during verification',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        'eb4e7302842153b0fa19e8620739ad258af4929c26dd89079a7ec7d4282208e1',
    'msg': '0000000000000162',
    'ctx': '',
    'sigSha256':
        'd0bc145b69b7104f7ef1cafe068bbd7e9d7ee940034347205d440d4b4aa05004'
  },
  {
    'set': '44',
    'tcId': '79',
    'comment':
        'decompose coefficient mod 2*gamma2 = gamma2 during verification',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        'eb4e7302842153b0fa19e8620739ad258af4929c26dd89079a7ec7d4282208e1',
    'msg': '000000000000023f',
    'ctx': '',
    'sigSha256':
        '6feec4a1714555b6012458cf7b9738aa99b63a4b145dc7b09d411aa24bbd2fc0'
  },
  {
    'set': '44',
    'tcId': '80',
    'comment':
        'signing lowBits boundary in decompose special case (skip r0 adjustment)',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        'eb4e7302842153b0fa19e8620739ad258af4929c26dd89079a7ec7d4282208e1',
    'msg': '0000000000001387',
    'ctx': '',
    'sigSha256':
        '7100e0930d5934ca047911046e495380c72aab74b814bbd6c3ad34088c2d66b2'
  },
  {
    'set': '44',
    'tcId': '81',
    'comment':
        'signing lowBits boundary in decompose special case (r0 adjustment flipped)',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        'eb4e7302842153b0fa19e8620739ad258af4929c26dd89079a7ec7d4282208e1',
    'msg': '0000000000001387',
    'ctx': '',
    'sigSha256':
        '7100e0930d5934ca047911046e495380c72aab74b814bbd6c3ad34088c2d66b2'
  },
  {
    'set': '44',
    'tcId': '82',
    'comment': 'valid signature with maximum (ω) hints',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        'eb4e7302842153b0fa19e8620739ad258af4929c26dd89079a7ec7d4282208e1',
    'msg': '000000000000003f',
    'ctx': '',
    'sigSha256':
        '9e8eef520edf0ead99f11a1c9bf0cfdd256cff729678b19ac7187fb85f2892a8'
  },
  {
    'set': '44',
    'tcId': '83',
    'comment': 'valid signature where one polynomial has zero hints',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        'eb4e7302842153b0fa19e8620739ad258af4929c26dd89079a7ec7d4282208e1',
    'msg': '00000000001f602c',
    'ctx': '',
    'sigSha256':
        '81df4c3e853de30d7b25636da0d7e98db02a3809e737cc23d9fc52ed3f1ffbd0'
  },
  {
    'set': '44',
    'tcId': '84',
    'comment': 'empty private seed',
    'flags': 'IncorrectPrivateKeyLength',
    'result': 'invalid',
    'seed': '',
    'pkSha256': '',
    'msg': '',
    'ctx': ''
  },
  {
    'set': '44',
    'tcId': '85',
    'comment': 'private seed one byte too short',
    'flags': 'IncorrectPrivateKeyLength',
    'result': 'invalid',
    'seed': '00000000000000000000000000000000000000000000000000000000000000',
    'pkSha256': '',
    'msg': '',
    'ctx': ''
  },
  {
    'set': '44',
    'tcId': '86',
    'comment': 'private seed one byte too long',
    'flags': 'IncorrectPrivateKeyLength',
    'result': 'invalid',
    'seed':
        '000000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256': '',
    'msg': '',
    'ctx': ''
  },
  {
    'set': '44',
    'tcId': '87',
    'comment': 'signing exercises all rejection paths',
    'flags': 'ValidSignature',
    'result': 'valid',
    'seed': '51838e29e8fe1f357a656ac106254856d8f0de83d39dd9c431334cfa6ac040b0',
    'pkSha256':
        '62debe1fc934afd48017c5c057b40cb5c03a32a34ab0966f6db3e355ff2886ac',
    'msg':
        '6db38e80af5f19d9b0cfad58c727ae124e7da31ae385c6aaf6a19ab1e9e0fe891ec56f101824aba86d03d03dc3ff67e73a9594c849518fa065cb20292a6df7f2',
    'ctx': '',
    'sigSha256':
        '168715843ed39bf548c97db3b813ca1b7d9f404178a4d2c14d3af52b4447b8c8'
  },
  {
    'set': '44',
    'tcId': '89',
    'comment':
        'deterministic signature with ctx length exactly 255 bytes (upper boundary of FIPS 204 domain separator)',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': 'a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0',
    'pkSha256':
        '718ad4d73b08db1337adba93786ba5af04b26cf666e08d706dc7aedc8121026a',
    'msg':
        '577963686570726f6f66206374782d626f756e6461727920746573743a20637478206c656e6774682065786163746c7920323535206279746573',
    'ctx':
        '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfe',
    'sigSha256':
        '5069eac91a282d7914cd2bbe00813bcd55edf923a10b6e2d3cd93e93ec4b583c'
  },
  {
    'set': '44',
    'tcId': '90',
    'comment': 'randomized valid signature',
    'flags': 'Randomized ValidSignature',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd87f8ca136ac1aa55e2d6c4521680efb3a378cbb9bc0bfb446e9c60893931ea3',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'pk':
        'db9ac67708f2ba0fac1f92bd802f9be89ecab966feef59872a1a9ac90b1111170a561290ae86b13968f2506023c014ba09fa449a26e4e9d35595e73986506cc8790e4d07a94d6c736f7ae78cc5e3e3cf025ce06a09252bef97fe92e94cbd107b1844d1a7c690d88bff9e9336f8f58e0bd5ee384de9c7ffbb149a6fcd87c77288601d8843e28e0c7a60149d02ebc57b183c39888d98b61cd8ad48135ddb8a1666743bb689f44c1a92d52017b6a8fa493eeb839dffb086a9a6c399b194a52f0e4164c96ff8a2a54337de24350a866b5fe4195257778e72511221778f1eae5fa93ed3532f696b9b0767aded85f62ea311027c7f5fc4182dcd2864b1c26bd6dcf72ebdedf70471327be0ea1c2ae53e46489c6dbefa512a78fdd7be0ad3ada16a7f7b1ece49817b44868a2cc234bfdba556c32cc92ec2c5e8a5d206f2e4ee372d41681e67d1b7e7b0061870c57f600fafca85f98aed8ce4ba76bba961f9ed56e563220d3ced853b6b28e7527da0e0912bc932a23c8bab811429bbb4d49b2770bcda44abb932b11c0a5866409fce39fed2b459c86c8f6e1ab0aefc5879503f4b21a49b4b2de6760c9b6aaf041144a656a26af39f4578e1d482ddc1360ef751d9784b860ec373d415360fe99f32e126a2ac1243430e8bed1bc90b19b3d219c2712edcf81c44b4331f6421088e662b695e1fd8fa5091f616ab60af70f159b63368f1ac60d77b279ed47ef7f24ec2044bb6c2bc76d933ecd568f7e663392afc1d335abac6c03670adf87747dde90052f5cd45f7d30f43a4dc3c500ceb658fce235c171240baca1b5a14733d774b9416c540f53eb83481afc98344b12a4309e6222b08d978430467497010314c6f6b8caf65361c216106395275a67d7500dbc120f7918c6f8db7aa63fa965b4a22c70dc88f727d768ce2bfc7597fd470184e1c59a6b2e1204cc8c3d052c594d5771e0ccc8cfb191f47038b1c0672f07caf4747562d3d76a9816fb1def1391cf0f05fcdbf2a0eb6c21ac24b26e74ee403133e80a79313ddb02c1fa386c6dd1d420195343e3a104aff6d60887f7304fa9e3bb59bb55f820dd85b1445c54e9a38dc1c7f3b88eb36a9f48d13455e51c934825ff3cd8bedb2b5422344120399eef83a360b83440ebdd8ea6e01c95159e3735bb4408500caa785ca4049891c7331c4ea31ad9060ece768fd339e6904f88e27bad3b28845687be2cc9314f300fda56fe3ff2508e54c59123b068f86fe00213d5af8da1b1735423ed688f097c306dbc121b81f532fcaf872d9f80596642295d6e4bead478644081618ab903b39e9b5e7cc0b5f2742d8337b18d4ad4788db7443e946cafc1762a5da84070e8c2fd86d6c633f0b44ee234ba11b9e1440c94a08d0437015279690405353059020fd2f58f15dab18754177244adfb81ceab79c7840bf3884a3d364afc8c453a425fd8c5378eaa7445f8c6256bfbd03a66c53e8cf27e2c52f14ef3294afe79cda408f5dff933ca0211a78a4e3be3d9a932558ed71ed19bbb57f87937fa3d4a78128491ff096a261045bdd186325c42caa8c7564195a4d2499a1c17d21a52d1aacd221d9c8a1866963a20390f2fd43dcf56b308a1c01c38091fd3e04c12b695de497d48bcc268d50cb0bed793b8e6937e8d533afd568521f1c9377a3804d38e785674d7ce868d289938e33dda6edc76d25b15fcb38852b7803cfe62f08d9fbd070957c4e6f134973964c9dc009985c8501e7d8f72e7ec285d5289fdd07f64d62acaa9737b039efa7a9d1d175577c6bcf9dddcf692877af38e75263bebe2453155be61f0723c274388a532abe29dd7023e327085f4c9dda41839b7b3357ab9d',
    'sig':
        '5bb37fa29e4bbe894e89c6542248e96941a504b8cc9e3209299ebbc7de316f36bfe3670d4713c7d04d73be357b53889ebfc89dd0f39719ac1c4fb3048e401fde3c8af92aad0bf2f8e8d0e7cb4d434a5c7aeaaad0846e8369e01d5a4d486a76e4fc91d47b3232ef0bb3a22436c51e19e5c49682cb5cbf67d48f64bef1020bb5faad964f6a6d4b5e921e5d92af6db47547835f099e0e2395f800b51584362ce13ba4b0f6e560534654b176a8952628be22ca1d946e5fe750d4c3655b511d68fe1d7b8ccb67e69de6d0fb7fe0241e02b3af4cbd3b6eb3a5ba3ad82e05d2aa9044609569c888e17b6d133c7bd30363ee29ff1fe81af7013346d0bc56dce714e0dfc7a89202e24cb4eb58f6748b6e90d5e85c90766a1ec1182123a8abc0638f861ee9ed12cf9466f646090c552d387240c7ddbd54851145a03a70302492ff749fe722f4f3e139be8c777a9b03dee3db93445014c2314f3b30cdd888571ce65d25e138a48e18f632cf023d46963925a2f59cd7c51f259fbe95f4d8ec64ee10602449c691b7c542d411828c392d84c146d071b13f2d317f90020c8435dd613e3c257c9f2e4b4a2cb97c043d1789e6ef967988c5a264cc0817619924b5f7db103547b3cb5d4e4d1bab4a8ad1842063658d68298c30aeba1a6ea2f11e5849408903335b12c8575b09b527c6149b03ac7d23e0714fec8920e9d7d2ae315e1d249195762eb020e65a575709183e05b84ed91e9c8a95918c2c625ea10fba89928202fa0f3108cc6fc2f90ea7deae294e3e71344c01d03b29b344be40dac40db9abc388c09b608e94e55efd0c971b31a85d1077feaf8bbb2b0d5704a6da1cfa49cabae7862c0481d8a6a4b511a0e10c18f1e1c4c2b0ecfaf21d4d7b1cf5e8c160691c223f90fc372f2bbfed56fc99418b1ab063da92d335bb2eeaf1bdc753cdb8828e34f7b2787273effeed3561430d1e379bc9b249ea823b1f8663fe5639d5a376dae109cd486b981334fba6cf232990a1c22eab7529efbb58252edb87d974fefec8b33fbc7a70671c7e59aaf75864cc6bc025b9db45c6d2d94b378e8ecf65b41ac0a5fd5190c10fd33f0472c4298e04874dd1f26e7265bd4aa796148f72c404c9c50c614997d92e7b751226797055723f742f1c06ca195c9fb56a7bf9ca56afc882082195af255b4855c2964c5b41c06230a88c9ecc9c978c99a5d99e983d5136a9d06ee55e4ad118c6f5095e4ebc741a0c7b18ce6b70b7ca2f389c58fc53202e5fad96c947c0c31dd8b2302c5acbab48b7849837d8fa1b19456a9e03c5b9af01fc52f9a56064d0b0b9d56fa4271a5073659222e671d39aeb8868d393ffaefefb5c4021fd0f7cbfb9789a76e4f578a5ec74e0877d742657a566909826fc9eb0172daaad3f682b3952ab86b28a58ae0352d2c03b23fa2e218b151e96220c0e2e62a9a4e90ee2addeb3cc6f6f0859bd6fbeeeecc04fa0dd0e68d7ba2e4aa8682bf9c91abb8f6db50b80d8d1edfa72bc1b797440b99674ec8af5aa8de8f24141444c38d72a6ccd727f3a70aa1e03c801361d7b5779a039f2193f4626782f6bbaffa644efc18c700c35d6f4f5459c25819e5bd4f8bf5938a43f8db5a39e5e7221073f750e7bcee45f056a760e3e86c22ec4a3a163d9944c4fc1133792dd3233f72de35e631418e6ea7d0410f5f24b9691cccd848d21171cd113f4fc20d4786601c3b21cb133f94984deb64f9dfd1a149670403aae8a6c6cbd125f91e05542adb84d5dd510fb0d41bb380797b424c8da748ae38f79d35a140523432afab8dadbc50897e60979aafeb2cf340bba939113501107fce7a30f4a917d356e3d4d281b229ee5afa3ec353d9001c1db9f2721cdabc05d672df89e9dd8370dbaefee6c75bb2a9617cacb7b175bdbc3d3aacaceae766c4e43e1c455801a737d00ec1bb4dba623947ae93b4864cb2125c3b9ff3f73a4bee324922cf869ed0317ab9af12d6801b83ea9e0d05631b0c62e0f29ede1fe832da075fc207dd5491cab7849f88c102ae65a92806f38e9f49acda209ec527072b07eb26e707bc4f870198dd4ea62f9175bcfb20a4d8476106b84c9075d64ea10d56621d27e1caf1eecd99771815538cd63049219bd0fccab6d10bf174c172a5834da593bafbb04f33bdb6937d4609097af378e6a972f05172301cc36e166c4fb700bca8eff8c5749df2c4b29450248a3e96a66487612f6bacb20ba0158a0b9b7f6070a30e0ff7378cfcdb8b4cbf1c90d7015fabecdffcb25689a324f9bcb4790924792d0d466c0f1f2b93c8de91c0c0d78055fae443e4b7e429ac0cf47970158f415d2dfd57cef6417effb17f4344bf0ac3b241318e1e0c75b35c465e14dccdfff719b4b393ae63c1a6f35d7a38c088bc10284e766a163091c9a73d86874573b085734d3bced6c14789a2e9a12bcfd8a951a7923a3dd96b0b5d1352f81468c06decaf32593d67e040c33402134cd8221f65bc104c23455e5c88e242812befedcd8ccc701b584c6615b3315533d869705ec005fe8469c4146fb50b21296cf60c901c8c563baa86156e2a0d9880d6afa600547887a4305e8ce299f030b81ecd6395f8e700b9a470b3584681db8ec43a9bb9b80e920a4cf59a034d153f33db436a5ac109a1a9329e98e0ddda3b888a9f88fc01ef46d0112ae65a450b281ad354b1604a24d6575f33630181e57d45ffdf16a7549852f5c96ca2560e5bbc7f90ddbf914bfa55fa677e041f4238c3a5492e0edc99a2a6ec5fd2371f52e5f8efe7b31b8e60f3d814666eb2b271c83afab22113561019969bb805202b3e88c489f7826cc43ebeae3d0fab3651fe26f6fb240c97cfb3f6c6756c1cca6bfa0df6ac5174442aea1f6a19d6b974109c46ba2dbf272fa86a857cceef3460c02302b1fc0a7916d9a7ba037e3d894f714ccffbad108376b647b75cea701f03c7b2271115c45642aa701544a74e422a9302e94432748fbf54d76ec194f7db880e304be16b886b81fad3887cea810fa0afe6ebfbf29df344770f28661303ef0ce9e58f2a8ee6c3af9a323eb987ffdcebc64563cb0f08492db1e3d99219c08f89c9e5e50e8e259db5ea69de04e709a89a7592f0703aa48e1f8c40d7df2e3fbc513a957cd63cb5a997323efc606cf74b1f0efff2fd69f7ebdd497e58dbbd8656a40eee8a8f2b1c5d46340aa6b4d8846c47815c8d050035a0ba3812bd3802e2c453b76993d3c8c9f1ee82aacb560b86f7d5c49dc41dbd5db541cefceb2b1fb87b44450ad05cb647419f8d11d8d394f8f4c96d925ef93edd3f9b2b5b3fca95a7dc3054e5677b1bdcae9fafb0f171b24484a6264757f8cccd6d7e1edf7fafc000f282a3246505c6575969aa8c0c5e3e5fa2b4e576b858a8f9098bcd7dcdd00000000000000000000000000000000000000000a1d2f3c'
  },
  {
    'set': '65',
    'tcId': '1',
    'comment': 'baseline',
    'flags': 'ValidSignature',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        '39fbbb0d97a52c79844213b325af823a7f16a174e00a5b3daeb3e6e6d1c89681'
  },
  {
    'set': '65',
    'tcId': '2',
    'comment': 'empty provided context',
    'flags': 'ValidSignature',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        '39fbbb0d97a52c79844213b325af823a7f16a174e00a5b3daeb3e6e6d1c89681'
  },
  {
    'set': '65',
    'tcId': '3',
    'comment': 'non-empty context',
    'flags': 'ValidSignature',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '436f6e74657874',
    'sigSha256':
        'c32dd9c1fdb53c049ebb75d98604d27593e32f5da2b1201c9289692de6ebea2e'
  },
  {
    'set': '65',
    'tcId': '4',
    'comment': 'longest context',
    'flags': 'ValidSignature',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '48656c6c6f20776f726c64',
    'ctx':
        '414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141',
    'sigSha256':
        'e016b21537310a1eddd2f5093c21dfe5626919c8103b6e520163d2072c9e7685'
  },
  {
    'set': '65',
    'tcId': '5',
    'comment': 'context too long',
    'flags': 'InvalidContext',
    'result': 'invalid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '48656c6c6f20776f726c64',
    'ctx':
        '41414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141'
  },
  {
    'set': '65',
    'tcId': '6',
    'comment': 'signature that takes 1 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '0700000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '54dffec43b1410c8f11bd3f9534830dd2cb98fcd3809a2af3634a89d936954d9'
  },
  {
    'set': '65',
    'tcId': '7',
    'comment': 'signature that takes 2 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '0f00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '5627158fdfa74d6eee54bf2ae2f362257cca6f13f8e616de2714ddf1400a7e31'
  },
  {
    'set': '65',
    'tcId': '8',
    'comment': 'signature that takes 3 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '0100000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '5e558b25ae2f5faed3c160835267448764534050312093c05c46084c92b1c2bf'
  },
  {
    'set': '65',
    'tcId': '9',
    'comment': 'signature that takes 4 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '0800000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'd374ef3bfa5184fe05b40c2cbcb574eb564aeaad976c68317b082f91c972410b'
  },
  {
    'set': '65',
    'tcId': '10',
    'comment': 'signature that takes 5 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '0500000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'b24ad2b44b4594641324b3b503eb28c01f82b2bef7dbe5d0c20104a137022b19'
  },
  {
    'set': '65',
    'tcId': '11',
    'comment': 'signature that takes 6 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '2c00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '2551eb35723254b4aea274ec377211b04e4d39ebc3f021fa8cd6ed599e6e0cc6'
  },
  {
    'set': '65',
    'tcId': '12',
    'comment': 'signature that takes 7 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '1200000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '89eb4bfe466b831c08dff67b5c795b4c7a2825dc4931c8d398990bc83c03518d'
  },
  {
    'set': '65',
    'tcId': '13',
    'comment': 'signature that takes 8 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '0900000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'e233ab9c07ae5059e8acd4394981f2e38f9def2a745485c12f46e959ddb8989a'
  },
  {
    'set': '65',
    'tcId': '14',
    'comment': 'signature that takes 9 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '0a00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '3bfa8cd6ef8ceb051093b58da064176111ab388158ab9d65bb53d2b32ec25241'
  },
  {
    'set': '65',
    'tcId': '15',
    'comment': 'signature that takes 10 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '0b00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'cf7d1ad54141e64d1e282faa875500faadc30184cdb91e1d9c4c7f2b3aeca845'
  },
  {
    'set': '65',
    'tcId': '16',
    'comment': 'signature that takes 11 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '0200000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'f0913aede6ba6e4da48e74816564187866cd1d88ae305edcaeca4fa12447b343'
  },
  {
    'set': '65',
    'tcId': '17',
    'comment': 'signature that takes 12 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '1000000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'c422cd93494f1c308995759704d7fc128397d74b4aba452431183f607d24ebe2'
  },
  {
    'set': '65',
    'tcId': '18',
    'comment': 'signature that takes 13 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '1500000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '9128d18d40e31fa03586ca95f3cbe2903609e25541ae8eb7959c8bbe8a2ea48b'
  },
  {
    'set': '65',
    'tcId': '19',
    'comment': 'signature that takes 14 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '8e00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'c144211bd712c5002af91f68d36ae9e473a7fbd1d0a37b80ab48b01ed2570a8b'
  },
  {
    'set': '65',
    'tcId': '20',
    'comment': 'signature that takes 15 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': 'dd00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'b81eca51a33fadacd9bea2bb2d8420038dfa1d238f9bb4ce96250fc5759589e0'
  },
  {
    'set': '65',
    'tcId': '21',
    'comment': 'signature that takes 16 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '6c00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '8907d796e4a813a632fda92cd5b7e4058c2b330c58d87d8223521acd737ff998'
  },
  {
    'set': '65',
    'tcId': '22',
    'comment': 'signature that takes 17 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '2400000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '062fd2681edce7dac8b55b01ef9f2cdcd0d0187e47e0e4f77d4405ea486f94a8'
  },
  {
    'set': '65',
    'tcId': '23',
    'comment': 'signature that takes 18 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': 'f900000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'af8ce84df5095a1798a16b3547a7422afcd07fa78210f4fde81ae58d6b92deb7'
  },
  {
    'set': '65',
    'tcId': '24',
    'comment': 'signature that takes 19 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': 'a401000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'ad27d3a269c7bf5a2e58fe24bfedd20ab96a2ee45905a112e0491cf3fc38808c'
  },
  {
    'set': '65',
    'tcId': '25',
    'comment': 'signature that takes 20 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '1305000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '1924d59e760216f824dcce8081f57f8147e9890163dd67788ef505b4071f290e'
  },
  {
    'set': '65',
    'tcId': '26',
    'comment': 'signature that takes 21 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '8d00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '1ab414bf7df407ea646005ccb084b05151d8aa3b9c2fee357bea257f08ba7365'
  },
  {
    'set': '65',
    'tcId': '27',
    'comment': 'signature that takes 22 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '7d00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '9f5f11f15fdb5161169a4931d135aafa6d8b854c7041f3da4bea92970f48de51'
  },
  {
    'set': '65',
    'tcId': '28',
    'comment': 'signature that takes 23 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': 'b900000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '09c71a315acf1d6f950ef2266ab51805b3408f96ff5c66af100787578cbaa8d4'
  },
  {
    'set': '65',
    'tcId': '29',
    'comment': 'signature that takes 24 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '2606000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'a4186615b10f5e4b3d4a2adc31021ea45fe9aabf76ccea7e7608062d7ab1d56f'
  },
  {
    'set': '65',
    'tcId': '30',
    'comment': 'signature that takes 25 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '4301000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '64048b81fed0edbcba002eb61edad14ca15cbf30a8234cecf52b7347c292bc7a'
  },
  {
    'set': '65',
    'tcId': '31',
    'comment': 'signature that takes 26 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '4801000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '18752b03f82fd8605d8fba52c5f7f76fa7ab3fc4bdd276f1d91507644fc2b497'
  },
  {
    'set': '65',
    'tcId': '32',
    'comment': 'signature that takes 27 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': 'c302000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '11d3fc6d90fbc857772de431453e37abbc9826fa763067f07ddff31eece7dc8e'
  },
  {
    'set': '65',
    'tcId': '33',
    'comment': 'signature that takes 28 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '8f07000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'edb36777fc78ba41af1be1f768eba930c30dd2add3a352819bddaf289d380d20'
  },
  {
    'set': '65',
    'tcId': '34',
    'comment': 'signature that takes 29 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '2001000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'ccdde38760861ad2ca1527bb65fa500d5d009abe3d8f856fc470e52df31f2656'
  },
  {
    'set': '65',
    'tcId': '35',
    'comment': 'signature that takes 30 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '4901000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '1aca0e2f580b3a75746e3a6186893369a494ecf71a9f26ef204d911f3a44b48a'
  },
  {
    'set': '65',
    'tcId': '36',
    'comment': 'signature that takes 31 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '3308000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '276e3871f71c1628072aaf3e20cca0b24f319679bb69bb2f2c4da4f9653b8aed'
  },
  {
    'set': '65',
    'tcId': '37',
    'comment': 'signature that takes 32 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '9721000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '67c36b13b0dea6943797183fa03bbb2f6f109667e7e2190308fb1c0f07005c76'
  },
  {
    'set': '65',
    'tcId': '38',
    'comment': 'signature that takes 33 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': 'b504000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '01b2858e6f751f20d33f5cdb3e494f72fa0b6d6ba67590c05cc53c759de25537'
  },
  {
    'set': '65',
    'tcId': '39',
    'comment': 'signature that takes 34 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': 'b502000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '4db2225d517d7660323a8ce243398024938b25fea32d1fcd0e34bd400dd1cbe9'
  },
  {
    'set': '65',
    'tcId': '40',
    'comment': 'signature that takes 37 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': 'd20c000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '1d7b3eb971ef6cad8209eaaadb5183eb38adfb108c481af2bcb450161f923379'
  },
  {
    'set': '65',
    'tcId': '41',
    'comment': 'signature that takes 39 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': 'cb0c000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'dc6bf696bc26935dd3c1a4f4ba981781f504b9798f8a702f04cc62446b5d9f81'
  },
  {
    'set': '65',
    'tcId': '42',
    'comment': 'signature that takes 43 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': 'fe03000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '79c7a4e568eb2cc0f463c1ceacabc728a21c583113aee22f03227a39e6ae3ab7'
  },
  {
    'set': '65',
    'tcId': '43',
    'comment': 'signature that takes 44 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': 'bc10000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'ecfc8661b5f696ab5ad2ccca405a4e7f3d83b1f7ace95fdf5c1b830bf4bb39e5'
  },
  {
    'set': '65',
    'tcId': '44',
    'comment': 'sample_in_ball requires 1 SHAKE blocks',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '0100000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '5e558b25ae2f5faed3c160835267448764534050312093c05c46084c92b1c2bf'
  },
  {
    'set': '65',
    'tcId': '45',
    'comment': 'sample_in_ball requires 76 SHAKE bytes',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '933a000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'b9c90034629199ab8deba43982d4f31f464ca0aa3c41243f4872eb07de42a7ae'
  },
  {
    'set': '65',
    'tcId': '46',
    'comment': 'z_max below the limit',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '8700000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '3b0c7a89c14176246995400d9bb9b02d86b1d5e4feec92c6c4f25b8532de59e7'
  },
  {
    'set': '65',
    'tcId': '47',
    'comment': 'z_max above the limit',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '6e01000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '76b0b39f41c19a3276a3a94dd69ab394adede2bbc2f3ea149b9d1c102551974f'
  },
  {
    'set': '65',
    'tcId': '48',
    'comment': 'r0_max below the limit',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '3c00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'facafa123eb5d07715505f8645c95714d7265a5d891dee642b2c863331319c1d'
  },
  {
    'set': '65',
    'tcId': '49',
    'comment': 'r0_max above the limit',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '6400000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'bf1ea9780242b2038b2155a548d460222090363e6fd56f98f2a20e716c4a2db0'
  },
  {
    'set': '65',
    'tcId': '50',
    'comment': 'h_ones below the limit',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '2d05000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'a2efea9466471d0677a0438b7118aa82eacf9e3acaa46f9e0cc2ee2aa973bf9b'
  },
  {
    'set': '65',
    'tcId': '51',
    'comment': 'h_ones above the limit',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '9a01000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'c85ba39f1176cc26e0c608c8f1726f0508a8c00989129f18b88d2f1b6e6f764d'
  },
  {
    'set': '65',
    'tcId': '52',
    'comment': 'high_bits called on the edge case',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '8803000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '535fa6f13c9b568958d6285574ded795be070176822ff6165dcf5f72de07f96f'
  },
  {
    'set': '65',
    'tcId': '53',
    'comment': 'low_bits called on the edge case',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': 'b502000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '4db2225d517d7660323a8ce243398024938b25fea32d1fcd0e34bd400dd1cbe9'
  },
  {
    'set': '65',
    'tcId': '58',
    'comment': 'rej_ntt_poly (sample_uniform) requires 5 SHAKE blocks',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '0100000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '5cf5ca52795ec3625aa2a4f78896a05d727be90ad855a17793f3ca152205dbc3',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        '66d43d53a9021642290ad9a8c52da8babd351e6451c2abd75b4d6fa061e5b0ef'
  },
  {
    'set': '65',
    'tcId': '59',
    'comment': 'expand_a requires 150 SHAKE blocks',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '0100000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '5cf5ca52795ec3625aa2a4f78896a05d727be90ad855a17793f3ca152205dbc3',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        '66d43d53a9021642290ad9a8c52da8babd351e6451c2abd75b4d6fa061e5b0ef'
  },
  {
    'set': '65',
    'tcId': '60',
    'comment': 'rej_ntt_poly (sample_uniform) requires 783 SHAKE bytes',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': 'c341000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        'fc740d33115fc51bd657ff2158faf67ba9cdc08f35cae7aa35f1e02431afc437',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        '5fb6ae6b2f3ea5198eab0588d4b74480a08911651f5c8e685d2f6e0c2dac9754'
  },
  {
    'set': '65',
    'tcId': '61',
    'comment': 'expand_a requires 23103 SHAKE bytes',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '511e000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '1f1091ebfe9ca54d7fea02026fc9f4ffc87868440d6d061f6f6f9319bb4fa16c',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        'fb8c2f96d17e43ffb1cd81fc4df04e62b7054be188ee69198e57babd126eac49'
  },
  {
    'set': '65',
    'tcId': '62',
    'comment': 'rej_bounded_poly (sample_uniform_eta) requires 3 SHAKE blocks',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': 'f6f1010000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '8580dbb4a4f94a10101143cc26b6abb2caedc1c20fbcfc08ffb33edfa820d5f0',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        '762966910d9c385508bbcada0b1da1900981d74ed8c0bb1c23a00ad557c7eeb6'
  },
  {
    'set': '65',
    'tcId': '63',
    'comment': 'expand_s requires 23 SHAKE blocks',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': 'f6f1010000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '8580dbb4a4f94a10101143cc26b6abb2caedc1c20fbcfc08ffb33edfa820d5f0',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        '762966910d9c385508bbcada0b1da1900981d74ed8c0bb1c23a00ad557c7eeb6'
  },
  {
    'set': '65',
    'tcId': '64',
    'comment': 'rej_bounded_poly (sample_uniform_eta) requires 277 SHAKE bytes',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '4cce020000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '1ce25692799ab125dcbcda07c4d33e4f812169cdc617ab0b2c7633dc9e62b8a2',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        'fd1b98da76aba545cfc6a3b9d0d405acf7a30df5d4baca26324cd633b6e87f49'
  },
  {
    'set': '65',
    'tcId': '65',
    'comment': 'expand_s requires 2649 SHAKE bytes',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '9b8e060000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        'de810e925560c810e35895d9447fe64b32c04937f3c6cbf20c142f47143444aa',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        '6dec38f9d6c46d7fed3461967cd4916d3521a0748dde81be578a57998568ef3d'
  },
  {
    'set': '65',
    'tcId': '66',
    'comment': 'power_2_round returns a remainder of 4096',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '4200000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '6dd6fbf86c1218d3372dd1b820b64ce208d91685691f701ded4d229b40d077a4',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        'dcf792aac6b62c48edc12ff8694449255d19c8de209d3fa13c95bc2d81954ccb'
  },
  {
    'set': '65',
    'tcId': '67',
    'comment': 'power_2_round returns a remainder of -4095',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '4200000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '6dd6fbf86c1218d3372dd1b820b64ce208d91685691f701ded4d229b40d077a4',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        'dcf792aac6b62c48edc12ff8694449255d19c8de209d3fa13c95bc2d81954ccb'
  },
  {
    'set': '65',
    'tcId': '78',
    'comment': 'sampleNTT samples the value 0 during matrix A expansion',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '9107000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        'e80cbacd08dfd42f28d0b7160aee445d346c6f01d0741b59a204790d4f99d76a',
    'msg': '',
    'ctx': '',
    'sigSha256':
        'f8b6031054989ec716b2f51f5d0cc688bb69ba13898443008463c278919c128a'
  },
  {
    'set': '65',
    'tcId': '79',
    'comment': 'sampleNTT samples the value q-1 during matrix A expansion',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': 'c603000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        'b132a0082135a5d56d8b20e39707224ec55acd15182c51c9d7e7b45ddaadd2c6',
    'msg': '',
    'ctx': '',
    'sigSha256':
        'adb8752478215007bc37388f7856f1bdf52b139a2dd34f635e580dae7f26279b'
  },
  {
    'set': '65',
    'tcId': '80',
    'comment':
        'sampleNTT encounters the value q (rejected) during matrix A expansion',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '2c07000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        'e5744c636310dc8aa98cbe1f1b519f905351858112ee25562d74e6bb2f567bdb',
    'msg': '',
    'ctx': '',
    'sigSha256':
        'ad7e57f115af2982bb52f092eb5b840608cee9bccb72ff32f222a7bd748713e4'
  },
  {
    'set': '65',
    'tcId': '81',
    'comment':
        'decompose coefficient mod 2*gamma2 = gamma2 during verification',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '085ba380ff386dd52e42349c6eb88489d6058ea541a4e3fb0dce9a3fd1f7a911',
    'msg': '000000000000001f',
    'ctx': '',
    'sigSha256':
        'a2d3e5b8a7723b7d778e1f2c38e8b59f10804466f402c25a595e75f768e92db5'
  },
  {
    'set': '65',
    'tcId': '82',
    'comment':
        'centered_mod output is 0 (coefficient is multiple of 2*gamma2) during verification',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '085ba380ff386dd52e42349c6eb88489d6058ea541a4e3fb0dce9a3fd1f7a911',
    'msg': '0000000000000023',
    'ctx': '',
    'sigSha256':
        'ca0d81934d0908f1c71922d0a14b9ed9859093dc3d5afac1311c4efcbd01dc17'
  },
  {
    'set': '65',
    'tcId': '83',
    'comment': 'centered_mod output is 1 during verification',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '085ba380ff386dd52e42349c6eb88489d6058ea541a4e3fb0dce9a3fd1f7a911',
    'msg': '0000000000000089',
    'ctx': '',
    'sigSha256':
        '8a6ef7644c870cac32553a2a7403bcfc70f1d25f3f7b00f26f7753aa7b314a52'
  },
  {
    'set': '65',
    'tcId': '84',
    'comment':
        'decompose coefficient mod 2*gamma2 = gamma2+1 during verification',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '085ba380ff386dd52e42349c6eb88489d6058ea541a4e3fb0dce9a3fd1f7a911',
    'msg': '0000000000000135',
    'ctx': '',
    'sigSha256':
        '33997a3580f15190a52117b755594a1dfb47f43040d21ed2ffc1152a0f1db0e0'
  },
  {
    'set': '65',
    'tcId': '85',
    'comment': 'centered_mod output is -1 during verification',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '085ba380ff386dd52e42349c6eb88489d6058ea541a4e3fb0dce9a3fd1f7a911',
    'msg': '00000000000001a4',
    'ctx': '',
    'sigSha256':
        '47f565456487f1cb0f22af7eb6f43482a3f9a0ee33542b094604afaad798fa54'
  },
  {
    'set': '65',
    'tcId': '86',
    'comment':
        'decompose coefficient mod 2*gamma2 = gamma2+2 during verification',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '085ba380ff386dd52e42349c6eb88489d6058ea541a4e3fb0dce9a3fd1f7a911',
    'msg': '0000000000000280',
    'ctx': '',
    'sigSha256':
        '0fb90c4a81aef344a3f1e623c8a266eff145c64cbc89ec10f36259cfb6e02440'
  },
  {
    'set': '65',
    'tcId': '87',
    'comment':
        'signing lowBits boundary in decompose special case (skip r0 adjustment)',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '085ba380ff386dd52e42349c6eb88489d6058ea541a4e3fb0dce9a3fd1f7a911',
    'msg': '0000000000000633',
    'ctx': '',
    'sigSha256':
        '3f1432f77280ea125a6a6bb2e2f3ebd9440a9b12def447dedbae1a368174d41b'
  },
  {
    'set': '65',
    'tcId': '88',
    'comment':
        'signing lowBits boundary in decompose special case (r0 adjustment flipped)',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '085ba380ff386dd52e42349c6eb88489d6058ea541a4e3fb0dce9a3fd1f7a911',
    'msg': '0000000000000633',
    'ctx': '',
    'sigSha256':
        '3f1432f77280ea125a6a6bb2e2f3ebd9440a9b12def447dedbae1a368174d41b'
  },
  {
    'set': '65',
    'tcId': '89',
    'comment': 'valid signature with maximum (ω) hints',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '085ba380ff386dd52e42349c6eb88489d6058ea541a4e3fb0dce9a3fd1f7a911',
    'msg': '0000000000000150',
    'ctx': '',
    'sigSha256':
        '0a4fd5fffe90894ab1ace3ebcf408f184fdeef92d3ee3abd2cf8e0e742ff6f69'
  },
  {
    'set': '65',
    'tcId': '90',
    'comment': 'valid signature where one polynomial has zero hints',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '085ba380ff386dd52e42349c6eb88489d6058ea541a4e3fb0dce9a3fd1f7a911',
    'msg': '0000000000000084',
    'ctx': '',
    'sigSha256':
        '2d91418ffd01b479e611827a9fe109197c4f46deebfbf05f13f9f297c099b87f'
  },
  {
    'set': '65',
    'tcId': '91',
    'comment': 'empty private seed',
    'flags': 'IncorrectPrivateKeyLength',
    'result': 'invalid',
    'seed': '',
    'pkSha256': '',
    'msg': '',
    'ctx': ''
  },
  {
    'set': '65',
    'tcId': '92',
    'comment': 'private seed one byte too short',
    'flags': 'IncorrectPrivateKeyLength',
    'result': 'invalid',
    'seed': '00000000000000000000000000000000000000000000000000000000000000',
    'pkSha256': '',
    'msg': '',
    'ctx': ''
  },
  {
    'set': '65',
    'tcId': '93',
    'comment': 'private seed one byte too long',
    'flags': 'IncorrectPrivateKeyLength',
    'result': 'invalid',
    'seed':
        '000000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256': '',
    'msg': '',
    'ctx': ''
  },
  {
    'set': '65',
    'tcId': '94',
    'comment': 'signing exercises all rejection paths',
    'flags': 'ValidSignature',
    'result': 'valid',
    'seed': '9d881c3a88a1edf505eccd12c92f8d0be6fc3aa2d6e095e7873b45802955c4bb',
    'pkSha256':
        '58dd31f14587c3d9063dfa8842233c8f202b35156f32a4efce5e9a9d7c0e679e',
    'msg':
        '1a84210d357a88c86a11e31524ec0d2e76b9cf2b042516ae6242a02068253eb475a71d64c3d1080767b6f77676f6d6626604890c8f07acc85177d9475eb52220',
    'ctx': '',
    'sigSha256':
        'c9620e39ca198fc2ce15aa3a462bef32b33186fcf8b812700499d7e54f06edad'
  },
  {
    'set': '65',
    'tcId': '95',
    'comment': 'signing exercises all rejection paths',
    'flags': 'ValidSignature',
    'result': 'valid',
    'seed': 'b5952a6bc7422c883955247fd852b08f49a6315b1eeb7ca9d610959b3f6b353c',
    'pkSha256':
        'fe77eb6a8ceab49a0db0a61100a89ab12c4b910e997290e9efe8d6663d99a697',
    'msg':
        '679b88b9c33050563f8c56fc3a659e59c8ccb2e7a91b5bf6bcefeeac24ca97a4b4fecd0a7e903d73c8fad6c7aa94972b0c7f38d328ea7cf630558a37c33d382e',
    'ctx': '',
    'sigSha256':
        'c6ea90022733effcef45e883d662fc54e8ec7b30a8ab9534582f3c79fe25f11d'
  },
  {
    'set': '65',
    'tcId': '96',
    'comment': 'signing exercises all rejection paths',
    'flags': 'ValidSignature',
    'result': 'valid',
    'seed': '31cf3cb35d5237e805c8a1722f221cf138ddc0d3734ef3771be811f065e3e86a',
    'pkSha256':
        'b6743c38a983280dc6cad0a7e31e523a9284839c56fd6f3840f324d106cad81b',
    'msg':
        '676f8eb2cdfd17fbdbbc03a0e9fd3e7a94ea50d51cfbec7a3ee0de7858e8318a8a076fd6b0ad10aaac1d6dccea45ba40b42c4d318586b74d64a1a6ef1877d0f0',
    'ctx': '',
    'sigSha256':
        '55245acd9679f830f890d0ac22a56c194a98fa80f684c2741155ae2141075d5b'
  },
  {
    'set': '65',
    'tcId': '97',
    'comment': 'signing exercises all rejection paths',
    'flags': 'ValidSignature',
    'result': 'valid',
    'seed': '230e1916b4f5705225dcfbce6d90cd1dc370b893c25c97bb0f18c30a0fef0b76',
    'pkSha256':
        '89287b4f79e298dd29d96b29a12ac00bb28a3d7060bca0785c3f84d185f2ba5d',
    'msg':
        '7e0bd48d8a6274c7e62f31d80911ba1d6ec8e5ac5f11d2f17522d345140b6b25f4bf8d0d94f2a60d2c245ab5832d12d4e1f5a401b28a18fd49299f3c37b6bf0a',
    'ctx': '',
    'sigSha256':
        '6a1688caffb6cb009d480c19a1938e92d33480e9797b343d0677bb32b9416995'
  },
  {
    'set': '65',
    'tcId': '98',
    'comment': 'signing exercises all rejection paths',
    'flags': 'ValidSignature',
    'result': 'valid',
    'seed': '1e832a9a8c49a62794692772b760f29ac214ead38d11128e33b5ca62a775df99',
    'pkSha256':
        'ba1b033e4935ec1a4a2cb21204a721deb3bac6c68fb93c6fbfc452fcab760733',
    'msg':
        '545e06b58af27569994a4831656ed1747115249f8874ec9799294137eaff40f5e81e4c134f306c5a3d45069ff1457ed9ac304b0541f140d432cb1d0b9a1d83b2',
    'ctx': '',
    'sigSha256':
        'c0dba8c0470d5b185cf827ceceaa0412408bb3f3f2cf5b27bcfbd7411fcdc806'
  },
  {
    'set': '65',
    'tcId': '99',
    'comment': 'signing exercises all rejection paths',
    'flags': 'ValidSignature',
    'result': 'valid',
    'seed': '9488a1a4f206a015aebaa2f122a81f51f74869d9088af66a9179e24f480651df',
    'pkSha256':
        '8ae7937883d7ff9c606c98fd2ea17e60000a6cff348ea4e0d91a816badc4d89b',
    'msg':
        '1602e1d5b2069b7c7c48d3122ac3a01f88effa081537cd041d13670394a5782cfbb6d66259471c7abaf2883c4593a88d3d8d4b096d669a6aeeec6e3142ffcf38',
    'ctx': '',
    'sigSha256':
        'c7be749e4d14ed0ca93d93a0173c1c4ff176afadc51faecd9efc805179b3ef17'
  },
  {
    'set': '65',
    'tcId': '100',
    'comment': 'signing exercises all rejection paths',
    'flags': 'ValidSignature',
    'result': 'valid',
    'seed': 'ba129fba657782adaf97b29997f9864cee942bb09cd6593a3e0c995b518bbdbc',
    'pkSha256':
        'ffaede4a4d1da15390e4447ae8976e1f42542f9bb05b8df7f1d196d0a1df0510',
    'msg':
        '868dae887821ba42e2b114f544ea6475e7caddf157d38a45ed972055d3d3fa9c5b790bb4505377d1b4aa20f3d1f04e20b44b5fa8d6bcdc06b6ccfe007fa0767b',
    'ctx': '',
    'sigSha256':
        '537a1d1f8e51d816cc4d9bd351c26f780e78d935ff9fcc39416e7b48fc12d218'
  },
  {
    'set': '65',
    'tcId': '108',
    'comment':
        'deterministic signature with ctx length exactly 255 bytes (upper boundary of FIPS 204 domain separator)',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': 'a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1',
    'pkSha256':
        'eeb3e0b6172facb84494c721e462752f09fe365a5ecba65bf94ef20202441fdd',
    'msg':
        '577963686570726f6f66206374782d626f756e6461727920746573743a20637478206c656e6774682065786163746c7920323535206279746573',
    'ctx':
        '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfe',
    'sigSha256':
        'c23eb6278d0e3db3c6a2273068b612a218d2ed4ebd968273d2dab95f8b6ec44c'
  },
  {
    'set': '65',
    'tcId': '109',
    'comment': 'randomized valid signature',
    'flags': 'Randomized ValidSignature',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'pk':
        'f5408337d0fee65c28851226a5fa81b58464632c78e2a9bef70d330f2e3a5f74d9cf676aedd1067c91a5dd5d4edc46f868a93ffec9f44e254e44f682a153aeadf228e8db7c5fcfed30cc3408e261ab896876bee56660d2a7c1d7eac20c5754255206a178f7156295065ce7876f90c48f44bc37f3a00e32eefd3a4bb1e298fe283d106eaef92a33a594253a2a0790976a1d04636f8672d28c06c852ea8bb43b84bff512996e7616963d5b9a2906466a152c7ea9be178be35405683b44367af85d2daad87630c1e21ba5490154f0141780f5ed0407cb0b975dd56d5930f9b26413b843b83f3693304b0038bd3e4bb398868060ea18c9c67099376470a50deb052e4056743fbcdf0341b192663bd1c21ba3b3d5666e0d0e29c4e1ed0759ab0bd9d1d355011b94e0ff0c049b03ddb7138640667144fcacd7265f55a07e5387f1abd30c037cf14d436aa855f827049215440d8007f61460500d943f57ffb6bfee6fedd2fcec52882d7d8da1aab29e892c8beac3df3234b4a7d2eca3a45c6623c52bbdd07c1c94314b706988a52029f8f8b06e874b741d72926652c78c6ace2cfd8864eadb2e4b39cafe6e03e4edbafa2747db9bc42f92af8b031e3e380846b1bfd15ade88c285d6a6fffe91eafc8b17de6cbc68575f323cc09fc20e49e8efd76f9568bec486b78df4245428d8d0d5f53873e11de65fda4c770b521a8c67f5c51d48cc26358954514447881fd9a42e5891dac7e1db5249d7861b322111e5fb929bee9ff5e9d5a2667ba93e63fc03040d2e82648f89e89dec1d1d2dfb9efeceb7940f7dcbebeb5a239cc1c54d8f7d52cba220d0634e15df46a58280bc5a48840bd39274cfde150f9ad9a40f6398d715350925f0e0501944409f32331a362bdaaafb3d8ce71c964332d6afb7e684f99951246d88081c86744ae68133f22c53a4b5ae258f230a98491d2d43a79a6d0f4d54a3b62013965ac7c82d0507125a38a0277f81cbc1d46cef2a131c6f51b88ec0baae0c82a6a0e72831cb06f9116cff5111d597e01057d32805a008f52c9aec3311139bfb35982789ff83bdd0c31e9f1080e8ed8eb99fde66bafb29e3357389fe3785b60c78e229ef073e1b65e34d848bd4d8a4f251551e2d38d2546afbc205d3c6dab34d2b962b1afb44f1d22fc10c6744fcd6b636afd3cb414b16c2e0d708fe9f51ff19120bde693b028b6d1e6dbe37b4b8b3bc7c6f7a842701603869d3ded572500f085502efc8d3cc62b30e5cdbcb5e86d9c0d42973bf755df539cc0aea58f9148386db67bd2bf70cd12ccd96d5c66fb271416b772465228dc44b079178f9b766370b66a79b871faca246ca6f8f63be9f0668297ac446cad5cf4a83318b1b00ecbd283f0eecee60a9a37a27abdbdbe382e307970002837dfc0bd3934ebd008918fd4bd383c02c9d37f694996e989a49075767ebc4a2981ef5275455e026cb0bd70946cdd1fadaf251381d324f9efbb860d1b280c29685bab97d010676273b45cca12ac3966aae342c84e2357eccf252577743b8787967b40b07ef2d3d9e6c1a3bcb059cba0fdb7f0d4f815c242b8e14acd3375e608e9230ba3cf8718f43882a3e1e661a2bbe81830d34741f33473e263b3790abe67acf29f5df44865b2ffbc96975fd62738a64112deda5a2534fb0a23b3b3024df986391badf9041c593c313a7ca1e1fcffcb65b07b9a99337b4a4acf616cbe1553eb9541f38aa6247342905995233a28172ca13396b2a9662970120f82b92a213f43de7a232ccca3268265c9ce042d50915430a6c455f32277da42f9962fb9163b623231ebc080fa7b8e9f9021fcf85b98f9c483e4d2226b9326a5bcb2e7449ef029ae142d3a0f0c28bd4f7e9c51a12e1336f24dfacbc3f808a8f7dd683027bc948763b808fb0037394b8b41bc9b2ec7887e67584e03d11b15ca203b2bcb43f8881638c4e4eee7f846d09c7f89b7739df22b2c3acc235032ba8f7ae27b5b9d25733143e80a4cdde6770719c1e66ec2ce683612233e88fafff84c0745a98aa1254c8219c6c556348c2b5d1beeb61532d6bf7bde153271dc647460beb65fe0055b33fd6480dcbb9d7d471952cfa5be260c39721a8c5c89b9e966ae2dc9036451ec9f2c49433b2225e13f23e20c2bfba81a7b3a555883449238f7d48213e9f10ce19e76f1bdcfc73ee5524bd7d8be0a4b46784e238233c04fb99383ec7726f9717e1179dd14fba9ad6c2ebd1699f0ab0e57e6cad23875b029e89cfda06f51266ecd2eed4edafb51e82f2a506d57ba74da611774ca5fa2fff4a976519de425885e7d09219cf815b1767d4fc5a72c18918991a285086a6a766614a4d245387da50f28dd778fb33ab88c0918feba3768c55bb1f07aec33cfeed33d6faa4d34fd7227b365533c1e67dbc89f0b20195cf1cbd480d333ade1c9bb28308085b72ced430268c1492a27050c43668adc9cf8b8509447cfcd3c8f8d8eb554f704101786aa9ebca86991d250776a37a1f56fbf7d08e591f978da49c3870625879f70e2418aec5cba32fa8c346fa9038baebc35ad0068a4d03537aee14c2e71570a87490377fa8dd66f995aa044a522f0c7025a7ab2dd5ad30a64268dc112b7f9fa156df64d631f55f1d6edc55cec570a9c7372e29e02c8d4867bae249431dcf6ed2794a0183f0f7501201feca4a81d334c642fc8d38e9a90fa77429665e09e214797dfa455ff47c4f219d3a2cb0176bc2236455123c1c5da714ad29d580fb194f87173a18dc',
    'sig':
        '2a2cf6e6dae440b7b5079980c7bf4ae5744b8b0ae446bc13afa298ccc2cb015c4d67a1ce19b4e437e67ef29fe3dde688fd124de4b221047281ec28584a8cf9a2df85973b5cae879288e443cea45872506d22d0a6ac1848ca4e7bb2386ce985bdf5befeeae78f2e5c368a7a6c047246bbc0fc4a59c667f59f3b413997fc42fa34566269ac67ddfd410113e39c86259b622d0b13776e98838123662044c2e52979d9d3b82fbc12a27eca8a3f3a0288ef0cfde70909d41147990b69e15b5331fa2258d15b25f361ec86ecb08cd7142c59156ef8a5c9ff4872842c8b938533ed97aaa14174ac08905dbc5535272b6098f206289a7d1fa650769d42b63e4d604d0949f2a8408fbc483e63e99cc8f493ec400399da7a9dba160d833c18a121cd214ec36d9ca345f1e0f120195b514e004b4c69fff85f7672647eab09f3c5335c165a3c43200fbf167c9ad34e4cc560adebb16fbdbba21b77fbbc53554405534a7abb468715c5dbf087cf1622b5b25417df366314f6f460c14d8d6cf4a689fdc780003ff9323b704e9d099b00b147e055b2adb5d90e96266e5982f0488cebd20b5d56e1de7780020b35d343ddf28278739998c8efb6603e71272d61338e839a239290686eb9d8a9de9ef6bf20420e8a6ce66692077481e6b8365a7364dd4d5dc397a64d45c9e888061df2da11bdfa833fa27c6d41b713549a3dc0ad5be35e3cba0cf7c61361ab02e8d4ca7f63fc405cd19ae032b7ff5d64a2d411a1ae4e434346dc114e400fbb84d664d0becbfaf0a000173cf8e66c85e4edfe485f2949695a9045f0323ec75a30399540777b9c88d3029a1289fa4615c66920c3df8901fa8c7c8fe6116dae86b308d6730c81461b2511eacbc0477947c0b3a3ee2059f223336d1697de024cde292d2b6fe81aac2754254d8dddeae37ce65ba2570543cac6a901438dbd5fb1bd099f765c192f3a378d2ccf39adebadd3647e45bdd9f0814e323a7c9164fc1a7d4d7f9d8eaaaaa7a0550437cbb14d882140aa05eb60030c8cae0fb3557c86e1ff3137ebf798eec7af4f4f461d8029c61f3a261de36d83d7d195b67f589dd36c8c952a9116d67198cc043efea865c643ec0961ce589079d2e2d656a7d5b382898d2b81f50876b9f57dbc4c58ac977f5aa1b7cc8b4efca1aaca43c2189f98ced175ebdd2c34cb01285e62ac6f76873343424cec62a14bf0275c7852b4e7424c6d78ffd5e7cda91d3999d09d9d2c78148e0390fd9ccbe845feb9bd42d6f22159ce56bf24d6596f2dd4a1d8f51afcbadb9955f17749e830d6181dab84afeef4a2b1581dfc761e658801e96782530c9dcb072b24bfe43886d0bdf88a0ba9448af1246bd7ed9833eabd08bed75c4031a68d33d6ab6f9b1c8a9cbd1472640f2a556cdac35c35d505af9032467044d90df381f18cf46c8e03efddffb3f2b74d5dae0fe8a206eb122c0c0bd0bb5b8c7edd9e4e763e83f0559caf541949ca43a2f197b6369632a8e14effe7d5a81db1c61c0fc18cb22b413e279cd658a2e3a1eada80edef038c2b4651d4ff25e37453e0b8011fd22e544275f08b3badac9b1a764b3bcc0e7c4768756ac471b2c02809023dce4ca09ee0b9640d804e82e13ca28107bf286d0ab3375596823952240440b9ceeeeabd6057c472d7b868384009b744ad6c948dabd2ea98987e0821404ec1df0bdaf8ad4c935a381dc633d72ba47a18957d4c656dbd8bbaafc78879cd9005449c9ccbe8dd1020045db8e8c94d0ec7e15c41594dc4428b65ee40be20cd203d57d5182b7204a75a20e456bbc0dc57cf91c4020b496985322bb470772f6ed77457c4189449525014ccdf4dd78e5a6d5cbb13986d76c66721d20687fafd64333e013f21cc062067ea54eb121a5760fab5208a77a0fe108aa98a95431942c7e4a16309387efbf418fe4c2d5b9527c7cc79a1247c441cf1673d4dacbe06970ee441e332bf26ff45e163923f0c9a92bc9f5541b475c7b3a2ee4f40be35b71b325331aeec131298a80ae899e3491469a1472344cc1dd9e9567aaf68afad974289d375d8deed04c244549250e699dec1b99c2b63ab569c9e8847ace201a8ec76ba5f4d9175d7c732799ee7d8f028d2167ccee1c35e2deb994c4c20bba4c4de082e5aed5901bed8ad8851a4ba77a7ad539879e1efe846eb450f6da4ee4660a74b2de70f262d3c48f78e531ae5ecc211f6a3a7b810e7e2a0440197b22d13e195e1b52ca314cf7b711c6b03f669df5cb0dd86662dfc6863ce3840f54841c2a2d4d69b7280219a36b4d16c3716e29b7ab0da53265f55adc77b28957f4903c4398ee0cdb0b776e278b40a2e4a035ac6deed3003138add97ee0f168e61754eae22038b6f28fdbbd19f77a4fed4a42ccb6aa270a96dd51d72f0db5bcbf331f83560d3d1646424a2f8cdba4d054d1a02b1b4bde680857bba957b8278b3247dd52a5cd5949fa9cf43da31a17fb6fd60f24d2d00f78829f0fff7adc897a73679cd2d610889fba6b7407a671c2f8645a14cbc3780dac43f4687344590e59f719c4dd0bb209b504bddd88bca3374052fa1bd3e90acc33f05741f73942e2993d1e5f029449d54d334839dd1f08a4c0ee1f75e5d9f21e8db232008d8d769613b9f5b7a25d854190a3c1a17a86adfde95d7ee88bc6febf20aa97df3c3bf2706635abaea020f39efbff3902ee602ca3e6106c97aff17cb7f4620c536ed1e457dec281ac633f31f83922a9d270ced7254c493d3f79ecdfb0e5e7a637f6fc9c08ea1f3896deffabdc2457c6e017cc71500a755347c102498079b35f5ebcfa4e820ac72f4fc0b21067b70fa83e17e72543a5fc3d4c027b77e11d5c22787571b9571451a84b3e0a0ff76fc49604241d177d74a63ff21d12b707e8b8c4d6fce52ac97429fa79a7d1dacbd781391053f1c4fe57abb0901a144c5640f97ed93db92b5d2c84653268108fdc162954d30972bb4854f996f69f9c375ddb13c2db9dc9e1f43dedf3b805d17e702490390ac9fd2a4ca5dfa048104ab28d0769b05dcfd04fad629d377e5f8cd754eb9bddc8426d355b739ec6a2629cf584bae2146aedcaf19e312e5683c5a75b5dc2810f5327b7a092d06646c370852566c3b1dc229c45306eb833fa7f3df41c295e71927def5f8c2e36fdad67faecbfbf6226221685223a0b678ba984604a1854f5cc9a72f55f62f71382d8193a1eb81640c7776a9f0545ea67c02cd54f59ed2a0ef24b11d3fd8ae6f066911860b5c8e82b159428d0fc309076ceb00055cf66471741119a87df1ce02c8d92962e1c263ff5dd915ace17e51aac6ce3b64f86cfadcf4156a2ad877636b7cc1d9460ddae1b5ba2e43730e2b004d311a004f0302bec056246385b3f7dda50d18a0f9f92cb9f0eb3338a64fa7192dc421fd77b96ec56440f82530c624146490d34ddd08f5db60f060cad81b1999b8efdb6aa8ccb9a9675070b41bba7631a652e16f6ad8e3ac60dfa65a3110a2e2081d48d45cfc4c970afbb1c0ceaf0ea2f1fc4a68952228a276293e83d29b5bf62526042a77a5e2471a63c3a7c72d6b9f24dc4a623fc66ddf7967d553689cbe26297caf9e20f521460654c557e6fd1349ee4a0f57e6fe1f6d94f40937967d878b5bd3cf8396c70dfdb121a0de20a7f8b2c02afbefbe591a1ae67151617e51b197506922cb3eda3f564f702136ea4419f520ec9865226167e253b5f1445af0357abb3e60fb9909b6be304844cfc5605b025dcac0b0e7a1df29abcd5ecb3a446b63335c6553dfe23d5b586019074e493b23dabde86c4f311a252c6ac2b29710e3efe034d870f5d3e20ddb544f955e081a0eec6bef6bcf90a0cec7c436d7f6b0a738433e905cbb3b1a256612cb309e4d364abb455b07a9fe32430d3fb1ce89836bafe84d9391eec66ee44e663df7c55a9a2e951557a9addd788db3b77e6f776a274a1c33b51a535bb07afd3882464b163c93afec4f7c82296b9b61f315edd78a6e769c42df208d504b2c74aa9c29eef042e814279dc3bb9c859b5c4dcfcf4fcfe30a5ad3ec73fec5ffebba8ffd7eb113163ee9e0ced44f29a5e16f9f2ad7a7a05876920123da6f1a11d2a3f638cc5fc4f006431ce2dd3aade23c19b592bb9c6649f5e53a0cad753c4380f0897677fa1e296f6091d3d0b9cfda23d4f8735ffa7d27bc32bec78a02e2aab2b2db8064157d4fc2137d4fd1a536d33bca7f0f1dbd089ca3cba9e5a855c9472f694975d0238912317c1009d0ed5d4508a2166cea4e7997f4f0d035b6b08dc2b29f51946a90098c501f31820c9074608d2182fd9c6f335a77d49f8ff0853b765c2ba8da94f21b4872ae45923b1c21f78b14d7379facb642960712e18efcd8b2a41f1b9bad468907fc41a7e0857950ba4cf9bfe027395e2a3a73f9937897dfd606f31c7c9c0a0b013c5d95ec029dde06714fa709e6dcf844e771270d262ce120933a8a2d3307c3a55194fe325f5a3f34d06421ae2f108e238d51b219c66abe905b991d15d2f66490b509754f96a179afbf8aa1fb014bf1a8862a7f278ad7582d87197f63434fd1bb2259978bfe4bb7c64ee9dc48cb17b6f895e3771e6f622fc0b30ee3abc3f2983f3777d0d1e9ec1c28455779aaacc8d005163b598ca2bcff3487e31180aad4d7376285aaabdce00000000000000000000000000000000000060f171a1f26'
  },
  {
    'set': '87',
    'tcId': '1',
    'comment': 'baseline',
    'flags': 'ValidSignature',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        '1ad45bd0419e694375bd38ec11d8e0c228ab9ffac2fce4adbe6218d9c949e293'
  },
  {
    'set': '87',
    'tcId': '2',
    'comment': 'empty provided context',
    'flags': 'ValidSignature',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        '1ad45bd0419e694375bd38ec11d8e0c228ab9ffac2fce4adbe6218d9c949e293'
  },
  {
    'set': '87',
    'tcId': '3',
    'comment': 'non-empty context',
    'flags': 'ValidSignature',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '436f6e74657874',
    'sigSha256':
        '94d379ab53588db6ecd6789dacb30795d1a1e227775f23b4c401149604376ea2'
  },
  {
    'set': '87',
    'tcId': '4',
    'comment': 'longest context',
    'flags': 'ValidSignature',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '48656c6c6f20776f726c64',
    'ctx':
        '414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141',
    'sigSha256':
        'b3ff15456c30380b6b4a035b3b6ed29297ddcfa95130b37d8a82745e5b938e49'
  },
  {
    'set': '87',
    'tcId': '5',
    'comment': 'context too long',
    'flags': 'InvalidContext',
    'result': 'invalid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '48656c6c6f20776f726c64',
    'ctx':
        '41414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141'
  },
  {
    'set': '87',
    'tcId': '6',
    'comment': 'signature that takes 1 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '0500000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'd4cb01b163e5b9aae5ecf04b292e1724326a100d2c68fd74f5d88f91cbdf3be9'
  },
  {
    'set': '87',
    'tcId': '7',
    'comment': 'signature that takes 2 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '0100000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '76fbf6b391ba3575817adbb8e7aebf8a37f67dd2dc5e4b2e827bd74a7d01004b'
  },
  {
    'set': '87',
    'tcId': '8',
    'comment': 'signature that takes 3 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '0600000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '82e68da798a13b70fad444e321947ff6130063810c3aca72a5b664d2f603ec97'
  },
  {
    'set': '87',
    'tcId': '9',
    'comment': 'signature that takes 4 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '0e00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '3c56bc943a04db83ea99d620d2a1f34b21ab1848c89fec9c71c50cabc0b0ad8c'
  },
  {
    'set': '87',
    'tcId': '10',
    'comment': 'signature that takes 5 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '0300000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '7b69431da2a2c30cc81e9f71c8744418eb04874449aec58c355f243fa5423b08'
  },
  {
    'set': '87',
    'tcId': '11',
    'comment': 'signature that takes 6 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '1900000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'cfee6ad206df43fcaf4d0be983bc300f0a65903c4ea05086725eb1fcd536c97f'
  },
  {
    'set': '87',
    'tcId': '12',
    'comment': 'signature that takes 7 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '1100000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '1cd8628d445c41132e4d80d6ad1903ad5a26f838309a16d464647681dbdbb3e6'
  },
  {
    'set': '87',
    'tcId': '13',
    'comment': 'signature that takes 8 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '0200000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'ce78821bff1246d086d9791de56337f7155f47cc9ffce448b135e0b4568f520c'
  },
  {
    'set': '87',
    'tcId': '14',
    'comment': 'signature that takes 9 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '1d00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'd9d6433ec7e38d5f7d99d475658e8522b10609ac4aa8d490c5ec19584f5f669d'
  },
  {
    'set': '87',
    'tcId': '15',
    'comment': 'signature that takes 10 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': 'a200000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'be558f2848c462b476e833a41a3bc9d63cbc4c713ad3672148dd8fe064939389'
  },
  {
    'set': '87',
    'tcId': '16',
    'comment': 'signature that takes 11 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '3e00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '40160ef699177db02c90e9bee4bb1299e01b4077c3686dc91373c1b12492229d'
  },
  {
    'set': '87',
    'tcId': '17',
    'comment': 'signature that takes 12 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '2e00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'caccbb989e1f303d50b0a8fe079e601047e4e097e537759c88965010e0f1fcc6'
  },
  {
    'set': '87',
    'tcId': '18',
    'comment': 'signature that takes 13 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '9300000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '26f4386b82c28623ef11dbd052ec66c4fb708f5897f8f73a7a33140ec9ca43f0'
  },
  {
    'set': '87',
    'tcId': '19',
    'comment': 'signature that takes 14 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '7300000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '60ac2df083a9a68d7a3eb00e1149a325bb1423d50f7267d98c264ecf34017288'
  },
  {
    'set': '87',
    'tcId': '20',
    'comment': 'signature that takes 15 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '2a00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '769e6a1531d8670adbbbd3c875f797dbd73db50afa52b7a0d86e0454987f6efb'
  },
  {
    'set': '87',
    'tcId': '21',
    'comment': 'signature that takes 16 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '1b00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'bd9e2667c9e1ace42dcda78d7cf8cb5ef598abba5b50e2ba41a40a4129e06971'
  },
  {
    'set': '87',
    'tcId': '22',
    'comment': 'signature that takes 17 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '7600000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '8051412ecec8ceb14d2da1215163b6f1ccc4a2091067f3e0608da191a8bf0353'
  },
  {
    'set': '87',
    'tcId': '23',
    'comment': 'signature that takes 18 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '0801000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'a1dc07a08de87536f82b92838eb8824dd2e0bd8666a2eab4467a91e5c2e06353'
  },
  {
    'set': '87',
    'tcId': '24',
    'comment': 'signature that takes 19 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '1701000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '1e71fb4b18272c5ee7243acf35a6acd24b3a5f96c70c8f1cf401c0027d32d33f'
  },
  {
    'set': '87',
    'tcId': '25',
    'comment': 'signature that takes 20 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '1c05000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '7df67045038d36a7849c2d75802f429c0340ec9b853be179356b9389b86ab872'
  },
  {
    'set': '87',
    'tcId': '26',
    'comment': 'signature that takes 21 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '7a0d000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'c38eb98c02982c08f4a16a1a066b555255bcd4209bcca858ae90742cb5ab6863'
  },
  {
    'set': '87',
    'tcId': '27',
    'comment': 'signature that takes 22 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': 'db12000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '02ea4b4e3253d0e58566ec96a41afd3a156f18a7dc09596f5a106b648ab49464'
  },
  {
    'set': '87',
    'tcId': '28',
    'comment': 'signature that takes 23 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': 'ee09000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '99ce0613eec1e2b8c4306e34ccc97a672694d62bc35cabec81f51b1aa663b855'
  },
  {
    'set': '87',
    'tcId': '29',
    'comment': 'signature that takes 24 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '1c0b000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'd3b85fe3c4390a6a207a469a50bba0ea1ddd536462212b0ec4d8b569ec412b52'
  },
  {
    'set': '87',
    'tcId': '30',
    'comment': 'signature that takes 25 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': 'd908000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '2b012a58bc2faec51cac7e0d195b33a5c109b91f7482313c99b0b3b46f9e908b'
  },
  {
    'set': '87',
    'tcId': '31',
    'comment': 'signature that takes 26 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': 'd301000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '8583194ca5f8c49cfac8676cbd214d7b6b0fd02d349c9006d8a9689136eede2a'
  },
  {
    'set': '87',
    'tcId': '32',
    'comment': 'signature that takes 27 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': 'd81e000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '299b4d9a5bd47df3fe59bc47dbc5bc56ec579e262f55aa71cd102afaf8da171f'
  },
  {
    'set': '87',
    'tcId': '33',
    'comment': 'signature that takes 29 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '9b17000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'b96e326ac2a25fc31ae54aa529513c0ddada0fa4aa4459b5a45bfead23fe13ae'
  },
  {
    'set': '87',
    'tcId': '34',
    'comment': 'signature that takes 31 iteration(s)',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '7503000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'ff8e67ef7e375ae2f6286177430910659d87bff180eacd838a80eb19c0ef8cbd'
  },
  {
    'set': '87',
    'tcId': '35',
    'comment': 'sample_in_ball requires 1 SHAKE blocks',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '0100000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '76fbf6b391ba3575817adbb8e7aebf8a37f67dd2dc5e4b2e827bd74a7d01004b'
  },
  {
    'set': '87',
    'tcId': '36',
    'comment': 'sample_in_ball requires 91 SHAKE bytes',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': 'a536000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '3191754f7fff58d30cf346cb4b9fb2fb88de72fdd5e65cbfc1dd484520a08e78'
  },
  {
    'set': '87',
    'tcId': '37',
    'comment': 'z_max below the limit',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': 'b401000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '0a472cc7446d1c92ed048deb94058de7d0150527359a7f259133b05e64c3eb12'
  },
  {
    'set': '87',
    'tcId': '38',
    'comment': 'z_max above the limit',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '0300000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '7b69431da2a2c30cc81e9f71c8744418eb04874449aec58c355f243fa5423b08'
  },
  {
    'set': '87',
    'tcId': '39',
    'comment': 'r0_max below the limit',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '1100000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '1cd8628d445c41132e4d80d6ad1903ad5a26f838309a16d464647681dbdbb3e6'
  },
  {
    'set': '87',
    'tcId': '40',
    'comment': 'r0_max above the limit',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '3a00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '7cd54d56c97641d23415a52ac9a3cddb7e92843f681af4a148354976ed3f8200'
  },
  {
    'set': '87',
    'tcId': '41',
    'comment': 'h_ones below the limit',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '7f00000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'c596a42232fc6c34dbbcc444f87e987e986415c3ca2645f165899f69357e3c43'
  },
  {
    'set': '87',
    'tcId': '42',
    'comment': 'h_ones above the limit',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': 'c301000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'a6ff896dc6fe4ecaf826f6c40b78c254780c4f0c0f3e2f7a8e830e69a76151b2'
  },
  {
    'set': '87',
    'tcId': '43',
    'comment': 'high_bits called on the edge case',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': 'f100000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'ae091b199bc067abac3f8b6bdf3e3ccfe6ff8e657eb3721f13b8792dd8f86903'
  },
  {
    'set': '87',
    'tcId': '44',
    'comment': 'low_bits called on the edge case',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': 'b306000000000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '5930880da2f2adc700f990faaaa764c739452903202a100eafea78cbe83b9758'
  },
  {
    'set': '87',
    'tcId': '49',
    'comment': 'rej_ntt_poly (sample_uniform) requires 5 SHAKE blocks',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '0100000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '13f0a6e0bcc9ed387d07bb35660dbacdec0874138dcfbe865321028662a63cdc',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        '013aff9243cd9169f1c0de0fe492d4a33c8368b74df3813438069ecc26310f63'
  },
  {
    'set': '87',
    'tcId': '50',
    'comment': 'expand_a requires 280 SHAKE blocks',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '0100000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '13f0a6e0bcc9ed387d07bb35660dbacdec0874138dcfbe865321028662a63cdc',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        '013aff9243cd9169f1c0de0fe492d4a33c8368b74df3813438069ecc26310f63'
  },
  {
    'set': '87',
    'tcId': '51',
    'comment': 'rej_bounded_poly (sample_uniform_eta) requires 2 SHAKE blocks',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '0100000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '13f0a6e0bcc9ed387d07bb35660dbacdec0874138dcfbe865321028662a63cdc',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        '013aff9243cd9169f1c0de0fe492d4a33c8368b74df3813438069ecc26310f63'
  },
  {
    'set': '87',
    'tcId': '52',
    'comment': 'power_2_round returns a remainder of 4096',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '0100000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '13f0a6e0bcc9ed387d07bb35660dbacdec0874138dcfbe865321028662a63cdc',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        '013aff9243cd9169f1c0de0fe492d4a33c8368b74df3813438069ecc26310f63'
  },
  {
    'set': '87',
    'tcId': '53',
    'comment': 'rej_ntt_poly (sample_uniform) requires 783 SHAKE bytes',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '0c11000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        'c5a4fadf518e83558a49128c5272cb48068392b1a0ad30ff64bf53646736a93a',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        'aa348864f7cf0b0deb3bad999504232af62191cfa961d742d5e110c3046e523f'
  },
  {
    'set': '87',
    'tcId': '54',
    'comment': 'expand_a requires 43101 SHAKE bytes',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '0478000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '2b070fe769c7720cf19be7d71c0f43ef485192c0e4e0a7b8819827d703eefc1e',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        '24e3643ce9d24b73406995414022fabb35c22c06cb6055783e5df89f1b408b4b'
  },
  {
    'set': '87',
    'tcId': '55',
    'comment': 'expand_s requires 30 SHAKE blocks',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': 'c207000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '88090513a859876faaf4f97b0e005bc01c512e56caf7ec435741d522534d114b',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        '63f83666279f14e3a17a4e76feb45ddc0b2d8201bb549d1df85c3c37a63847ae'
  },
  {
    'set': '87',
    'tcId': '56',
    'comment': 'rej_bounded_poly (sample_uniform_eta) requires 149 SHAKE bytes',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '9a13000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '5cf0e6efac5d360d56e6dbdee5bd60468cacdd7f0dda156eaf2fd0f189f7c08a',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        '71fc46b5df38ba711f56f27ea394f0138e270af37d0a8a84d758258068426e37'
  },
  {
    'set': '87',
    'tcId': '57',
    'comment': 'expand_s requires 2093 SHAKE bytes',
    'flags': 'ValidSignature ManySteps',
    'result': 'valid',
    'seed': '2f2e090000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        'a72953700c3531bfe26e8e8804ba22a0b3c761674d2db632eed3a0c1c0364467',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        '3f4f168198218eb22c3273595279f72883ad5d60a8c1a6303debab1f4db42377'
  },
  {
    'set': '87',
    'tcId': '58',
    'comment': 'power_2_round returns a remainder of -4095',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': '0200000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        'cb3081625de37afa44f03839607c7ca04fde86f1a5c181f2fa09c13675feb4f5',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'sigSha256':
        '5d7219218ad9650a426fe8e2785166ddc0ca227ef7a69e2a700651dbda27df71'
  },
  {
    'set': '87',
    'tcId': '69',
    'comment': 'sampleNTT samples the value 0 during matrix A expansion',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': 'e400000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '2dc4aefc003a3aa03cca275c90905e944d30362180eddeb103a154854c12ff3a',
    'msg': '',
    'ctx': '',
    'sigSha256':
        'f33977939eb21490d5cf1e956c0aa705f7c2a799cdc0e6147b44e56f17bcb07c'
  },
  {
    'set': '87',
    'tcId': '70',
    'comment': 'sampleNTT samples the value q-1 during matrix A expansion',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0311000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        'f71c9a61318414746d5c058881c81b61e63d52b7bd7c87f996f3ce0fdc9973d8',
    'msg': '',
    'ctx': '',
    'sigSha256':
        '5c7b890d8bcebb6fcc116e0812271427a780c5510c9ef6edc7a47e5a01a5c91a'
  },
  {
    'set': '87',
    'tcId': '71',
    'comment':
        'sampleNTT encounters the value q (rejected) during matrix A expansion',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '3400000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '5c6de7ba92710bab966ba75ddc97b0024991111ab2e842aceb16f8ab47e668b5',
    'msg': '',
    'ctx': '',
    'sigSha256':
        'f98db4ec70b49e477718cd4095763fe5ac27827a1c36f06942aedb88ad61b5b6'
  },
  {
    'set': '87',
    'tcId': '72',
    'comment':
        'decompose coefficient mod 2*gamma2 = gamma2+1 during verification',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '1d4a461707fc50a7ec93a9c02454778a8b82321ca460eea345e7bbfaff38a3aa',
    'msg': '0000000000000009',
    'ctx': '',
    'sigSha256':
        'e087d549f20e74b0ad8e5816abf10d6633416a1452aa0c42142e26726e0df97a'
  },
  {
    'set': '87',
    'tcId': '73',
    'comment':
        'decompose coefficient mod 2*gamma2 = gamma2+2 during verification',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '1d4a461707fc50a7ec93a9c02454778a8b82321ca460eea345e7bbfaff38a3aa',
    'msg': '000000000000002e',
    'ctx': '',
    'sigSha256':
        'e166c7758c126afb26a9862d4ac353b150222845e3cdb01708f2a584d0d9ec1c'
  },
  {
    'set': '87',
    'tcId': '74',
    'comment':
        'decompose coefficient mod 2*gamma2 = gamma2 during verification',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '1d4a461707fc50a7ec93a9c02454778a8b82321ca460eea345e7bbfaff38a3aa',
    'msg': '000000000000004d',
    'ctx': '',
    'sigSha256':
        '3fa5a4d750201d0ef8b23a5cf8b9bbcae69a2ba7823f9b84d1533dcf83463cb3'
  },
  {
    'set': '87',
    'tcId': '75',
    'comment': 'centered_mod output is 1 during verification',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '1d4a461707fc50a7ec93a9c02454778a8b82321ca460eea345e7bbfaff38a3aa',
    'msg': '000000000000006c',
    'ctx': '',
    'sigSha256':
        '318a4cf66570a2fdb16729ef14b2f9ca75272e6a52f0b2c08bcc446e3697c9ad'
  },
  {
    'set': '87',
    'tcId': '76',
    'comment':
        'centered_mod output is 0 (coefficient is multiple of 2*gamma2) during verification',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '1d4a461707fc50a7ec93a9c02454778a8b82321ca460eea345e7bbfaff38a3aa',
    'msg': '00000000000000b9',
    'ctx': '',
    'sigSha256':
        '94f48647764fd56e5d5ae77d4b431134ac345ca63153622c34fd68dd8e77c415'
  },
  {
    'set': '87',
    'tcId': '77',
    'comment': 'centered_mod output is -1 during verification',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '1d4a461707fc50a7ec93a9c02454778a8b82321ca460eea345e7bbfaff38a3aa',
    'msg': '00000000000000d5',
    'ctx': '',
    'sigSha256':
        '8d7f505279ebf3c45d1524c893e0970956885c341304619c46a7cb1e0005b321'
  },
  {
    'set': '87',
    'tcId': '78',
    'comment':
        'signing lowBits boundary in decompose special case (r0 adjustment flipped)',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '1d4a461707fc50a7ec93a9c02454778a8b82321ca460eea345e7bbfaff38a3aa',
    'msg': '00000000000003d3',
    'ctx': '',
    'sigSha256':
        'ae11ae6765134b2d7e35cb3349dd7e179fea5e6e87cd18d9e745aa5897750561'
  },
  {
    'set': '87',
    'tcId': '79',
    'comment':
        'signing lowBits boundary in decompose special case (skip r0 adjustment)',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '1d4a461707fc50a7ec93a9c02454778a8b82321ca460eea345e7bbfaff38a3aa',
    'msg': '00000000000006bf',
    'ctx': '',
    'sigSha256':
        'b91b346f29807f6dafc577671091ef890a56709862d5320ee35c4acdc633a43f'
  },
  {
    'set': '87',
    'tcId': '80',
    'comment': 'valid signature with maximum (ω) hints',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '1d4a461707fc50a7ec93a9c02454778a8b82321ca460eea345e7bbfaff38a3aa',
    'msg': '00000000000000a2',
    'ctx': '',
    'sigSha256':
        '3b7148768fd68744fde182439890dc1559e01f57f441b0bdb675622e765a3eea'
  },
  {
    'set': '87',
    'tcId': '81',
    'comment': 'valid signature where one polynomial has zero hints',
    'flags': 'BoundaryCondition',
    'result': 'valid',
    'seed': '0000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256':
        '1d4a461707fc50a7ec93a9c02454778a8b82321ca460eea345e7bbfaff38a3aa',
    'msg': '0000000000000147',
    'ctx': '',
    'sigSha256':
        'babeb48dc51879000ba272303bbaedd167fcbdc1288b53cd66ae2b7b9e1beb7b'
  },
  {
    'set': '87',
    'tcId': '82',
    'comment': 'empty private seed',
    'flags': 'IncorrectPrivateKeyLength',
    'result': 'invalid',
    'seed': '',
    'pkSha256': '',
    'msg': '',
    'ctx': ''
  },
  {
    'set': '87',
    'tcId': '83',
    'comment': 'private seed one byte too short',
    'flags': 'IncorrectPrivateKeyLength',
    'result': 'invalid',
    'seed': '00000000000000000000000000000000000000000000000000000000000000',
    'pkSha256': '',
    'msg': '',
    'ctx': ''
  },
  {
    'set': '87',
    'tcId': '84',
    'comment': 'private seed one byte too long',
    'flags': 'IncorrectPrivateKeyLength',
    'result': 'invalid',
    'seed':
        '000000000000000000000000000000000000000000000000000000000000000000',
    'pkSha256': '',
    'msg': '',
    'ctx': ''
  },
  {
    'set': '87',
    'tcId': '85',
    'comment': 'signing exercises all rejection paths',
    'flags': 'ValidSignature',
    'result': 'valid',
    'seed': '8c4cf531c6d42b744cec189408dfaccbd7b5c89a71c91e72777ceb718050e457',
    'pkSha256':
        '3482a17dccd0d0cbbd8d0ecb729a251cf7ce36c4e95da9128b71ede472e7c2b7',
    'msg':
        '481192b3aa7eb314dc46d6bf26b266c5d8c4699f675067c03b8dc5b568596f9cd4f249fba4d0bfc53cee3b03256c5194b3d4db2abd26ef58b39162811b299c12',
    'ctx': '',
    'sigSha256':
        '56625e1793746e0dd46189a72f4901cf29123e86e4b6f7ad327951b6a146e27a'
  },
  {
    'set': '87',
    'tcId': '86',
    'comment': 'signing exercises all rejection paths',
    'flags': 'ValidSignature',
    'result': 'valid',
    'seed': '1cec096b22bfc45fedb92af6a7c98a7391e156521f8b86ec15919f2774817351',
    'pkSha256':
        'dfca750ba78531e28aea873d2ba24f1e2e062eedac614255a3aae63590b6254b',
    'msg':
        '609c061682f5b9d132cd726480fc86c9ad30f76b0f127606d89892c12e2bd5d96ae7f17515ccf90d0b123fe35e102794b57f718d27c465745cbbf80f786326ef',
    'ctx': '',
    'sigSha256':
        '4b744793452fc06dd5f5b1236065eddc2b920445b0da66e7d11a09c4377fb0de'
  },
  {
    'set': '87',
    'tcId': '87',
    'comment': 'signing exercises all rejection paths',
    'flags': 'ValidSignature',
    'result': 'valid',
    'seed': 'b54b9ee96d212db0bdb4ccc7ca26ae14bfd5be7467560f8a53e52310c69decd1',
    'pkSha256':
        '52d0c07bf225e1159196048fcacc20a518a45b698126719df5552c56278cca03',
    'msg':
        '36f05902adbcce83e2e54d6d0c61bd20275f5563c7028fd50145b94f4127d80d8763b35367a1825ff3ffefd01b349d27f0bbb9664ebd2557ae21f92f7f467111',
    'ctx': '',
    'sigSha256':
        '29626d142d2e999253d42203393e42915818f8400866c7397d04f9847fea8d92'
  },
  {
    'set': '87',
    'tcId': '88',
    'comment': 'signing exercises all rejection paths',
    'flags': 'ValidSignature',
    'result': 'valid',
    'seed': 'ba405e739e5d8ba66b2a2b2a035524e596469e13b40fb360d7cb89f2b0f8c7f4',
    'pkSha256':
        '10e745989a6fbb3573baa460a2aabf584d2a836458923bed4350f2634968542f',
    'msg':
        '19fd1230c85697feef733a1cac0df5255a834f56c59a51178e9df50a017d6645ef9df33ddcfd5e1a032ceeda2a25f83ca1b65991231dd4593486ff4423e95a2f',
    'ctx': '',
    'sigSha256':
        '9faeeb6c994135d753c36f9aebd44c28cbb26759c00e694ea35e069cd5c8e296'
  },
  {
    'set': '87',
    'tcId': '89',
    'comment': 'signing exercises all rejection paths',
    'flags': 'ValidSignature',
    'result': 'valid',
    'seed': 'd7a3bbe717b35453f42eb449070da77d2ce801862ad74062cad343c014943338',
    'pkSha256':
        '4992b3a363ce5c3a8e251706e198638ea4fdc6be7ca14cda3f926cc4c3d9c035',
    'msg':
        '2d76c8749071737cd5a0788fe9970e3adc3f38402839a2feccdc8677b576b05c25bd6de16d00476a26b5da38759ecfff97673641da9ba81cba15a665ba7a5573',
    'ctx': '',
    'sigSha256':
        '3a42d44c669b5690740062a5c3c64bd1099df82b67befc0dbe694cd3a2b271a2'
  },
  {
    'set': '87',
    'tcId': '90',
    'comment': 'signing exercises all rejection paths',
    'flags': 'ValidSignature',
    'result': 'valid',
    'seed': 'b81516558c39134aeac1cf902dc5debc16c551b5bd89619d69506d4e2f4734b1',
    'pkSha256':
        '09f434bf5dcd26454f824adba69971e96ddee9dcc2c4e38aeaa6bae73fdbb995',
    'msg':
        'b0fd6d909640ee80a5079196d4e923c233d366b8c9e042f64e58302ba3da04980e081b1c6a05dbb2a145e4c28f6e6d3a4378a734726eb01f609d88bbf9f237ae',
    'ctx': '',
    'sigSha256':
        '0ea977eb3382cb0c0cb2802abf9ce0a78f482af0c5dd302dab01b21d773ea7f6'
  },
  {
    'set': '87',
    'tcId': '91',
    'comment': 'signing exercises all rejection paths',
    'flags': 'ValidSignature',
    'result': 'valid',
    'seed': '7c1f513c59ba8671cc8a7ca642aaa9d917f9cf0886a4330ae8488e6f05a65d58',
    'pkSha256':
        '528f17665f883a92c35ea0292f764f7fb9418c60965718282f77cf680b9f6aa4',
    'msg':
        'a2ec180652378a9170ea9379ad555f11e64ac780051836fd12a68b615cf8eab03402c25a1b226178b297b8d55a9b6d09b6af840bb2516e9f9e30ec8079da1422',
    'ctx': '',
    'sigSha256':
        'c2af29e51f0693130257c00e7a1de3cd3f634e03a8ee170f989a3c1a72109be3'
  },
  {
    'set': '87',
    'tcId': '99',
    'comment':
        'deterministic signature with ctx length exactly 255 bytes (upper boundary of FIPS 204 domain separator)',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'seed': 'a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2',
    'pkSha256':
        'eba83ed012a7febf0961d3f31306570c95c6b682c61ff99d71d3bf23f8e9d5b5',
    'msg':
        '577963686570726f6f66206374782d626f756e6461727920746573743a20637478206c656e6774682065786163746c7920323535206279746573',
    'ctx':
        '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfe',
    'sigSha256':
        '4f037791ea21aa6183c83f7682fa1340a4dc8696f34a374943d9bb286a1dbef0'
  },
  {
    'set': '87',
    'tcId': '100',
    'comment': 'randomized valid signature',
    'flags': 'Randomized ValidSignature',
    'result': 'valid',
    'seed': '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',
    'pkSha256':
        'd43128fa8a8c785c1d44c9e7db538dbf9dd88fe6c8ad911a344bcec1017c6d54',
    'msg': '48656c6c6f20776f726c64',
    'ctx': '',
    'pk':
        '17a508179b35057099111733da28fd1a2265de7d8ab22d5279f13bca84cc42a5b8c9644c121e7e1b81723c5295be288fb6c36bfa188b6e08d913a152350947fa2c8ccc3fd01b319f65a2058a1dff54133946cfeb408d0b6dfde6bbebd7e0591cfe83b8b5452ceef6c855f7d33e06a0d269345089ed0d3ad67d84d8a4a34d16836004cff125469e8c3387abd788b620e30c1fc23909117a0e34c42a6631d9791347b1b2a3c9ab3082416211afb7bc3f6ce630a7019af19f736cdfacb1e7db66b65ef56844d2a2b0753d09283a7a0b66f77596384e95f7ceddd1c4ba20edc11f1eaab695bb963f6eda1c383754aa372a0d7729bfa6e0f142131c2367ba3f89ce3de6c357f9a7225b7cb85f6b3e8a3a122e8501fd1446b8152a415c19dda1d2e4590cd994f6664b4d1abd7381468c3a085abe2741a0cfbb81880664b271677245c4a471bf8bb8e0192eb32e4fb5e8560f3c50d6b19a353e486d0fcc2a35ac046286e707e095f61786d92212686a65d39b6863e0f8cec1e1997f2f845e4878ca9df650c746765296790863e51d012d32dffcbd746aa2276d04c0a57cd1b3d6ed06c0d66a0897aae5c49c97b6f19ae829baaafbfed28a52c05963c6eea9eff69528294207f8cda75280f7c486e6848791c8e37015479f2e13c28a9fe654dbde11689875203aaec51be3da7cab1cf31e4ec476c0c830cbdd04ac02167c0a6fbfdd6548b1fa525d235c7e3fca8d63e6427503b0a45c0bfddb428b837c32e8755441077bfe1c0142bac357b012a46545bf4148d465472dcf89c9d73b62357087e229f53a450d3cce41c8ee21a9d54b61e34a794f5b1406a70724ab0c3712c49df231ef30a956075e907c51b63dd1f9453dbe60e25b0f3cc0354dfd7c9119313919e77cb2c92f544d3e5302b8827603e936b567e99bfe9904932585a9f01a5a1b5bce07565f1d84c6b1c5c86259e1fefcff18cd06861122be6836be21e40be4eaf6bcabee8f634f95520aa914bb51c54dbd67d1b9dc5e38831e786c283979a963a3206b98e339edec4128b0502d4d47813869713e431a529a03c7f54b50123680f2b7f256f5d2b40642203259b9e85c62253d5670ce372193f28b5aa48ddd643c54756a2cff808c109f74772961d8db6bb8a17547c8f29c7f5ff3ea06740b867d84917e07f3978ad0281a20689eef58467e768b6178a9b36a567289fd39762bb3e4254031b2798a4550857f6af369d484392cddd7b48eaa2942e2cbfe754d5ee2da2b7fa71222e4a525ff5224d551a778ebd828e4e0499adc74ff0d59a5abc78ad6a8abafeedb3c99045a14423507f85597b1a7f540982f7d72ea13449110b442d54b78029b4c7fe3b49396dc6c3b7d58792538fa907963de10a4b724548142541cdf1512e0f7ff1b10a93de63541b8cc3268b4de20ed26739ee8973b6507ebe48965602c35fa3f7d4278146b598d7d7044e16e97e9351f7c51ac25573b7232ae2432638e9166190e7f7a7dcb5096ecb5d10017cdea2a82b4f56c7385041c6919a7e36e11beac77ec3f25df44e7b596c1542c1e376de3667c0e903fe25b57c338e9d93c5570c484f0ddab4f57d38f292b23599d9efc7a9fd9e078aaddca0acb1a196d6c45d3c8be6f39e8cdbe3299e370b262e0bf6fb5f005cae2b12879289d00bd8039de6a571c310d87557f5c9a4f64a0bde7177a8464722a04bf87fa2cb0e312d4fa6e536c61d65dc2c1baf144b0d1d1d75f4c860626ff773933efa9941d105c53a1d92c4f7c7bba4aa969590acef1e50901870f59715ac14d9846d83871a77367be57c63f88bc2c02eabafe678f44925a3e605979282fcd3f284736a1d346c033cb782dd615e886683fc37cd87a91422857774c63c6659096eba393c56225ed8c3485b4f89ecb07d53526281a6426ae7d67cda52fec5ac32320caae9b96000bcbe9e8782be88cb1ca6dcaffb74ef04c77e03a994bea2c89e4fcfa44cd0c9f4e30705a8b7b20df8c76b05a4479400e07db03d243e9fe4c90d34e9245f1e574be9a388f5355482077e4e98b919de024e666fdd7d51ed2a0d58a823e7497eb07303cf1d6d5f10a536be980220de5856727e5c13981839cfa19740988e7771a2b984f53ae3a5916ed881a4a90fe524f0bb3778355882864f8961fade32e656fcf9f524e748c8196a1f1bbc57bf8da7b36de9b0080f0c7bb8487a2b7bb7a81a8ff43a2539b367c9a48c70041520f05ca3dae316dbbe3118218216f52b7bcdba7557c4c9d861803a5e2ee01d3682e1261d7cae0a99fb8de909eb2bc1e112aa43cc2fa9c76a222bd85faaaba5d9ec2198ac45a295181a324a0592632b89e2752582cd5e01e1a610e7563faee10b76d853109e257e7c0c248a9fb7933f514b07b4f4e3a4a3d2cd22e8cc45ebda3bef5948aa050f01eff85ae98d19f69c51e67ff89f2df0c5268acfdd325e84591317e05cab4f9e6358f249c4ddf4019fbc8f511549a733898a50efa9e0793083de0b15b5bf78d9f63d8df830d42df2fefa27b89e0ede2a702eb9467118fc0ed44edc63ad1b1935877c34843fea06fdf388bbf83e501723a13cc6cc2efbb9691fe28fc1d45270591e5bdf7aa1c82673544ee29d9e6c9da3328f21e9729bffd7f4e56de585909679a74037105fdac3f51ae35f69d9763d2e4cfeb1d4a8fdce99bf1aa21f866a9f523b2a9549e12258a4d19900cf5db37b67da19b23563bd1d701c6106fccb28e4689c62e1a6cf1abd763d7239c2258b765610d4478be9f1650cb8d18923592ad0024076e52f9bd0a3894fe97bc0a1646b4c37f62c27f32d0df270260f47c49a5caf110e4cf80168a7d54b1c70bed9bd5d9a143ce869a05cd44ee266aecd6bfedb39be79e7c7d5c11a99575ebc0f389cc55a4fe1469a2d61b70bfe4b74e3e27521a037d2b9f4fdb377231e2ceb214ba90f6953865c683215203ce963875c6524c01b789e0389a9f0c386eb236f0dfba6c95df4f28ccc7ae7cd473f9dcd20817cccdd211bcbc78b064e936e4ba2813df531128428ddf410e6ca07044aeb4cfcc0a16c995ec51c8af16a541ce18dbeb69a26635632dcc24ee52a5eedce38c502cd0e356ec31341c893f92e6063c3a160a53d34b85e92357a8ebaaad8f206771be43ee48cc409825a7094bda529ee18776d9e67f1fa1c1419514309d70ba2443be2f63b6943478d6c0f56dd058731e53de4c30bfc7d915e9284a56248e81944392881666680d4991f04269ec9a83b24b458ed59a6c274de452ab3013c103a4920543e6a7d22dadfd764f6ea39d49b910ee0dc216e547aa5fb4382a72a568ebe83ec00416fb5830dc21c24ae72416602870cb52c3a8a1c4c12a4b287b9b800d31c287ca161f404a9e598a5358d28b3aae43e534846bcd0d7a9c7652ae01e6698c79e315aca8198f36de45af7084b1cb21ca2ba0ee3a547a7343a10ef9e3fd17b0a4060badd1409a0562cba25b84fd578268fac53cfbca08e6cf6e5419f57262eb5813c1d1324e0df1d483ade08d8f6c62498e262485ac7c2872b11b42e5c1b797fc12e838b38a711d364d45cd1ed35f7faffdf4b0fb0eaa312fc3d5af77909b0649cbbacea10c9831273922b5b05172face9ce6cf324edf6e2f5f5fa0a9f0463eee938b30adf3e55664f94d274cd87dea901a7e08e805',
    'sig':
        'e02539395e62c1a5363a38d42b355f5d70460425ed5d98039f5649e1eca66faa57ad7f114e7834eafb097f349aa79c8c877e83fbf8a470a1a3039dab3c7f640096bd510883e698aaca16a897bf0097ed8e89435b61d2ae742f984d44e39051b92d8ceaa6bc059b6366a3bb258264780aecc6800796df4b9e8290c69eb080351993a23eea1c71dd03dbcb7be41aae530dcc5f6a7caa8b156a2d8563a4a0fdf962de127fc84df3f1ee65721091c668595181fe29e68c849d117658c0178910eb63d6fee34eaa4c3391a72c73a90a6e6f8a1e0115303cc0e777e488f91169009b515b884e08dfc8ad24f17def4b7a2e15a0e63cef0bddbd5ea37f04b5fa30a5f6527e6537618a5943552a793a949f3b74686450f4ddccef6456ab50002a15c0f90f30c58f3c2a21e4199b38f4cabf8979a3439126ad52e55a0c1fb1dd50f2c05d07907304dcce67777363d620fcdd64b710661f550605a09d7aa5979ce75e01089f1dfdf97e385d2182fdd8ac72156d86cec36d63aecf014617bb36c67244e629fa864a3bc7e318201a7a0bcb8220f84d5615a4d4930aefaf486e5f70555dd62084816b60396363312de2edb187246930c80c895ab009dd5c88cdcae0568aec94282abef8f1760ee731c6123e72630175fbdc9143c62804a0a634e062344cd8588be23bf5e52ca90da748dcb4e0fe53380ff5fdbae112ebaf568ab0b1e9dead73de8bf3489f01c30e22cfbe9d35bd5e22da8e381f0f91e1cff6525978344d85a800e83dcbb210979f1b2f2114ba7659ccfd72d1a8ef2c3cd413022c063a8bcd5a2a02a706ea9c6cfc04af20589c77d4915d8a96b341bc52c7c4850b2f7c29ca39283bd1282dac09eda88d3aa8796e2b1af98a53b25f09afe004ed0931f341173be9046a10fbee6b2b6745ffa387925db7443d8e972878aca93373628dee0b337de5d42ee209dfc6f2dfef0911ec562ff003d12cad01d366767fd6d72631a63db11724b24bc761eea9643b0d6eddbc29732ab60d7b890b5fa8819d7d15ce969e1d42a3611aabf03b5fb59be2ca2e19d040efbbd204eeec9f9316da4d0b91746e45d7ff1c1df7c4f4990f36558c1af8a91fce469ef4ba8f77cca5469bafffbba88f0624fefb0ff9be5cecdd9b99cc2f50fd7134b99bea367f064e1f8d170b28058764cb29e1f2627b2e95cc2c5ee310bee3a7be4b76f671f2547d55f591a7a0deaaf5ad31037b16064cbb7a35bb5756162ebdae6fff15e83fc7b4a8597eb7c5660dbced0f6bfebb71124eda63244914f29d099610de59104ba2bda0e7c06d5030609093d937a67a7a88f480d15d3f9fb584c8dc895a8b729de14dacfb4edd7b5ceac0785cb1c3c3e8038df672e8b238742b83f11f8ccd09f0df33a27f5cbda202e120a58c8a7cde2c7b2a90e404fd59aa5884a01301ed28298717a6ebc211ea643be5f7f4f283fe03a93dc5c7a729f9d81507f7f3e96b69a76a3461d18db0d4d9ea50632f3e661c10e1f15213b4563c2b00eb2223e2ebf4162834866963ac859da7bd2840edfe98cf36b99f7cfb55c307431574fa7fe3a1415a7bd11d5bd2847772fc1db937e19bd853700670b84fa926e5fccac90d9d4c2a957403fa85d6367f11b82b510885c6dc5d03ecfdd9804b0aae6a71a9cede35842e110b8965920e3ca6accd1641b429427164c20bbfe8e1db6b1620254e2d0ca21ee2152ffe5095f5767bf4c1f01ca3b88a18564bd6bfd980cd4af61a2bc94895cf14571dcc86c5796547932a3f34e5f37bcbb3a8e6a4f57ba9300c97d0fac3626946467a881213493f04109898ea884dc8d79eb57ebd8218fc0ebb8a3269c9a6c9580a51dbcc0e1ff2408216b021630beb9ed726693b5ffbffc0b8326e0adb9a14441ebac631eed1b13e031e84eb311b4894bf2b37ce55ee0aa32dfd4d141561917aa0d3ef8e9af9c6ca8a6c4463ce93e69533f268d122e2a5218abcd7b6726a556b97bee77574ce97448a06ce5b418b1de7908a025ff0278a27507b21ced38b4880fd8177d1fa560b37636fcc2162b3c648043fb96d677972783496cae67ce161205ede76ba0308674a7c071ee182099d16916fd8aad8b2d7c70f9165b22cd215ced375e02c5fa15a3294d25b0ce2bf7f5edbfccd99041ea1d19146d55781b45725b822e0d45692c94fdfe944e35c8227fa57427b78524017344c17e8639771b938a87cb213dde4e7d2d7a6e4745af5fb5b8a46a9b601ccecfefc981cff48d96df8e7e75af0f9edeec7c1ea6b799e06f93f39cacca287ca5abd7fdfab093d76466c0c6c8e786ffc71430ff1dfdada321f57a93cba320eb6f92e74d572580d435e3002604ac702343d7998c094940271b86dc71f950e896b307a01425369811e7b8c6f1596c50cc104ca6438c930b06f891945f4a6bd8d82ae085e4aeb58837a2ceba49489e5fb0579f6a961381573c48b2626ace755ba234560c311802ed1295a5f3b2f0d498fa31bdb5423d2be3e81356570096ab56c7aa3d889f41834d7287b68cbcb97468985a1a8d4a62df40855222992263d08a16b06d93ca85663946511a94a16b20ca6535e9359d18daf09b92ed8fc261828c2463d05a380dd87e7c56950095a5489dc6d0b8a46cf0918e434e44fe9fcfe80662c963ceb1e692b2541b45f0f84ee19043bc52815e6eb7fbd5c8bd2e4cafe4421681a2a60fc7636fe8057d5106306ae1b99e8f5ce9ff2e4e027ca1640db47b2ee9531e6d27ea045b47bef31ce6802b0f1d9c124fdb5ba63764107f791a437ac189d18a23b70df77769700043daf53fdc7ca526dfcc611fcfa5768cbe3cb41219e381f8aeb2db5762ac9c0d426b43d89c11197070214f2c983cb8574a5180b157fe69027035cc5e87c99384f1e7962d59b1332cc7db7e9070a95022774b83ddb5636fcc036b4383a17bf58cde212214f7403bfb941bf15248585d65896ad14d8a977399ca2a89c5f23c90938438f6cb12bd4d9322135ee1ff0f10690fe95e2d36227e88c7c877976eeb8f1a759ce9d9f098db5a2b87e9b7e36b9a6b8318511d42b50275c104f4834a0dcfca25f825ed4cf5b52ebd9d7e92e7bec7ddb8b48efbe5e9e5b147862ace035e0f4225dae318f4782f300ab12fcf1aa5e6105a9dd613f6e8a8c05f963a718bbbec1d2a96b7c3610027245010a10a295cda96a8d7d5dceb5b4b5f0c4fd7a79dc8c11d2d10ef0a9b5b49b8a42b6f6800f1ba12518e33bfb7eb029e0467e2fd65b7d4e21d3b4496746c0be6c46de75788e6fbe948f5d6e7ffacf4647c73479d3502dd19bad704baabff31a8dc72bd54da7228c96b3ae0d0db28acccc14fdb230e59f0c664909d54d1171123b383d9bf1573e5c6e11ba1f6aab880854a00262392164b6a7d5c92a9b3b5679d00932aed293168422b0284c26b1534eaa6179fde637a112b437dc38d6a735279f3bd0957151ea3eee73fc3edf6c0da9aac0e425ca60d2d098abd7a3aac9ceab66bbca93d50d592c81374fd067f030e926a7ec909c9ddc8b99270e385d4665d148e6d75406644260f5224dcb045a6b7532c7a08244823e8217c6c00534c64dab5e73f08748f029a54b0b26dc8be54775fcada77ceed4095c9b4d1ae42d2605255162ad86343a7519b2dc78510c0e3a3cb21d7be9583f2c4bdb29f1ae3315257252c8168b57f6456757cfb2a08055179b4dc3b156b320f7a45da3aa5aea348e79bf00867fbc8cab0fd3be03a9723ae4855846cbd072d798002de6d9e3e0456ce26aa887ea19df4a13d1f93b1fc00be484dba506bf8cd975173feab6cc35dc669722a5f051465f6e3a8455da30e3a548a5f96b339392a3cae825b958056d7a4e8bd0d4398cd7dd24d52c833b8bd4550b09ba4c347ced9d9daf0d36ae5c9c7aa6726a5e5f20d72c0f85f0532f7e57fd414d01d10f9ad85f617a209b4ad2e8c006a433631ed5a22e081eb304721765eeeffea9780916b11bde895275c046a0f855d01b6e9a6171051b717600b0ecd0b3dfdfd0ab23c68f40c37552f058019240c3071a28c6bb62d3079c835d6324a4c0806c4e8dc8abff29bada5cd44804ec87d3b43bf168a3349926286d98b3fcf4cb530e2d28c94fb8e20c697cae2e2e14ce41b4d6aa19380e22c687dea13a5965897c11b99d6bbbaf023e9178c1689f691e3f8c0b81761ad62f792ed0a4114e4180b3c4387d8290ecd5ba9a8f827de06bc34775a0604387e5a371cadc75f581cd20a7285f0e33ba30c7ab33b434e2b1b29e870a1b040c42776bd938fcd2f8db0cd6cdb353a6c102d5d7fd6e8d8c99015a3bdb1dcb9ed1cfd944ba58b203122a13518dd124cf0fcc1d394929c4c4b6446fe418c8eb10870b5015d2a805f745ba00cc3f052e2e7d8a6e1fd6821b840b0d1cc2110d79dbaba27f6218004de55be3b0966f1c7473017cae03573cec5be8c5c5a0f4312be7b67ebd26cb61075cb790a5c1cb9cb1afd0dcbf8507400f3d06ac943ddbd7518c5f50556a73b7c5a72b62d61a7c71dd84a09f79afd5f51e75c12a1ecc1d667e641769f9cc6f62d67168bd054c764b2b95eedc78ff0e63b1a3f2bed2073bdd29010316696e2aae4b9d95815648554570669a4d84163fa15ea3894eaf3f5e2bfb787c7fa0c8f9a7a8f8b68ff67d41bc9944fb27391134e7d580e85052471cde46722313164e18eabd18d5507c294cf9ab89baafe9a2c76acd80b3183484abe724954f50c6fe8fe1d229843f65a1797462d8ab85fc026f73d14cc44641e2f0ecbdb57a877d617c09d9a482410f2ef0e8077a4135cd1607e0b6e81955219b32a7e2bd602ae236dce0f3d91e98353138834e8e37fa376100caae1d658bafd8d7bc2e3748315c2bdf01887f9ac9e2c317fc112b41b0064acce94ed68cfe51b5adf64db0af8e135059b0aecf47e974a2ee10cb61a6aec87f4e62d3ab5928973e932db14c1d76074930f85ded1393d42ebae6c129dfccebafc93e8eaed81d6084e1d7d5fb1a8a79b582439d01d25089492feda7ded606e07f3ba3e95afb3ce71eda36e52fee1d9458ae838aa9133121d2a16ff8f800c287c2ee058ba02ebb87f39e466e853a13f8819976edc48e7ef1b3b59eae3664c276c896668f434791feac0edd143f8a43d1b919276896f67d0ad6ce3fb17aabc396408eea846a7560fbcdfb00e95785fa00a9ca817e5f1f72d7862103b66a5bc6f9492a9739848623d04938840c66fc6dbfb96db81e4cee7bc181b585f82957788c1a87933d08287aa5e1aaafdd095bb3d8ed2a9d3aa646727f59727b1769d5d3cbbf2464f20537a2e256b67cd600a0928c7d654c5d94759e7c779ba90237142a6d84e5b411f9644c432107c7373f67f057c33537490f0ecfbb251178d564481d1a737015a67d213034ff3d0981e8945f93f02efba3b90831e4d3a949dcbab501c531987016166c2ad2bd1ebe55ee75fb98a2be0087c681c568b46b5209d773b87286a2f7c5fdbf2de8fd3e74fbf6d403d0e0e8db585fd1c4c4741f702ef319db900b58dbd42409053f0c244aa3f6662a68d85395ffefd1fdcaf38d5baebe6cc638e10470387694f618ca4ab01e5bfb0e15dacb4ddcf6d6b8b0dfd946a25c107517e72138140adea2ff64df006deac39f732ad40f1c9ec72501745c5d8f129d38c9713e57e775aed30eddab0352a7794dc39c9cfa7a155d5153dd264c2bfbe32eb23ba1a2b82d6827905f79dd852d8e041ec781de820a43ec1e9fa14bb09c79f3050e9b1578d0c48799f447d512c470b1d534440d255745569f430a8664800b64255c21134cf1c95b4d00b49821e0afec2e1c88c2b0cbf57821e7b55c80863f1f28848e845d27216c698c89f3fd6e8151d76112013f4a945690a495f468c5ad4d92ba0904f81158b7f80d03d20cf5e4aeffd3064931c993f8ea53ae738bf6cd9372a2c4a17e4cffd450eca4d018739293ec7baf7789edfe0aea8ca4fe85b4c2591e007b8cae2e253afca44b4a760b9ea38453b169ea51547bb85da7dcdfde418135fddf0f7ce93d240b4a84823b3c0ddf67963a6824862688086f809c3682a6bf95c41a20238cc2b41d734316daf677edea2e9ef132e7bc3fe21a421a86d188c24976c4844a96743bbb069d456f5a63f7efbfe87688085465f7a128d5278d34e739193bb4890923f6b6706d444f60866b4c63dd5c01568f18c87fb9c6ff2dda7152455f9cf30d55a3f24898d6d89750a6de3918438962605ccf4484b7ef30abe4dac95cf79a8d396b8869a8855b4f78233ee1fd0e250920e0b55bb79c3a5dad9c545583f86f7026dda46325975ca563b1f2800c0299c294b07a7a6aaca13468e1db033e50aa65493d07c331de899c79e162c777cdef5c6c334de1058be283abeaae5665001f5c21da5730044c61e96d57f91105690972e109ff06563d90674d2d8f780a8ad4e344ad9dfd232f134d6778879babc0c8cd52677f85a2bcdef1f54776a9f07f0f27306a7bb8c7d0d3093342455575797f9ea1c2fd052c3c838797a3c6d0d8ddf3021230d200000000000000000000000000000009121617202c383c'
  }
];

/// sign_noseed: a deterministic signature with an expanded private key
final List<Map<String, String>> mldsaWycheproofSignNoSeedTests = [
  {
    'set': '44',
    'tcId': '52',
    'comment': 'private key with s1 vector out of range',
    'flags': 'InvalidPrivateKey',
    'result': 'invalid',
    'sk':
        '5a04d37a8c83d373ba07da5cf96806002e3635ad8add42ce6ee9902dfc9a1f271d69371fb6d0d47fff2c2a3e14efdd968b5f906525510164dc0922789de9a364918dea69242365322fd296eaefe5f23cec6b947a09b199733e6d600bdceabccbf3e67aaf03b146ba63413ecf336870a5a132629ef701c803d99987f4c481a0bac7c84851042548024540024963940118802d9136891c238104a301801020a1128c600882a4c68584008950344dc00631e0208cd228416284642342661095281aa72d04038d90908400b749182121cb842c41202801826c4298008c144e1a9004ccc26142460501298200308299a890a2982063268c58028e24c8649318480b440000c4314cc80151460683268d1bb27051228a9a82290832085b128c542681c0306c5c168289001090a605a2a62d41422a09848060168a00236a94c870e4264ae10040e48451d280416232641c23050b254088a4645180901c000e42440e099865c310425a9489882246109645a12869c0c820141551dc424c8b8220e426000b4589848429e3900889008942c28c1142320a244c60048cc1c041cb306a9a806051480c02c885c9a240628288d4469099964544c68502873092a66c9800510bb88803945161046a14332a8b462288280213c24ce2464dd0289250084284b4611ba28550246c91420921422061142999908193344141228edbb4504340881b02242106626314015212645316620430645ca8918aa44810242ed2102083460581002910092259846410035022082a44345049042513a9081a392012b48122024d0b48828ba23022b4210b1029119965db0082c42662d91080cc844843808092462149a605c9466a4b0061c48025dba26814150d419831e2907199a8316098896042821a178a52042008a340d1a66cc3960ccb2002cc246e08004408220498047084044a08a730e2c68d4096498918126346482406640b29418ba6500387450495118396701b440618294143108c202071cb022603a391a3042c23a610c80691184064c0106289162e0941905338100908106144110b3748c0a86c440470022568583688121784049380cbc84154023098022420044de3140a499808498669838645c22824200480cab00509c4680036628a30906148101233480c0320db482501412594b04de1c4400a24651281455a32815c88480926854c940514380212058203a981122708199970c8c44d09366441380259b220c1b6050b0172e3027119150c155466bd8a3a09c659c3140581285735672753392407d41dc3354880694935725a2e1c6ea33eac254bc628fdc4827b3cc7cae8f40b2df4a54224c8024438954f5ced4927dba3e99a9fc5d9f5c4a626f22d392a15cb5ba94ad672d2dd771dc1d49dbd1a95365d556234a16091ed47a4e5b1fd7b51a3def56ce92ae80e342447c69277ec9351cf1821e14e66e08c93d736b4fdec9bfb0e8c2bdcc9311ee68623fa5c46ef69707fe595bee869ecc581abc54b185e17df0515e5de44af29eb0de47e4873a03d857f8bc7caca3dade02300be7fc27dadb6a8f796df7cfbfaea35c219da5e9934d54d32172ffa6c9c2d9ee74d9f2678c7fe00b3bd79371ea094cd403bc30ebbf5c0051b38f8c7b36a22487c913002bffb1901b93748b18ddb014a8b3b3545cdd206a5c47c0b9851602e8d5533136f203ca6abf7f210cce7478d26d196fbc27d5b99dc11ea6b2a5515ae974778859ca4c93a399b8696d1e762c9f783258b528ed68a7410aba01675626d488d7d987e6546f924982b32498af4701deaa62548e99678478741e678cdce13157cb75cb381e00fb890236c142c54e55fbe02d0f9b3a88178a62ae4864ec9f823aa4d97c69d2bc1193c47dfb343d0e2e8a30b1f21c2287227ab101995e6b303696cce11e9f17256c74ec6044fb80230992fb2542f1e7f3c9c4256630f81e5220c564169b2b4ebbe7dfbb3d35fdecbd4a754451a69c3b25a9a262e3bf89e995ffb09298ae70b12cf4a3ffb2abc7f7c9b4e4fac00ef738af8b57a7f755cfcaa4a40f9955f2f2cef65b4f5e00a938bf80f9f69f5ba1cfacb2b2bca0ff93ce9db609000dc4f08da0d9e4049e593d2f6adc9f733f612f6dc73aa6336ebf877ccbac82d814c6513104baafe1e5240a83aac2b5737a9e3c7b64d00e903361a37989e3b70258344e18c210e26db6d0861826442e70a5a0dee38c1633e0814a076eb61ca775948c0051ef770bed996f8e22b127825fd9979a0ab5c5c8c1a284e5a6ffc914787933531e841dc86df3ca75597b1ca5b767f521e060b12c0bd2470af410c1428397f92d9b0a13cfe7923f9f9ad5074946d181ea34596c086c4d56ef5d6bcc2a358ce84babff4e8b3e91281b462ad7b0c3a6416c16a399caa1272db2b90a3ce2989680062c701382740a9d9890f63317a37acc168387ae0d43b4171b73baa0ebe64e3567a39b8e8d8a8daf67927a50264a53b7fc590e33b6e8ec05d1198a35f918d083792286a13b278d853db959fe29598a23c8569070495854d722c3075b5a6468a681f38e4fd9633c1e9affe467215acbcf551067019cb2acbd81012442483e08c3fd55b195c7bff484cc8aee59b1f81bc47daad0cc77a676510ef9a89b6a32f0b961f62dc8a9ee5ade59b1fe155a2a7496bcd39c0010709366d918973dc91a89f98ca803f0d41dd988af1515959b8360c167d5f2e99aacb4c83f1e50132532abfbb117fa2a44d211f5833ced1c9562c6778249dfbbd789257041f0bb7e7a2061fcdae3b11dcbdabe19bfd6f75b4eb42fc676506a250d2b62fb2bb9e2a5fd504e88c8767aa89b10ad662060197a0d760991f936f1737a3e61157eb049480e5d2fdf322004d79a9c9d547cd900feb80edc352124b50fd7e12259672876fa8f34bc9ae00da0ba5697015032aebc706ed953416c34a405c8e54de61eeab16563b2ae751807726d64968913ab5f53f908ebe24002a15eb92520f2730681f38009b4e2263e6ae0b2d16b9d1f1c32e2826990b8763f56cda51f2cab67c09b378a06cdf04bf27841d1a212e12c13654dbaa66ad64334aad7392391e9cdddb959ff46780c5bf748710ea78adf9e293479892657664c3bb36e8cdfff8063b89b67f174c9b978ca0ddc627e306c8e38c3e60b59521428e60091ce75fb15ddfc7e7f583e5b3d00b7b1ef9dfba8ab1db50de3a9cf2805048f02e4014f88c06503242f61aecf003ccb264608fc3194c5681aca9c567e6626c6ff3abc06858780dbd5597a9ff9266a895a86a88590e9bc7756bab727273996c340d1bb16bdef2d74305c1bb779e1d3c5a6c8ed88602570c28136375784edf3126f6badbe5f022d4a6a68ec2267474b6bfb848d7a83dd32f0a023e1ea12d2732fc166495683d9ae5bf35fbd844fcc5397bda61103e373b47650c8e705214fdb3bf3298e2e8990753cb216902c2cdfab6e2bd718fcf4b206df6a51a1b03cf6002ff3c8884ce6ed39b78c755656344d9b287718f550ebdccd1faba8b6130c4ac61b06ce975619a74043df0169bd492b32357a3e0e9ca10b3a090688e78696dd30c39a4e3a18500872406d0354d94ea06f5e21299e76e92261c9bc1b7be124884',
    'msg': '48656c6c6f20776f726c64',
    'ctx': ''
  },
  {
    'set': '44',
    'tcId': '53',
    'comment': 'private key with s2 vector out of range',
    'flags': 'InvalidPrivateKey',
    'result': 'invalid',
    'sk':
        '5a04d37a8c83d373ba07da5cf96806002e3635ad8add42ce6ee9902dfc9a1f271d69371fb6d0d47fff2c2a3e14efdd968b5f906525510164dc0922789de9a364fc0730efa7ad64ffe1d5d53b21c5cb1f12aace43f173758ba07743c66e269a1c9121f577ff62f3749ca9b88040f2d5a0e7310302e921bd0326e00f5e14f75c30c0c84851042548024540024963940118802d9136891c238104a301801020a1128c600882a4c68584008950344dc00631e0208cd228416284642342661095281aa72d04038d90908400b749182121cb842c41202801826c4298008c144e1a9004ccc26142460501298200308299a890a2982063268c58028e24c8649318480b440000c4314cc80151460683268d1bb27051228a9a82290832085b128c542681c0306c5c168289001090a605a2a62d41422a09848060168a00236a94c870e4264ae10040e48451d280416232641c23050b254088a4645180901c000e42440e099865c310425a9489882246109645a12869c0c820141551dc424c8b8220e426000b4589848429e3900889008942c28c1142320a244c60048cc1c041cb306a9a806051480c02c885c9a240628288d4469099964544c68502873092a66c9800510bb88803945161046a14332a8b462288280213c24ce2464dd0289250084284b4611ba28550246c91420921422061142999908193344141228edbb4504340881b02242706626314015212645316620430645ca8918aa44810242ed2102083460581002910092259846410035022082a44345049042513a9081a392012b48122024d0b48828ba23022b4210b1029119965db0082c42662d91080cc844843808092462149a605c9466a4b0061c48025dba26814150d419831e2907199a8316098896042821a178a52042008a340d1a66cc3960ccb2002cc246e08004408220498047084044a08a730e2c68d4096498918126346482406640b29418ba6500387450495118396701b440618294143108c202071cb022603a391a3042c23a610c80691184064c0106289162e0941905338100908106144110b3748c0a86c440470022568583688121784049380cbc84154023098022420044de3140a499808498669838645c22824200480cab00509c4680036628a30906148101233480c0320db482501412594b04de1c4400a24651281455a32815c88480926854c940514380212058203a981122708199970c8c44d09366441380259b220c1b6050b0172e3027119150c623757fe8a3f59198c98f65910de7754d842d37031d5c90c98cff380d9c7c177b1e305ce91c8bffe35ac4275795a65358e28df3f737fd606f4bfc72954a23bf1d7b866f125f43bff32343f2fc9856a1f0005059a64dafe0421ab429eb9d655a8487811333b035966469ab1c10685d540f344f7290fbef8692a94b7a6a2d7c701269676f735c477c25474d6d9b701556b8e6b2b9628c2479d1fce7bd6b429dc46d66cf85aaf7ebb22052dffb3deb96eea46d12196148250a144a6ca4605a7ee968931b3288d90c8484e66e910bb25d54ab853aafc7f0f62ad44b9407afb87eaa4f9b8bde42c617760596bcdf3bc65574af5b84c23fc638ef63b7569f8ed488dd031dc9e128a7355f8810b00d48a16226cf8551bb267fbd29261652f0949d556b24fb8efa04e18a9754fbba829a487df932c04b2fca3de1f879e18fc02ea32b845a396266c6fc8ff29e4c898590af3fb1269a8db9c05e5eb598b7c442435d28bf97e34897ce9fc238f953f83fd37888a13487f3a23736b19585ef2c1d8c0ab66c46d1ada3de566b42dcadc828f386206ff5c5fce26082eb8254aeda43a78249c85f56df8f4e3ddcf0cf5944c005d52e0435e3596f7e177861a20f6bc8560b98f04e30e1bea9c1927fc34eb45875e2d72456bf708831ac7bcebd6ce53dc22ac705ed41fb0ee8817d98e6ad054568326948cdfe5675f286cae5f5f18e918185ef8c74498c836ea1c6254a831ac4f51bbc304ebf4b81c18b93f04e31f5f01ae250d5202983dee0db083543cf1ee6387bf14add56af738482356f385e796641fbcd386ea97a2fc5fd375923001b2563e13dc134b3cb9b2832cc93e01a962f21ff96ec31fddcbede9c665bb13b6acb86fa167fa1285608f149c4cfac948e283dd2c9d0d63f788d19c0267b1d8aca3bb414ed6772a93c53878e8da00792bd4fe0ed2e454e07ed6b03e671fc515dd318d53d9c578c1b4c1210961f6ad452deee8917abfa11e5cecce8552c16653d04e8c29d5d95bed293df0adb56ec489149dbba8d0da76ab58a3328bd322bd55de4aec2d9e4472005d38d9c38029a6de42e24525518f10e51736dc5eaaaacb30892a9e81512c212e15873bcc335adaec99cfdaa4cc12adf4121523ea8e6fb7075c59b93d0183b5c57b5a7ac70dbbe734c57904e6557005e53816a0d09c91919a78428e21bd5a45752728465d2c554047e635f5ad0cd35c248c5b8edee9c4da7fff1d7bbbbe505a2fd8ccff3f7fb7b51930c58f803d81f935dc3235f363f3494630703972e5bb69ee5e23d24ebeac041710e792d40eaf6c790a610b2af77910535ea936c111f7e3ad792ab9f93531ff8d5af2cd82145660d2e0da74ffd77c7054ac7128d3d25be7d67dad076ce9de5b144db10aeed6487a6280161785c9597df0c7f53aeca6ac3e04cb180af727121b7f996704657496b2b0424b6b11adce9f3fda81a4aebd3cb20bdf815aa620bd9513c7ce13325e9867ab0968db1eaeb985388461147ecf06a14a8f30e7f5838d59080a99f721729ba6496039773092a5c35eab8badaa88230a071e3d92325f1c50b402d29e2f9a619ff4e7baced9af1154fe3717b0d314116651f58471d206955df097ba8fa1c4438727a64145b5120541a9177c8f99adb440f92dea0c19d315ed23e214a321881ce2a13ccb942e683235183f0c2b5aa21e6d67832becd7cb4b996c985cd87e4d01643b20cd35c0b0e0c1378b1ff51b52be92151ff00ed880e180244fae51bfbd88d5ae6c91ef6195b467b3ea50cd3a600653b47e0b8bc3a8ac987b0bce1fea9afc81f43adaf6355acfc02cec42a5c2e196844edec72629f9eef0ccb38e9b08a364a5c925019880001573550739ebd0d2bdd3b73715c24321bb6cdccbfb7bfe29c0a30a828c1fc6dea39d73fdc0c81c4758c58ece0de893a9e983ca989a41b8b580fbff69d06c139419a70e4805cc5926b9913ce46c2b1d14030ce56b96346129a4e8cceb8793d7b783fff1240eeb6b96095fcc51701faa3c5a422cfe35f74f29b7556252a67e174f864459e9fa9edbb55b1af391f0d8c8253888d8bc6e6fb5f4c73eb4980b01114ece90a1e8bba96c99c56673137e1fb0edc18257df7b09e49753034f3c8d3a9410a9375c3b411500bcc579bf66f2839250670953e7b6423157a12b3d68372c31d6242bae84b9f1d921ded5cf6a56e4425d0fab6740355f2339fd895b4a81b98d541cebd4daac495c5f51c9f3336da9281a2b83877e33b90da1a0af414c2ed31bc154c8956c6c9082761acd8fd68d2935411c134cc45224024ab5f0c5d39bfc091b5b09f5c92570afa77167a4940b1a832528eae665150e8f310b84',
    'msg': '48656c6c6f20776f726c64',
    'ctx': ''
  },
  {
    'set': '44',
    'tcId': '64',
    'comment': 'ct0_max below the limit',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'sk':
        '492a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c635322d5bfeb57469d890eb2673c6cb270501bc043182c152f4c4f781ffe9a6c75ecddec8bf62036286f66311d8ca1a947e90c9b3c2846a51d6754d46fa78cfe042751e2028140a68941424413b18d00a3648a98258b1062a034664b0028dba26942b841c0404684923004a58013a02c1b2825d28400d39289110364c9141281446ecc964080008962262244088044901182905142260521302a0ca685c0242c922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449122549924449922450922809822449922449922449922849922449922049922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449921449942449940449922449922048920449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449fb1e835f88e79f404b263be19590dcee62c85f3d5f0a41b2497d0be9a7291e8959b9d4b949500165e46e7bff9434bc6c7a0dc5ee5d1d9ee7708128615ec950ac58ea191af3c14b3bf54a87883b32519f688604a7c80546be28c85310003dbc955ec03d8da052fec852a10e606eac4f0bf4d47a072a6b00559052a7b7568cfa10512faf1df53ca3229e3125796b6520f42e6858930c0c59dccef8c917e49aa9be42ea8e78a4cefe75e6e40e38cc96fc0886a66ad3cb06cf030b680ae81fdfc200afcf164ebdd885e0ccc6bf5afe26189d03c0d9c6ed9504e50d845f4011e03a3079f8dd1e8c838a4b2f7af5c9e3689ac87f3f91a6ecfe7a8dc63d2c7afeab9277b6a3a7985ca652193d6edfa9e27f38740174941bbeb2378c0c34ade18e425363993d8015fd0c8a7ff087ca7ca397077ffe4e668f10478064b729360e820b00f56d865fd9875ec1eb3de312e28da114488329f71e64c4253b00f48f96f65179f783234f61a80861d44016033d5485e307e5c96bedad6bce4c5aa130422117b0318de0da6bbec75035e030896035c43b29092aa14a3e8d16bc6e18f581ad64752df20d3c6ef21abedb61f98c5bc98fcf84c8db9ecfd40489da05c07fefb010646554f9fd44d3f338c63084da4f7cd1ac325e6b555aa312e73d6eab60b947f7f909e71830cd64f1ca30486cd133598d494116e3326876ac11af3cd7292e8da767f7dd6c381fa2934bdad8992c210f8eef27fb15f42938b64124bf7d0fb3c7839b2a4f27f710839b1d18026215e04eee23dad79df2e71f53070e0ff8579c5d0a13a5567ef756879c79c8e2c10ae4a680a38661c74f6b116e0e9ff5c726690787738f5fb0ccaaba3c9e742abb337a074cc38df697158466fd95efe41c66674d6cf51f6860e2cc93fa0352a2cc50fe5ebb73ccf76f349bea4a7e6a9d9c7aba34fa7ae20ca4de03c3fbd38b6d2321df59d1db6b883bd7c586b713a4275e4921145d85b8b728eb35937649caea28078d28f5729e6fb2fb524446f6f379f1e0130886796c89e1e2a2e279e64c123028094bd0ea356be43f91b32e700754fb8b9b2dc9611177204f6f85e8870aa9618599ad327889d5f4b3c18fe06f98b712d5628533491fd1bdfb39c6c1c83004f105f2a2a6703a2d669d24d6f8887c6a640484847f655690a26aa2571e01d7d97f2c7a21b7ea39c537f7d80debcd29a3a75d089dc0bb01664c6e2170a89ca2cdb2d6106cbae27695447723528ffe3705002905b26eacbf4b51df01ddfad69de1a5953e74665583e84985a97c0c61467f5cc8bf9c4a7a0c387fe26de2e8d9e455dfa792dc76f64542bed7d710e09d4f499c665d2e2efb8c27c174dbd2919d49afd80e7df25a65542184f289cf84ebdd12b3094c307af640bd0373a15205630362aa0c8b727fbdc2d80288121d2dce33bfdfe06892c54be0812c93ad1e018fbad53a8f8e2657b51fd35deb0fc75ee506c666811059d9ff50b04da869572d877d2dc56f30a4bbfc111fbf9edc85598621a2666e54260f698d7c5b730f49d564b1df0456aa86a67f6e279a51477a0a05eb0a439509f209b49699fe0b5a1ebbfc0f2385936c08bebecccf7b9019bcf35352be944820c918ce787919c675f90a9211bce63ceca536b36a5ad10aacbeaadf6ab7e4aa30f2e17942494e6adb8d8055ef56151078228debfe239345a23e044fa4ae530e0761806c61edad6bd830d300e31c768d7e4ad964b136dacd7a7c03c8271e36003100b31843d8778d56be8432c82dc9821ef7bd6d9ea01c2edbb6a951500778335297d8b1044d880d33b7334ce3dc397160911c8987b03cd3e74d3f9b8ab6f643ad3e9a666e2f3b267a5ab3be7df0aff6d0a376469379ccec83b7a1a9b5ce8fa24021fee8ac649876998f71f359002f3980b6c2c5aa6d00b5618cddcd9fd3c8e228c948f6c17a09c6bfa8f06304e0b075317399c362049d5ae7e85ad7c0a3eb91c9312c581b9997b144b837b99e89f1809292ee1c692db9985f43613f802aa1bdab74987c2f4e858f46d8e8f81e508565715c88ca54a1eb55adc40cafb32aa4fac69b1e069e3df8a9aebdb51f5077d86193502cd8a291a85ebf7e0588e2ba8f2684ff01edf1dae6e56d3ac5f6377f183e5a0dcb1620439b55c383a74c5a652b085c82a40c38f21f23e7b17da9f456cb89b9a43b142052815e02825b71fccb2a792f34b41c837d3c3b682e5edf4ce308ebf72dd3d8499a871174d36e5cc98a02fdca24b2584a2b3f548d9693e6eb5ef18f3e494335d99d5ded1c2cc0fb4d08933d89795d03fd73ed7a99d46e793934651700706ec62f8eda47ab6af8275a037f4ac12f6fdda8',
    'msg': 'e4449e0400000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        '942a10f4a199e9333938a4fe62fe58b41ab8b3dba8f3e0c9c6ddea38c8d1cd28'
  },
  {
    'set': '44',
    'tcId': '65',
    'comment': 'ct0_max above the limit',
    'flags': 'ValidSignature BoundaryCondition',
    'result': 'valid',
    'sk':
        '492a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c635322d5bfeb57469d890eb2673c6cb270501bc043182c152f4c4f781ffe9a6c75ecddec8bf62036286f66311d8ca1a947e90c9b3c2846a51d6754d46fa78cfe042751e2028140a68941424413b18d00a3648a98258b1062a034664b0028dba26942b841c0404684923004a58013a02c1b2825d28400d39289110364c9141281446ecc964080008962262244088044901182905142260521302a0ca685c0242c922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449122549924449922450922809822449922449922449922849922449922049922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449942449940449922449922048920449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449922449fb1e835f88e79f404b263be19590dcee62c85f3d5f0a41b2497d0be9a7291e8959b9d4b949500165e46e7bff9434bc6c7a0dc5ee5d1d9ee7708128615ec950ac58ea191af3c14b3bf54a87883b32519f688604a7c80546be28c85310003dbc955ec03d8da052fec852a10e606eac4f0bf4d47a072a6b00559052a7b7568cfa10512faf1df53ca3229e3125796b6520f42e6858930c0c59dccef8c917e49aa9be42ea8e78a4cefe75e6e40e38cc96fc0886a66ad3cb06cf030b680ae81fdfc200afcf164ebdd885e0ccc6bf5afe26189d03c0d9c6ed9504e50d845f4011e03a3079f8dd1e8c838a4b2f7af5c9e3689ac87f3f91a6ecfe7a8dc63d2c7afeab9277b6a3a7985ca652193d6edfa9e27f38740174941bbeb2378c0c34ade18e425363993d8015fd0c8a7ff087ca7ca397077ffe4e668f10478064b729360e820b00f56d865fd9875ec1eb3de312e28da114488329f71e64c4253b10f48f96f65179f783234f61a80861d44016033d5485e307e5c96bedad6bce4c5aa130422117b0318de0da6bbec75035e030896035c43b29092aa14a3e8d16bc6e18f581ad64752df20d3c6ef21abedb61f98c5bc98fcf84c8db9ecfd40489da05c07fefb010646554f9fd44d3f338c63084da4f7cd1ac325e6b555aa312e73d6eab60b947f7f909e71830cd64f1ca30486cd133598d494116e3326876ac11af3cd7292e8da767f7dd6c381fa2934bdad8992c210f8eef27fb15f42938b64124bf7d0fb3c7839b2a4f27f710839b1d18026215e04eee23dad79df2e71f53070e0ff8579c5d0a13a5567ef756879c79c8e2c10ae4a680a38661c74f6b116e0e9ff5c726690787738f5fb0ccaaba3c9e742abb337a074cc38df697158466fd95efe41c66674d6cf51f6860e2cc93fa0352a2cc50fe5ebb73ccf76f349bea4a7e6a9d9c7aba34fa7ae20ca4de03c3fbd38b6d2321df59d1db6b883bd7c586b713a4275e4921145d85b8b728eb35937649caea28078d28f5729e6fb2fb524446f6f379f1e0130886796c89e1e2a2e279e64c123028094bd0ea356be43f91b32e700754fb8b9b2dc9611177204f6f85e8870aa9618599ad327889d5f4b3c18fe06f98b712d5628533491fd1bdfb39c6c1c83004f105f2a2a6703a2d669d24d6f8887c6a640484847f655690a26aa2571e01d7d97f2c7a21b7ea39c537f7d80debcd29a3a75d089dc0bb01664c6e2170a89ca2cdb2d6106cbae27695447723528ffe3705002905b26eacbf4b51df01ddfad69de1a5953e74665583e84985a97c0c61467f5cc8bf9c4a7a0c387fe26de2e8d9e455dfa792dc76f64542bed7d710e09d4f499c665d2e2efb8c27c174dbd2919d49afd80e7df25a65542184f289cf84ebdd12b3094c307af640bd0373a15205630362aa0c8b727fbdc2d80288121d2dce33bfdfe06892c54be0812c93ad1e018fbad53a8f8e2657b51fd35deb0fc75ee506c666811059d9ff50b04da869572d877d2dc56f30a4bbfc111fbf9edc85598621a2666e54260f698d7c5b730f49d564b1df0456aa86a67f6e279a51477a0a05eb0a439509f209b49699fe0b5a1ebbfc0f2385936c08bebecccf7b9019bcf35352be944820c918ce787919c675f90a9211bce63ceca536b36a5ad10aacbeaadf6ab7e4aa30f2e17942494e6adb8d8055ef56151078228debfe239345a23e044fa4ae530e0761806c61edad6bd830d300e31c768d7e4ad964b136dacd7a7c03c8271e36003100b31843d8778d56be8432c82dc9821ef7bd6d9ea01c2edbb6a951500778335297d8b1044d880d33b7334ce3dc397160911c8987b03cd3e74d3f9b8ab6f643ad3e9a666e2f3b267a5ab3be7df0aff6d0a376469379ccec83b7a1a9b5ce8fa24021fee8ac649876998f71f359002f3980b6c2c5aa6d00b5618cddcd9fd3c8e228c948f6c17a09c6bfa8f06304e0b075317399c362049d5ae7e85ad7c0a3eb91c9312c581b9997b144b837b99e89f1809292ee1c692db9985f43613f802aa1bdab74987c2f4e858f46d8e8f81e508565715c88ca54a1eb55adc40cafb32aa4fac69b1e069e3df8a9aebdb51f5077d86193502cd8a291a85ebf7e0588e2ba8f2684ff01edf1dae6e56d3ac5f6377f183e5a0dcb1620439b55c383a74c5a652b085c82a40c38f21f23e7b17da9f456cb89b9a43b142052815e02825b71fccb2a792f34b41c837d3c3b682e5edf4ce308ebf72dd3d8499a871174d36e5cc98a02fdca24b2584a2b3f548d9693e6eb5ef18f3e494335d99d5ded1c2cc0fb4d08933d89795d03fd73ed7a99d46e793934651700706ec62f8eda47ab6af8275a037f4ac12f6fdda8',
    'msg': 'e4449e0400000000000000000000000000000000000000000000000000000000',
    'ctx': '',
    'sigSha256':
        'c3614cf18fa9c19471c20b601f13955d4792c0507eb00d76f1f3a7f2323d19c4'
  },
  {
    'set': '65',
    'tcId': '56',
    'comment': 'private key with s1 vector out of range',
    'flags': 'InvalidPrivateKey',
    'result': 'invalid',
    'sk':
        '5a04d37a8c83d373ba07da5cf96806002e3635ad8add42ce6ee9902dfc9a1f271d69371fb6d0d47fff2c2a3e14efdd968b5f906525510164dc0922789de9a36401c37f701d3534f2b12bb1cf025d76c2e28cf618c0dfe01eaeb99e89244bd9addfb0ea382be7fd5b84fc7a542da6df8018393c1cb4447cd8a57a2a4010ef668c892162120262656660577537620858306877288262032550153645008243057054217885086730253027718543115827673734834021026655848872507780160307120610653807615026121011654045584742242028050076212304644622036857780160574258268153175682380507728864805110378511663401100281288612604554431023467464318607638564716220174250501806756485253788101817760728110332166223400053388866140755703256378713651266251025143727143862156512628830358881868827351366230442135233067730826283313276701663806868606378477354802251542518664580001676813105243524037547434312857600076111675044534078713415665851221862481576565288714147773755146042124737138577158807552174524665527655475711031167755773405268058885826085172715016873355756131635087773263680176517822621475634868037374581758202262826405358827453764185573441285177646637046482664734215076273628557418472536417670624837714315770036225287425417545552835381262180632774576104156422128657852728607634888226030104476341211350275417301320538568576126854705873358535286252876730066607400671077451488287474673781057376755636736300351584316776077034760530472112026628657855477551476720662364873460023778603037564413774656371300714764330504086315152870325575220164151244123320758775702584254563302118684674181206428565763726336522613252227150246387837431861718613367336681068173381155570303618371877421018621034688423711364265326872170560016737288183135386051588605005575601562300482072351276338850813627300827045360182475734107841807172823405464035682762454727085134112788152668335867881603747747886438728275143456437138372534838423544772560485420373145867133245230318456430385001513766856401740560506632507806758013070578760882087560664118431087766457301152570784374156607668135523235127006508001844765168205625675515522851306463808170330288717426340542061017182525753272483381887050415385621873518551456220162640581837416542202384673046227788087360284411017141668004300724058448772845202481185421185106346558106858851458334352156853014853775434371558770778756562750800618155783837362317541122253861613131105617835532140332273154670126080050054821553732466882528661165754206308744168278778886451752026474481361880682130111255183607483727825030054507078150465157304487813686635646518564474314147540677352760104147038338840886546367137471653273322815730234801515416268273212123372142508026803610111663547542260815761245004581623328122653811435308228387031216118038527465681043658728857732880011211842720148824782314800256806645741246087368061875721027666682312103868210735466403846013883051130172662338686665824445442680428744316636068502645333342510762032110182576265825132061332306783484382753165436032405062768011781085432483762467688218557682520377778334416064410850584515378203731655448168158187085814234183301526115577255068758827451712316307151624186053783455822606128666687000188750627024377333667f9ea90a30bf9214ea584ea87d0dcf45fe8c7d03d54e169a64cbb64533f801d4563e1718d439e86f91e421b90b02f63a4d8bd005575dd0badba5388c48e8e3167d1bd314810fc2c529c220c89ef3d1bb549ef3410719e6ccb2e2c359296f20d9b717704b98ec5861d0b74786be357e3368ec11fd0783034abe1d432ae30fa38ea10775686453b73450bac84f76f2b525e6a9b937bae8a593bb3e1d8fa3f33a55c20864923a2274bf766c405e785113e5efb2d572369148be39e03835a05c904866719106c11eceaeb08eb553cda18be3f685a30223a16b09f4516ff5a3a28aabbcadf48a7ed7916227aa6b04ca899e157fd2fb1219671134ed555b9d8c63cf769d5b2277c43689e215dc1886440d25b0d51e42fe94cb5af18b316f7373251598dbbaa2c828fe8f90c3892b65f159b495c7b11c3a315eb1908df603f7264b41281a6f2c7abe75b76c45b9e9dcd563d0215c022a7870ba9a77c2756cf4b9ac44be1e89b8d58108211a89b33ce610abeeab2603a136a2cec9f4a2e3abf1200baedaa33c5ce3c68004a2c9e49399239fa73ca36f9f7c38aa3f5c774e5ebfd38a416411fbf9d6dc424f1d35cc36aca3ab5e57723ced977a4c36f6f2d52f2cdfbbbb60f8e8cbd875047159b83b997837b4ba6914ee408f5c63ea8168d8386ce4be6d58a52c0dcf7e36ce356d0493e79f13832ccfda167e87339881f22d5c04ef3180abb68bf385fd85a91f2bad501f8c11d18b111967f151e75b645fe6c6e9132ea9ebfb96bc015865dedcc03a80b689dd9884ca2b03b9c3c139765b085764290e77b6f98424677315e92f9fb581cb6322ad0a6104f5b99e646e43f40115dcf43304fa3ac29e4ab019dfb5f95b1d15ac6dc7285a77066ffeb17308e8d630fe0c66d63e7fa641de17c0f18814940e4d46855f421894be71bfb4688c74bde7c96748d412b3dd77f702216847cf997b9a6f25ed951b17c4d4939c30b6e1d703a74201bc7a962900dece72a038d69e0679016aa4d198615f37e484c953e773c2d813e74d73da6f291cb7a079c297f240f779ebd15a53e62cab45c98b2645b956e20549504c1edf3b96fd3e2dd50b69e0d8a6af3e286fd8df55f4623b9c5560a7e93e7341262de6c09f1ee74101f5ab2949254caa89f43a268e86a790941e90ba460fef076e7cfb16f33ec06d5fbe61bb8d407f7a14edc7ef1bb61d9130d51559b484f7214018c97a875e87d76f96879d48486193b94553f6386ee0f0581f0e8d4f894b66f7e859f7857e089a76bcc3c7ccfc1c623c9f552579afad69bd87d050a38b860c4d8a5dd9dbeb9dcf2e2a0a21051dbdd3ee12de710cd6ab69ac26c4d97ddf5c503a7f2358995da75953841630e70ace374e03371cb1987259eb2d9fb19e28c5a46bc0e247103f9ded74fc99171a732dcc9836040389b7db854bad92c95e64d383c53324b32287f7dfd582854d218c261f49fb32aa6338d590abe900bd5f75b9db18624ae6b725bb1567226c85f5cbe59663d46e6cec63e1e11db91fecae53cbba9e45ec3f5b1b7750cddb93c41f86eae0f30d760e07980bc7e25f8c333b9153d510e5c1b92b6468a6ba76202e87c73087660adf1145f99dd5742639e034c63f235375f12a07283e2b0547ae90199eae17333c58f5af5e03e9f2e34d3752e763b618045eca78b845253a31005fb886872b30fb1c3949db436853a55753f8e427227fae92e30c3c6ba8c061da52b63410c880ae255df765742821e0236e7c5b582bf922deb404c5f7961557b150eef668b04baf50c3a2d3e21f7b942d4bf9dae3c25bd81a9ae3a0d76fe1ce0998c310cd936597ae1e178f99df6adb7b46c08a909dc51919d12dc2cde5a7d55ebb442f1f58ea53bf92a92a2e13e9917447ec09da24fc7499c5a140754d443e947338d7723c2e89c620a55650c630e63ef3d732b68b79debfce10db8a52d9f325e2c6df03e9ba4604bf928f01ece3f26ce8bca0e152c33172f065869918fdc70866823809a228993ca4282d05cfc1dc40adb514f68e5645fa7ab51109eaa2a16b60097c83beb377b5366fc564ef77ff33daa536d9bf0bdbc8f4c8eb31f1f241ed65a5ec257d0aaa689b7b7dc2b3145381165ba0e3e13860cfeeffbb295f0be75536d2a9d60ab9ddf9c2759d49de5a518c23f43f8fcdaa0e861e3f1bd0ee0fa8b4993516d111b7da0acac70fcbcbb5edd6944cfcc320f7371545ef4f79732bd215ff8db228bbd801609af01cd2aec750e13d573b6941a0dc41eb11aa9c8cc3f734c28738c7337e13754e3a3d5a378918b308fa305719b89632623daaa38c44d740d22e7f3b943acf23a7d9e416bfe75c865a363cbad9066f2b364cabccd7d25d1d4f05474594c5730918e23f2f7df47f04c5ab2a21830ef70d4340399e46deed555b0f1362fc4200ede6cd6b15c4c951bdfa98f3bc69867d884f44d70d2c8c333dbbde59208d29937603777b2fb97d0a9117202f972cb03d0752ef69fc72a4a63d63b889e83d47a190889ec5a2b543ffe04b0f51e232ebc8cd1c42a8412e1e468d9db1c80d69cd41132dbc1ae272ce5f2a53af70836025eebb061db84d10b5700959e1d79fbbcf94e95b82b7f652d8a785b0c347d0dfc74d78acfcb97352dbb69e8e02b2034d3566bd3088d782b01b980c8da9166caffdb68dc0a4ea0b67187ba124058236ff727a4f15b16361168a3816a9b084114443da01ac1ff83e754047a025f42861ed697a799db164d32748b74a3bc5112e7b14c7a7fba184278a4daf17982ca8b30f6325b69f7d6e9b191b6c54766825fdc50d03218c9a00f89c6bb9e0fbee658a68fb40f60a88cf673303326f92909e23672e8aaba8670d16c498cdac10cb7f1942df44890e4ec29be4ee7d1e8d87d42639239a6cc9cef7c70c0aed3057d9204795b3aacd78699422c69b10e77285a51c0241f37ea3cc251bcf8c2c3478344714a6862e2cfd5a16127f2a14b92788fa6f3d9e64525c8afae9d383c09d286be154a4b9d533fe7cea43e7bff797d7247a8cbf9345f1b25fdcd9567363d23b1d4e49d10a228e5f0fb1c4750b406df731daaeeb5b6a02c795e6d9fff553271031ecbdc2c4849fee22ec26fa2cbc5dcf354e7938824949ffd01d5ac45fc71fa7c75de411d023060e79725cd46e6064b5d27056d45687632952a6cf9ffe773559acaf265c9fb92f7fd348cdd21b0334493e5aa92b1012e2067760b6beee9bd3922a436aa2c218f2eab0992b1a654663befbb0559fdb9d6750121128d5cacc8e8bfd6e99d37cb1944f578cfe516a10c584f5833af9a6f895e77a433b5a7c997bb4aca1d5e8fa5aba5f876c49be22e2a200b0ef206655d3a0d440874d117adb20fbea3c4880682480e6ec0ec0df50b64f1222fe0e80524861bd03fe1990a8a014ffa43fd6cd1c0e046fd7be1eb981f9312fa72e3a3259dbe4e71c66318a6573ae1bcea28a37fd2ea38542078150937a2371efc3aab7a7b75d7ad6902f30c5f36e3c271935e96825261ae9340df4f3d2c36c743d08406a',
    'msg': '48656c6c6f20776f726c64',
    'ctx': ''
  },
  {
    'set': '65',
    'tcId': '57',
    'comment': 'private key with s2 vector out of range',
    'flags': 'InvalidPrivateKey',
    'result': 'invalid',
    'sk':
        '5a04d37a8c83d373ba07da5cf96806002e3635ad8add42ce6ee9902dfc9a1f271d69371fb6d0d47fff2c2a3e14efdd968b5f906525510164dc0922789de9a364bef2114db20c23e2612e09ff08803f1370dfec0fe7baf7caa0b136307c4c5e28d66131588fd95ef62f045ce5f9fc97fb325a615633cd8b3750e0a59af4ee68b585216212026265666057753762085830687728826203255015364500824305705421788508673025302771854311582767373483402102665584887250778016030712061065380761502612101165404558474224202805007621230464462203685778016057425826815317568238050772886480511037851166340110028128861260455443102346746431860763856471622017425050180675648525378810181776072811033216622340005338886614075570325637871365126625102514372714386215651262883035888186882735136623044213523306773082628331327670166380686860637847735480225154251866458000167681310524352403754743431285760007611167504453407871341566585122186248157656528871414777375514604212473713857715880755217452466552765547571103116775577340526805888582608517271501687335575613163508777326368017651782262147563486803737458175820226282640535882745376418557344128517764663704648266473421507627362855741847253641767062483771431577003622528742541754555283538126218063277457610415642212865785272860763488822603010447634121135027541730132053856857612685470587335853528625287673006660740067107745148828747467378105737675563673630035158431677607703476053047211202662865785547755147672066236487346002377860303756441377465637130071476433050408631515287032557522016415124412332075877570258425456330211868467418120642856576372633652261325222715024638783743186171861336733698106817338115557030361837187742101862103468842371136426532687217056001673728818313538605158860500557560156230048207235127633885081362730082704536018247573410784180717282340546403568276245472708513411278815266833586788160374774788643872827514345643713837253483842354477256048542037314586713324523031845643038500151376685640174056050663250780675801307057876088208756066411843108776645730115257078437415660766813552323512700650800184476516820562567551552285130646380817033028871742634054206101718252575327248338188705041538562187351855145622016264058183741654220238467304622778808736028441101714166800430072405844877284520248118542118510634655810685885145833435215685301485377543437155877077875656275080061815578383736231754112225386161313110561783553214033227315467012608005005482155373246688252866116575420630874416827877888645175202647448136188068213011125518360748372782503005450707815046515730448781368663564651856447431414754067735276010414703833884088654636713747165327332281573023480151541626827321212337214250802680361011166354754226081576124500458162332812265381143530822838703121611803852746568104365872885773288001121184272014882478231480025680664574124608736806187572102766668231210386821073546640384601388305113017266233868666582444544268042874431663606850264533334251076203211018257626582513206133230678348438275316543603240506276801178108543248376246768821855768252037777833441606441085058451537820373165544816815818708581423418330152611557725506875882745171231630715162418605378345582260612866668700018875062702437733366cf5b335379c2528de2db3c7486bee132f92e34b325eb2b474e238581051d098eb8130998a5d0ce7e8ed551a204eb0dec3e53a53025fae317c1d973a27609d5bfc3fdbe6360bd155f107108c4a5971d913a3615b28caa60b7ddc27135a14608d2f43646126402f3f591e175ee4c34f142d7c2332c6ade52ffc31095a5b4e23ed5b63dc4dc9d05496c4bf49b308f526b447e5601d98a3a111c62d349af190cc96275fa4665f1aa379ac393ccab3f5ff0d05ad217bb0a8f69eebc1aedd7dc219668f9742e1e8a2862e620bc60b06ec7700fa9060655a892f183e70f29f6d188d8b1aabc090b8c4ef967d6ea350d65fc02ef4d6f062c3c0421794ec261f42d93d6f12eac55f5803518def6b936c27e1516e547bbed41e86cb23708bd941f0c75d272a1b4c8d09164c99e3330142170c403164419b916f956e80928990ff35b52c5b09f4cb1635d212d912126592f2f73770c759b93bebf89b65d0efcede2d29324c9170a716b93ef99536714b7f5cda111499dbafafd5412efeb291f874f0401f52616fd6eb04ab7d4df4b69322ccdef1a0a5a35cb365d5b0b02d1e5c78a9e1fcf1c02426add4bea769eab6f5ad19358ebe3e6c45603fb5d056ffb4474984b7942ef2c03b3e2b2fd000556ffd1ccfdd874f5628809bd39e396e172b3b1316f77b7e11290a0c584a148ef9575e7de4547a680808a0f09e604b7231e4d627995be092d61141b874fd03da36a8933ce3a1262099097806fe9b9a0fba7b16a0343f3e76e69ae9d91f68963c4b48f9c7bac411600ce4dbf87b295de39bd819dc632fa45e3943810cc231a4b285101797f2b6d4f08ccb33daa67eb92d632eae427c63426664226ded96652d32c9b18c25c421db3b0984aebd8289e248dedc4903297df22783366de4b71cec53c308e394225042017b7f92688204ed6bc8b0c5f34011ae3335079eea47f617563498be1205166bd3a1c7bd8110d9e6503a0dc72fd550de1acf401dcfa212ddb3790bc61f04e4df9fa0112d977779f6dea4333a19749e17bb70ec8a7a18ef4373ef131d89b3f77182fda0c9f98b7a614967a0708938f2288feafd89d19a1f542606874f2eba5a0b7582b5506ec9d907b50dcbe0edf55f32a22ac3a62dc906976ed327d530c67103b5aae417a1d9dbd4538772daec64891b90e913bba087f7b1cfb8dab9a0cb95a19bad82ae6c34102cfb34f783dcb78308509325fcad64d301b59a50f7eb1337b279fd39fbf2062a314d56b1ac8d809997dbc094201a0ba7e46d2c79efef3b2f738c534083edd16c41d2d0fec673c1f15e9c3f996e830ec248f9f27049cb276c59920bf690caa54a8ca5d012a004e1aa12ee181b9df54a2688aeb38a7194b64c4be3adf2392b7ab5fc3de1a29576dc9c70060bbb633d4af5e890c6c6f7567c6cb17cfe14f75d8eaf1a303393b68520d88705b6797a78e991d01735c715d5b93f5231d04b662cd949677385415e210fae274f454cdec9081222cef1defb7818ffd1640d55cfab872718786f26fde1d00ff1192060e5d67769246693eaf49d88f75a9910a83888b40ca630fb3af98d1c1c268dd5e16f7b8e501bfb2fab98129e09439eb3fe7a6356c1c1c3019568a0dd341125536d8006a23003f1557fa1cbede1a78c046bb91b00e3f350019b7995864734c0dbdeca44de7afc847102e270d880b6ea6d01e5903228e7c7ce66ca0e1d94b6cccab8dc3c90ca168ab8a131cd9160b515382f9a667b54365cefd27006f0edb52b8dfc61237cec28e31e3e8aa8e2a1882c13d3910ef0fe61511ff5d230eff4bb990ed7f471cb5351e88d780d74686097c1c32eb8e918fb07242aafbd52f3c584a7f669fbb6d71e01ae12d5f21824bb5fd1e4812d7cb93519f62fb9bb3d7dc2eed33bc85107edb0618fb01bc38ff89f3de70d39a602b2b21413bbb55f1541eb9d4b6a997e10eff77c759e5565353dfbaedc2942053ab72c64c9bcdf22cc3f99d5130fb4b55eada0fe8b69368af8d83282f3bd2a9686b18d0682184b48ee0a0a76b1464a31b37acf8dde3a295a3ab293907fb4dd5a6703c765926e23fc58bedd769d427c1b73e0a6e5d9f21a5df54292187b9d32a2ead8b9f91540efb7e98a390f76c1ef40e9fdf9253193d5318e1092d104a7312ccad9e2fd5c9c5214ea4626d429c389dfc931333181b931e5ea723e34034a0282174ff89130533c1e6284a99f6a01e376cbb79a136cbae3bcba43fdf94616ac206a4deb4ede69a2c126854cf9a7dd351c5290951893ce6bddd3a97faa51f0807693ffaa6ab7c7a1af39883d78b8600651d2709f9c01c73d62750d7d8729fc5b410fecfa3147cd06e8a8e453929e22a1b4e6c3b5909bdb605d1b52a107812f37b0ad7f875162c403600f19f6c9181977d2e1670e7364b8184c5c61508f5c6903925bffe36b605300584e251383c859a72908260ca1a78f611364a80fad6387aa3b71ecfe175a2bb9eb8c4c801eea2a82d90f4a5483e0abe46f541042dcd4157e94e2865993b9fc45f257cffbcfa6228fee327463adab4299143e6b175065cb93cbc21b2ba4efe06dcba5477d4de623b221b435ed0d5100526393e0cd1d1c6b200277ce8f7f020f79e5119f85643d4089217db311d76ed9bb3576b6ac21f118af5c9c5bdeb9487014b5fcef89a14b5f85c3e9416a5d333e7a501199c55f388b157bb89adda91a5bc39d212b3526af5c5e7115c2419d6a92db81b5c8811b16fbb66ff09f52879b4f96aa412d768a53fc11d9651844f5e7ce16bef00da7c2d8a1ec61fa3daffeed9b4d0ec314cace4f38ca12911e9c71f63f4ecb877bed1b95ddc57872ea136d786414038834d9d00929f9c40f0e74273e2fd55d331f1b61370d8a0ef0dd212525158fcd4e0b7e6d8c3f1b367cd6395337c751d35e8d528908d7f92cb7baf384577e9902eba8b2d1c50c440dc18135e6ceaf16093e810725437c8c118c2ea9d09bed3f71a38c95f7baa0822b25f662d0709783ed0e725bdb9ccf936bf66c4a660ee6ef5f9c1a0e0227582a1a304070b286806ba772c8f1fce8ec5eb7a8735e8d15b8261d8852ec913816cfd739475d1412fef0e5a85756385a9626fee1f4927aa227ac930db6ade1da75b6752c1191ed766fe9cee652c0d34f96a5cd596b96da30a841177307d32cf375066c0f56478a3cd87653d13c010793f6912abba2c2bd53c547fb5992ea521f4c59dfe955545aec832833e6a4b51f745b1d6677947bb6492e991a2ba411d74a5e67faac65d8e9f451374987d21f17fe15f99856173760ec4692d52bb1bd51fbeb29302bc09009279272bec9141aa2444ad020ffa416fa35943c423c00261d54770074f78dfd640cade82f9e7280b9c4ec3f8bcbc63a2286b5ede8e21a06b1c251b525d1f41febc0dce86225b0edd6de59d768df541127649759de213d1a84dd0b03eec32006758b069c1e0a21121a15c706263fb3e53d6f37d04c77e35c9fd70541b2d5ad0dcc826c143fcd1076319108007a9dab1d6be5e0ecd59d609058132',
    'msg': '48656c6c6f20776f726c64',
    'ctx': ''
  },
  {
    'set': '87',
    'tcId': '47',
    'comment': 'private key with s1 vector out of range',
    'flags': 'InvalidPrivateKey',
    'result': 'invalid',
    'sk':
        '5a04d37a8c83d373ba07da5cf96806002e3635ad8add42ce6ee9902dfc9a1f271d69371fb6d0d47fff2c2a3e14efdd968b5f906525510164dc0922789de9a3644609a5fafbe6945cb9f9d102ec25bc7a749c6ad3c13085603539ef40a71a2118aef822295d2bfc39f7e54cb7576448818954db8dc33c55c7d5f883c583605065c7c84851042548024540024963940118802d9136891c238104a301801020a1128c600882a4c68584008950344dc00631e0208cd228416284642342661095281aa72d04038d90908400b749182121cb842c41202801826c4298008c144e1a9004ccc26142460501298200308299a890a2982063268c58028e24c8649318480b440000c4314cc80151460683268d1bb27051228a9a82290832085b128c542681c0306c5c168289001090a605a2a62d41422a09848060168a00236a94c870e4264ae10040e48451d280416232641c23050b254088a4645180901c000e42440e099865c310425a9489882246109645a12869c0c820141551dc424c8b8220e426000b4589848429e3900889008942c28c1142320a244c60048cc1c041cb306a9a806051480c02c885c9a240628288d4469099964544c68502873092a66c9800510bb88803945161046a14332a8b462288280213c24ce2464dd0289250084284b4611ba28550246c91420921422061142999908193344141228edbb4504340881b02242106626314015212645316620430645ca8918aa44810242ed2102083460581002910092259846410035022082a44345049042513a9081a392012b48122024d0b48828ba23022b4210b1029119965db0082c42662d91080cc844843808092462149a605c9466a4b0061c48025dba26814150d419831e2907199a8316098896042821a178a52042008a340d1a66cc3960ccb2002cc246e08004408220498047084044a08a730e2c68d4096498918126346482406640b29418ba6500387450495118396701b440618294143108c202071cb022603a391a3042c23a610c80691184064c0106289162e0941905338100908106144110b3748c0a86c440470022568583688121784049380cbc84154023098022420044de3140a499808498669838645c22824200480cab00509c4680036628a30906148101233480c0320db482501412594b04de1c4400a24651281455a32815c88480926854c940514380212058203a981122708199970c8c44d09366441380259b220c1b6050b0172e3027119150c41c00122800800032d04324c54320e9a129149b00c0b243003a6910c98401b220a90366601452582867023428dd19264cb884cdb128c092431d8106a133561a33810048861802624244264000201994410e3222d58984418136159321124c52c491026190909d34868a4886442420a00c121c9a6485cb08094902d19876122a26da24672839025a1826d13a8400a16241a09441b154c12c76d00998064b48822846023358d5ab2111b202d40321064a881212944e442621c4086191340dc3481082320d29404d1048513122dd0102cd23031d8c69190061109066424a28180a20c5c8445d98400e43852c3228aca1009db02484c204d14b84194a48d5b08864cc80900067084224dd9c0514b106110c9805b0224dca26d184026e3b470c3b0444ba20510b5111a294484a68ca3841091b46504090613202a9cb660db2649c9888c49c271434011048731c9420dd140850048815214850a190c03b08512278808c74d1b860518b18ca4189060168013a02904c60c21494519461000b1486324690c012de40231241708611004a21462c4a6091007100285249ab26859346004132ada944821b33154166251c84c0a257200c5051cc9509292851ba96c8ab22142026d80100e0188500a299220200a18200c1cb6649ba690d920621a18309c444d20188418b5481a18212147015822445ac841dca62c11a3518c3801042086d3285223b38901022192382994342441126c62c231c0c44c0c2265d096518c224060a200c0360e1ac85114228863882cd4986101882403388e880066c1824412262acb062509b0881b410210c99108a24cda022a14140640983000348810b740634080a0a26dd00085da92249b3606da900d54b6404a000cc13689d4826520956988220601391013450113362523144524120e81409199426ee1086a608664d9124cd120977661866400518c744f0a2a9ddd85263ba720435d5503d6f0c5e4cf65bc7f5aeb9a95b35d8d808808652c5c60b8c73408bfb46bee380238390ddc0a2e15432e7cb1d829a8a2eea7b38de877f7cb2ccc074b1dfe97932a8bb4b266e71da2d9e365345398a58dd9ba209bc242630f1006c64f8e796586e8f0ec5944ef9aff3fbceb4f341e7994ec6aaf68a5330f7a0b0abc883fef4ec8fcd5ee7395f924436e8960ff17f02ba7b471e59e39e563f96ee14d8232a46b7261e83f7bcf1797e65ce3f2b1c1e28ff20bade0899f0f7609549365da9944883d302068b6402de5dd4528edc545a2e6f06a7f97d87337a0906b3f98a73a1e95a6a1261ee8dffdfb9c944e07cdbf1f1f4d59245f06a2716eba1031897de32254e5378fbe1754da91716effc7a998b0682b619d769b6b078d7f98675bc333af158bc1ed717f73dd6c1ae95ca5d7477e85540bab989b67614db9950d674c56758e6b0cea78980dbb2c206c3edd1021ca3e10f510e31b56e267d88e70460f6be5399c25cb77fb38d5a71e5709a3432905219fc331c2de4f0d28f9f081e93ef062a162ab5563ed30e71e9fef212b297ed6333b25cf4e079e9124bfb9f0ce4c2386ab2c9d4a06a890a47a59d64d4fcf9bd8f35e9140901469f3b3fdf0a3c2b5bd933905d28b354e2ef3de64efe0d704626e83f3dc97ea9a6aa057e0cf3f24a1f1073daab409cfa942b4bfdd6026fcf8639edef46f14883433744387da1f2eeb6d9525eff05ea4472f1ea96c5a919209cf483466c6b4fb70965d908c87447ced4c7a9823bdb44df7cc2531e589e30ab5c7832893a4ced23be4adab7ee05ae05ddcaf21684ab230de39b716dc3532b5775abbe8c82ea2ab4e64a791c441381f870ffc1d8eec93c9e62925a8ff05ba7143b4dd3c048db25fec83976dcdb9ac0af33c76ee65c36336ba159c05e7f67e9326ed788cc2b8d74ee7877f3bf92332f0018fc70423defb79853d5c40aad6c7bc3e9eef94fda5d352823b59f9a42525993711abf823b66d1a84cb321ba351996177556d5e99ea55a6d6a4d1f03f3c8713b28ddc879fe821a7e2eb7daab409c87b0afa974dab9d8a43cc1d9758cf797f5b54644e8201de1b724b42072182cd3dece9894e736ae1ca747680cfb3d94b5ef9d30ba195c1989b757d80bbf6755905c69ed24cfe39a0851fdb6bf00b2e61363fb98f1cab0b62fcfbfe0a6463571c332d4b3e90134ef1f0eddb584327621b20b3356872b6af0b6fcca49c2f4ab5f35e425919e5c78687130902eff74f0853e32e10fefff3f45f9706d939f6024979702375d5c4f86f96e8c45c96dcce877318abc9ee58bc4303b185f6957218876327ad5eb939c01c3fc8258a5fea1cfb85f145e8343152c5dc11ce5d1c609fcb9fb006d6fc33d85999c157c8494ca190cef4a03c225a329e75a87a2dbedc6b9c0ccd106e0753d34dd36c2f01773f7c6bd3e4885bef36ce4b45c12a21ddc3fd2692356806d2db950b5f68063df13c38bb2a185ee59f01832f14c7746d7cf2a6c89faa43f752c2e0509bb8bb9785b60c8b99e48a623da5c223cbe626f1aaacd4d2cb6946b999cb058c32fba21a4843d7e6620f0b25f1dfc38c93de22f9ebcd864c79f6805391a946daa4dff7fb4590482978239694e8dde11a4433e98683ad0fc327173895531c5ed552cfea31f0a88cfb6f04179fcff1329e2cdad0803783ac22716c84a5247abf666c3851d9c679a809e71ad271214aacf65709fd57fa3bba63ae699486985c90b384c075ea19d7799611d83b5964327636f4711a2938142f128bad851069b7b46bf27d36f7cdb16c81f8a1866f7593015ebd9af11a9352f590fb038d5e9155c588abd78a7621a02645f3d7830f7215c2eb7ac2e1e7a7fe8feed075443fd41c0c2bb87fa8dc5a1273d07cb94cc8f9ce2f1534cf6c80f501a50367c61313bfe13bf8a45afe52af4a4d38b8f8df5ee0f79d21d7deb6e962f972cde6a361bda017094e127e34455f47d91633e25c56860782ecdc0cbb1f295cb2eee1893538a22ef46d7ebe2e10e85e60208776965c9b0e6167248b751bb8bc799a3e5adc60708c0f8ab857344d4bf0b1b7d14949076e2141e366e763f5f5a0ca5f5331bfc27e4f35a4d7fa6672d9c53369f4c787ab98c2651a78ee40a9084b10b5277b28a41b7d5047042fcd1abda82acc3321079016979bcbf9d57a5a6cdecf0ff6e4713de72a4ba14466935734c205e19c0f8abd242967b0c77b6f13d286c4e74a8d427c5e7f6a7a1ae3949ee0549e17ccb5886d263fd91bbbcc9835c341483274c92d27b8072fa2dd4b695af439c831d7fc3207a0cc688f0c787c888ec82985bc8a213e12e9ce8c840f171b4a915fd30235c4a8543162a259c94e70c63092cd52cbe70542c7a3f716a39de2c9a2a9528693df32d0073f80cdc6d6d40d4c875eb9be703cd2dc256c9921e0ead6e4cb51721acae0c66350bd533987aec8e881e35e9533e3629398d2e30f703678d48287091fbd5189bdcad78c8dfa5f8e9ff0594c8889c2e2d05d51b0d111ebbb391ba58b3d6d8219cd83558d6c6ebaaca681c9bb26c3a02349d685b3a5ee1245cb515cd46ab4e329a7265c7af47738a8aa259d139fe0cd9fe877f71c8cdc27cf9c37e5c7e86bea0e518a73c13cfa6ff8e50cacc5cf5aa4d37d992cbbc0d3835eec235428d48826b720a5ea267c8225bdbac52d7c9d6cde3a725aa6119eeac1fb4883aa21b42c200e354d3b4c90ab257dc1fe1bcc0b52c974d3c0edee09a72660596a25e0cc07bf4c88ba244cf6c0d885e9edc6a364f10a7b76e859fe6fc4bfebea362d2a266d2295552bca05811efd86077729cb97eaaf454fa39d9eef4e5cb5a2c1d7337e90b8dd08ace71507dfaa2040b67b651716591e5d4a675f55b5b906b5859f62fb1191fa59b6d0cfb482337ed25e6caa26456bac490cf0628d34ee4b4dd5f4cdb064bddfa1eac2a9e002a7dd24a4c1c9091a79b0e7b707af50845f9503cb090e69e7da2931bc9f9fb7c77cef51d70967611d0a6cdb833e7f77bf9ee3c33cebf385af87c77696e9effe98638e2e4372aca38e26a0314218921650a7d1b48daeadae77c98c33b750438f1044beb9b84d905c621f6e045c4e322e346bc3b930cfd5d8d9577406cf934ca26ca86f50d331517c313ce0e44a7cdb4cc0865848eea96f31361579063a3a04de6ff66c94db977228b6663b2bcc54a90a2c277aa1aa322b14c86b0b860be3c3019463da840035f6e2af128af222e877f8dc55516a05db29f1a7d13947d59380c2d594a7c3f96fe2fdecd4dda0ed3c5b661bcebfb3b8aa8a478950b03611a6a64962b86afb0c931e31e0873b36063ab69d17420ccd51e9e8b7ae4bcd2797e93c25b916d06d86bb86c4a86f7150cf7aec0f1e10b50746b52b151466634cd7719242461e6533605c195a9ce9c79edc559ec318958a5e11747482e5af202b4c75ffe5b7a53eb12ce8b4e1528d026fc18d9128f1ea972213693fa0c2f2e23515b3a28c582289ed9532c223b287e414d2c874cc10da64f815e88bebaeede581fd488e18de7795e7055cb9b91a66b081254c4ba3a20fbf7f1db4968ce415d4b240c09f6ca45ef6f84d1691f171ed716b7ebbabc93d90e57faa7f74f96290a618887614c426b585ac0051b994e4c7e49a5dbbdf675e9040da2da6b2b97232d4829674d7defd47ab5b4d51c9286c42ee5086477002d735a38748bec184a50464a9742de8777e96e062054877fea9fcdfa9425767c0205d52f6599918c18cd4d34927fca65b1f86b1d96fe9c6988c4e7f2b38e7ec8187f9393535075254936b2cbfd6cc1d179a1d34ae24a0d75b513bf09ad6bb3b2d13c423b923984657bdb7fb46ac89dc118d4e2f7c209c0fd175130e97e8bd71bcafb24f7bc008cbb75424e228e5c09e2fa36d8b430983e08d6632d73d98087f6618b61f6b07c3f6ae9300b75a549df0fd3380a3118f61f4837901c58d819a6a846d8610e73c5513741309bd163c14caad38e0a5c74726ba7505750e39d1b04c4b6119ddc44313f1bb75b847865fb261fcd8747634c26c0aa53560f7ca2fef57428d3bd997b9e813624c478758564d65463e1a56e05027749d05d9eb6e20118d1a6a72925a84d68f4e965567147e258546e2430cd04977fe80b5ef260e49791e32a09e27e21e7530ef35e0439e5fa83a233e0158540b4a1db0b0e4da798ea38c042eddc8770f60ba6476780a4762d5ad81d6255254af52393618ec46e0ee5602127d564e095a38a6a73237e26e56e6ac788def66dee72471702068562c6f2c835625988f2eff9e09adf759cc0dff5b565044341b153ad396fdae597825bac8e17814fdd16955fb890324732ebd0e22d06d27253746186a87e4355736473d78ffb6ad9da827e92ece46d3791fbda45407b574fca6cdd5931068176b4f77db526858640d9f2601d66f4919f671f43ae81ff7a1161837ab3d5354a748f8a1d6c7313da1ab412479bff5f4a8426c922b4a111bd4071ffa73f2789e5fbc318236f07efe551c2673dc72083fb61822b2dec3899960e1f45fd145e741a1c7b99c11139bfb2e58c3633fd818ca3ecc70331e86d5ff56596daf4dc1f08c4cd2296fdf803f1230c223370487804e125f442f9a60f85086baf5f8d58565c35096f9611b34470736129ec6c36ff78651985386f2dbdde8d84121b4affd',
    'msg': '48656c6c6f20776f726c64',
    'ctx': ''
  },
  {
    'set': '87',
    'tcId': '48',
    'comment': 'private key with s2 vector out of range',
    'flags': 'InvalidPrivateKey',
    'result': 'invalid',
    'sk':
        '5a04d37a8c83d373ba07da5cf96806002e3635ad8add42ce6ee9902dfc9a1f271d69371fb6d0d47fff2c2a3e14efdd968b5f906525510164dc0922789de9a3647517845451f926b37fc8b3a81dc221969fd2bf807006510609c17478d1e1d3e3941272493e3a1a95db2d1480ca06e5403de4bbc2afd62d2975524813ca3ea202c0c84851042548024540024963940118802d9136891c238104a301801020a1128c600882a4c68584008950344dc00631e0208cd228416284642342661095281aa72d04038d90908400b749182121cb842c41202801826c4298008c144e1a9004ccc26142460501298200308299a890a2982063268c58028e24c8649318480b440000c4314cc80151460683268d1bb27051228a9a82290832085b128c542681c0306c5c168289001090a605a2a62d41422a09848060168a00236a94c870e4264ae10040e48451d280416232641c23050b254088a4645180901c000e42440e099865c310425a9489882246109645a12869c0c820141551dc424c8b8220e426000b4589848429e3900889008942c28c1142320a244c60048cc1c041cb306a9a806051480c02c885c9a240628288d4469099964544c68502873092a66c9800510bb88803945161046a14332a8b462288280213c24ce2464dd0289250084284b4611ba28550246c91420921422061142999908193344141228edbb4504340881b02242106626314015212645316620430645ca8918aa44810242ed2102083460581002910092259846410035022082a44345049042513a9081a392012b48122024d0b48828ba23022b4210b1029119965db0082c42662d91080cc844843808092462149a605c9466a4b0061c48025dba26814150d419831e2907199a8316098896042821a178a52042008a340d1a66cc3960ccb2002cc246e08004408220498047084044a08a730e2c68d4096498918126346482406640b29418ba6500387450495118396701b440618294143108c202071cb022603a391a3042c23a610c80691184064c0106289162e0941905338100908106144110b3748c0a86c440470022568583688121784049380cbc84154023098022420044de3140a499808498669838645c72824200480cab00509c4680036628a30906148101233480c0320db482501412594b04de1c4400a24651281455a32815c88480926854c940514380212058203a981122708199970c8c44d09366441380259b220c1b6050b0172e3027119150c41c00122800800032d04324c54320e9a129149b00c0b243003a6910c98401b220a90366601452582867023428dd19264cb884cdb128c092431d8106a133561a33810048861802624244264000201994410e3222d58984418136159321124c52c491026190909d34868a4886442420a00c121c9a6485cb08094902d19876122a26da24672839025a1826d13a8400a16241a09441b154c12c76d00998064b48822846023358d5ab2111b202d40321064a881212944e442621c4086191340dc3481082320d29404d1048513122dd0102cd23031d8c69190061109066424a28180a20c5c8445d98400e43852c3228aca1009db02484c204d14b84194a48d5b08864cc80900067084224dd9c0514b106110c9805b0224dca26d184026e3b470c3b0444ba20510b5111a294484a68ca3841091b46504090613202a9cb660db2649c9888c49c271434011048731c9420dd140850048815214850a190c03b08512278808c74d1b860518b18ca4189060168013a02904c60c21494519461000b1486324690c012de40231241708611004a21462c4a6091007100285249ab26859346004132ada944821b33154166251c84c0a257200c5051cc9509292851ba96c8ab22142026d80100e0188500a299220200a18200c1cb6649ba690d920621a18309c444d20188418b5481a18212147015822445ac841dca62c11a3518c3801042086d3285223b38901022192382994342441126c62c231c0c44c0c2265d096518c224060a200c0360e1ac85114228863882cd4986101882403388e880066c1824412262acb062509b0881b410210c99108a24cda022a14140640983000348810b740634080a0a26dd00085da92249b3606da900d54b6404a000cc13689d4826520956988220601391013450113362523144524120e81409199426ee1086a608664d9124c1d0488b7e18bb453876156a499e09dfcfe41bbde2d135344d86f9aa6544a72c1e60fd53a844571666b6e225de0134ab18e92fe091bbed09d33d42834ec74d4bebefa987b277afa068216d9c6fc563bf9fe9762d0b67ced4d75c32472a8a0b2f5849e5cd2573eb191ea9371cfdb80946a514d4118fa596883295abcf1b2a01b3bcbda76b3181b583540901d62d0a18cb0e577fa026ca20a3a40da302c637cdd8fe7af69f054ef0134fbb67a66529d261e6a9811016820a52ec749db97e9b0a13e9ea1059bc9f3cc738f488ced79114b968d04922963abf253971cad3d517f0d69658211769db72b3a9df0f82f03ff8f8dc1d16cc3377970df63646dc038894832c31bdbe9896d590de3679b6f08401495d884e5332d9d6d405145e0449b655cc88872ea77d0234d64a5c0cd64c1011760b20ced8531e23d1f501a863a50e953c990304ee01d6b73948b49dcefc3bac15381199e1f21215f3ef194d959799d34f43f20d8b67f4252f4e939f1b6202265723e711bece62bbbc85174afdf88e3233c9fd993ea95244d6ba795f79f545ab2c0f0253684e8d8c864892edcd383ab042214b66f79e03b4d1d34dd4c3e02c07ab5805fc72844e47500ee8c7e7d0e79e652aa3ba690c6d26f4aad96efe7c4b7b9720ab2d9c58193a72a240bd12721c61f096fcf8974b2e9193ce458be0bcbba942b467757155bf6f19540d2d9f6856a67e08b65017df320121bdd2d95eaa4340d633b2ddbf5b60426f8a8c283dc41f56612543a5c6de44a3d3b8d49ec69d3d4aba41d804b372fe9f83538095163dd229b76b95eb3e5fb6bd41ddc939bb6bd3087a6db8cbf02ba9ba1c1b7889c2280b851e94221a4f1991e189949f08b4c0b1b7072eea96fc7f9994b36727471bedbf90d64856943c750f95f7f4b286a098a711ec2af5e430aa738eef9332e8c54e286dfdf490f3116c7a1a3732e3e951211a1a72925e0932c276a213a2b423c5c57b102d27b837db1c7b53b3cab493212b3e64f6ddd1deee5a2d98fab982c2092a9a78f9aa8d3fe9ece80c331cc04afb6be473c33b20a9be91463b722ce6addd79c3accacf03c685098bb33a15f1e9faddc442c1ea3d9229b49cef2c849ffde786fc7f9caab8f96d3df32cfcf0dffbd8bffa6ad2611688c4d9b870c80f3d6df1e75973fcf7dd5a3c4c214548acb4626b77eefe18f83632e4704705771aa68092fb60c1178c1f9f735e1134a6813df7333b460eab3136657cb943ff58851c4fb943cd7320cedb50b87003435835b1549c6ab36c4c7d81e1afe5e276d388dffee259cef01f9fc287e0ee6f04fb511365c4b336bd5dee1bc79698c13eef940c3c9de7c67ed2af62dd9a6f196d5276385f8287c1949d8c64f9113168c4b734bc36787b59440f81663e32c80b628991cf7838f5961a53f3af538070c4167006a5090d7c998cb02a792fcab9f55d6209045cba5f3a98e5e23928b1371095ac2fe942b6345cc4927c19a33e63211bd398bcd5dba8769b83da8f854fbb9cf64a780d3a1efe998ff7481a586cc3282cfe0c7a8a81ad3292bad137c404aea52d4ad1ce3b7f8316fd5d8a0ba11703cd82e8ed947b5379b7215cfc0d18f494a3d87143c894c79a211ed0f4c4a7748493c59f6bf84ec1b374c71a0ca50a7955c4787f264eb12629e489671b390b46926f63b2c09204346f42f81810507db64cf73169e5ebd57191ec2ee61ac627cf051d89001745f5196d2301aba99531374ccb4d4a58a847c7f53603fb2f9e0b89728007a64bba1133fb4cba0e40a2fc2c60db8f4bcb646956d77447e2f5c9eb2d30cd06590418ee3fc9b2b8342470bc785b4134355a7ba381e0990e3d1016d770e4456e2f4c5550de2ea2647811e6b3b0b9e53789073019f02f1922ed04d87c740b39bfe6a4d7581b3f37317c5010d3cc7adbdaee72617299711c3e4ae1640b51fbe7dc8985370c168ee8415c6e829e0a96d5887e1a5c99874feba30534720f6a4b56634c5f6e5ec981dde500f579e240ba8eaceb34195856bf612f6aad7b7ce9c08129cbfff4324ec079d251d3dae1aab8bada698f01fd127f838f3f9c0ccf1b6a5f8ecf78d994948f56603aa9e9d0e1e4766c5938ebcd5c0bb97f03bf0713d997d17a13dce76728c003dfd2c7ab2bfcd16d595e883702b5ec94f9de3b0272d385a6adb6a5fe064a274083f274d999f02ca245756f33f0a9ff413fe384d70b66ef0b1f8b885c8784b2bc012d1ddbb87f7f730d5666dffe5c07df7a0ea2a29046604df24ceab120118c8162631383563b67375e47b660083cb4822905f2d622540209d8b24ae0fbf94564d4f5286ae2b883b830253d742d0e29ee7f484447e4b782e9f9da620b6fa971834ce99695d6c4d986b1e047a2075a9d3364b97a3ce45dc614348f5c0749fa34da51c3c939914d991ea266832049b55f28377146c586269c6060695ee12f726a6e28cac06672546e59b9add490de18c556353ac9a6060ef5b58be04cdcf2fa1ce8c0dfe47fad796a02dcd376d6b778e3f5fae6bf75ca71cf7c7ca9892d832c793adaedf0cc62454237c44e791e3e5db78b41ef322da7ae3c65d702e37d876b566c1b7c4c8d3e7985b293963c5e371ce7cd6d7e21afc5b9459513af7ad743cddc16ade25052b38ce810856f0f6296a2844f5c5ac7f3a768fe089a75c7688961ecc272fbaa8e2a851f83a3d1a467a4631cea888a3f8ef28c80608c4d8a448d937a2fd996a1312c0baccaadb78c086536d4e2889d74155e03d6099b56f46e53f584f79e0e9d4e027014af8adf2cc4750b8a99bab19950585e6d1600d8b65c50ebb4624e518fa90c8e583030af0e4aec35579960397807df75ec3c5951c03970fd03dbe301676675ec83a89eb2194cccc86e8efcdd8be106b569d840d074eb25994ebbffe5cd7e522f191c0d0700b2a4b110170d406d7b1a8ac2b7fffd3b85b64e7ec71cee9a656d58593135d05794eea5a878710d714b570eeac935133d8a9b0990c66302e5d2ef5332676103330dccf0f33f544921195daaa7931f26edc4c8879d7ba360ad2699f5ae3b439c663a862f7a95c4593f046bd669aa277fce34bd1f5e156e67e6f2a37802f358bbecf0b7b7d302b2a0e2e11f32b67d89c9a464932802c85ac578aaff5ebb168f9e25a917b8c86318abed0c0855a31cc902af7a0cf3afbc120fe220183e9c7aafe33d25c6d96200dcb46edaea75a20652c12f185989788357118389ca28e1b013af261b3a3add7e05c96776d4e329022a53eb149f2d5c903930a337982230e259ff01439fbae3156fd1dd839de4638890fb3b3d9249fd847e1b21a046cd9e63822a210c67f14a02b4f4bb16296e871e65b563cc3d43d2162029cfeee65b651b3aad7e136d392cb10f82bf41901ca66e0ddebb9d7dcd69e111e54a1ddc9d288ffc10ebfbe837c013950ed5ef72eb09464455bada47d49cc1d0adee6906933054b365a052fa6608426676087ab8bb32b1e8bf0f8da6095fd72a81d9eb6fc986516f16dcb3837cf0ea80511dc6a5667a777f2d6bcbda38dd2ad07720794c20b933bbdef8a95b856e40b000d81eabf8973e7249c3b7cf356e49eef890c9a3d1c321e666bf22587f5e0e5b442bedaef19c0f5efa62485b2e49c7d3be662fc920016ec5168020be223f03024db280cb998d53bd85012a77f06a1a03f6c760fe8abb43704da4ec35d5dff6ecd084b8768530247e3335f8908fb41b390642a36d9095387c63a9d568f27936057739f114139e5aac48559f1a9cd796af7d2afee4913ff2e18551380fc0d12ec4a496ecce04f99cc9981d1e6cb8d818c14a53c77470c24b6957dc84d934f8f485aae1bff7f2db101936305952a153a2a838e49d2ed950156a6f8878fad515e5c2f34e18360f52198c2f1a1b1f0125c45d9612e3dd35fab46aad632c699fc27b5c5d549d6c41c4b57dbaf034a07fbcb0483bee34147df2c0fca6d2975a3e05aec99b17270b790e064295752b1aa624a2d4f787e70a4225b3c25fe2fcfbcd132e5f5f8f9291c63e855e1fb7daa50705cc6aeedee8bac23855fb2fecd4731bc3d16c9895bde4af6b62be6065b8d7e154432d582b35e750ad9652ecc3589fbb7e155d98f0b2f2c99e82581e9fa9a4c269fe2a5407afdc068df84db77ff377c368446e999ead9290cbe7a4b1ba717ead9f4938d66f0a6f9695bba7c6170e645a7891fa6c8f4a498972be40c93b0ed3883b11e444d185e66a69f972445813f8bf4224e5368df74793274a2caeb55e463b1477d62e67becd1abe7d36524f3cc2818e553b6cf52d25a7865074aff589f4799663efe751a8dc664c60bdfb4ca3540e833388e76112ada1a569b4e7b8ae7ccf93fafacd0b82201e7b5b5ab09298dcd89e28aa159f627babc7390b4c0429bddcc0a5b3109987c70f8a8d7bcf746d6ecef5fc71de6f1e6210ba0b31836d408e7bff55e4c4da2c3cd35802d93cb76b9a1ce7d38dc473a394df7bfb2b6a57819a4495ebf653eee72e1b7922b2517e3d90c63cebcde9241738e013bf95eab5394d43825d4e6511bf022c7e76771a4da6d636881fd51754ef055ba40a4caf9badadab910f296bd8e13af96c7bb136e5c20b5581037feb3a5035b98cc3495dec311917743d649ac0d6e8d86a8bd948715bf7b134afcab4525e60f0af9d41f30aa426c0d77b3aea4a1e262b635f5e387bd3d0565927955c5',
    'msg': '48656c6c6f20776f726c64',
    'ctx': ''
  }
];

/// verify: the cases of each public key
final List<Map<String, Object>> mldsaWycheproofVerifyGroups = [
  {
    'set': '44',
    'publicKey':
        'db9ac67708f2ba0fac1f92bd802f9be89ecab966feef59872a1a9ac90b1111170a561290ae86b13968f2506023c014ba09fa449a26e4e9d35595e73986506cc8790e4d07a94d6c736f7ae78cc5e3e3cf025ce06a09252bef97fe92e94cbd107b1844d1a7c690d88bff9e9336f8f58e0bd5ee384de9c7ffbb149a6fcd87c77288601d8843e28e0c7a60149d02ebc57b183c39888d98b61cd8ad48135ddb8a1666743bb689f44c1a92d52017b6a8fa493eeb839dffb086a9a6c399b194a52f0e4164c96ff8a2a54337de24350a866b5fe4195257778e72511221778f1eae5fa93ed3532f696b9b0767aded85f62ea311027c7f5fc4182dcd2864b1c26bd6dcf72ebdedf70471327be0ea1c2ae53e46489c6dbefa512a78fdd7be0ad3ada16a7f7b1ece49817b44868a2cc234bfdba556c32cc92ec2c5e8a5d206f2e4ee372d41681e67d1b7e7b0061870c57f600fafca85f98aed8ce4ba76bba961f9ed56e563220d3ced853b6b28e7527da0e0912bc932a23c8bab811429bbb4d49b2770bcda44abb932b11c0a5866409fce39fed2b459c86c8f6e1ab0aefc5879503f4b21a49b4b2de6760c9b6aaf041144a656a26af39f4578e1d482ddc1360ef751d9784b860ec373d415360fe99f32e126a2ac1243430e8bed1bc90b19b3d219c2712edcf81c44b4331f6421088e662b695e1fd8fa5091f616ab60af70f159b63368f1ac60d77b279ed47ef7f24ec2044bb6c2bc76d933ecd568f7e663392afc1d335abac6c03670adf87747dde90052f5cd45f7d30f43a4dc3c500ceb658fce235c171240baca1b5a14733d774b9416c540f53eb83481afc98344b12a4309e6222b08d978430467497010314c6f6b8caf65361c216106395275a67d7500dbc120f7918c6f8db7aa63fa965b4a22c70dc88f727d768ce2bfc7597fd470184e1c59a6b2e1204cc8c3d052c594d5771e0ccc8cfb191f47038b1c0672f07caf4747562d3d76a9816fb1def1391cf0f05fcdbf2a0eb6c21ac24b26e74ee403133e80a79313ddb02c1fa386c6dd1d420195343e3a104aff6d60887f7304fa9e3bb59bb55f820dd85b1445c54e9a38dc1c7f3b88eb36a9f48d13455e51c934825ff3cd8bedb2b5422344120399eef83a360b83440ebdd8ea6e01c95159e3735bb4408500caa785ca4049891c7331c4ea31ad9060ece768fd339e6904f88e27bad3b28845687be2cc9314f300fda56fe3ff2508e54c59123b068f86fe00213d5af8da1b1735423ed688f097c306dbc121b81f532fcaf872d9f80596642295d6e4bead478644081618ab903b39e9b5e7cc0b5f2742d8337b18d4ad4788db7443e946cafc1762a5da84070e8c2fd86d6c633f0b44ee234ba11b9e1440c94a08d0437015279690405353059020fd2f58f15dab18754177244adfb81ceab79c7840bf3884a3d364afc8c453a425fd8c5378eaa7445f8c6256bfbd03a66c53e8cf27e2c52f14ef3294afe79cda408f5dff933ca0211a78a4e3be3d9a932558ed71ed19bbb57f87937fa3d4a78128491ff096a261045bdd186325c42caa8c7564195a4d2499a1c17d21a52d1aacd221d9c8a1866963a20390f2fd43dcf56b308a1c01c38091fd3e04c12b695de497d48bcc268d50cb0bed793b8e6937e8d533afd568521f1c9377a3804d38e785674d7ce868d289938e33dda6edc76d25b15fcb38852b7803cfe62f08d9fbd070957c4e6f134973964c9dc009985c8501e7d8f72e7ec285d5289fdd07f64d62acaa9737b039efa7a9d1d175577c6bcf9dddcf692877af38e75263bebe2453155be61f0723c274388a532abe29dd7023e327085f4c9dda41839b7b3357ab9d',
    'tests': [
      {
        'tcId': '5',
        'comment': 'context too long',
        'flags': 'InvalidContext',
        'result': 'invalid',
        'msg': '48656c6c6f20776f726c64',
        'ctx':
            '41414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141',
        'sig':
            '709f29109a222d7b6d7940b47871f1df24848d52ca384eeaabbdcc4a885429eb21ff9365296045fb58ce67df5385e91a3410e156bd08afcbee41651a9cc82206a73e4101a97d14b7d047be924e63f7cffd15110f6ca3449bd49471691d2d1837c6c60a6663214227d3f929f395f032ab2e902731b3ed1a9f7f914dd01ba1bed18aafd3b3e7ffb754e6c7379d1b1380ec6d4e8b48450d8017ae70e689692e7485d54bd12c89a3c5f03232dc76c36f0f2f817d844879be68f6b894417691de393a1b3be56e9c55b353ade6c59c31a6e92deaba02e2acb0b2d71fcfadcb7c28c4b5ac7544c23376a348cec1459b6ef65e03cfb5bc94254a2f9999b08e7fc4a3cdb821e77762b5204125e676eadca4522b578469587f2411da7ab058c12bdd8bd9bc8c1fc7fa20f9c32d9f152e56cd1668c772dfaed02190c10ca6c5972a068b029ef40e65a0bb5728b188b1a4ff892e5ae825f76e5e145f52b63ab137867830be43ad47f33801ce3f92ec53d6b2fc2a9e50d73aa01776bd75d82abeccf7e42d7fd62ede9ff7d7d8075c1fd6a6c9feb0141b8d0500e21e093059dff78791a52da4fd11bd74603ce0eb8b407f8e4cbdd905f0535e851bf3b554b1e9cc21e5f8ed83574c96bf12090a5d5bd094012b9cc63d01bf74e755a7c40f72c0fac2a01dc630a308b01e8397569dc956f3a461193ac6b8559ee3ba3d36ff1424a5cf930a873ed1120d8a85bbd910b6ec1d6d98c4785707d55ff764feb7cf3891673c4c76ebc569f5c6dc317d1e28dff0a81db366fd0b5035b7860876dbacf88349425448f37e344c260ff922bebe0e596cf5a437b4547f0389eaf1eaf23c6e247d19006a53a25a5f71b965c99d78c4939ad7228da729a43edc333c559de94bdc620d1d6814bde11e8473bd65be8fc76b2b57e7b3610afc8351551b1de5c1b853e6c022a61b2a46a5ce5a86d3e781218531c2d1869bb9b316d0034faa51dd6ea6c97fda52500dfec10dbf207f4a6aad067cee25e55bf53dea3b74a684fc42f42715b7bee9d3532039cc829197fad6b23dc8ec102987ce09dc6aaaa49e1e6c5a23b09701a1e51c2f299938ab2a6c3f40aecf0e2b88441d1a23174e8711e05113dca5e3b937bcd53cbd8906e977170233b15149a020b8e6c74374ca4ab4cbb97d22f25922fdebed31aacb512fc2a83731a7f691c92196943b35a151ed961e53f4e7df7a57b13b60886a0a9aa4dcc6c3a661ac4b8f2ee823c5efd9d3d19a0c3129bb0732be910a448017b53248ad012e83877fb1885e9709063cd0e960240b2ee32f5921deca2f919b9f8c1a461774813ac5904dd1cc46305196332f6947f13ef115e139611fc9379bb51d1bdf686dfd99d86c5178b80c6c5bb1f32d8b66f4591cbb4e3647907ff6621f3377bddfd577410a5f0aecfc7d0ea46906145d02542e16526468642868bf3ab9c22a06a041abf75ae14b09d4612a89fe2b0c0a9d7958fecfc411ecb7516f04b67d0dc51bede29f3708918d7ebe82f0d6f53179cd5843d0e157353282a2e58efe44c40adab9dbb67bf73d43abae62c6f7b2f7a7cb03a56cc7360c59ac89712829bcf4b346417835df4652e370ef8b6fc76b53405d75b985e0c3b7368ec3c9bf5002ff9424cbda0fc3f117e6cebdda7332ac272a708c83545e77bec5b4f1292d56df80f9c318b80ce6f6ece05ea1b922bec11e0d287a22c0c938ea5088961c3c584151edf865557a2db9ef86da8cfb7fa8f306f5037621c1324034874cb531fb81d8cd50410e80ccabea6a48d106129bc6005459579325a42b064244b03b3bb770cc4a9eac34fc12e77b99c6d5b832a6fea29ebb6087173001717835997a341c7a5d94613a0d739d0c1bfb77e7325e783e3a97fea3f0962e8d71e0de2b5dae36005436db0c0df0ef807b6cf11eb9baf695eceaaa49afcfb5511fed0ce4a5eff8b33a5464ae79ac33ebb30ddb3a37313ecd0eb575b77d057d13130e3fc482c55863f068f4b2fc1d9723ca103f168b7bfaa468ee77f46f30aed8f69c06669835dbf525ee65ef19c6bf3928ba9faf2576e266955cd6a9c9561a9c0825a9828f1362aa4ed55d7d6c5140629c0d9492742b0dd4417e5baf15361fe559b62a56708f6d1013b035a4960b0c015953196ccb6ae2378c689d7f22681576e7635ac56b84201451c9425cdd13e5e2b5160c6087f6923df890a7288cd0433e4e3d670184e722bab7db889805350a5d55cc51bce195a734b4f2cbe28fc5eb738fd77a4abee5b3604ea5eb62f71df5dec11efffd1d521129a7649b0d121aad8bc0b347ddc36dcf38f781b7112771bb814a4c40885bb86a8c05bde18417994e6a3bd245bcfb2bdd2eee5f0b82d8a86c7367d5b212686e980b95f0504d7c5d8162785e3d3405d31c5dfa923fbacc41544fd00c903eb8b9b71d28923250c0372a155a50f2c116a13e54417411722dea560c82cee8d086077fbeff0aade138ac721a637b0de485bc36cfca5b21bf59d71f2ac54a58eee767f40bc2066a954fd14d37e20883e2a8d13f8834983f9c342ac43a30408af7599be7de83b8ac12bbf94405b1fa55daad5d4b603d75ecf53a3a0a8293240be2ffce09890e20a0c7dacf923fa2f562be21649873e160934f8d627ae05c33a75a920fcdcfea0c7b8a960033adafc46ace3f112f3c094e09671bd3d57e2e98b1f57f207a255ffd53e7a695cb5487024da2a119679220ff69f7db3c9d0bec657980cf490f4f2f3a6572288ad74758a91c51001340e2ffb95e020fa498770c423fc712611cef8b2cccf3764336b98616819113ea0e9339433da6fa8bc5526d013e037551cb0836bfb91338a3781d0436d5d3d04a9dcb0978d9348543bbb7d8f9ccbc3d8272fdc7d1c611eedaabf573352a32c66b49276782ed153f5e16226bbadb929a2b431cb7b311ad0bd89c550f7df283bcad576af4075fbb5a15707322f2d6541154d9e2c589c4332c38115f84f24a31323dbd77c64a624871482dc13da4a6276b52b4342bf3fbbb3ab86ca199900998181b9c8ae6c84f0d1debd72a74f5d0fbdfec3990a897ff4f2328d0f3f1de853bdbfb40e7a954a17d452339705e0680988c635a903595d5f5da97c7a8d7173e084aa7f4d22f21e505b7492f5c073c0fe4f8283a4e1147dceeeeb2cb1b284922f27ad62386f852fceb0210ef49dc6a523aaedaa91388fcfab4a8efa202d1ddfae6030fe1675d52e721a9eeb62aef75cc19f60dcdda75c5f3b3b86ade0e1b6c85638272effdd24e7c75df507888ef5f14688ff852500e966e2e726674b24e29c98663d783081c2b324e6574838b91e6ff1f223c4748a2d8ec06293e47485256768ecbee092933393c6f73799aa6c0c7c8f4fb000000000000000000000000000000000000000000000000000000000000000000000c141f2e'
      },
      {
        'tcId': '15',
        'comment': 'signature with hints in reverse order',
        'flags': 'InvalidHintsEncoding',
        'result': 'invalid',
        'msg':
            '0100000000000000000000000000000000000000000000000000000000000000',
        'ctx': '',
        'sig':
            '2f46a132fd974317ee471039812ecae34d5fbf241fb4e131049f5dee3c5eb3085fcfcda617bec4d1afad7ffc39c77bebdec93133ef562144a3e38621d231a6661920feb58323d35030ddbedf2423375e781c1c028554dfcdd1df64afa4ba5425723e4b4bfbc7025864d1cdd0c50ca26281d9b01c8850fae3bed29a00935e922de053d98b2293847b544ac3edcf19804969eccd9d9df84f2a9a27e9756d051d3c029261bd3f1495783f0ebbcddfaa5cecc55c472394f0b8d40b1ec0f1ee827004407307ea4eff9d668f812b6f968e6fffda053b9a1501967b2e4c2fccc9e2132464a2609126a82561c8293bc63cb05b04997dfab2e6b22ace42959b5701cca700545edd251af7c8a93167c50bffcc2a4fef766d7c82cd44be8a2b887f4c3bf533e5003400a9fdf765b78c11d0514ca5d2e3a56e73843ab6d80c53356d8a050b9e6f39db9a3c98d31c641f289c02c6b8cbc3b31de54d7ae518e185cc93c0bb84942cc96fea37d838a5e1f4d4ed97a9fd02582bf994f3745ad8eb7a088784322bad045140d953657eeaacedd21fc387805dd0949835121e0dacef5fd32d2eba4a5925c84e1e7bd57dc4ad7708b94bd700d0aebe1a23975feccdf5269f97a88f8c3b7018cc4a2d750ca0c485fcecaf937791f272e7409fe563921fbeb182dc24c59a39f23f32cf5028519653f6bf880534a9f5627e12a34bd03cbb9e2cc5adb8871fc4b36ace15d8f513810e5114533a2239bb1023a78a827cc3edfbdd6717a26b263f19001e72c4e80c65d6df70a80e6e32b47d6c8c4e57f2ec83e929feda7f773bd4840d8018e40d55046fc98590c0fe2f964300c562e463a39284f13888bbc639c2262f74c6bfabef145b47bc61f63df6ec6b7e74d6d6a10c8265ceff1e97f730dbe0fb5210fba34b91f003af33e8364e31f3000b39f44e1a4f0541e5e2a8197e88ae80b7f818ee1fb5e70090b9d2c297096955e6f22e923bd70f6c9fc0b6efb4ead07658fae1c3a978cac7d6038c107c53a74c2257cf5d1b502cb960232d91dd7bec867a9e0f9a3353a3f98d3cd06eb739f099517db3841fec3b716375c2714d0662ba09b128316b0af220501c2606d5863811546fd9d9e78822baf7757999d2167c8674d43aaa093f72999e44fe5332dc3a17216b59a353b108b0ab0e9c11fe2100372d58ca8be2271c7b0bacbfaff8965043fd2d9863885e6a70c1e86124d911c12142f3fc7ceda18bedf36659cedd52e03fa4a6f06ca920494b7ffd87724dd173d28095d3893ade73aea2105161b888f6f069b00264108eb38c0d99962aba3867986b23c308d9189cd30489642433c157d843ba9968367c04d0a75f9143ec9be795475fc435f02ac4b54b131c9262ff9eedccfd10bf8b0ebd31f99be1424db97032464dddf1613d7f29a06abdbc34870e43bdeafefb895a56fc51068ef4935f53d77b045718896af2c9c348e7dac2e76c863ab2fef73f3fe63787e061f422f85d0d6cdc0fe3764fc14167324188315cfd8ba6d3a3fdcea7a1d6b491e42935e3d7374e63b829b0ee410a4fb547186357088d401a18cb99bd5562ea05a5c9b858a675f79967e26f5dcbfdcb298970457d4c12c06b46a4e51aff7ac70571e2806f1c6fb7d4c07b13e8016f61fc7e13ea648de148977e4ba129009326e14f1ffb307e4d387812b9acfb53b73b0207c1326f23fc90e4dbf297b58640fa24de73a5b4cd961e76cabe30880a00ff499667dabca3710b179abcd03869b6b5dbdfec9da56cfcefd69263c72640f4f8c238570fed26cc250bd5d8a1f147619ca396aed1394e3edbbec27562563a21df8e8c9d9b0a33e9f69a1e463192a30de65c02efb6de21a6402a0122f54cee95649a97c26af319a0ceade5e0d089dd18be5871b44879729ab2d0c5b3aa914836049e3d1b89fcdfc66d4feb418cdfdd99e52000dbdb01027ff83ebe016583d5f24090e175014c0336808cae677e198fe3fe310fc3de5a858a0b943de6a2c830a34e5f725512e63af81421716b947aa6cd5eb6997257c00475f7a9fbbf13a51a9c38467d468789e1ea5154f86cfb68d6d58e9c1332541a8bcfa4a73ca311a641776165c5b8f8b497c8ac582a5b87ac2e180d674c24a4d7e343b9a0ecf76da91ac954e0dc72deb799d05c6712dc65c0ab08f15c4dc8367e0fb2928cb134ad5297cd0a99adefbc860aa5402eab50a97804cd3df8daa85ab281910b9a1009cd3843ac0885eb1b8bca054ea92f6be3734396ef0db423197d16636794520c6f2e70cd1b1b2c1792b4d43525ca688bb89f4ff96bcef8da33b6eed7103ff005da2da8c8e841b87a6798cbb292c6f504b0fefa59a3a84099bb4f60016eeaac5949ca74a03480ea6255acc934df15d7e6dd15b67985a3ee2d6b38d9479914a4e9a708b3a868c6c121c36fe602cfd8a7d8f0d69cf8278e51072233a0e8304371b0374a3debcd42312e3cd2333be448987ddb7b244c51891cb5397c3af7c06067fc7ce8691247c65fabb30a89f8bfe5b5653e4320f651a366638f36f449b846e429026e92a229e1e80a6bd329a1c659b3e70d3be6b1eea2ea6c5985e74d21f127e07655a4674d446678a580f1ae7018633e8ff2f86e8b047b7702bcdcbe6279fd3fee8aa1be459bca64512cb129180b6168ca26a653bbacf99ecb4d1cbae06013a724988e2681a52d41afbf43e45f0652fc8412450c3bd5453d74168a2b599222d1a9ca52691a3304e21737f436bc266b871db8c255bf5a22f95a4d2d8b084827ec63b5f37c96f344391cb0657bea5f6d83d617d91d189a53cb8eca5ae557ab9f23ad562a6852784e44b248518ca3f518f734c464f3817b6f21aa46159f7538bc65f7c7f61368c8b415548082a616a27d471cf26e122c985aeb37135e3a85e3ea282a237e367aef2f9ebc601e97c5c7ccee91c80a416c2458efab6d1f8a07a43814368e922765c09c645519eda7005a599cf424e0e19aed7064cd36ed3a274b92f9a968c9df3145243ebef6fa061934ac79fc86e6efb9d93bb3677c46908f68c58a1055188f7bc0c5f8416667e4b1898c4868438aae777a465b4a382c4758f09e59e2c7caf7d49c0874f755b1f38e7000a55af11e2a669ac8fa389ff77608fa07e1221570c547884034251e6f5cb585e4c2d8fc044fc6245c1e0bcfc7680768ece411e92744fb7598ed8bdc11ceb5f1b7c1c5f24d7ca5c21ed4791528926967c74b7dfbfc4ec720456dce89b0fe34e1ac3f99cb12e0e4e1c1397067d930c7c471defc4a22ab62a30a2d7e22469510bdfac1688950a5a3183c9a5aa3fffbf8e2e0cb88423a2714120b070401f3f0dfbfb8afaeaba598885432fac2b6b4aeada4a09e9c91733e2f1e06fcf4dac0bba69996857e7c6a5e5b44423c2f1609000000000000000000000000000000101d2d42'
      },
      {
        'tcId': '16',
        'comment': 'signature with too many hints (causing a buffer overflow)',
        'flags': 'InvalidHintsEncoding',
        'result': 'invalid',
        'msg':
            '0100000000000000000000000000000000000000000000000000000000000000',
        'ctx': '',
        'sig':
            '2f46a132fd974317ee471039812ecae34d5fbf241fb4e131049f5dee3c5eb3085fcfcda617bec4d1afad7ffc39c77bebdec93133ef562144a3e38621d231a6661920feb58323d35030ddbedf2423375e781c1c028554dfcdd1df64afa4ba5425723e4b4bfbc7025864d1cdd0c50ca26281d9b01c8850fae3bed29a00935e922de053d98b2293847b544ac3edcf19804969eccd9d9df84f2a9a27e9756d051d3c029261bd3f1495783f0ebbcddfaa5cecc55c472394f0b8d40b1ec0f1ee827004407307ea4eff9d668f812b6f968e6fffda053b9a1501967b2e4c2fccc9e2132464a2609126a82561c8293bc63cb05b04997dfab2e6b22ace42959b5701cca700545edd251af7c8a93167c50bffcc2a4fef766d7c82cd44be8a2b887f4c3bf533e5003400a9fdf765b78c11d0514ca5d2e3a56e73843ab6d80c53356d8a050b9e6f39db9a3c98d31c641f289c02c6b8cbc3b31de54d7ae518e185cc93c0bb84942cc96fea37d838a5e1f4d4ed97a9fd02582bf994f3745ad8eb7a088784322bad045140d953657eeaacedd21fc387805dd0949835121e0dacef5fd32d2eba4a5925c84e1e7bd57dc4ad7708b94bd700d0aebe1a23975feccdf5269f97a88f8c3b7018cc4a2d750ca0c485fcecaf937791f272e7409fe563921fbeb182dc24c59a39f23f32cf5028519653f6bf880534a9f5627e12a34bd03cbb9e2cc5adb8871fc4b36ace15d8f513810e5114533a2239bb1023a78a827cc3edfbdd6717a26b263f19001e72c4e80c65d6df70a80e6e32b47d6c8c4e57f2ec83e929feda7f773bd4840d8018e40d55046fc98590c0fe2f964300c562e463a39284f13888bbc639c2262f74c6bfabef145b47bc61f63df6ec6b7e74d6d6a10c8265ceff1e97f730dbe0fb5210fba34b91f003af33e8364e31f3000b39f44e1a4f0541e5e2a8197e88ae80b7f818ee1fb5e70090b9d2c297096955e6f22e923bd70f6c9fc0b6efb4ead07658fae1c3a978cac7d6038c107c53a74c2257cf5d1b502cb960232d91dd7bec867a9e0f9a3353a3f98d3cd06eb739f099517db3841fec3b716375c2714d0662ba09b128316b0af220501c2606d5863811546fd9d9e78822baf7757999d2167c8674d43aaa093f72999e44fe5332dc3a17216b59a353b108b0ab0e9c11fe2100372d58ca8be2271c7b0bacbfaff8965043fd2d9863885e6a70c1e86124d911c12142f3fc7ceda18bedf36659cedd52e03fa4a6f06ca920494b7ffd87724dd173d28095d3893ade73aea2105161b888f6f069b00264108eb38c0d99962aba3867986b23c308d9189cd30489642433c157d843ba9968367c04d0a75f9143ec9be795475fc435f02ac4b54b131c9262ff9eedccfd10bf8b0ebd31f99be1424db97032464dddf1613d7f29a06abdbc34870e43bdeafefb895a56fc51068ef4935f53d77b045718896af2c9c348e7dac2e76c863ab2fef73f3fe63787e061f422f85d0d6cdc0fe3764fc14167324188315cfd8ba6d3a3fdcea7a1d6b491e42935e3d7374e63b829b0ee410a4fb547186357088d401a18cb99bd5562ea05a5c9b858a675f79967e26f5dcbfdcb298970457d4c12c06b46a4e51aff7ac70571e2806f1c6fb7d4c07b13e8016f61fc7e13ea648de148977e4ba129009326e14f1ffb307e4d387812b9acfb53b73b0207c1326f23fc90e4dbf297b58640fa24de73a5b4cd961e76cabe30880a00ff499667dabca3710b179abcd03869b6b5dbdfec9da56cfcefd69263c72640f4f8c238570fed26cc250bd5d8a1f147619ca396aed1394e3edbbec27562563a21df8e8c9d9b0a33e9f69a1e463192a30de65c02efb6de21a6402a0122f54cee95649a97c26af319a0ceade5e0d089dd18be5871b44879729ab2d0c5b3aa914836049e3d1b89fcdfc66d4feb418cdfdd99e52000dbdb01027ff83ebe016583d5f24090e175014c0336808cae677e198fe3fe310fc3de5a858a0b943de6a2c830a34e5f725512e63af81421716b947aa6cd5eb6997257c00475f7a9fbbf13a51a9c38467d468789e1ea5154f86cfb68d6d58e9c1332541a8bcfa4a73ca311a641776165c5b8f8b497c8ac582a5b87ac2e180d674c24a4d7e343b9a0ecf76da91ac954e0dc72deb799d05c6712dc65c0ab08f15c4dc8367e0fb2928cb134ad5297cd0a99adefbc860aa5402eab50a97804cd3df8daa85ab281910b9a1009cd3843ac0885eb1b8bca054ea92f6be3734396ef0db423197d16636794520c6f2e70cd1b1b2c1792b4d43525ca688bb89f4ff96bcef8da33b6eed7103ff005da2da8c8e841b87a6798cbb292c6f504b0fefa59a3a84099bb4f60016eeaac5949ca74a03480ea6255acc934df15d7e6dd15b67985a3ee2d6b38d9479914a4e9a708b3a868c6c121c36fe602cfd8a7d8f0d69cf8278e51072233a0e8304371b0374a3debcd42312e3cd2333be448987ddb7b244c51891cb5397c3af7c06067fc7ce8691247c65fabb30a89f8bfe5b5653e4320f651a366638f36f449b846e429026e92a229e1e80a6bd329a1c659b3e70d3be6b1eea2ea6c5985e74d21f127e07655a4674d446678a580f1ae7018633e8ff2f86e8b047b7702bcdcbe6279fd3fee8aa1be459bca64512cb129180b6168ca26a653bbacf99ecb4d1cbae06013a724988e2681a52d41afbf43e45f0652fc8412450c3bd5453d74168a2b599222d1a9ca52691a3304e21737f436bc266b871db8c255bf5a22f95a4d2d8b084827ec63b5f37c96f344391cb0657bea5f6d83d617d91d189a53cb8eca5ae557ab9f23ad562a6852784e44b248518ca3f518f734c464f3817b6f21aa46159f7538bc65f7c7f61368c8b415548082a616a27d471cf26e122c985aeb37135e3a85e3ea282a237e367aef2f9ebc601e97c5c7ccee91c80a416c2458efab6d1f8a07a43814368e922765c09c645519eda7005a599cf424e0e19aed7064cd36ed3a274b92f9a968c9df3145243ebef6fa061934ac79fc86e6efb9d93bb3677c46908f68c58a1055188f7bc0c5f8416667e4b1898c4868438aae777a465b4a382c4758f09e59e2c7caf7d49c0874f755b1f38e7000a55af11e2a669ac8fa389ff77608fa07e1221570c547884034251e6f5cb585e4c2d8fc044fc6245c1e0bcfc7680768ece411e92744fb7598ed8bdc11ceb5f1b7c1c5f24d7ca5c21ed4791528926967c74b7dfbfc4ec720456dce89b0fe34e1ac3f99cb12e0e4e1c1397067d930c7c471defc4a22ab62a30a2d7e22469510bdfac1688950a5a3183c9a5aa30104070b1214273a4288cbe0e2f8fbff32548898a5abaeafb8bfdff0f3061e2f3e73919c9ea0a4adaeb4b6c2fa0009162f3c42445b5e6a7c7e859699a6bbc0daf4fc0000000000000000000000000000101d2dff'
      },
      {
        'tcId': '17',
        'comment': 'signature with non-zero padding in hints',
        'flags': 'InvalidHintsEncoding',
        'result': 'invalid',
        'msg':
            '0100000000000000000000000000000000000000000000000000000000000000',
        'ctx': '',
        'sig':
            '2f46a132fd974317ee471039812ecae34d5fbf241fb4e131049f5dee3c5eb3085fcfcda617bec4d1afad7ffc39c77bebdec93133ef562144a3e38621d231a6661920feb58323d35030ddbedf2423375e781c1c028554dfcdd1df64afa4ba5425723e4b4bfbc7025864d1cdd0c50ca26281d9b01c8850fae3bed29a00935e922de053d98b2293847b544ac3edcf19804969eccd9d9df84f2a9a27e9756d051d3c029261bd3f1495783f0ebbcddfaa5cecc55c472394f0b8d40b1ec0f1ee827004407307ea4eff9d668f812b6f968e6fffda053b9a1501967b2e4c2fccc9e2132464a2609126a82561c8293bc63cb05b04997dfab2e6b22ace42959b5701cca700545edd251af7c8a93167c50bffcc2a4fef766d7c82cd44be8a2b887f4c3bf533e5003400a9fdf765b78c11d0514ca5d2e3a56e73843ab6d80c53356d8a050b9e6f39db9a3c98d31c641f289c02c6b8cbc3b31de54d7ae518e185cc93c0bb84942cc96fea37d838a5e1f4d4ed97a9fd02582bf994f3745ad8eb7a088784322bad045140d953657eeaacedd21fc387805dd0949835121e0dacef5fd32d2eba4a5925c84e1e7bd57dc4ad7708b94bd700d0aebe1a23975feccdf5269f97a88f8c3b7018cc4a2d750ca0c485fcecaf937791f272e7409fe563921fbeb182dc24c59a39f23f32cf5028519653f6bf880534a9f5627e12a34bd03cbb9e2cc5adb8871fc4b36ace15d8f513810e5114533a2239bb1023a78a827cc3edfbdd6717a26b263f19001e72c4e80c65d6df70a80e6e32b47d6c8c4e57f2ec83e929feda7f773bd4840d8018e40d55046fc98590c0fe2f964300c562e463a39284f13888bbc639c2262f74c6bfabef145b47bc61f63df6ec6b7e74d6d6a10c8265ceff1e97f730dbe0fb5210fba34b91f003af33e8364e31f3000b39f44e1a4f0541e5e2a8197e88ae80b7f818ee1fb5e70090b9d2c297096955e6f22e923bd70f6c9fc0b6efb4ead07658fae1c3a978cac7d6038c107c53a74c2257cf5d1b502cb960232d91dd7bec867a9e0f9a3353a3f98d3cd06eb739f099517db3841fec3b716375c2714d0662ba09b128316b0af220501c2606d5863811546fd9d9e78822baf7757999d2167c8674d43aaa093f72999e44fe5332dc3a17216b59a353b108b0ab0e9c11fe2100372d58ca8be2271c7b0bacbfaff8965043fd2d9863885e6a70c1e86124d911c12142f3fc7ceda18bedf36659cedd52e03fa4a6f06ca920494b7ffd87724dd173d28095d3893ade73aea2105161b888f6f069b00264108eb38c0d99962aba3867986b23c308d9189cd30489642433c157d843ba9968367c04d0a75f9143ec9be795475fc435f02ac4b54b131c9262ff9eedccfd10bf8b0ebd31f99be1424db97032464dddf1613d7f29a06abdbc34870e43bdeafefb895a56fc51068ef4935f53d77b045718896af2c9c348e7dac2e76c863ab2fef73f3fe63787e061f422f85d0d6cdc0fe3764fc14167324188315cfd8ba6d3a3fdcea7a1d6b491e42935e3d7374e63b829b0ee410a4fb547186357088d401a18cb99bd5562ea05a5c9b858a675f79967e26f5dcbfdcb298970457d4c12c06b46a4e51aff7ac70571e2806f1c6fb7d4c07b13e8016f61fc7e13ea648de148977e4ba129009326e14f1ffb307e4d387812b9acfb53b73b0207c1326f23fc90e4dbf297b58640fa24de73a5b4cd961e76cabe30880a00ff499667dabca3710b179abcd03869b6b5dbdfec9da56cfcefd69263c72640f4f8c238570fed26cc250bd5d8a1f147619ca396aed1394e3edbbec27562563a21df8e8c9d9b0a33e9f69a1e463192a30de65c02efb6de21a6402a0122f54cee95649a97c26af319a0ceade5e0d089dd18be5871b44879729ab2d0c5b3aa914836049e3d1b89fcdfc66d4feb418cdfdd99e52000dbdb01027ff83ebe016583d5f24090e175014c0336808cae677e198fe3fe310fc3de5a858a0b943de6a2c830a34e5f725512e63af81421716b947aa6cd5eb6997257c00475f7a9fbbf13a51a9c38467d468789e1ea5154f86cfb68d6d58e9c1332541a8bcfa4a73ca311a641776165c5b8f8b497c8ac582a5b87ac2e180d674c24a4d7e343b9a0ecf76da91ac954e0dc72deb799d05c6712dc65c0ab08f15c4dc8367e0fb2928cb134ad5297cd0a99adefbc860aa5402eab50a97804cd3df8daa85ab281910b9a1009cd3843ac0885eb1b8bca054ea92f6be3734396ef0db423197d16636794520c6f2e70cd1b1b2c1792b4d43525ca688bb89f4ff96bcef8da33b6eed7103ff005da2da8c8e841b87a6798cbb292c6f504b0fefa59a3a84099bb4f60016eeaac5949ca74a03480ea6255acc934df15d7e6dd15b67985a3ee2d6b38d9479914a4e9a708b3a868c6c121c36fe602cfd8a7d8f0d69cf8278e51072233a0e8304371b0374a3debcd42312e3cd2333be448987ddb7b244c51891cb5397c3af7c06067fc7ce8691247c65fabb30a89f8bfe5b5653e4320f651a366638f36f449b846e429026e92a229e1e80a6bd329a1c659b3e70d3be6b1eea2ea6c5985e74d21f127e07655a4674d446678a580f1ae7018633e8ff2f86e8b047b7702bcdcbe6279fd3fee8aa1be459bca64512cb129180b6168ca26a653bbacf99ecb4d1cbae06013a724988e2681a52d41afbf43e45f0652fc8412450c3bd5453d74168a2b599222d1a9ca52691a3304e21737f436bc266b871db8c255bf5a22f95a4d2d8b084827ec63b5f37c96f344391cb0657bea5f6d83d617d91d189a53cb8eca5ae557ab9f23ad562a6852784e44b248518ca3f518f734c464f3817b6f21aa46159f7538bc65f7c7f61368c8b415548082a616a27d471cf26e122c985aeb37135e3a85e3ea282a237e367aef2f9ebc601e97c5c7ccee91c80a416c2458efab6d1f8a07a43814368e922765c09c645519eda7005a599cf424e0e19aed7064cd36ed3a274b92f9a968c9df3145243ebef6fa061934ac79fc86e6efb9d93bb3677c46908f68c58a1055188f7bc0c5f8416667e4b1898c4868438aae777a465b4a382c4758f09e59e2c7caf7d49c0874f755b1f38e7000a55af11e2a669ac8fa389ff77608fa07e1221570c547884034251e6f5cb585e4c2d8fc044fc6245c1e0bcfc7680768ece411e92744fb7598ed8bdc11ceb5f1b7c1c5f24d7ca5c21ed4791528926967c74b7dfbfc4ec720456dce89b0fe34e1ac3f99cb12e0e4e1c1397067d930c7c471defc4a22ab62a30a2d7e22469510bdfac1688950a5a3183c9a5aa30104070b1214273a4288cbe0e2f8fbff32548898a5abaeafb8bfdff0f3061e2f3e73919c9ea0a4adaeb4b6c2fa0009162f3c42445b5e6a7c7e859699a6bbc0daf4fc2a2a2a2a2a2a2a2a2a2a2a2a2a2a101d2d42'
      },
      {
        'tcId': '18',
        'comment': 'signature with a repeated hint',
        'flags': 'InvalidHintsEncoding',
        'result': 'invalid',
        'msg':
            '0100000000000000000000000000000000000000000000000000000000000000',
        'ctx': '',
        'sig':
            '2f46a132fd974317ee471039812ecae34d5fbf241fb4e131049f5dee3c5eb3085fcfcda617bec4d1afad7ffc39c77bebdec93133ef562144a3e38621d231a6661920feb58323d35030ddbedf2423375e781c1c028554dfcdd1df64afa4ba5425723e4b4bfbc7025864d1cdd0c50ca26281d9b01c8850fae3bed29a00935e922de053d98b2293847b544ac3edcf19804969eccd9d9df84f2a9a27e9756d051d3c029261bd3f1495783f0ebbcddfaa5cecc55c472394f0b8d40b1ec0f1ee827004407307ea4eff9d668f812b6f968e6fffda053b9a1501967b2e4c2fccc9e2132464a2609126a82561c8293bc63cb05b04997dfab2e6b22ace42959b5701cca700545edd251af7c8a93167c50bffcc2a4fef766d7c82cd44be8a2b887f4c3bf533e5003400a9fdf765b78c11d0514ca5d2e3a56e73843ab6d80c53356d8a050b9e6f39db9a3c98d31c641f289c02c6b8cbc3b31de54d7ae518e185cc93c0bb84942cc96fea37d838a5e1f4d4ed97a9fd02582bf994f3745ad8eb7a088784322bad045140d953657eeaacedd21fc387805dd0949835121e0dacef5fd32d2eba4a5925c84e1e7bd57dc4ad7708b94bd700d0aebe1a23975feccdf5269f97a88f8c3b7018cc4a2d750ca0c485fcecaf937791f272e7409fe563921fbeb182dc24c59a39f23f32cf5028519653f6bf880534a9f5627e12a34bd03cbb9e2cc5adb8871fc4b36ace15d8f513810e5114533a2239bb1023a78a827cc3edfbdd6717a26b263f19001e72c4e80c65d6df70a80e6e32b47d6c8c4e57f2ec83e929feda7f773bd4840d8018e40d55046fc98590c0fe2f964300c562e463a39284f13888bbc639c2262f74c6bfabef145b47bc61f63df6ec6b7e74d6d6a10c8265ceff1e97f730dbe0fb5210fba34b91f003af33e8364e31f3000b39f44e1a4f0541e5e2a8197e88ae80b7f818ee1fb5e70090b9d2c297096955e6f22e923bd70f6c9fc0b6efb4ead07658fae1c3a978cac7d6038c107c53a74c2257cf5d1b502cb960232d91dd7bec867a9e0f9a3353a3f98d3cd06eb739f099517db3841fec3b716375c2714d0662ba09b128316b0af220501c2606d5863811546fd9d9e78822baf7757999d2167c8674d43aaa093f72999e44fe5332dc3a17216b59a353b108b0ab0e9c11fe2100372d58ca8be2271c7b0bacbfaff8965043fd2d9863885e6a70c1e86124d911c12142f3fc7ceda18bedf36659cedd52e03fa4a6f06ca920494b7ffd87724dd173d28095d3893ade73aea2105161b888f6f069b00264108eb38c0d99962aba3867986b23c308d9189cd30489642433c157d843ba9968367c04d0a75f9143ec9be795475fc435f02ac4b54b131c9262ff9eedccfd10bf8b0ebd31f99be1424db97032464dddf1613d7f29a06abdbc34870e43bdeafefb895a56fc51068ef4935f53d77b045718896af2c9c348e7dac2e76c863ab2fef73f3fe63787e061f422f85d0d6cdc0fe3764fc14167324188315cfd8ba6d3a3fdcea7a1d6b491e42935e3d7374e63b829b0ee410a4fb547186357088d401a18cb99bd5562ea05a5c9b858a675f79967e26f5dcbfdcb298970457d4c12c06b46a4e51aff7ac70571e2806f1c6fb7d4c07b13e8016f61fc7e13ea648de148977e4ba129009326e14f1ffb307e4d387812b9acfb53b73b0207c1326f23fc90e4dbf297b58640fa24de73a5b4cd961e76cabe30880a00ff499667dabca3710b179abcd03869b6b5dbdfec9da56cfcefd69263c72640f4f8c238570fed26cc250bd5d8a1f147619ca396aed1394e3edbbec27562563a21df8e8c9d9b0a33e9f69a1e463192a30de65c02efb6de21a6402a0122f54cee95649a97c26af319a0ceade5e0d089dd18be5871b44879729ab2d0c5b3aa914836049e3d1b89fcdfc66d4feb418cdfdd99e52000dbdb01027ff83ebe016583d5f24090e175014c0336808cae677e198fe3fe310fc3de5a858a0b943de6a2c830a34e5f725512e63af81421716b947aa6cd5eb6997257c00475f7a9fbbf13a51a9c38467d468789e1ea5154f86cfb68d6d58e9c1332541a8bcfa4a73ca311a641776165c5b8f8b497c8ac582a5b87ac2e180d674c24a4d7e343b9a0ecf76da91ac954e0dc72deb799d05c6712dc65c0ab08f15c4dc8367e0fb2928cb134ad5297cd0a99adefbc860aa5402eab50a97804cd3df8daa85ab281910b9a1009cd3843ac0885eb1b8bca054ea92f6be3734396ef0db423197d16636794520c6f2e70cd1b1b2c1792b4d43525ca688bb89f4ff96bcef8da33b6eed7103ff005da2da8c8e841b87a6798cbb292c6f504b0fefa59a3a84099bb4f60016eeaac5949ca74a03480ea6255acc934df15d7e6dd15b67985a3ee2d6b38d9479914a4e9a708b3a868c6c121c36fe602cfd8a7d8f0d69cf8278e51072233a0e8304371b0374a3debcd42312e3cd2333be448987ddb7b244c51891cb5397c3af7c06067fc7ce8691247c65fabb30a89f8bfe5b5653e4320f651a366638f36f449b846e429026e92a229e1e80a6bd329a1c659b3e70d3be6b1eea2ea6c5985e74d21f127e07655a4674d446678a580f1ae7018633e8ff2f86e8b047b7702bcdcbe6279fd3fee8aa1be459bca64512cb129180b6168ca26a653bbacf99ecb4d1cbae06013a724988e2681a52d41afbf43e45f0652fc8412450c3bd5453d74168a2b599222d1a9ca52691a3304e21737f436bc266b871db8c255bf5a22f95a4d2d8b084827ec63b5f37c96f344391cb0657bea5f6d83d617d91d189a53cb8eca5ae557ab9f23ad562a6852784e44b248518ca3f518f734c464f3817b6f21aa46159f7538bc65f7c7f61368c8b415548082a616a27d471cf26e122c985aeb37135e3a85e3ea282a237e367aef2f9ebc601e97c5c7ccee91c80a416c2458efab6d1f8a07a43814368e922765c09c645519eda7005a599cf424e0e19aed7064cd36ed3a274b92f9a968c9df3145243ebef6fa061934ac79fc86e6efb9d93bb3677c46908f68c58a1055188f7bc0c5f8416667e4b1898c4868438aae777a465b4a382c4758f09e59e2c7caf7d49c0874f755b1f38e7000a55af11e2a669ac8fa389ff77608fa07e1221570c547884034251e6f5cb585e4c2d8fc044fc6245c1e0bcfc7680768ece411e92744fb7598ed8bdc11ceb5f1b7c1c5f24d7ca5c21ed4791528926967c74b7dfbfc4ec720456dce89b0fe34e1ac3f99cb12e0e4e1c1397067d930c7c471defc4a22ab62a30a2d7e22469510bdfac1688950a5a3183c9a5aa3010104070b1214273a4288cbe0e2f8fbff32548898a5abaeafb8bfdff0f3061e2f3e73919c9ea0a4adaeb4b6c2fa0009162f3c42445b5e6a7c7e859699a6bbc0daf4fc00000000000000000000000000111e2e43'
      },
      {
        'tcId': '19',
        'comment': 'signature with omega+1 hints (causing a buffer overflow)',
        'flags': 'InvalidHintsEncoding',
        'result': 'invalid',
        'msg':
            '760f000000000000000000000000000000000000000000000000000000000000',
        'ctx': '',
        'sig':
            '1a683cfcc3f8828216c23ea94c1997e113c0af188de54bc3f8859182a03ae2ee422c0cd026ac9d75929d0ff4f5bb60f5ec0febb3594c7248291f28c530087c1babbbc0e6d3dae9ffca13085ee6e12d5bdd85416fff27eb3b68c9bbb0713fd482343de0918c29fe33dba87ceba8eac651a3a0821106b9fcdab91a22292f7acef51a9ea7beb0a5773dd48e8f8f90634139540ef592457456fe342deb2f8380553092cac7c2ada92100a58e3fb67e9f9a49e1795dffd1f36fa43b2b3254598918434719b173cbb9e53fbf085e7cc33dfd710957767ac86af9c0f57f1c7c51a753efdb252b2e0df8c7b2a9bb0c05ebcede1c0aa15c3d16d7efaf87cb96f413b8701d75c041b1447a0c22ece19ad0544bd72c79d34a5a51aad20253d6ef502e69644cc4d7e05775da32d4b425494046cd1c47c2513360df6dd925f561ae145732112caee9fa50eda7b6f83b5afa3c9a5e108272c5109a7be337c99a68623190592f8fb67f897b82b373c591f70c613b84cb3e4d6ad4035ab32c4ecbe1d3940e86adb69d53bdb378e2fc1d0e4c6f53d88476f5c593a8560e01b892878564adf7b3da733de15e51fdb486e8523e09b8720dfdbcf9241dbcc49c92926bc032389d5a6646ad84f183d003755299742b221f47a78639142bd9fcd7cfa011dd596e15ee75becdf076f0860d2b2c316841c517edb47c0eae5eadba2599bde7bb13731dd823939d70c5b32cb9c05d801a98b17834de881f08442809aabbe3cdafa1dd07b6a6f09153dbc85370289c910da920be8c4828f51c5daf33aa9068f567a8be46a3ce6234c3a135c91aa710a744dc8ee5a1b741b6b8168d9a76d2f74e8309d5151a6e5f900759680cde94f11814da858564a9ef432eba047e655d49f4e7de2ce9d1e386398f55546416177314d733b082e327a25bfc17aeb622f2db3254820ecab725a21e96b701f56ba387a096dfc6f7a74cde111530a8365d3b53d25f93e25fd8115363f03228f8067ba2fb8e5b72b1b68f4601c1e222cd9cf84ba56e2b2f844ecd0829ab451f6156190f7fab3d1211a4f02ee2a4e40ba38f63df874bd47cba774b09dd38e080fb93e518fc04b32799e1da18e6939e64f2f3213968bfb0933e5ef4005c9333b0137971df33a15f61bbf6c7138bb75a22d33dd7414908c2afa0c9cc22653f5084b98dfd8d765a42c194c9ae33c240119516831a8ee7afd8f6558832ba13cb2a9daa4ccced44a8c13aa806db8dcf4b98821c8389bdef88c5a8615ed0a93bf4b5e2dc2eba440d8dde40971b70afbb3a0d3244fc609770eab88b6954f21e8b7986a2746cbbd6afb98e937e4fdb7c30e63ad85d6dbb75f6ba744919c6cea8957156ea57712c692be2909ea96cb5c62cf05c1953961b33a25693013eb5127cb66f82670d6adb2c99d5ff6755933242536ff16b845546b046c5f44283fe0fa5d7c836ee0b4e754240320b5f48c2a9479996d51032ad16bc6ce35a30c023ad252f5d6afb3cc6b38c9e77458073051c1e3170358e1999d06d597a2322c6746af84ca87353a9e3bbe15ecbdcb6b0c225df97468ac024ac62440832432896d6608cdfad93f92ce8d7209dc000356e743326586c512c2669eb147ec1909ebb929aed2c9ed3bd1d7b39422a55142760b7f63e563bb50b92f7c47a292ae8d5cd724360d0247de99960aeee4978c6d314a3ba0c9492e9784a6677240fb99ad0bc16d2772012f2179b3887dace7dd74d9d7b485e38ea7953ee655bb4c47a14e440959a8b27bdc0a1a9a8633e7f5bb198002b048e22de91b01b1d601eacb3b139c75f5eed20df9f688a28958fe3fb6f8379b42d14cdb2779f7e6e006b8d98e84855a44293cf4a2909eaf82f6b736f5414951ddd91159fc2b5c784bfae79a076663cdb31a3f3b242676899d157a069e1d471e22856d5885d58657ad1ff6e519dc28b60c2a3a46f0583615feca7db4e70a76fee7cc2fcab1643bc3fb88f76829e4cb14ca132628e8452e5aad42aa89b87544c074a4ab889347193d28bbf45ce69357e569909b87677000725c9d5198d46738c8386efd82b533d05ccea8499944475e8cc951298ee50fda72340ae32b184c6dedaea6c79b88f1f6e8a2ec8a2a8c43583b5bd5dd67e2bafc4438a66c9a805369d345353c9f5252afe6536183af577619374cebc1e56c47ee347212976a9fff299b035703b342db12293a3466f758ca7d611f9031f23c2649aeb8190b154376799dd746aa1574e34013d7f1eeba80530541c0234f1c45e390910be54c51dc7ebeec6d9cdbae5884f743c486ed8f83c6ce22b486159a19f6f173ca7d156043618e860e45c5b4a77f684630828594e5f59f73d5b8f00ffbfe3b23446d0f49f774f4bbc962c0195019ebb70245f0193711228da32c5572d5bb934e2e351553a546f778a193c3f80307cb2fde2cf9b055af3e1855a93f7860e734ca8749a60b32af8dbe720c3fae5b020bacc4ba86bb862dc11b6e28744779cb48823f23572e2829dbe335d4c6dbc1246c2037cb23471e659f1343a5921108869c19bbb1516a394a814b6141bc83101fe0dce700952ee2c8722e94edd8e57ccbd76e1ebd0ad4e5b51b2819cb433eb3b11cdd2939fc99af7c185dfefc7fe3386645bf9108ffa17aa359c03be3869b0a8a6ad26f938738e01098d82007a17619668615d8223dc70fe483890561ba110afa7835e17cada5ca59be7d0833c09ed2f7ea23576a4132bf23aa3eba8c3063d1af1ebb97b5a9beaeba11384d5a39da347910cc6b280b7421187e6d9ee0d248470d6fc9fdfe7db0b2b8a41f08054863ac68b83e1ab675cff5d6cefe74ee2b7948546736d0c6adecc928a16cf51086f1910d3fd8c91dc01f17a16430f2a735fc902489738cb570b941c740edddac4abd05ff8ab529788adf795155d7dfba39ba08000f0761b2d997a39e8651b3c147501921e03e34308e0dfe1dcc5841eb6808dcfc3628c97d5ff12f7f3af4cdf0387acdd953c3a443645e2de6c078740b3d86367235d52fa028c22a9e50b8430d1cf5f81af3c2b844aba084bd1feb9fb1ae27e2963f294a11a4525a5f613e4b959a2d59a29f9038deaa5c655e0c0fc6067e7f42d5476e04749d357825f1dbc183a7a0fb7be46ec4803596f5df58eed4a9fbbaa91684f8b84a0e73683ec37e9940bc5236d8bfc24170c589ba46ddbabb37b916c1d8977fd5435518fdae61af90cbba1b507f4cc36359fdb94d900a2f87233941987b54b8c015954653aa11a26e313e891bfe4986523e09805564599073d4eb77d1b486c3b118f35ef276986b5058f051b202a35575d5e6473838da2a7aeb9c7d2e6f0f3041314262d303f40454b506b7d8b949dd5d7dee4eceef7fbff1b203a50576c7a989aa3a8c2c4cff8111e3f50595e6f7b8bacb5cad4dae4e6e7f6fe152e3d51'
      }
    ]
  },
  {
    'set': '44',
    'publicKey':
        '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000',
    'tests': [
      {
        'tcId': '68',
        'comment': 'public key with t1 component set to zero',
        'flags': 'ValidSignature ZeroPublicKey',
        'result': 'valid',
        'msg': '48656c6c6f20776f726c64',
        'ctx': '',
        'sig':
            'ea1e94f0ca277492e0cad1abcee02fe686c158027cc766f54d2aeed516dd5705000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
      }
    ]
  },
  {
    'set': '44',
    'publicKey':
        'db9ac67708f2ba0fac1f92bd802f9be89ecab966feef59872a1a9ac90b1111170a561290ae86b13968f2506023c014ba09fa449a26e4e9d35595e73986506cc8790e4d07a94d6c736f7ae78cc5e3e3cf025ce06a09252bef97fe92e94cbd107b1844d1a7c690d88bff9e9336f8f58e0bd5ee384de9c7ffbb149a6fcd87c77288601d8843e28e0c7a60149d02ebc57b183c39888d98b61cd8ad48135ddb8a1666743bb689f44c1a92d52017b6a8fa493eeb839dffb086a9a6c399b194a52f0e4164c96ff8a2a54337de24350a866b5fe4195257778e72511221778f1eae5fa93ed3532f696b9b0767aded85f62ea311027c7f5fc4182dcd2864b1c26bd6dcf72ebdedf70471327be0ea1c2ae53e46489c6dbefa512a78fdd7be0ad3ada16a7f7b1ece49817b44868a2cc234bfdba556c32cc92ec2c5e8a5d206f2e4ee372d41681e67d1b7e7b0061870c57f600fafca85f98aed8ce4ba76bba961f9ed56e563220d3ced853b6b28e7527da0e0912bc932a23c8bab811429bbb4d49b2770bcda44abb932b11c0a5866409fce39fed2b459c86c8f6e1ab0aefc5879503f4b21a49b4b2de6760c9b6aaf041144a656a26af39f4578e1d482ddc1360ef751d9784b860ec373d415360fe99f32e126a2ac1243430e8bed1bc90b19b3d219c2712edcf81c44b4331f6421088e662b695e1fd8fa5091f616ab60af70f159b63368f1ac60d77b279ed47ef7f24ec2044bb6c2bc76d933ecd568f7e663392afc1d335abac6c03670adf87747dde90052f5cd45f7d30f43a4dc3c500ceb658fce235c171240baca1b5a14733d774b9416c540f53eb83481afc98344b12a4309e6222b08d978430467497010314c6f6b8caf65361c216106395275a67d7500dbc120f7918c6f8db7aa63fa965b4a22c70dc88f727d768ce2bfc7597fd470184e1c59a6b2e1204cc8c3d052c594d5771e0ccc8cfb191f47038b1c0672f07caf4747562d3d76a9816fb1def1391cf0f05fcdbf2a0eb6c21ac24b26e74ee403133e80a79313ddb02c1fa386c6dd1d420195343e3a104aff6d60887f7304fa9e3bb59bb55f820dd85b1445c54e9a38dc1c7f3b88eb36a9f48d13455e51c934825ff3cd8bedb2b5422344120399eef83a360b83440ebdd8ea6e01c95159e3735bb4408500caa785ca4049891c7331c4ea31ad9060ece768fd339e6904f88e27bad3b28845687be2cc9314f300fda56fe3ff2508e54c59123b068f86fe00213d5af8da1b1735423ed688f097c306dbc121b81f532fcaf872d9f80596642295d6e4bead478644081618ab903b39e9b5e7cc0b5f2742d8337b18d4ad4788db7443e946cafc1762a5da84070e8c2fd86d6c633f0b44ee234ba11b9e1440c94a08d0437015279690405353059020fd2f58f15dab18754177244adfb81ceab79c7840bf3884a3d364afc8c453a425fd8c5378eaa7445f8c6256bfbd03a66c53e8cf27e2c52f14ef3294afe79cda408f5dff933ca0211a78a4e3be3d9a932558ed71ed19bbb57f87937fa3d4a78128491ff096a261045bdd186325c42caa8c7564195a4d2499a1c17d21a52d1aacd221d9c8a1866963a20390f2fd43dcf56b308a1c01c38091fd3e04c12b695de497d48bcc268d50cb0bed793b8e6937e8d533afd568521f1c9377a3804d38e785674d7ce868d289938e33dda6edc76d25b15fcb38852b7803cfe62f08d9fbd070957c4e6f134973964c9dc009985c8501e7d8f72e7ec285d5289fdd07f64d62acaa9737b039efa7a9d1d175577c6bcf9dddcf692877af38e75263bebe2453155be61f0723c274388a532abe29dd7023e327085f4c9dda41839b7b3357ab9d',
    'tests': [
      {
        'tcId': '125',
        'comment': 'index 0 is exactly gamma1 - tau*eta',
        'flags': 'InfinityNormViolation BoundaryCondition',
        'result': 'invalid',
        'msg':
            '496620796f752063616e2072656164207468697320796f75206b6e6f7720686f7720746f20686578206465636f6465',
        'ctx': '',
        'sig':
            '4306c1ff560b47c42a617a9db965fcedbbed1360e33cb6f96c19915a9bcfa44a4e00788f5fa289bbe440946cefed611488d72cab282dc1ae19799b67f6f25a9fd6adf0029778495e47469af5c052b9ab962aeb556f014a062dd5c0437ac9c0ff116bd8070abf1e29ea3bcbf51cfc16a5d31a07c5ffa6f5f04c1b3d06f85e9d9f7a757ac87bffb0a07fac9802649edf736aa6c76d0482862a4786992735efda26ba2a312d7e2dcefe2278b4d32efc6137608e6d1964f19747751a4ca80f16c0e945ce5f1da6483e343b36ca240316d01ee9b1ea8045d845f31ba7eabea0b4b537eb24ba17951d7b5939be0c54f8263ff930503bfa07ea8e1a14fc056e8798e38eff75b86c444dc363461a7f04fcaeca4dd397a1110e498a9904b60d297f650e4750b77a773a7994869b2a85b176faac6f3c540fa86e086751e9587c3bdc403c91eb6714004246246d30f72c3d56c0e0fdf1b77955f909275197ac520998c7566446eaf3385b44033a37c4c22ed0cecd8d97de217bf2bf855e56a4105cf49e2911558f5f571d6172528872886909814de6ae1b47fe73566893d5de2d7379636d27bd17af9fd38a37a4a75bc828f8735855c60212a8f9b7b878d5505558d3960485119d4c82b1dbcb4fb7c0de6826d31b1cc04dc9a6dfe5c8dded013bec6315df29ff987349decb5c86ee1564b8fd169f8b53ec3ac6c10c5652965a27f8114009ce58c55f00d1a9f5dcc51818356c2bab6ad1d7ca733d8b38a69af5b0634a45a765ef466f3738140c8f837dcf83c6101eae494b9ec0d44a5e42ced9f71f47d3175abc3142f9ef687546664db946d4a546e55535834b2402c61b2eb0098f05822877f84e899f23dcb2ce30c2b4b57c11b95ef4b85f76c23ea2b11c3603239579a201f5d8a905df35264de845b4ae9bf0c65b7c58eade00aec6acaa6cd0778e63cc514331c366f50321261bc27a23bb1be4b5569bc5fbb0f76e9e9c76b4effe465d92bf1c8cb10f7bc96e50dde040030341eeb73e1fd2b06f828bbe4cfc644db8827922b7d547e83b29966aee923dce8e2b8ff89ff3cfdc1fdb64592095989bc774d856f37e0096befc2f733f675b0a212bd9e538dfca00afce93d124be4d4c8b963d788a362257adc515e2e1e6eb99e065e18f17221ea62e2a75b07a0af2307045d2e74da11e293acff539d8f4177ec5ebbd196bf99c018deeb5088fcc7a8dea99fa5ba1a1178abc5adb0c02d9cce14de52ae04e36b63b31c2db5afa168614a569f21d9c91d460c878c4a839b77dcb2ab4dcb9854b80c687dcb8203eace477edd7993050d64e2184cfe18ff2116f6ee1bbac6a718470b0ae9355f8297d59e4d90007df5adea5fca80b63780405bec7b70c8b6197295627f0ff7e884b315546417bca02e77614aa7e7f94682e9a68dd95ac49669bcc205068e8de9253b52fd0b78a2da79ec1ca6889034c8d038c20f1cde2ae188d69c6d76f261018a9418bf01c1450fe5c6a7aaa82c033f3d1dd5e01b94e2a94642d7cf6792787bbfc7845322831abe6ac80ae10484ed2087ae8124e627176403f8869be765d322c614a32fbbac76876f855ef9ee587d882750aecd31f97d68eeae9980de83a3b61fa66d48f9020da5a66f1ea82060fe6cc191881685d946ad2c501544b8e066598fadcaf9986b38313f187ab03e9c34656bba31668495146c87d6de4edfb637da6e46d9eabcfdc6d954b8c1bcebb7ee56318fff619660abdfb245a4fc2de6142d270c5dbf97307a476a3d3e07b6b9da3380f8c2cbb6bc9ee814052d6fae79ccaa7a33aece2d9275ba6e7d9f90194a914d5c1fd71bd5666cd3737499e3f32b0e051434b59c3bcfab25b7ea037a73462ab85c05c94126832912ab9ea0940d5d0645db6cbaffc7ed8fad52f2e80f043d8e88c70e0778694cc74c36252b00fc0443df2953117e12a9e8a0fd29aefb9a8cd54f583b274b22a2bf6eabd493829d1776a9a6c2f76ccf5d5be6f9903bcedc2d7f402187f94112177a9f4230e6304e3ad83359db27d556e0d51a6681d73abb1a1082b910d93b40068872cf14336a9f73fc07b85411eef769033268d32b6886b79712682909fc1d57851151e402616cfc8f0b1df1dc86f23566fc55262eb273a3f73ad5fe48da3e4a80a0e55b6717221b4064f107a49b5260fd1289a65a4de3ccc1646d8c4ca0b89cf8274dfb93732bcf55963fe38a15c04660bf51dbb9e7d5cb20da1790bb74df700c30d7acf0f59c5e0a272d49772aacf5cff943425a18f12ae7195123159a4ab12d1fb223f5edf428fbb1a51fa82973cb44804e8a423d804365b3691db94a3cd2e00750c03d61d498f401db14cdf4154f3ebde0b9e2d983376a378d787488b4ad4c85552955cfbd326acad924e42077e70cac7e5db97cf9a63c690d07e3df5ec67ede5eafc02a8673bda560f298a58b8a240f36fa407c5ceba5ad5a1d07a3bd4dd19907a96585b8003dfef899f000bb3e1b45b0e924b50d2032d5e6eeaa47778b697912923bca61a7fd36707bd544c2010a9ba6c1f3665c5c7544085a772f1fbbf8cad1b8114d6db704788e0f1dcaf2231d8b1db75db8406698131a7db431470983a72839f69a92ddd0c0e4c1edade8211749f4dc4dadc6c35dce4c1eaa80a608b0df6f858907dd6b3dc30377fe6baa85be8ccdca13fa9e6d138f4a7935e42b9a7bf20ebb75c3f8589e7597c425eaaee7ddefd433d1cdfb3edb5f365520fd12457c817cbedad624c0c484481e82ca54db7315fc5e37352cc2fa7e83c005bd5d6f6587af1c2eefd17d4fe1a2e7af9f122347fe1d1409a939f6767cf53a1f66e1cc9e7a9f57d0bc84e5623acb332b5edb1821b8b3dd916a1bf7c1aad3d8987a7e6c5a2bcc464a6f8809ff40e8a5f0772c3d65c2de6cf21675b8a75e77852fd4ba338503161f0e639b5ee066a1a10852e8460b8770534fd32508998cd706a25d220a69fec1ec77ded236b956e84e58a711d8c67bd7dad7c93dde38d3fc34bd673a8eada05f649a5fc59f412981a1cb8c18b505930e78b2c2a5cb642be25ebba5180f7817b3a557bc77d2e1c02c9c7aef787e00b4dcc92f8e9c02331eb0fe0af7a1e707fe7bdad99e265c3ff4f5ea541b5c2d190d66743d843f91f1fc417f12354c0520072f7c4bfbb4f4068ad8212255e724bc8c0ba8853f1d2c547d04ddb7629df18db291c052515bc8cf71dd8955db6470f6fdce0b3424e0f49bdb15fcb60ec4434715f5a414ed242278deabd9e107028cd29950520f1b5e2d013291fada06eadfa111bac37fbdafe2913bb5bf8df6dce243102050f1e2b515960909ca2a7b6becedbf6ff0313343d6c7b99a2a5adb6cffb0b222a2b3366697d898fa9abb7cde7f2080d134347595a696e7d8696bdc0cfd3d5eafafe00000000000000000000000000121f2f43'
      },
      {
        'tcId': '126',
        'comment': 'index 255 is exactly -(gamma1 - tau*eta)',
        'flags': 'InfinityNormViolation BoundaryCondition',
        'result': 'invalid',
        'msg':
            '496620796f752063616e2072656164207468697320796f75206b6e6f7720686f7720746f20686578206465636f6465',
        'ctx': '',
        'sig':
            '54fe9dafd587e2a178e6cd11f9031ddc7b42b3e87019230544851f23fcd5a8b0de21f8cc0af48f57cb41dfb284605157d7fcccc8e7d64dd7a833af9fef90620fc7d0f4f669ab606588e1435b8cf49dd08b8cfc00573133614768a97f310f24df98a85b8ea73ccbc59c6b9b55eb25453284dd7be7093e5625910359a89690e136f32a63660353a080d7d615e77bd4ade913b2052130ac65ad326c215745e0117903176550fbd4981858c0b3e3ba1afaa02a70c471e54d6891afaff0aa8f7f5419c66b22cd63c218a229db086178cf1154a366d7a5167dad6e4f01e0919e5fca23b95cdf56f6d231d3d372d34d23accf3e5da563c7c8bcd240eb9bf003e4548264066de46b4552f2940d16cd9ed330ba06143000582b2380be3bf8993877ad99369346d7d97f86599331dd54af450232a56b8f07c09a9f099d50cce5ce37d55637101136833e0ee598664247a37e1ff487cd208db077a5c2e68294a2452dce908410b03b5375613f83f02b9a95e289ddbdf4c2106777f957f01a64eea3049417c6ae8187d8620c6b46128b1fdaf973c65ea6d3a28915636d35cb3af0c12092237872dfab544b27920f22c2ad52ad27e88988a35192a4c1a329da47fafad8584d8439ea1608eb111c4ea8a48b226fc876d71d8127f9580746b0c66a27a21cc482d995a05a3ec53894d3e314d659335dc8dcbe2a96ea1f5f60eddf34e7be0093ca6d65028e7ba1009601e5d4ce4e706bde3ee65cef468c9fb559f5c3b31de9f675e7a84c227783135402e38fabc52e0696ad5f9fe09560a6112bdb0138f09032fb0c62f949ed80c7b2c3c17dd903fe411ec7f7743cf3e96b4b217fe1f73dd1a0ecff368c806b4a74311c5b9826db3304932a818c48be868e3439881a03b2e822849dc6d8827cc8f6f0ebb130573f582ad8e5023f19b5b1769fceedc5988d85979ff09b7f850588c39c45fb8bfcb3efa3579894337ba1f442453aa94b676969258ba9194a65f3ce695f36a82ade229892409d61bd626fd355f71d919ad544964d2fca236a1f3682e4a86d58b208be5976370f165b1f4658cbb4dbb98acb13c5657a2007a33dca0e599bdbbf2374c69e0ffaa93023c74063300145b14ead39d83d727763a5294cfa1fba30771fa7b54075c2caaec4e3b69b87493aa5fd663acfa975fb4806e1ff9e2f91463b7bb3a98726358dee98f4ce4d7970011f56b3df25d2d04e8587177c08902e242fe49097629772b9be3027f7b95eec441e5ec1e87fef0e55889d82959f00f707699b73f22df1419eb64fd8eb25df35e4b1affbec3ca1a39904149b63063da1398b6bb6cc7f0a49046a3f407e2231a592cae29a59e5983c10fef4d523592233ff9f0b00fd474ed0566ce92ea846852668dbc26cbd144b3c0d7b0116321ec67e92052aecaee23688cc75e2e0da580fa10c63ba71797f72d4d4af79183acbcf873c5cc6567e875e4d1f019386da4d2824395f30ce03b2212a01f96cceedeb7943c8f505cfc7d5cec8b3267ad9f2bfd5b1b5349a97d01cd874def3ab6f0fb7f9665ee01a11dc52813dce7e50fd99e67f33a857462522ac2dc05cdfe4a174120a299be8b1969dc2c162aedfef82b1c14da3fd20e46d73f59c3c570304976e709fc35252c121a882a0f4e9064258e750580eaf1c89d50ff65f24481ffa6d4f7943d77287c06633f80261a740becdc02d8c2ba8306194b25ea6cf481e50a5fe49375ee4c4af9354f655150fef8f245f48c5a3b89cd183acb9c3cc9744ed1840fbb4dca8c205fe9f024f0d0c2f596180556a101ea2a85401e77ad2af48469d879c383c84bd3817fa38f79ea06a9ce5c18a52c60097c898f7c5eeea2978e056d768b4f7434ef39f927b078508d2fafc8c8beffbd2383c1f646ffb7cf0d2439af92af93b8aece235c281e1dad4b1ad311aadd5cfbdf92839765dac305d00c2343a397e47ccbc4358dd10df32a6852645e5df78a5ba27929c1ce13f1da98501789faacd9cff35e5e9d9d10f935eac8a3671fcff0c879ce0e38a8c81423254c9dc6c97ff8519d8603680f76ea24fb950736a58766fa1677378b9c576413c432f7921f2d0b04221283cac9fe2a8d56dbe19623cf5f98d0a35588f3632fd8a373ac413ae1fc086faf7397942f3beacaf702e68cad2c7d4a999a569fcdb1d6d0ae71487d3fbadbde524ba81223355ea7ffad073d506eb6a06e555f8defaab60ace9464dc14b9056e4d065d70c58d1b48ef341685da4e84b19fb692daaad8a466a5ae3a2bb3e45e393eb496a99613e005a223347ec6c7bb7b0f18f747436ed0b1e84daff9c753931f667e9582b5718bbab83b85f1dc741b0d8453efada3ce1dc0f7c4b0ccf889edd31519be5d40f9f8080f5c2fd33f93763e9be7ac3217e0ebb0b8b06b08c264f404002db1d87bcec0e89fe49d6ddb8f1ff5e0624ecfc0f9a1c30dc0e53facbba75b2debf8dfcee77dde2e2f34d7d54b7ec7e534f0bf1860af26ae6e1508dc827481bbcbfd72ede7cc2fc8d95ef34822fe5196ae82b78ed4adfabbb957c75fc952c635c77918c61a87dd7ef7913b493893257c725577aeb5a34b69d4ca68dc39b243caf3e8df6eedb7bd8e42cb3bfbb90245a23ea1be08206a319a5db369fb630dd06a80a52451ea17ea9fb0eaf645a93ffae031ff2142179e6824bbdae1433b9f1bb53b9960a571ebf62bd14dc46d026049c193564cfd090c169bd719cc52f8eb62698167ae93b23278d1a17a304247b8fc9c641675ed7ed46a1cf0f0fef867fb68e8b0ec1720386797999d5465399bb9e677e089d29a8120cff891ce51d472c67d7378eb87cb48f9f5a768aad3a20917f9fc878c07606d73640676390038fd264ef96cab5f064e79d0b3668c15296af171eff1b959c5c89d7455d63b2aee3434d15fad435e2b3a89830f9a82bf46aefc2336dba741cca67e98b663d26105c1eb78038a9540c91290b1c007f2498bed13ea11f9f98c782515dec3e53c17e22287af50484fed5926473a01cd0478c2d425fe95117d1e280b10952fb937d727d541379624dfae9306f1cd551bcfd62ac9bf3d4ccc01e25735ecbc57cca30878bc8f5339566fc833dd13b8ff2d1fd14020989be4ca809588bff402e7aea7debc906fd126c9bc8948a847bd4e2d87e5a7341b82f275168e93383ef121087be4e9ac523c266cd17219d452474cb0e1c80c9b8b7315117ea2af5d73ea03fbd6ffdc722f0d6b69bad45981c17e829357eef64617df60a498c9d798e25a5a89c9b07e3b7cee5a147d3b43d62e9a991ccf6d89a3f056f46736565cf2e8d27393d485c5f696c7d9d9eb1c8d2d4ee040b10132839434a546074858e9ea6a9acd6e3fe292d44494c577eb3c2c4d2e3e9f3072163686d6e90b4cfd3e1e2e9fa0000000000000000000000000000000010243240'
      }
    ]
  },
  {
    'set': '44',
    'publicKey':
        '013bcb626b6b0b3f748076417cea8a0bbbd69a027c916cae512b84bdd1bb9e24d644a1f2fab44d42371123def84a41f26520a71fe372b7ca6fdb9f1bc3152591022ef0f8db4b3fb953a19ed94540e636d3b8d2ed3f0125c2b1a09ff7967fe66fd383b243a30f7387a858ab25a92281ce617e908e35965375086ed9c357012a9fdf18e5dd7950c06f79d3718aa58c2a9fe935a4ed79948520c4ab75dec98685cbbba39dd8f610b0f5e678fc37adf5952ccb9ea0b840ec24d87e050bbd6aa640c6c4315e090e2eabd06eff4e8f7aaf659e9bdb0f8b9b6c44241db630a82d67ce124a7130da6c3f73334d8a6a25088c4048876b30ccbba529e73be5e79999b3e5de55dd7a50be7967292b89d933e6d10024685065445d633ca2be168ec5f00b9a7a1ff33b4f69476a37524b7bab96d867d3490029be803e5c37c9153f67e24042590fbb8c527d6ee32e82ebbe45913cf42868bbf32796d111ffc19d1393644895bd72d07796f223410122d38bfdc6cb29f70d94e6165f37549f0ac1e380015a615bcb072264be08fd67b0ee35f083bf1633f78632587717b692086b12bf886be678ae42439b54a507b6407b749113a829f25c560a1eb6924cd3ecac3003d609172858e7b2a35749f7e615da37a967de2af5ddee63c4b355cde775096adc91ddb6ccab6ebf073971a71a28580be22804a73c0ffbdf73c65fc43aa5ec992d9a77431b92d7f54a9051e8b1646d86c5154e8e8a37a00d87adf783f7672f8df16a8d7bd793d1db91167db5862261a8149bfe4d20b34cdd8860cd8ea6dce30422320a15258d8ae3e75b523ad068e0957fee183ca510bbd678fb05bc5a2d982b8606bada086e840484381bd479383770ba0ee8d0a73436732aa7b2f0539b3954cf1c976b913f29c94570cc737aeb644a5ba742a89adfd48e517631b4e352f69256d788f5a4cb99f8122fa228e9141693f6156509ad91a676aee81dcc21db79ebbf46e2308754ed31ec701b904772e54685b3b30eb6a18c4c11c32a02aaebf7b83f361af494e86fdd8a6f33f538b5dd27460387b1a2dd605d97ba1d45ef9dc4eeeb0b4b9a783258c2e291a0fa1bb9c37325094cbd8b7b3a4525079f9eb8b7cece03ae134f0ee64157589b31c765497e12f3ff28baea0678e551654d744c50ad3d041b57d2a62acc4bef9b17e047d6662571ade5cebd815d248c1c5d63f53cdb6f5d76473edeb529e620d64f5e4b841f931459924707f89530e362b42e294615f0266738d2fec80771287eb0cfeb28d745fb3f9e64b6e923e7432e922cdd1957820bc01fee7c4a84d0ee7b435fcfaf10c232404f050a964b107dae7d42515d809f84aed30bf2df85cc183cb304a84e42529a2d53a53b0d618f2cb0ae785b495025fc5bdaba008588a4a2182c675cfc4c372e779f768ecc093befad344687723e424b2387207b6df31ed78ed63ac490e1071036ed4509f2b51c34a8bf0f722a71df30d99655faafdbc903cf0fb3a5be646a807ed52f216511f32388b2871cf674a64346492f3cbe5a2da208a9b17ad12374c42b4aaff4b023c7be5e4714d2b7b118341fcdb32ccb59c144897b19454fe274953f203ba8f6f25e65b2887bfdc114dff57fc6ee242cc1e6a00c993a297fa65f9a2a70d849b48167ab15aa322409fbbc9ea34a5e5dadc8ce8c5341b41a7ba309731cd244740de86019badd45783fe001c91c5c4841f9471de63bf6f3e826b623e20ea2e1497b9c09c5c8c649b0fcabc2dc60d758d6ed136d51823e91c914c88d2788c95500914bc0367b3028c35cbc466032816a0b83714b3a83df8dca21e7e3d9e8a68c0bfd3b99d46e945f7a8c1d8edaa51141f3',
    'tests': [
      {
        'tcId': '121',
        'comment':
            'challenge hash starts with null byte, catches strcmp-based comparison',
        'flags': '',
        'result': 'invalid',
        'msg': 'e200000000000000',
        'ctx': '',
        'sig':
            '001f260ca27b984c096c3eeec28d0c5c237f0c0e7c978c66181f14086de79aac5f940fd856c3e3da500f57b61c24d79c3562da943984e2450d127baeb2c0fed818fc498445ade61fed8d38bc38dbe54a17f7c3d8a0c2cd9c06fccb26cdd7da4682a98a51247235de1cb09dceb4074b15020d63ea2e9c368f53469bd5d2aa854563ff343422cbc63a067f1106643504a123f3c2e5d158eb53ac90bdddfdd53c79a15cf560baee781a2fa1a052d348353d30f048f76af6ddcf767c375772e947044e74a411fea527e69a3e7ea082bd5f4b123e93471d3b383062a507013819d1b4320e11a20b9b2793272d6aac60ed59eacbf42fe987d51975d44cf4233c9d4a9a4b6c7b6b596bd0a684d07407677600ea95efac194c10d567c223d21214175b9531bce58bf2532d551460526489319edbb0b73d2fdbb6c520518ce2ce2c9b9217eed7259e24deb2e87e6413991b37f01fe2efa7909a90dd8e241c10ffdb084bc960f44abc2d86687c92ae95757e354f3d8768dbb5ba3fc7c26e3a4a91e16927152ed36e19030891fddcea43ade616b79d7ea6e4035822bcc123f3598735e1930e4ffcc3083b6ae358e42291275daf4e86c4317d12b9c4a63946bed8724859e342ff70438826d3efbadd7485d944ad5309bddda1117075357f38ea079a58a4f5aca89f0319d6309ad9afc7839e0ca762271be17a486f1c4f12bd6ead0072c986f080919ff1e8f020277de850355ea9a709e0209fea9b59b8ca0245940b93dae7bb2a136670be59f690b7183e0da1993c5625012e42325c469b7cd8f1446a3d49dd590b6a7ee53cb05413d8980602796e5bffad4720d918b0299e170a7b08a0d31b5a41c5aaae92ce62643c3d3004230e118e672043e1dc505c1079411b2409541f0e0974fb4e534d8ad299091368de51fe435bb8cb7c9475b7e6b77c29685e57f4912a02eb6acfc653d4296d658fb5add41422bca330ae45c2f282185049bb98f275a45351f16f32d88b0f17ad7009374399a2a1b78e13aa16c98e311af5bb176358fe2d198ff69941e866bf0e5caa12d53bac647997001a6f315a323966e1e8148a1b0f0df15814e3def75a6d94af78303d6c58aea474864f26b45fed15d597f8a22d103626bf9de4886bf67252aa1bf854fe1a6c1301afe517217799c38407d7530ba764731957ca240c376ef142bdff53e6d8e01ff84265324592cddee129776a4b539ccefba9462269fa33e68a34b4bfe3e8efd8eb61a36bbcd5c92ae1be49bf59a31ba29fca921f1dfecd41201430e4467df5f8c4113a532a05a47de114bdac80ba5e748aa9daec94bfbc667e9beae54e120a8d9bd51e1d4d7011311cdeb50bb6b528361cc065f424b98b4f407faa7a15cc0c1caf763685c1a6badcb191a7526ae16286cc8fe6a72e8038094e4a401efd7468450fe75640f81632e852b7b645520d4424ea803fa8b6056b63cb38ed4755460f31d6dadb2e47594a9a8b19547512c1ec6042341c35042bef9f2eab9a76f4c213ea69db8cdf515592cb778ba97c0818a19bfc457fc401e9e5b46ffb543efd93b6f20ae961884197ed0314bee66df9e71fb6a4fa8cc97f34b203fcddd3cfd8be4b8898e32d19c7d5eb4b2854cdd64d8d6f47e458f54ee147d3205b340898624d6e8826c2928dd3795762aadd85f022284c6099cbc6357719a25b347e5d03914b7f5d68c10ddb44889ca17755b0ceb168ff23a2b67cb5cd3c4195165e376003ac73748329ae8ed9b4ba907f205b54ec05163cca552db1492266f122671bd6c3b17aed68076fd7834f1a8539272d5f7b79cac0ac260edc747ef85083cb3463e7da3663343d82ba55bd0e48342fc3f71631b2685a10a32d9b4226d4b36026a9804e635a3b2dee55e8b6b558909ac9cca5a9ee244965966310918e7ca235691de4893fa674be79b61810062e4fdb8900aa7383b0f507f74a69efd2441b263cff0ca3e6a5d1bde3aa4ca099ba575938f34a44dd95ba4407182321952478dc33ee716b54610d572046409e4c3df7868045854da72c769e95a5831f4db0e9a1ccae5029f5fae2cb2ac59e3f2889e408ce6bbbd7fc4edf53032886d938ea97430870448514d837392f9a190522d83a4eae156e84640b3efcde7b2a2c86cc838b630d9aac185e79d9f56b8d8ea25d61d363349ff850ffb5c76ac07cc391a0c15a9312533195a9a2697116cd7631c02ff54467f1961de1d2f9bcfcf1072291080c9f28f99fec9ddfab42a6f2312e6d55637edcbfc9ed6853daa06b958038c646143dd514b2cff1248ffacc698fe30ebb0d1815180f66cc0e7c5021259be3d22d29e33c168df58ded0e393082bf7f6b5116226a0d14a493114516995fbf8d16ebe86a61d5f84cca76e66367dd63e70d989f190ea68f5905606706f89ad37f65d735c740f68c4e1d37bd7732de9533b639aea7e06246a16f34ada202f4a09b9c663a9f334f47fcc0dc5a1fee3b47bcd32f4e80fb29ccf22e9606fd645ab5e2699dd7f4d3fba8864d60c6ca85ec04b8d3684c2d8171be686a8cecd96bee3a3e6761b78a210f98551e0e26fc61d8297b67ea91c4e521dbc22d15a7402e7b8a39cc4016f7c987cb7055c4014c711627ae3419812cf7c39868d7ceb9258d2f6db70e081eb76c3af91388b197320ec9cffbf4af151cb44436cbf63670f29c2eab07132b6effee0eda43e41525aea7baff017ab88d99fbfb5d49f5d442d6a84e09fffc2ec2c1ebc781dd7e2898598f378a0fd52832af244126c82e80598b7f325a2eeb4f73c2cacc4792cf89f2b4ca2b1cec1887d7f778b537e6c3508a3c8239f6da206359ba0ae4d9d5134d8179414b69d3debeb261ed6daf756f391e5639c3a3e3fbf2cfd2893347244777f94ddcbd961b2753e0194f0e5ac4fc989eb95e9b1bfe60e5ae45860466376bbc97db64d2d43a13285e77209b8fec0764320d5c68d428cef6d378b03a7190d2fb4f542e7174a6b964a412ffb0e3d4d07c0edac2c872e19058f3dcaa0d8b294e97342aa973bbc5435c9faf26a3b8953cfdfaee047fc446eb92d3c306d02d524914eda542276b7f39c5280f99d168c04f808785339650975f93c3a8c9150ecc1262af774db145a8fd5cf08465f4530a5c5a61bcfe7efccaec98bbe55d487bf5127ec9a19cb36d3ae8ffea8766237e633daa01a727a98b96205eedeb9573502da5481a5238afe14dd90c2c1dec791027ed0aab206cec03b0734b7c835c90a491d0d89becdda41c76ccd9bfdf20926f32635ff6db3d954320b84ee1b35d9acbec968bb9088eb6f7e256c66cee0e19232c4359699ca3cce100031822434558788d9ba0c1c7fafd162f36383e5455676e747e8a9099adb8e1e9f82c37535b848d9ca5b2caccdb00000000000000000000000000000000000000000000000b1a2d39'
      }
    ]
  },
  {
    'set': '44',
    'publicKey':
        'ba71f9f64e11baeb58fa9c6fbb6e14e61f18643dab495b47539a9166ca0198131c44f826bbd56e34e55db5e5e2d733485e39ea260fc6000c5ea4ba80d3455cde53b46f34482aedfd5450fc2e1ba4f25d15f9c144242fb39bb52287189030c50498e1717b7c758b190a6748ea9aa3f7acaaf2c7cb526ed717c9f79aeb84214fa5cd8ded92a0c3fa1558810f12c7050a367708d196cd24e5af974904aed8e4ce8872e8696b0b7bca50e452cd7d30ea9a4adac0311d672c6bde8496240b07431463708895cd9bafc31632d7397649388fdafcbf7d305a3de9a495eca7433a8f83ba0f0b25c413c6e39c96eb7d691b34d37ce37f1eead1cf217e25ef34eecf3f7c60f84b8edfdde8405d4f832576c61ef98e0a2f28da187700953924f686b94614705bcf53d33fedd4348edddbdf28b5065e1f20775043e85cf931f829179363a1a7e7404a838ec00086b0976386fe637c98244757e3f769ddd4467471bfad670f9a05f8246ee50a7b1eaf87fc4069c3ae2aa2033258117792f0bcd49e083fd1bc7496abff29cc94e4868b21214ed316525399a610fbdd4a80e7c80715f29578e2a84bb40bdddbd9f47a11b6e7da118a1b658d359e8aef55eb46b5376b5b655979984a922beebfc59bcd600d5309dccd72dbf0787db8ba757b537c1eafd5c0f50ea4bc9583549e2829a42c28cac248c96d78124c47159b18aedd754aba17b19d430fb78f633ea9d26f54a9bd50f8d8f6b73594f828976e7ea09c53bbb9f11a56c9507fb89b9a5ebc037a37267a95f85b8d64ca97192b10a66f417b3f61fe9ca57130a48fd925eae2ab5502d571c8a51903c1d398f4c1f76a7e11743976afdbc697f23094a3cd761ff9685de32e09fb3c28add453490300bc7c89dc01780096071722945775f264e1b0623bcf4619c712c838761205d87691b75ef360196cbb9e9b92a0d4c4ed62326e5024d77510b8ee2c7426cc22eae209dc9f13bde6bf08f5e7181bd3b459450b451a51539a715c21d67dd330eb5970db00d9edbfb2822b036fa13bafeb86d8dc78866e3f8d43e53d78cca5595a6faf886b5dc112f1cf4adcfa875800d90b48883af97316fe1506873fc157e570eacbfd222868d14234101966afb6bf9940829253a953ada89fc756b6a849f70acb9838e69faa50bba75e3e89c2adb57e86d088ab9b04a28e670709172243ec5e0008a5ceaf3f8722f487302596ffd755ad1b82a49c34b3469515b46aa290cd86ee38ea7a9be3f103610335b531cca333ddfe32b14510f4b07ef95fc6684e8c454a92c10dbb5d59c7a7c63fb305fe881967d99e669eb632840582560bb403431d40f75a4954908482278292821f4ea91e42e78fa48caee3c836146dcfd738d117e92e9a15137d28e8e6a4b4622650cb413504cb3a335d44beec5746c1c294b1e8cb99cb608d928f8ce3563632c521f23d13c61a8f61c01df8c96c7360db4f3c68aa5d2fdd342a62ff3459c116389421ab43e8584c45882b50e6e4e96db6f0b8fde890d5dbfadcd88690b449e64240ddb2023747f308363e301aa77757169fc6150628d5920b5aa1ab1c8cbf44cb00e025d7879d72b479e3af5311c785725590da9c89b9fc3b8450769554eb44d203eba2bbaef9cad2237011c2ea44eff00f299a48ffe28ca93ddf85f76608242ef8d6cc24610a1e2078fcac4f9385c314905ecaa82e553916d94d1a7c1ec652aa08897083daa2ebb1775fbc471ae27777d7904ea9f1b92bcac3d8a3158426087b645b1108f0d65fec93789c053743ca14fd63d05e98b652df2b9c2ff9ce05f1940703ffb273f80e0e2732eca9960d981b4cfd3b7bb8045b3c3830546b9dd8db0d',
    'tests': [
      {
        'tcId': '137',
        'comment': 'invalid: hint limit goes backwards (limit < idx)',
        'flags': 'InvalidHintsEncoding',
        'result': 'invalid',
        'msg': '00000000001f602c',
        'ctx': '',
        'sig':
            '13ee12f41fde908f847dbb54c4f2758be7f21f3cc4b56e9b212820e73fc91ac1d4a8d25b2ec9438c01ffa9bfa1c11343524e58225f40d01ba64d0c7c9510a3aef92e479e34f0292bcfa553bcef41ef5b193c1d02a80135e91df987818cbebadb812376a1d5b1bdc79d16ef11eac0bf75d712fc486030ecff023c24e92889e3a8adb2fd06444c48af65333f9a1ceb0cf30e59b68661edad8bac14454190bb721a8a73fd306576aab861a96d70b26c9940aeba708d4e0f18a81989fa3c4e21af01db75b0d6c8622ce62d02c83db6633b1593c3bff4a9fdb9501982765e4170e480de31579bdee481236729da5e9d3a4bc6d93457392f679bde09a29e892d79b5e490788646ad253c905ca3f498685aa20cc0a01a5fc575d717d8269bff1b1100ce5c55c4ab65a0dcebc509cfe1639fa378cefa53d0fca5c26ef264baa04bbd57023b7c59e96348ae02f2a6dab1b4837c6ef9d0a1e8c211e498f87a7922dc0640300d3d35d55849ec55199c7b9677ac35e879d6135af0bd71a7fc4fa29e300ec7128fb620a27d83a51f625308bdc9f0cd2c0dc2a0cd3991d4466dee3fc305439a61219f92786149d536670405821df41fb4c589399ea5c99da894fa2689673b76262b0a5afe9c74c8a1673f78b1defa7c69291ef46a34d2e7a17f92be9b07c83148bac57256df1e2c5847ce722d4431ef8a4877d348a16d423159dc35d51bed961d38e7f1b5fb5f463c8ded13efbbc7462a550d985bbe051b3cd7caf4e5fedebac8739e10a73888e1c65b24fb6ce4699a2fe412e6d9e6ad113fdf60affad9771c42bb35b5b57bbfb832f0dc7deef993437429b6fdd8a7bd271e8078e1df34850a37a2867cdb65fb3c42c36c7c4b50ee3cdd6ebbf799872123e5dc0e383227911be8cda6c1dbab502c586e721004b97fc19f85edeee6c6358549b1faf03ce769b411ff28cba50001ea66cfd678ca40e31afc7d94d6e21a4281c86d89cab4fe2d354f1047e6070341febc6d54a9ac140a6ed9a3034f9be76a7dbe70a197bc1b192b06c4081bc7869f21db7fdc9e87499a6e24b8081a755378007d3c3606441825ac139255fd101808ff9776ef132511c1ad5b2acacd965850197e0c675eb6eaf98c7323929e7f93ad8e8bbfdb72cffe71a39c684c1479b92560e751344402b283775d4eeaf5aebdd37f87c6b79fce733e496d404f26cc6d81c1112449a9984d7d1f67e816462d3cc91767f640b8d16cc78246efe9f44565a44b09db454cff38e109fd5202a21bb74884ee496c718185e61e5f77951a71aa7823447785e629b5bc3d34f54baa58b9d3436cb593cba8dd4c5cc269d40dcc1aa94b745f1de778da3d7c8edb91cf3e7125bfea488fbd5aa686e07f97a557f93cdf12e37e42bcffc60b958454477f119d31d44c087e33efff3a3b939ef6029b6781a5be96f5b78fa8afc7592dae4b0baaa13f7d24794fdf170b36b09f4f1fa763d13864fdd75801dd9fbeb0d7dfc0deb1cf7e5001f7b761d74559b3f873999681a55ecb05d525af125f897c76979d58324e0af70323cd4b2ba2540e41950af5f9943bb976c4b52ad7193159579ef479e0e22a5c78f8a5edc7baeb2d8df73570ee117768c8063f272889d9bb897e4961c4bbc064b50d74e67d21615916d81680196bf5fb41a9077ec0212eac25a99417c5336a4d7e5e094d59bb873ebfd5b995f2e730b1e9e0504f4e8e7fe806f2b0a665c29fc74086ea0e5c5ed7a3b378b898ad632ffd56518f81c1f10421a5405070130229714e581c03e3a0d47ed81f24987f75d2bba0fa127ec652de498924fefb5fddc7256da412ef7ec552b7dd6d93104d63181be58fe46ecab5cdb986c1a5c721865de9f19fb71ececfa0e7f3a1644cd415f09ee56c697643bb7c79e569612c8aa00979edc236d5fd5570258d54000236cca1539df4364f6032a73f0250d4e4e2901ccbccaddabff2f9dceb8ea7b0a033c6b0b8c008247d6411bdc404e5d17cf7f3125a6b43fd9da9243eba6d3d1dfe4ae4f03f6475d2f6d2ca04b12a34ca68df3d6daf80694dff09debaf2a57eb7d665c0698f92e12f664be77c1ee38aa701d14ec718a261da1fe930c4df80cd8ca9b6692e4d349e5f5df7502c3944d66f27c549f964dedf0db9370ddd9efa3ef87ed17e180c5aa74fa498d83907e9c938fcd607e71ba8bc9845e16998f7c18fb64023012e9853f4534acd3aaad7d63f95a4ac6276256cf5952c3bfb36d16579f7030f6945f66758be366b20f1c6ebf2639db0ee618d43492c3e74b78646296941775fe625e26328b8ca99d6864d74a1c978f516e2a7adfcec57b9ce22181420783390118a3c55b30976fbe837b27cc412aedb365adcc61a1d6b63d8e1fc96750e53d7bc8a779428198f5236d0900bef6f6fcad6c2fdb7086a051fc9f944cf979df6e99a2da4de4f287e04e82e402fb7936ffb92679dc098e1fc1e4faafd01e9cb19578f30e1dc26f1b2559d995e8d5d1d1cddca20b0726629a74323db31b873c1fc46481a9dd1b263f38dc4ac622477f099619cdfecf94673a49e465c7b1955568c8dcc31b0c914dcba5ccd37b3aecdb1438638a090c9e2d82d4558bb35c94b647473265bcfa50d0a8cf72f295aaecdaf4dc86bf7d76213284b81176dc7c87388649e4a67806f81b4bdaa77839139ad5546e7bee2c05b5bcb5ffc2e53a2108d733c3a48a876841ec48171a95cbe3ddfad7ebf3855697368404a91a1550d9a043765dfc8f474eafc3ecae6a2d754c62d39beeb8fd53ae321684f452950353b960034509c8c3ed6be7b68029b2d2aa3bb24a4846bf1f6b4c5ef3746a16a52e28188c18dc354e457cd89bb198199a81d1be7f74596662198ef2cbc8cf77265e2934082a19c538d1313651e542a81369bd6d31d4b6fe3637f76c34e2ae0c601307fc05902facb8099839de5ba72802c9a31834d67917253b540a19e2e12ed41c6aaa94783f1b4b2c8024ae1981814dc9bdf9413840f9a913ad9b25ffd4c51fa3e6400d1933c6d55cce08c6040eaca764a9c1624d39e1e1915c26ef4acb737a6e4cef9c6d49b0851e588a94a85bd389747b0aec5f8640f93c3f5715a4482e2123146c31c771a18874132ba4312ae89887f5de6e5c2a0e9c08960e7f6a88a2100d7da614bd504d65d779db1107a1db686924925d11b7178c2e48a3648cc8fc7a21a2bddb0c4d5bfb29dfe3ba4a96bc877c204842645bc6ea38063eb02e7646cad5f6c754cfe825f1c830ec5b06ccf6c5a9f2befc655d8696307c6592225f0b590ea64264cc5a506250998a077b64d53d7030509306186acbcbef4f50d2a6483959ca0a6adc2d0e81117233e494e5d656e7c83b0b1db000000000000000000000000000000000000000000000000000000000000000000000000000000000000000b170025'
      },
      {
        'tcId': '138',
        'comment':
            'invalid: crafted hint section with last limit=255, strictly increasing indices read past hint section causing buffer overread',
        'flags': 'InvalidHintsEncoding',
        'result': 'invalid',
        'msg': '0000000000000007',
        'ctx': '',
        'sig':
            '64a7d895875d49303dabe3e15f94798add391c10e05403bcb6c836526dedd4393fe520dbcdd0dc7c918e2e77736a4544526a4758767da61fe1bd3db2a30d3013e23e6cbad1c4a6a767732c6ac1b4624616db10af864bb351efb2a8dddbe5305578c5e8f5aae48bc99a87bee17251d80c40e9b293b5fdddd8fbfb129f71a855853151c60bba61ebbb95114d0d1da8653d4dad92cb6995dedcad68f10170219ad0f4c6d54975c80ac9453b5d06a89d859472a2d7bc5faba7e9c021e20000b1ee53c8a726b8543d646b635e130ccb426ba755460592aafb99e50ba9179a201a4b2a24e4c62854cab0d53fccf029bef3462e2b0e0e9cfcd4f6e87cfb3d17c6545a2493d562e15515844eb89ca2fdcb1084f02089a5b996311dee7f0b816ec4fd1145c93ab62e7f8b2d3f07eace71dc7956dd4fc9198a846abf10ed0c947522167f27108f5f1a0826d860ae34a28d4f38663c2a7930672747e2e64181f0c939e33f460a42d44a6815226c79e6d3e671d59184cf1a09ab2d4e6da3675af6786aceed1f88f9c4ac1ce33483df2f853658b9fb4181660cd844d97b0b152937129b844bbb14c9ea4922a9dfc52a3a5ef8379d60510d0a76d26679427989c211a01d38be43ed365e63eeea7d856028a4e8f29518cfea32560d1d5b7f94c2425686a1f45619be2d8cd095fd54cafa88cab85fb4b516d971be21b7e2f0403a3b14f5c96e44c3fb91e5a637be02c002506a0b38cde8cf2d6bb4f8a20ec22be440c9bd63717cddbc47639aa6a670d9fcb1c56cf148feb5cba1b9ad570cc6502ec324c1c8636c8d9cf66a64cb4a26fbb75c9ecb255a19cba637a8409dd8acf041df95712aaf6409b42f32930f71efb0efeaaadbeffa5ebda103e6a13c1240d40bc94b7369575c30b19756b7f729289e0004757139bc65dd447848d417d3c4ee911711eb479e986e2d9449467e5474b6dbe52b85dc46b0964c08776c9197e31150b79bc7d568cad85290a87cc434d0fa140da888a22f386bdd9aa541dfa43cc4af213add71ba832d7db183a8e99d0dea73aa87a513e16595b074f6808cee8180c3a6515f5f90ed78c7755d51fec8ae8cedad0a27f855cfceede60f9ba3d566b4189b43f4efe9750800dd9c4d0c3b34856b078511c983b4f65b2b4b5bebae772f6aa44ad1fdb7a3db2b6ee462dc8619b9ddacf23b9d07371999824c1f58a93698e91c4421061464af7bd5b4da42d6063106fcae2098b8f520e541639e2dbfd637e9cc90fdae8e4beb0fa6c10a993027a8c405d225f7f7d8394711a83aecabecf5b8245b24812422ecdda5166073a82b690b9097ae1159930f367bf8ad0bf5630001f063071742e3147bdd6b493fce77e2b481f1d2914188b122f32fa0315d88b0395a49f06ff98ef9c001d26c3468cb8a91cd1c330fcb73012d30a24037de6ace3584ceb8b7e9c94f65386893463cacc35125f53e098a83fcb174615c911b28ab042cae4db43dea61f554894e12d4e1217e3a79862a15d3fab2fe0ecb35f67e19eaef203c3ad23759b8c0fabf2bb627386e17b215daa424eeecfa8fd04eda2a22ba21c82431ef8de74de2b44fd8eb4478076b141802ad653802d34488e03e9ea7a4d77e65a1fb637590610b9b0afdcad7720de86248781ff0a9d5a3401c70072ab7c227a49952a69cc4d30178135b49128dd12b7eba3241be902741c11efd04c84680111eda4dd0029683c5e53e0f2beaf697d75b584bdcd11bac28ff956606ed42feb0616342f9740f47cc4bb8e3ff4af022086c4421d0ea2ecf0c6861563d63105454331c44b3605ab6926cdd1b933babc368a162525446c3e192d88d2ef2d2ce398e8b9e6d352064d548fff58ab72606f14497daad359d2f357265d1ecc5ece2ae95744be36186907ac1266d42ac6410ab5fe2794881509bf65d6d9e527c34e098359b0946a0cf64f02c496b4a4fd12bc4877691709286ceb5a763330eae2e98c8fae37676bee2b8292e23ef537c56d1166c504fe0b6d569b9680473df0e43616a9424ace25c8bde5f37656d1e05e35606ddc86a2449eb78894727cb2168ad99d3e6337dcfab345836ea626b3a666ae22de37fccdd504a4e622152b9dd6dd77fb54082b30a8aa047397b711626d09e821ceb9521a27d4844cf90c3beac0b70c3321f11dd6e9e5f1fec167df8683a3285abd1aa5c0b209ede699085231e6a813795e2e3f12d81daf9cf1e4b80cd2df250f35120e715ed5e97365120563c581c50625ab4de30ba13832180af7a25c3f4395ff6872be2db425adda53b9bbc954dbaef9942580f555509d8cba3f7f5c76cfd816d896e535262d175bc7bbd8e0ef9c629cde45c3892f7802f33ce647973228716ea249fcc0e6f47f54ee715384cb98b15ff7ce514ce9389a945f88da4b5593591722b205982f47855cb88b0ba9222dd8290d5705b1c43fb3ccfcf9284065efa9ef4ccdaf3d9e12ec30ede3a9760d4dc07fcd5455e162deb71e25aa4ec27f5d9641df425756c141ce25e6f2d81f1d3e5a45b21af3d95711869893184ad9e7b666ffc70a2f08931073e8d459385d0870641c883eca1a6d529a9d9e4765dd768685fa71f079f3c615d2a65b4385ae906bce8df97e806f4990b635bc84c867fdde2c5cb42376d49701f63af5399999fadba338d738434863924bc5f4de5cd7fb50142a9dbdb1c637531882956b097c43bbca799e5674082429089c8c401af313fd9816ad542a3e26d734780218ed040d589e563948566a088f35ad1e5befc3643a4cc68249d3c26556066e0ab8d5deb3d8df05ad3d9fa8e5f77557668a13f7c351092fe7098e6aa89568543d341d6b41102c6ca8ac4e504bc9682dbd0ba0a123afbb9732384d4e03dcd3315457462645e0b306b57695c5c2d79ff91e1653dcb0a7c3038d399c40cf59fe9f1fa3cb1c725aac83089c497da01471c47402e0e30cd4d1c6eef34a4f893fb0dc992c5686df8a86a670fcab2ac0ac833ade2e69404c2879487ce849245f934f8103ec9330242e3675f53ba1c819044fa830595b80f01b3d2a7238c2343ef6b8cc67b262cc20da577b3860f2d8f2dfd31d876aeb99ec4730f362cead3e03a252fcda325b7555449fd21d1174e538e9d6ee769c75393ecbddcea3417d7aadabeb90b80c8dcfe5ada05cad124d3c4d3438c4b620c71e1c457931d515c3b6e5238b2e3d44499a95f34d481791be0fe68ad07dcf6c8eb04f10a1c2860ff4188499d2c5e1d99cba531ad6eebf5f547aeabb711a2d2bf5e60469f63f3fc392e21aa0a49acac5909339afa05aa2cd8afb562c8d2dd000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a000102034eff'
      },
      {
        'tcId': '139',
        'comment':
            'invalid: crafted hint section with last limit=ω+k+1=85, reads one byte past hint section',
        'flags': 'InvalidHintsEncoding',
        'result': 'invalid',
        'msg': '000000000000003f',
        'ctx': '',
        'sig':
            '64a7d895875d49303dabe3e15f94798add391c10e05403bcb6c836526dedd4393fe520dbcdd0dc7c918e2e77736a4544526a4758767da61fe1bd3db2a30d3013e23e6cbad1c4a6a767732c6ac1b4624616db10af864bb351efb2a8dddbe5305578c5e8f5aae48bc99a87bee17251d80c40e9b293b5fdddd8fbfb129f71a855853151c60bba61ebbb95114d0d1da8653d4dad92cb6995dedcad68f10170219ad0f4c6d54975c80ac9453b5d06a89d859472a2d7bc5faba7e9c021e20000b1ee53c8a726b8543d646b635e130ccb426ba755460592aafb99e50ba9179a201a4b2a24e4c62854cab0d53fccf029bef3462e2b0e0e9cfcd4f6e87cfb3d17c6545a2493d562e15515844eb89ca2fdcb1084f02089a5b996311dee7f0b816ec4fd1145c93ab62e7f8b2d3f07eace71dc7956dd4fc9198a846abf10ed0c947522167f27108f5f1a0826d860ae34a28d4f38663c2a7930672747e2e64181f0c939e33f460a42d44a6815226c79e6d3e671d59184cf1a09ab2d4e6da3675af6786aceed1f88f9c4ac1ce33483df2f853658b9fb4181660cd844d97b0b152937129b844bbb14c9ea4922a9dfc52a3a5ef8379d60510d0a76d26679427989c211a01d38be43ed365e63eeea7d856028a4e8f29518cfea32560d1d5b7f94c2425686a1f45619be2d8cd095fd54cafa88cab85fb4b516d971be21b7e2f0403a3b14f5c96e44c3fb91e5a637be02c002506a0b38cde8cf2d6bb4f8a20ec22be440c9bd63717cddbc47639aa6a670d9fcb1c56cf148feb5cba1b9ad570cc6502ec324c1c8636c8d9cf66a64cb4a26fbb75c9ecb255a19cba637a8409dd8acf041df95712aaf6409b42f32930f71efb0efeaaadbeffa5ebda103e6a13c1240d40bc94b7369575c30b19756b7f729289e0004757139bc65dd447848d417d3c4ee911711eb479e986e2d9449467e5474b6dbe52b85dc46b0964c08776c9197e31150b79bc7d568cad85290a87cc434d0fa140da888a22f386bdd9aa541dfa43cc4af213add71ba832d7db183a8e99d0dea73aa87a513e16595b074f6808cee8180c3a6515f5f90ed78c7755d51fec8ae8cedad0a27f855cfceede60f9ba3d566b4189b43f4efe9750800dd9c4d0c3b34856b078511c983b4f65b2b4b5bebae772f6aa44ad1fdb7a3db2b6ee462dc8619b9ddacf23b9d07371999824c1f58a93698e91c4421061464af7bd5b4da42d6063106fcae2098b8f520e541639e2dbfd637e9cc90fdae8e4beb0fa6c10a993027a8c405d225f7f7d8394711a83aecabecf5b8245b24812422ecdda5166073a82b690b9097ae1159930f367bf8ad0bf5630001f063071742e3147bdd6b493fce77e2b481f1d2914188b122f32fa0315d88b0395a49f06ff98ef9c001d26c3468cb8a91cd1c330fcb73012d30a24037de6ace3584ceb8b7e9c94f65386893463cacc35125f53e098a83fcb174615c911b28ab042cae4db43dea61f554894e12d4e1217e3a79862a15d3fab2fe0ecb35f67e19eaef203c3ad23759b8c0fabf2bb627386e17b215daa424eeecfa8fd04eda2a22ba21c82431ef8de74de2b44fd8eb4478076b141802ad653802d34488e03e9ea7a4d77e65a1fb637590610b9b0afdcad7720de86248781ff0a9d5a3401c70072ab7c227a49952a69cc4d30178135b49128dd12b7eba3241be902741c11efd04c84680111eda4dd0029683c5e53e0f2beaf697d75b584bdcd11bac28ff956606ed42feb0616342f9740f47cc4bb8e3ff4af022086c4421d0ea2ecf0c6861563d63105454331c44b3605ab6926cdd1b933babc368a162525446c3e192d88d2ef2d2ce398e8b9e6d352064d548fff58ab72606f14497daad359d2f357265d1ecc5ece2ae95744be36186907ac1266d42ac6410ab5fe2794881509bf65d6d9e527c34e098359b0946a0cf64f02c496b4a4fd12bc4877691709286ceb5a763330eae2e98c8fae37676bee2b8292e23ef537c56d1166c504fe0b6d569b9680473df0e43616a9424ace25c8bde5f37656d1e05e35606ddc86a2449eb78894727cb2168ad99d3e6337dcfab345836ea626b3a666ae22de37fccdd504a4e622152b9dd6dd77fb54082b30a8aa047397b711626d09e821ceb9521a27d4844cf90c3beac0b70c3321f11dd6e9e5f1fec167df8683a3285abd1aa5c0b209ede699085231e6a813795e2e3f12d81daf9cf1e4b80cd2df250f35120e715ed5e97365120563c581c50625ab4de30ba13832180af7a25c3f4395ff6872be2db425adda53b9bbc954dbaef9942580f555509d8cba3f7f5c76cfd816d896e535262d175bc7bbd8e0ef9c629cde45c3892f7802f33ce647973228716ea249fcc0e6f47f54ee715384cb98b15ff7ce514ce9389a945f88da4b5593591722b205982f47855cb88b0ba9222dd8290d5705b1c43fb3ccfcf9284065efa9ef4ccdaf3d9e12ec30ede3a9760d4dc07fcd5455e162deb71e25aa4ec27f5d9641df425756c141ce25e6f2d81f1d3e5a45b21af3d95711869893184ad9e7b666ffc70a2f08931073e8d459385d0870641c883eca1a6d529a9d9e4765dd768685fa71f079f3c615d2a65b4385ae906bce8df97e806f4990b635bc84c867fdde2c5cb42376d49701f63af5399999fadba338d738434863924bc5f4de5cd7fb50142a9dbdb1c637531882956b097c43bbca799e5674082429089c8c401af313fd9816ad542a3e26d734780218ed040d589e563948566a088f35ad1e5befc3643a4cc68249d3c26556066e0ab8d5deb3d8df05ad3d9fa8e5f77557668a13f7c351092fe7098e6aa89568543d341d6b41102c6ca8ac4e504bc9682dbd0ba0a123afbb9732384d4e03dcd3315457462645e0b306b57695c5c2d79ff91e1653dcb0a7c3038d399c40cf59fe9f1fa3cb1c725aac83089c497da01471c47402e0e30cd4d1c6eef34a4f893fb0dc992c5686df8a86a670fcab2ac0ac833ade2e69404c2879487ce849245f934f8103ec9330242e3675f53ba1c819044fa830595b80f01b3d2a7238c2343ef6b8cc67b262cc20da577b3860f2d8f2dfd31d876aeb99ec4730f362cead3e03a252fcda325b7555449fd21d1174e538e9d6ee769c75393ecbddcea3417d7aadabeb90b80c8dcfe5ada05cad124d3c4d3438c4b620c71e1c457931d515c3b6e5238b2e3d44499a95f34d481791be0fe68ad07dcf6c8eb04f10a1c2860ff4188499d2c5e1d99cba531ad6eebf5f547aeabb711a2d2bf5e60469f63f3fc392e21aa0a49acac5909339afa05aa2cd8afb562c8d2dd000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a000102034e55'
      }
    ]
  },
  {
    'set': '44',
    'publicKey':
        '2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000',
    'tests': [
      {
        'tcId': '147',
        'comment': 'signature that calls use_hint(1, 0)',
        'flags': 'ValidSignature BoundaryCondition ZeroPublicKey',
        'result': 'valid',
        'msg': '48656c6c6f20776f726c64',
        'ctx': '',
        'sig':
            '4ab77ff71dd92edff6572fe113a0232449e80716799e64e75aa852865b822527000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001010101'
      },
      {
        'tcId': '148',
        'comment': 'invalid signature that calls use_hint(1, 0)',
        'flags': 'InvalidSignature BoundaryCondition ZeroPublicKey',
        'result': 'invalid',
        'msg': '48656c6c6f20776f726c64',
        'ctx': '',
        'sig':
            '8a38d032a12d39b038ab947e7e4707694366a572f18ff754b78d3fbf1422f905000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001010101'
      },
      {
        'tcId': '149',
        'comment': 'signature where the 0-th byte of c_tilde is invalid',
        'flags': 'InvalidSignature BoundaryCondition ZeroPublicKey',
        'result': 'invalid',
        'msg': '48656c6c6f20776f726c64',
        'ctx': '',
        'sig':
            '4bb77ff71dd92edff6572fe113a0232449e80716799e64e75aa852865b822527000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000002000800200080000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001010101'
      }
    ]
  },
  {
    'set': '65',
    'publicKey':
        'f5408337d0fee65c28851226a5fa81b58464632c78e2a9bef70d330f2e3a5f74d9cf676aedd1067c91a5dd5d4edc46f868a93ffec9f44e254e44f682a153aeadf228e8db7c5fcfed30cc3408e261ab896876bee56660d2a7c1d7eac20c5754255206a178f7156295065ce7876f90c48f44bc37f3a00e32eefd3a4bb1e298fe283d106eaef92a33a594253a2a0790976a1d04636f8672d28c06c852ea8bb43b84bff512996e7616963d5b9a2906466a152c7ea9be178be35405683b44367af85d2daad87630c1e21ba5490154f0141780f5ed0407cb0b975dd56d5930f9b26413b843b83f3693304b0038bd3e4bb398868060ea18c9c67099376470a50deb052e4056743fbcdf0341b192663bd1c21ba3b3d5666e0d0e29c4e1ed0759ab0bd9d1d355011b94e0ff0c049b03ddb7138640667144fcacd7265f55a07e5387f1abd30c037cf14d436aa855f827049215440d8007f61460500d943f57ffb6bfee6fedd2fcec52882d7d8da1aab29e892c8beac3df3234b4a7d2eca3a45c6623c52bbdd07c1c94314b706988a52029f8f8b06e874b741d72926652c78c6ace2cfd8864eadb2e4b39cafe6e03e4edbafa2747db9bc42f92af8b031e3e380846b1bfd15ade88c285d6a6fffe91eafc8b17de6cbc68575f323cc09fc20e49e8efd76f9568bec486b78df4245428d8d0d5f53873e11de65fda4c770b521a8c67f5c51d48cc26358954514447881fd9a42e5891dac7e1db5249d7861b322111e5fb929bee9ff5e9d5a2667ba93e63fc03040d2e82648f89e89dec1d1d2dfb9efeceb7940f7dcbebeb5a239cc1c54d8f7d52cba220d0634e15df46a58280bc5a48840bd39274cfde150f9ad9a40f6398d715350925f0e0501944409f32331a362bdaaafb3d8ce71c964332d6afb7e684f99951246d88081c86744ae68133f22c53a4b5ae258f230a98491d2d43a79a6d0f4d54a3b62013965ac7c82d0507125a38a0277f81cbc1d46cef2a131c6f51b88ec0baae0c82a6a0e72831cb06f9116cff5111d597e01057d32805a008f52c9aec3311139bfb35982789ff83bdd0c31e9f1080e8ed8eb99fde66bafb29e3357389fe3785b60c78e229ef073e1b65e34d848bd4d8a4f251551e2d38d2546afbc205d3c6dab34d2b962b1afb44f1d22fc10c6744fcd6b636afd3cb414b16c2e0d708fe9f51ff19120bde693b028b6d1e6dbe37b4b8b3bc7c6f7a842701603869d3ded572500f085502efc8d3cc62b30e5cdbcb5e86d9c0d42973bf755df539cc0aea58f9148386db67bd2bf70cd12ccd96d5c66fb271416b772465228dc44b079178f9b766370b66a79b871faca246ca6f8f63be9f0668297ac446cad5cf4a83318b1b00ecbd283f0eecee60a9a37a27abdbdbe382e307970002837dfc0bd3934ebd008918fd4bd383c02c9d37f694996e989a49075767ebc4a2981ef5275455e026cb0bd70946cdd1fadaf251381d324f9efbb860d1b280c29685bab97d010676273b45cca12ac3966aae342c84e2357eccf252577743b8787967b40b07ef2d3d9e6c1a3bcb059cba0fdb7f0d4f815c242b8e14acd3375e608e9230ba3cf8718f43882a3e1e661a2bbe81830d34741f33473e263b3790abe67acf29f5df44865b2ffbc96975fd62738a64112deda5a2534fb0a23b3b3024df986391badf9041c593c313a7ca1e1fcffcb65b07b9a99337b4a4acf616cbe1553eb9541f38aa6247342905995233a28172ca13396b2a9662970120f82b92a213f43de7a232ccca3268265c9ce042d50915430a6c455f32277da42f9962fb9163b623231ebc080fa7b8e9f9021fcf85b98f9c483e4d2226b9326a5bcb2e7449ef029ae142d3a0f0c28bd4f7e9c51a12e1336f24dfacbc3f808a8f7dd683027bc948763b808fb0037394b8b41bc9b2ec7887e67584e03d11b15ca203b2bcb43f8881638c4e4eee7f846d09c7f89b7739df22b2c3acc235032ba8f7ae27b5b9d25733143e80a4cdde6770719c1e66ec2ce683612233e88fafff84c0745a98aa1254c8219c6c556348c2b5d1beeb61532d6bf7bde153271dc647460beb65fe0055b33fd6480dcbb9d7d471952cfa5be260c39721a8c5c89b9e966ae2dc9036451ec9f2c49433b2225e13f23e20c2bfba81a7b3a555883449238f7d48213e9f10ce19e76f1bdcfc73ee5524bd7d8be0a4b46784e238233c04fb99383ec7726f9717e1179dd14fba9ad6c2ebd1699f0ab0e57e6cad23875b029e89cfda06f51266ecd2eed4edafb51e82f2a506d57ba74da611774ca5fa2fff4a976519de425885e7d09219cf815b1767d4fc5a72c18918991a285086a6a766614a4d245387da50f28dd778fb33ab88c0918feba3768c55bb1f07aec33cfeed33d6faa4d34fd7227b365533c1e67dbc89f0b20195cf1cbd480d333ade1c9bb28308085b72ced430268c1492a27050c43668adc9cf8b8509447cfcd3c8f8d8eb554f704101786aa9ebca86991d250776a37a1f56fbf7d08e591f978da49c3870625879f70e2418aec5cba32fa8c346fa9038baebc35ad0068a4d03537aee14c2e71570a87490377fa8dd66f995aa044a522f0c7025a7ab2dd5ad30a64268dc112b7f9fa156df64d631f55f1d6edc55cec570a9c7372e29e02c8d4867bae249431dcf6ed2794a0183f0f7501201feca4a81d334c642fc8d38e9a90fa77429665e09e214797dfa455ff47c4f219d3a2cb0176bc2236455123c1c5da714ad29d580fb194f87173a18dc',
    'tests': [
      {
        'tcId': '5',
        'comment': 'context too long',
        'flags': 'InvalidContext',
        'result': 'invalid',
        'msg': '48656c6c6f20776f726c64',
        'ctx':
            '41414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141',
        'sig':
            'd75d495e0aff760275e801ab0c6ed1ac7f180c51b112122fc0fcf303a999261efd3473bb1e46c7298a2d49b2b11934301145799e58cd91cb24f052e90b7bdc1cf590b6736abe772f211d8deef50fafab63033bd04411534c233de584ea1bb0a73d6cda890c1f0206891d55e9b1aa3352c0365dc56449356732e74b599ce33724ffef2a97897ada2a37cfe178a3ee47f8002fd2e02873afd935890f1e31043a7d17aea570285b94024c7fd8ab135e515799e1b2816d4131e3c5a5e1199eeee82f292cdf3a1c290838db1c46baaa2dc75c379342016b06ef1768cd30989bf5297ebd57adb6d6e0b4edbc685a2258ad3393c555bedf933c566f0f848960ab6c2036b7a1eb971a4519898e2b25d8a9fe0aaba7620e580d1c1a6cd6826b70c155b4135831986126613c2a78cc4ca93d900b56f77db9c7214d46420ebe9be0995f9615a73f74b66a4ad1d5570e07f2f9a690750852426f1ed0e61c3c7467ef8af0301b4e4caf01b7eb96f8ffdae739cae1ccbb39631520709e70494c36f9e15610eee5b479eaca35028c1f7ae1da78e4e9bb03dc8f228687f414c4d3ef427fc25ce44c1a06a8437e12974478d84bc566f752a0ea08101ae60c49facda27481d52038fefe5eba5db3dab643bcd7b00b8f9237937bba76df5adb3139a605bf52ef93c2e9a56631b0f86e7be961e0b1e42e8ea4401be99af9b45b01104f5b879b81ce07ac4732eb5c937e7a017c430eefd4cc8baeaf57eab48042f3fbb2a290628873702a9196cc8fa793466e8d381f28f5c050deaeaced44889520af258b897e5427c3deb74760e9557fbaaa80d721f21792a5e8c97e536ad3319f58d2f1089a82e35aa77101aa8e8e8b249a608cffb921987e16dfb2a34ba8590f0c9c2a6c879c59fce2ddf8b2d9747136a81749698b7ba4f5d56f12718dd7c9e296fd2fc52a0a33c9bc7fa5632cbb8c73bf0f4ef427c28aa7e57ad5c069d4b68095c539b1f16623aedaa1f30d43897380cbd1d8b9f6699a38c7dbea893457937aca16aacab67db5bb60195dfa1c0cf02e3d368854ce2191b59b05c6005a1fa09b275966035ff68e91f3c820d8f3473748557904206ab6af36a343ef93e3e121f9490e8770f0b2a703b932b16d4ea19629b7c2b26bf2ca7a07ec6fea8cfd4db85d185d39731b0f3df6cb07d152cd960640facf1c3856cf5b47937644ff9ae17f2037bc7b2a31619273d012afa35b331f78cfb50d23efeab8525be11e313cfd9ce731696a558cce05a68fff8c55bd103af1b6b1b13c8bfe9bfb9d0e86da12b5d9d5385829490a89bdf4e4cbae80be22ffb624ef729917d849c572c44e35ec5cd8354d770bffa5b031ee1f2a76b077b241767f384092a21b016b5687752f23199f0a09e5fd701090fa9c289ea50d26bd3a8676f49b29ba54785b3d20431cfeb519ccbbc0141266a77e7d5bf4bf3299497c8b1d1b40c2f00cfcb29c3a99876a43076a89a13cc58b5af1d72f87e1171d2b6ec9fe4fd318e95590cee63f1a2a6a2090ba3eea95061222db4c8b7cbffc10b450bdae10c0f82fc6861cbd24b9e4d18e4a477f7491586ae23f7ff10e1963a874e0ec97779cb33b4d3262c504cc59bf2c518b7a6de0744297fdbafd8be05bcda2b2e8fc98808594e2a204bb72aa9a425c493ec3433ef5af84208c7c47105a7ba7b936f189a64002a0bf07aaa16b449f79b32e7bf238fe72ab2bdb3e3b2a64c6f325e8486318c50bd905d23afd2988cc92ec26078b2fe9e6fdc5e27fca279c5ad535a70e66b5a55efffa1583b8011b084bbb9b028d2154f2aeac02ca66ec8fba4cec93feea0291e0017c8ec14e49c0cc2e5eac9276f64ffff107dfdda08baa8aa43df97c6adb792e7b781d2edf79763b9656794f0910fc0c17c45cad7f7173401da1f7fb9697b571fa6bb23fb687b71dffd21092e78966ff61fd385f0a236c93aa2d550305e183eca91d284f161d5d2a18824e7148c2c615e939fc4299e84b686e3577f16e8489ec0cd1ed80e8edceef398d007957b571d6e1680e641fa1cda305f993b92ee77f5dfa2e2b4bacecebaee0085c1c87762554c76c5db6d9515647ed615b42366c05d77bd0c7cc37da56a52374f1c4a01ffdbb50a05956f5a5c9082b1de4bf9e7abc3bf8f6bbf983a49108ece5f68ad07b3f309757e26e9bee76ea44223210422ad192f1d1102cbdd0047f07146be860860c28fbf5aa9b401b96cedb9097d9c95fa71524a5827fd562d600655e7ad3e4c592c67faf8a71dae5094e4beb188197ea635cb8d9b25f91f5df2e192b55d991dfcb7d696129e956e13e5518cb7f126b5d0cc9e87c5ed00c2a15eb0d343f283f658001f1addef1043ec46885099278477de6d329506659fe29f7d192feb93a39d3dc8d06913d4b7b621c300d8c01efbc37740d15d6c8f2087c2db3a2f6dff819e8b2af5f5ec52718c970df9e5694e7390cbf7999d5c739845f2ca98d5a4789887f0a6648134c518172ff62b6e85852dedf351d3c5a2727c7e0a9460d595df70961730ebd283519668cedd430621b9af7e04a54058dd6c04770262a75455f7c5f477a4f339ab6d4293a02eee565e3c7ac464db588a64d0bfe1e1b9f3f1977ddeb57e20449153da8881db0565a37be1506f551b8d0490353b799dcdf3003c4ee378dc16d76592310135c3879c2d05e69ba1f9aeb58c6187945617691e5872a0f322506408d5434818cde200e60fb6f40aaea77b94e4c30ee295e8e49b26ddc69c54b5f12bae4186b2e7e886585f0cd14b6475fb37a217ae79f87ae3303d67968f3ce82a40c6590b6cb7a6f764c1f6f69642f67459fa1f53f04eb73142351f0249f4970d3828ed7cc6f7cbd74fdcff388b98ca3a9747d1b70de11694a5e8fe1bb81f37445c6b53933b47a1102818ce623f914be67f51da77f8d666d6d77162aa323c5673749bbb01555d3d204de2c4053989348fd2cf61e185ec8a453d91b09d08a10ef3762a630c53adec121af51958cedba5f82b8b0ea755e74197a61a09c7350547767c2ece07dca5737a97b885bb1dfcc9030838acb4c356224af7672ef9cc0435b404be37f74ed3f042d00f05be35781e977abbbd46e594831c07b3ee45c0e170f2040e543743503262a59c9880c1603c79f316587cde475d6236279a194986db710216f1169a6c7b42e987a9ed7b4fb4212b8bb25bee469ec96d0af41a2e794ab54ba72326069cacf2f5e49b2eeba2ed0177c2ac71816d9f6e2c893fb54369d901e6716d2d04fea85c809cdd9d2fc4cdca6ebcb10d810f764f1792f4a557652da371a3ad6f039d14bd9f5235c8b9c5b5a48333c798ec000fe44ad6c9e7c9e5f57d406e5e8ee8154574b7c76a2f7521947c54a67ec44807622aad566df4d463b3bc0ddafd0fc017f1392cdcfee32e96ea8cdc42cb6e4587cc72d03ac789070c210a1278abcf286e23225ebbdb5bdf917938047e9ec980434ea6566d3aea655ca8a1ea9651d2f0c30169c29cb73a975bf69510e1b6ef8db72e3bb7892e2991488627f716fb7b5ff194757de8a2479a4497f6da76a421b988534b78f8571b4d7c3a2493c2b7b8b02a07eb43fb2fb1d203b02bab2125e7ce41db5b1ce0bc2c7f0706837715223ddb0dd2ba58a98db96e79fa28b1ca14be60058b2ff7b15ae2cdfd38f1d63b77ecd0de4c6e0342b6535724231e797bb717111dc0f0714c40e786a55a2dadaf853bc3cfa324063147802dc2a3bd6a881d3072fb8addf1f8607a7b4d4dc8386c40593ee6e5651c90786077128c9f6ea10aff3fff1e524b3ac1ae1cfb2cc6f659f70c718a821b25e31d7393eb5f5b95c06f0958770cd1b3ca5a6b882aa5c3bc0e300560426c4194b00e4dff3d300c8a47f6c5139bade447b1357eee0164414d75379ea6f696bf15e7a47c31cb47fa4b5608eb0593ce58b61199955e243a8b12cf26e21e05390c2a61b562de5d70f0113f1adc3f3a4d2de7fd5994f6360a3566128104a886e27b349671087c348a101e6f6ed673699962c96f699fbd3aa37a95517a6c99d83c69c16aab974d144b3dae33c9fb850b20ed6153a212ab940d63fb546154a0a377ac16eaa58e97e1a1a5bb4c9e845ed098755bed89abe251e8898f3aa9fe22ecf8b780f32e741b59e4c56a6db067aae97db9cedefb39fe580af8f218bb13bebd51ccdff133fda9d696bffef58f0a46013a31ec1a75918ab5d8e9cbd6a79421ebaea74007240a6ee379f1fedd904e8af829a2dc92ced035f60e8831c73bd1070ad4d5068ec3b2d58069adc6166231ccde5a49a779340c52032cc9434fa479270216037807f37ad0875bcc509ff183c9c518ac22ab527e01eb5dfeeca74c78a400d1ebd2e0fdc1ec19acce8e53352b8ce154e2f671e930cffa1a3a388739f73824eb085ad54aac583dc0d2624e07da1e0c32f61dcb83e632d260fe9c453cb957ee54d1437b1c1c1c6f919916146fd4c91d7ce0e25ee7209fce21c7a6f77abb91dbe9c6d9e3993897965f1cc2fac0e4acb768eaafdaec0c1b1f6e16517be4a7b946f422e61896eb4a368297dd222b8a2f0ef0f80a9cdf168e5e13ef7eb974bc73768655352271e4c38eca8ac5210a4724e5ea0c0e18aa2cd101f216872cadefb05133062c9ee39567a868dacb2c1c43e4e5d6aadf4000000000000000000000000000000000000050810161f25'
      },
      {
        'tcId': '16',
        'comment': 'signature with hints in reverse order',
        'flags': 'InvalidHintsEncoding',
        'result': 'invalid',
        'msg':
            '0100000000000000000000000000000000000000000000000000000000000000',
        'ctx': '',
        'sig':
            '0d0d1a7af2d4eff6d4af7435a634d28ec5d23595fe7a72cf76d30f1fe16620c64862e4aad54fb78f8ea752b1e43e4e5884d7226840beb36a76f6a9b1b7d50b0faf7b8463f57c66240e06a22f5f3de4fe35c1bc6b5e42ecb1c0758069223e02f42efdbbbfbc87b4c0736141a70e6dee41bed27fcfdcb94f4213a0f99a02beba309a93d343cc932a6fd67fb90d6de7a81101a678e6d47d8b1c8bd67fe386dca360be789555196e2ff8704c175ab60a8bf3c9f3bbae1ee5a128f67467d21fe8a62e5f8ad8127b8d7eb37e43abc963521e79d0f1ed57fa341f743246fe69d97afc9a13824c79f7f3dedd286f3de739158a0900c99d9c8e5603df109c25d993f634582c832a79c7bd8cbf3ba07fc4d9e9ca8c1157434515538285417e6424209173c6dafe54c37e4424de0f25454b1713fdc3e72d01a2acbeab4d7f60d17dcd073c60b0ad5252cfa137c138448c931498f61fdf8f449225b07e7e0fafafb1f274fe5cbaaa136e62362877f643c7c94946075e8928ec47c04ae54d2085f7f2b1ef0e46dfb31b9a19135b6cc9da876dace6f61c2766b463b24c0aac5068714e348dea399986c4e8b8bdb16768e7ab81e9ea13e435f97e35d268bb679071d5b99d0d2f1526833e8624b6e4ff1ba3f5af2b23bce93dc7c2c4370cfbe698a3297005c9fde7af66bce7c9ef68337b04d7681e303a824e00acdae2ee3eb8c3e7507e46d67a4cfcfa9473bfa6334f2170911bf2ea75a3618cac939d11d6a778101e033cad958aecd89feabfa19dc6dc73584917834ed6552966f7bec4546ab24c643db25722b3ba412de04e9195898388d9ce04cdd9343da69ac9b3d3155620dde4052e9e30529904f25dd6233bafd4493b66844c8fa5d831377dc3ff8829114000799801d46586dc2d2059f6bcaa43b899e089b4f3a5ed4e6a7f1df5b8d42fda456a70e10b2ae14630f27e4c7257f5df23ad032c1edde44073585c04c1231e085591771cb64aaf62febedb33df56bc62f4d126cf8be4332ce4965e6e67d0be7871d81dab963c576ad7123bbff510f282bf66c0c1ea04aaa05a7a4d410d0e7b6ed22025dcb6ceac78f377306e973973adcee776ecacaa560dc8008799b306d5e617b2f51159b1e5fe5daf40f8f488f077cc55bbefbe8f5a61c28ae2b1493272dc6a4e34854f73f74c3442d9c302f96b6e721e2956ee0bcdb9999ff36d74b8d4ef036afbdaea5f977da2b94d0aa9136abd6dc26348873090cfe3d4bdda4d962f9382576bbccf8ba227af4ca8e017f65b469d2e3d35132fac40cdf03bf8f6beee66fe9214e1bf684e0aae75e4141d9daa1c77ef409f56424b01acc7ffda11cb9bf64a9aa71b484b49b9ee82dd8178dd4adc91d8d176f83d2cc7516d2195917fc246ebdc0dba4cb5a54ac6169bacbcd79adb72d593fcc3fa289f1e4bffb4612ba7a3318e607b0b27733cc70a2e2b4099056731ecda3212d1719a6902cdd6a05bd70d389da1dd0d0b4f6c4968676fe33c6e32d791c85b16cc9f4289bdd09acadd9f902d9a91f1559bd40eb6b73da7a623048140f73454e4ccb4ad65038109f6eba9fa01b0a3fe1af228e2c4134be136db2b029879e101aa8ab264e554818450734eb5a900497d906e20d36eb3848b092c778054c5ecee767c00185ddea39160e4513be858bfe5c7c7febf97ee8e2b2fb477bfb10c11f3b756c0da1d87e3121ab4454016b36fcd8f6d2633c73d4528221974b3f21ed3d464d47bacaadbb4647320bf0bcde38b0a75b6c3aac8b72d3c2c179417d05858ae4bd72d9c16713f7c116dda3ff8164710d4d14964b33b00b268007f8cde2eacea5108fed77d7bff70273f351b4e160d28d02576dd5f3fc3ab264c5927cddb6f9a81b852d24842bd5db5c5f2d893b2f013fc75426ef2414bad1b845ba7833c88a8ce76fe2644455be2ac1b9d1e31791693fd65f1ce35fee9d17b42b444bf1277f2646a19d76952b3fa3846c3d258f9a1835a709fc21472b0f7de7a729111e850f27f88764b3ab4baaeb6cfc644b9b6a552a61a7286b5af8011ede05845cb9359232f02ad8b3605b00cbbd83069f26b610378055c004a456c7c44606125b7b076b3f955117e03eaa514da82a9650e8b9247902c5048ff776ecaaa5ea57df61d726ff1754d4b1393933599edc49617836ecf78cc7dd45750b666b73150496e3999e339243f5644d5a3e57c6cdef2ea6c967f8bc93c27aa56ba5352666ab6dbccec415f610bcc76879793935df8e594f5c6b80dc0adcea1a1d5854f447604c54dad61cf0ac91d27ef963e6889075163e89cdec0aebf32080efcc58280b705a029511f21d311c1644623f82039e096f7e1d2518928847abd479840b65cf10d15851976e47444d64c6d4425310a3b5efe9b584ce7aa01b1f79d6e3092486f91fe75288736e852c0132561a7616f21b7713ec53f0dc53432f53eb4ad778dbe14664b55553ba342eaf94e9f76320f8f658b4c5173ab938fbbfe20c9987318c1a5104efe41419926218d30b0c97a366e60f6d1240e7f601a1b119df36cda11bdf7fb531a27979c9823efd2a75c70387f0296dc7382f570fe59568afb406a48e7c13bcb40204c92cfe13b3980410b229767a5412a7db82845da135cb6d5b2f9f5b22518b2115dfb02115fa1c4c3177a55f5c194450f0f0a518df7755b0b12eb412f5f6ee2256bb95d2985bdf1257769718de9b4f4281c3eb3407f175c0b43fee6b94b00875dca0983ae763624bc4e84e9a78f778dedef5eb078ee87a34941005c15cf42ee05cafe098005b1770ccce4e59d9d3f6eab9fb2673766d9b70ac11cd6d8b9d00809e58a046d95ff62e78a8e5525af54094c907019ec661600ec2c4ce5337371a1daad0e37f3a5cdd96a3d985456a588b5c1f61f36a33c6444c3b67c445bf95e9035cd4f77191a95a7e4c20715e55dbe43196809123499148a930321e7b2cc7809cf517fc4b2b0b49e57cde4b6aae620fe8cd0b38358685ab80061c1c126a1f3a96ab34fa957236cc6c59ed962b3bb006a1c122da796bf6bcf7dbeb64f4339c63d3a437b5898be19f6ce62024cf9b9c89964569f176fb697430e553a7c0936056183223fdab2f910047ad5e64098a44a2edbfd3007b0b5e4a5d1e6ecb44f137dae2dfc45e96f03e75c900f3f84e2653efded35a3c8b27e310dc361c0740524e52a1bbecce57d59c4913313e62bbb63c95a93512bf09228918bbf921cd5c62b8914b7142d6abf8d632c3ac44ebb6936c638d56cfaa7cee463838a921398acbbcb44bce621bfd81fab34a8ec33810eeb89fbc3cc469990089d2291e1e873b31398f2799b8d62d429b998422ed634bd7a6de8e991ba8492c001fc5df8b0014fda377cbc5ac74e40d50773ab5c2b4d08dfbf3cca590a77f4db0380fe7af822207aaf99c38676327ccd9aad50b2d4db5aedf74b1cdc50c484d455429352ef0aacedcd9792dc26c66081c28ecabc445b6f1f547a24403e18b0468c8881bdc3e82f7bcce254944271c3ba06c80555c8f3d2d051fb6007507eadf8fb991f45c0c9e9ff08838a425a96d72fc20d642c2eef45b4fa43e7b380d8b6648695c0b9440cc66665435ffd3df10fd786f7638e13706f6c5651dfe5f125158ff3d1da84cad23129e11d79d0f95548318b1c794990174daa895e4b984c175136185be534ed6bff9231c215fbf6bd297e24f528cda523d62b44aec15fdfb36281d804625db07567fdb06779325987f69f16f19df737d5f65d1abadfae70a1a4daba5a87e4ea3a09751ece2ec21dd24f719b1f57e795819689c8f2e83beff593735825a1ff8e4e4df9d031dd66120dcba07e6bfbf1b0946b3585a5eb807c1632a75353e8f7b8c4f8ff0af978afe2bec80d3b94917773564d7efd92a79cad26360b599be49bc657b132b25f459d58166110fa626cf1731be419105b4bd235176d60efa939fdd8dc213c695674bca27f161da4514f646f33557aca06189698f2953674ee73be89e3fc4c014877c6bec370ca1fe446686200a94ded3382c4f4bc58cdc12c354a486463959cb91c2ea0ae965f912364c5d98acd40ee312178b479b540875fb2a0164b7134564bf7fabf59add993b08a904452152031a784cbd36e19a47d4c9371e7774d3433fecb5d072d059b01ebd3279ceeba80b356e3628874008d801ed74717c70a93411603f1faa3924414665a95c475ac42de8d616de8be5c00fb90e5ad13079e54d1c7000905b62742ed70555ec406b49cd4aa6ea68342aa7763530b180e4f790475eefe1094426b7de9e0163a4990ea3494909c6c6de6b7462d70c8f2dca3152d81c93a8c184b0c54da7fb604f835df34506731774e6b8f2361586ccc17f35c8e21795ccb68a5cd73355c98a17c9ae35ed22f6c0a36c4da30af96ce7347375144a80dd851fda4971f20e9d6d18878d74803b577af4fa8f34c05b380acbc5282eb63f9345e4dc1f9f0cf8808a204ec789ed31ac9f009790d5c9b7d744ee3b29d911014c12b53ff691fce0ae5d53dfe1c7a367e694fcd2f688d46758ec308f3f9736701dd825153df883c0dc539c9dc3dc7dc9a9a35f453c306fc57faf76451bef45889e4ab0abd6d4acfc7967937e7e080f8f3935d47342219fbd3a27e1913f2eecc972e2c11000000000000000000000000000000000000000000000003080b131920'
      },
      {
        'tcId': '17',
        'comment': 'signature with too many hints (causing a buffer overflow)',
        'flags': 'InvalidHintsEncoding',
        'result': 'invalid',
        'msg':
            '0100000000000000000000000000000000000000000000000000000000000000',
        'ctx': '',
        'sig':
            '0d0d1a7af2d4eff6d4af7435a634d28ec5d23595fe7a72cf76d30f1fe16620c64862e4aad54fb78f8ea752b1e43e4e5884d7226840beb36a76f6a9b1b7d50b0faf7b8463f57c66240e06a22f5f3de4fe35c1bc6b5e42ecb1c0758069223e02f42efdbbbfbc87b4c0736141a70e6dee41bed27fcfdcb94f4213a0f99a02beba309a93d343cc932a6fd67fb90d6de7a81101a678e6d47d8b1c8bd67fe386dca360be789555196e2ff8704c175ab60a8bf3c9f3bbae1ee5a128f67467d21fe8a62e5f8ad8127b8d7eb37e43abc963521e79d0f1ed57fa341f743246fe69d97afc9a13824c79f7f3dedd286f3de739158a0900c99d9c8e5603df109c25d993f634582c832a79c7bd8cbf3ba07fc4d9e9ca8c1157434515538285417e6424209173c6dafe54c37e4424de0f25454b1713fdc3e72d01a2acbeab4d7f60d17dcd073c60b0ad5252cfa137c138448c931498f61fdf8f449225b07e7e0fafafb1f274fe5cbaaa136e62362877f643c7c94946075e8928ec47c04ae54d2085f7f2b1ef0e46dfb31b9a19135b6cc9da876dace6f61c2766b463b24c0aac5068714e348dea399986c4e8b8bdb16768e7ab81e9ea13e435f97e35d268bb679071d5b99d0d2f1526833e8624b6e4ff1ba3f5af2b23bce93dc7c2c4370cfbe698a3297005c9fde7af66bce7c9ef68337b04d7681e303a824e00acdae2ee3eb8c3e7507e46d67a4cfcfa9473bfa6334f2170911bf2ea75a3618cac939d11d6a778101e033cad958aecd89feabfa19dc6dc73584917834ed6552966f7bec4546ab24c643db25722b3ba412de04e9195898388d9ce04cdd9343da69ac9b3d3155620dde4052e9e30529904f25dd6233bafd4493b66844c8fa5d831377dc3ff8829114000799801d46586dc2d2059f6bcaa43b899e089b4f3a5ed4e6a7f1df5b8d42fda456a70e10b2ae14630f27e4c7257f5df23ad032c1edde44073585c04c1231e085591771cb64aaf62febedb33df56bc62f4d126cf8be4332ce4965e6e67d0be7871d81dab963c576ad7123bbff510f282bf66c0c1ea04aaa05a7a4d410d0e7b6ed22025dcb6ceac78f377306e973973adcee776ecacaa560dc8008799b306d5e617b2f51159b1e5fe5daf40f8f488f077cc55bbefbe8f5a61c28ae2b1493272dc6a4e34854f73f74c3442d9c302f96b6e721e2956ee0bcdb9999ff36d74b8d4ef036afbdaea5f977da2b94d0aa9136abd6dc26348873090cfe3d4bdda4d962f9382576bbccf8ba227af4ca8e017f65b469d2e3d35132fac40cdf03bf8f6beee66fe9214e1bf684e0aae75e4141d9daa1c77ef409f56424b01acc7ffda11cb9bf64a9aa71b484b49b9ee82dd8178dd4adc91d8d176f83d2cc7516d2195917fc246ebdc0dba4cb5a54ac6169bacbcd79adb72d593fcc3fa289f1e4bffb4612ba7a3318e607b0b27733cc70a2e2b4099056731ecda3212d1719a6902cdd6a05bd70d389da1dd0d0b4f6c4968676fe33c6e32d791c85b16cc9f4289bdd09acadd9f902d9a91f1559bd40eb6b73da7a623048140f73454e4ccb4ad65038109f6eba9fa01b0a3fe1af228e2c4134be136db2b029879e101aa8ab264e554818450734eb5a900497d906e20d36eb3848b092c778054c5ecee767c00185ddea39160e4513be858bfe5c7c7febf97ee8e2b2fb477bfb10c11f3b756c0da1d87e3121ab4454016b36fcd8f6d2633c73d4528221974b3f21ed3d464d47bacaadbb4647320bf0bcde38b0a75b6c3aac8b72d3c2c179417d05858ae4bd72d9c16713f7c116dda3ff8164710d4d14964b33b00b268007f8cde2eacea5108fed77d7bff70273f351b4e160d28d02576dd5f3fc3ab264c5927cddb6f9a81b852d24842bd5db5c5f2d893b2f013fc75426ef2414bad1b845ba7833c88a8ce76fe2644455be2ac1b9d1e31791693fd65f1ce35fee9d17b42b444bf1277f2646a19d76952b3fa3846c3d258f9a1835a709fc21472b0f7de7a729111e850f27f88764b3ab4baaeb6cfc644b9b6a552a61a7286b5af8011ede05845cb9359232f02ad8b3605b00cbbd83069f26b610378055c004a456c7c44606125b7b076b3f955117e03eaa514da82a9650e8b9247902c5048ff776ecaaa5ea57df61d726ff1754d4b1393933599edc49617836ecf78cc7dd45750b666b73150496e3999e339243f5644d5a3e57c6cdef2ea6c967f8bc93c27aa56ba5352666ab6dbccec415f610bcc76879793935df8e594f5c6b80dc0adcea1a1d5854f447604c54dad61cf0ac91d27ef963e6889075163e89cdec0aebf32080efcc58280b705a029511f21d311c1644623f82039e096f7e1d2518928847abd479840b65cf10d15851976e47444d64c6d4425310a3b5efe9b584ce7aa01b1f79d6e3092486f91fe75288736e852c0132561a7616f21b7713ec53f0dc53432f53eb4ad778dbe14664b55553ba342eaf94e9f76320f8f658b4c5173ab938fbbfe20c9987318c1a5104efe41419926218d30b0c97a366e60f6d1240e7f601a1b119df36cda11bdf7fb531a27979c9823efd2a75c70387f0296dc7382f570fe59568afb406a48e7c13bcb40204c92cfe13b3980410b229767a5412a7db82845da135cb6d5b2f9f5b22518b2115dfb02115fa1c4c3177a55f5c194450f0f0a518df7755b0b12eb412f5f6ee2256bb95d2985bdf1257769718de9b4f4281c3eb3407f175c0b43fee6b94b00875dca0983ae763624bc4e84e9a78f778dedef5eb078ee87a34941005c15cf42ee05cafe098005b1770ccce4e59d9d3f6eab9fb2673766d9b70ac11cd6d8b9d00809e58a046d95ff62e78a8e5525af54094c907019ec661600ec2c4ce5337371a1daad0e37f3a5cdd96a3d985456a588b5c1f61f36a33c6444c3b67c445bf95e9035cd4f77191a95a7e4c20715e55dbe43196809123499148a930321e7b2cc7809cf517fc4b2b0b49e57cde4b6aae620fe8cd0b38358685ab80061c1c126a1f3a96ab34fa957236cc6c59ed962b3bb006a1c122da796bf6bcf7dbeb64f4339c63d3a437b5898be19f6ce62024cf9b9c89964569f176fb697430e553a7c0936056183223fdab2f910047ad5e64098a44a2edbfd3007b0b5e4a5d1e6ecb44f137dae2dfc45e96f03e75c900f3f84e2653efded35a3c8b27e310dc361c0740524e52a1bbecce57d59c4913313e62bbb63c95a93512bf09228918bbf921cd5c62b8914b7142d6abf8d632c3ac44ebb6936c638d56cfaa7cee463838a921398acbbcb44bce621bfd81fab34a8ec33810eeb89fbc3cc469990089d2291e1e873b31398f2799b8d62d429b998422ed634bd7a6de8e991ba8492c001fc5df8b0014fda377cbc5ac74e40d50773ab5c2b4d08dfbf3cca590a77f4db0380fe7af822207aaf99c38676327ccd9aad50b2d4db5aedf74b1cdc50c484d455429352ef0aacedcd9792dc26c66081c28ecabc445b6f1f547a24403e18b0468c8881bdc3e82f7bcce254944271c3ba06c80555c8f3d2d051fb6007507eadf8fb991f45c0c9e9ff08838a425a96d72fc20d642c2eef45b4fa43e7b380d8b6648695c0b9440cc66665435ffd3df10fd786f7638e13706f6c5651dfe5f125158ff3d1da84cad23129e11d79d0f95548318b1c794990174daa895e4b984c175136185be534ed6bff9231c215fbf6bd297e24f528cda523d62b44aec15fdfb36281d804625db07567fdb06779325987f69f16f19df737d5f65d1abadfae70a1a4daba5a87e4ea3a09751ece2ec21dd24f719b1f57e795819689c8f2e83beff593735825a1ff8e4e4df9d031dd66120dcba07e6bfbf1b0946b3585a5eb807c1632a75353e8f7b8c4f8ff0af978afe2bec80d3b94917773564d7efd92a79cad26360b599be49bc657b132b25f459d58166110fa626cf1731be419105b4bd235176d60efa939fdd8dc213c695674bca27f161da4514f646f33557aca06189698f2953674ee73be89e3fc4c014877c6bec370ca1fe446686200a94ded3382c4f4bc58cdc12c354a486463959cb91c2ea0ae965f912364c5d98acd40ee312178b479b540875fb2a0164b7134564bf7fabf59add993b08a904452152031a784cbd36e19a47d4c9371e7774d3433fecb5d072d059b01ebd3279ceeba80b356e3628874008d801ed74717c70a93411603f1faa3924414665a95c475ac42de8d616de8be5c00fb90e5ad13079e54d1c7000905b62742ed70555ec406b49cd4aa6ea68342aa7763530b180e4f790475eefe1094426b7de9e0163a4990ea3494909c6c6de6b7462d70c8f2dca3152d81c93a8c184b0c54da7fb604f835df34506731774e6b8f2361586ccc17f35c8e21795ccb68a5cd73355c98a17c9ae35ed22f6c0a36c4da30af96ce7347375144a80dd851fda4971f20e9d6d18878d74803b577af4fa8f34c05b380acbc5282eb63f9345e4dc1f9f0cf8808a204ec789ed31ac9f009790d5c9b7d744ee3b29d911014c12b53ff691fce0ae5d53dfe1c7a367e694fcd2f688d46758ec308f3f9736701dd825153df883c0dc539c9dc3dc7dc9a9a35f453c306fc57faf76451bef45889e4ab0a4a6dbd377996c7cf80e0e7192234475d93f3f813197ea2d3fb112c2e97cceef2000000000000000000000000000000000000000000000003080b1319ff'
      },
      {
        'tcId': '18',
        'comment': 'signature with non-zero padding in hints',
        'flags': 'InvalidHintsEncoding',
        'result': 'invalid',
        'msg':
            '0100000000000000000000000000000000000000000000000000000000000000',
        'ctx': '',
        'sig':
            '0d0d1a7af2d4eff6d4af7435a634d28ec5d23595fe7a72cf76d30f1fe16620c64862e4aad54fb78f8ea752b1e43e4e5884d7226840beb36a76f6a9b1b7d50b0faf7b8463f57c66240e06a22f5f3de4fe35c1bc6b5e42ecb1c0758069223e02f42efdbbbfbc87b4c0736141a70e6dee41bed27fcfdcb94f4213a0f99a02beba309a93d343cc932a6fd67fb90d6de7a81101a678e6d47d8b1c8bd67fe386dca360be789555196e2ff8704c175ab60a8bf3c9f3bbae1ee5a128f67467d21fe8a62e5f8ad8127b8d7eb37e43abc963521e79d0f1ed57fa341f743246fe69d97afc9a13824c79f7f3dedd286f3de739158a0900c99d9c8e5603df109c25d993f634582c832a79c7bd8cbf3ba07fc4d9e9ca8c1157434515538285417e6424209173c6dafe54c37e4424de0f25454b1713fdc3e72d01a2acbeab4d7f60d17dcd073c60b0ad5252cfa137c138448c931498f61fdf8f449225b07e7e0fafafb1f274fe5cbaaa136e62362877f643c7c94946075e8928ec47c04ae54d2085f7f2b1ef0e46dfb31b9a19135b6cc9da876dace6f61c2766b463b24c0aac5068714e348dea399986c4e8b8bdb16768e7ab81e9ea13e435f97e35d268bb679071d5b99d0d2f1526833e8624b6e4ff1ba3f5af2b23bce93dc7c2c4370cfbe698a3297005c9fde7af66bce7c9ef68337b04d7681e303a824e00acdae2ee3eb8c3e7507e46d67a4cfcfa9473bfa6334f2170911bf2ea75a3618cac939d11d6a778101e033cad958aecd89feabfa19dc6dc73584917834ed6552966f7bec4546ab24c643db25722b3ba412de04e9195898388d9ce04cdd9343da69ac9b3d3155620dde4052e9e30529904f25dd6233bafd4493b66844c8fa5d831377dc3ff8829114000799801d46586dc2d2059f6bcaa43b899e089b4f3a5ed4e6a7f1df5b8d42fda456a70e10b2ae14630f27e4c7257f5df23ad032c1edde44073585c04c1231e085591771cb64aaf62febedb33df56bc62f4d126cf8be4332ce4965e6e67d0be7871d81dab963c576ad7123bbff510f282bf66c0c1ea04aaa05a7a4d410d0e7b6ed22025dcb6ceac78f377306e973973adcee776ecacaa560dc8008799b306d5e617b2f51159b1e5fe5daf40f8f488f077cc55bbefbe8f5a61c28ae2b1493272dc6a4e34854f73f74c3442d9c302f96b6e721e2956ee0bcdb9999ff36d74b8d4ef036afbdaea5f977da2b94d0aa9136abd6dc26348873090cfe3d4bdda4d962f9382576bbccf8ba227af4ca8e017f65b469d2e3d35132fac40cdf03bf8f6beee66fe9214e1bf684e0aae75e4141d9daa1c77ef409f56424b01acc7ffda11cb9bf64a9aa71b484b49b9ee82dd8178dd4adc91d8d176f83d2cc7516d2195917fc246ebdc0dba4cb5a54ac6169bacbcd79adb72d593fcc3fa289f1e4bffb4612ba7a3318e607b0b27733cc70a2e2b4099056731ecda3212d1719a6902cdd6a05bd70d389da1dd0d0b4f6c4968676fe33c6e32d791c85b16cc9f4289bdd09acadd9f902d9a91f1559bd40eb6b73da7a623048140f73454e4ccb4ad65038109f6eba9fa01b0a3fe1af228e2c4134be136db2b029879e101aa8ab264e554818450734eb5a900497d906e20d36eb3848b092c778054c5ecee767c00185ddea39160e4513be858bfe5c7c7febf97ee8e2b2fb477bfb10c11f3b756c0da1d87e3121ab4454016b36fcd8f6d2633c73d4528221974b3f21ed3d464d47bacaadbb4647320bf0bcde38b0a75b6c3aac8b72d3c2c179417d05858ae4bd72d9c16713f7c116dda3ff8164710d4d14964b33b00b268007f8cde2eacea5108fed77d7bff70273f351b4e160d28d02576dd5f3fc3ab264c5927cddb6f9a81b852d24842bd5db5c5f2d893b2f013fc75426ef2414bad1b845ba7833c88a8ce76fe2644455be2ac1b9d1e31791693fd65f1ce35fee9d17b42b444bf1277f2646a19d76952b3fa3846c3d258f9a1835a709fc21472b0f7de7a729111e850f27f88764b3ab4baaeb6cfc644b9b6a552a61a7286b5af8011ede05845cb9359232f02ad8b3605b00cbbd83069f26b610378055c004a456c7c44606125b7b076b3f955117e03eaa514da82a9650e8b9247902c5048ff776ecaaa5ea57df61d726ff1754d4b1393933599edc49617836ecf78cc7dd45750b666b73150496e3999e339243f5644d5a3e57c6cdef2ea6c967f8bc93c27aa56ba5352666ab6dbccec415f610bcc76879793935df8e594f5c6b80dc0adcea1a1d5854f447604c54dad61cf0ac91d27ef963e6889075163e89cdec0aebf32080efcc58280b705a029511f21d311c1644623f82039e096f7e1d2518928847abd479840b65cf10d15851976e47444d64c6d4425310a3b5efe9b584ce7aa01b1f79d6e3092486f91fe75288736e852c0132561a7616f21b7713ec53f0dc53432f53eb4ad778dbe14664b55553ba342eaf94e9f76320f8f658b4c5173ab938fbbfe20c9987318c1a5104efe41419926218d30b0c97a366e60f6d1240e7f601a1b119df36cda11bdf7fb531a27979c9823efd2a75c70387f0296dc7382f570fe59568afb406a48e7c13bcb40204c92cfe13b3980410b229767a5412a7db82845da135cb6d5b2f9f5b22518b2115dfb02115fa1c4c3177a55f5c194450f0f0a518df7755b0b12eb412f5f6ee2256bb95d2985bdf1257769718de9b4f4281c3eb3407f175c0b43fee6b94b00875dca0983ae763624bc4e84e9a78f778dedef5eb078ee87a34941005c15cf42ee05cafe098005b1770ccce4e59d9d3f6eab9fb2673766d9b70ac11cd6d8b9d00809e58a046d95ff62e78a8e5525af54094c907019ec661600ec2c4ce5337371a1daad0e37f3a5cdd96a3d985456a588b5c1f61f36a33c6444c3b67c445bf95e9035cd4f77191a95a7e4c20715e55dbe43196809123499148a930321e7b2cc7809cf517fc4b2b0b49e57cde4b6aae620fe8cd0b38358685ab80061c1c126a1f3a96ab34fa957236cc6c59ed962b3bb006a1c122da796bf6bcf7dbeb64f4339c63d3a437b5898be19f6ce62024cf9b9c89964569f176fb697430e553a7c0936056183223fdab2f910047ad5e64098a44a2edbfd3007b0b5e4a5d1e6ecb44f137dae2dfc45e96f03e75c900f3f84e2653efded35a3c8b27e310dc361c0740524e52a1bbecce57d59c4913313e62bbb63c95a93512bf09228918bbf921cd5c62b8914b7142d6abf8d632c3ac44ebb6936c638d56cfaa7cee463838a921398acbbcb44bce621bfd81fab34a8ec33810eeb89fbc3cc469990089d2291e1e873b31398f2799b8d62d429b998422ed634bd7a6de8e991ba8492c001fc5df8b0014fda377cbc5ac74e40d50773ab5c2b4d08dfbf3cca590a77f4db0380fe7af822207aaf99c38676327ccd9aad50b2d4db5aedf74b1cdc50c484d455429352ef0aacedcd9792dc26c66081c28ecabc445b6f1f547a24403e18b0468c8881bdc3e82f7bcce254944271c3ba06c80555c8f3d2d051fb6007507eadf8fb991f45c0c9e9ff08838a425a96d72fc20d642c2eef45b4fa43e7b380d8b6648695c0b9440cc66665435ffd3df10fd786f7638e13706f6c5651dfe5f125158ff3d1da84cad23129e11d79d0f95548318b1c794990174daa895e4b984c175136185be534ed6bff9231c215fbf6bd297e24f528cda523d62b44aec15fdfb36281d804625db07567fdb06779325987f69f16f19df737d5f65d1abadfae70a1a4daba5a87e4ea3a09751ece2ec21dd24f719b1f57e795819689c8f2e83beff593735825a1ff8e4e4df9d031dd66120dcba07e6bfbf1b0946b3585a5eb807c1632a75353e8f7b8c4f8ff0af978afe2bec80d3b94917773564d7efd92a79cad26360b599be49bc657b132b25f459d58166110fa626cf1731be419105b4bd235176d60efa939fdd8dc213c695674bca27f161da4514f646f33557aca06189698f2953674ee73be89e3fc4c014877c6bec370ca1fe446686200a94ded3382c4f4bc58cdc12c354a486463959cb91c2ea0ae965f912364c5d98acd40ee312178b479b540875fb2a0164b7134564bf7fabf59add993b08a904452152031a784cbd36e19a47d4c9371e7774d3433fecb5d072d059b01ebd3279ceeba80b356e3628874008d801ed74717c70a93411603f1faa3924414665a95c475ac42de8d616de8be5c00fb90e5ad13079e54d1c7000905b62742ed70555ec406b49cd4aa6ea68342aa7763530b180e4f790475eefe1094426b7de9e0163a4990ea3494909c6c6de6b7462d70c8f2dca3152d81c93a8c184b0c54da7fb604f835df34506731774e6b8f2361586ccc17f35c8e21795ccb68a5cd73355c98a17c9ae35ed22f6c0a36c4da30af96ce7347375144a80dd851fda4971f20e9d6d18878d74803b577af4fa8f34c05b380acbc5282eb63f9345e4dc1f9f0cf8808a204ec789ed31ac9f009790d5c9b7d744ee3b29d911014c12b53ff691fce0ae5d53dfe1c7a367e694fcd2f688d46758ec308f3f9736701dd825153df883c0dc539c9dc3dc7dc9a9a35f453c306fc57faf76451bef45889e4ab0a4a6dbd377996c7cf80e0e7192234475d93f3f813197ea2d3fb112c2e97cceef22a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a03080b131920'
      },
      {
        'tcId': '19',
        'comment': 'signature with a repeated hint',
        'flags': 'InvalidHintsEncoding',
        'result': 'invalid',
        'msg':
            '0100000000000000000000000000000000000000000000000000000000000000',
        'ctx': '',
        'sig':
            '0d0d1a7af2d4eff6d4af7435a634d28ec5d23595fe7a72cf76d30f1fe16620c64862e4aad54fb78f8ea752b1e43e4e5884d7226840beb36a76f6a9b1b7d50b0faf7b8463f57c66240e06a22f5f3de4fe35c1bc6b5e42ecb1c0758069223e02f42efdbbbfbc87b4c0736141a70e6dee41bed27fcfdcb94f4213a0f99a02beba309a93d343cc932a6fd67fb90d6de7a81101a678e6d47d8b1c8bd67fe386dca360be789555196e2ff8704c175ab60a8bf3c9f3bbae1ee5a128f67467d21fe8a62e5f8ad8127b8d7eb37e43abc963521e79d0f1ed57fa341f743246fe69d97afc9a13824c79f7f3dedd286f3de739158a0900c99d9c8e5603df109c25d993f634582c832a79c7bd8cbf3ba07fc4d9e9ca8c1157434515538285417e6424209173c6dafe54c37e4424de0f25454b1713fdc3e72d01a2acbeab4d7f60d17dcd073c60b0ad5252cfa137c138448c931498f61fdf8f449225b07e7e0fafafb1f274fe5cbaaa136e62362877f643c7c94946075e8928ec47c04ae54d2085f7f2b1ef0e46dfb31b9a19135b6cc9da876dace6f61c2766b463b24c0aac5068714e348dea399986c4e8b8bdb16768e7ab81e9ea13e435f97e35d268bb679071d5b99d0d2f1526833e8624b6e4ff1ba3f5af2b23bce93dc7c2c4370cfbe698a3297005c9fde7af66bce7c9ef68337b04d7681e303a824e00acdae2ee3eb8c3e7507e46d67a4cfcfa9473bfa6334f2170911bf2ea75a3618cac939d11d6a778101e033cad958aecd89feabfa19dc6dc73584917834ed6552966f7bec4546ab24c643db25722b3ba412de04e9195898388d9ce04cdd9343da69ac9b3d3155620dde4052e9e30529904f25dd6233bafd4493b66844c8fa5d831377dc3ff8829114000799801d46586dc2d2059f6bcaa43b899e089b4f3a5ed4e6a7f1df5b8d42fda456a70e10b2ae14630f27e4c7257f5df23ad032c1edde44073585c04c1231e085591771cb64aaf62febedb33df56bc62f4d126cf8be4332ce4965e6e67d0be7871d81dab963c576ad7123bbff510f282bf66c0c1ea04aaa05a7a4d410d0e7b6ed22025dcb6ceac78f377306e973973adcee776ecacaa560dc8008799b306d5e617b2f51159b1e5fe5daf40f8f488f077cc55bbefbe8f5a61c28ae2b1493272dc6a4e34854f73f74c3442d9c302f96b6e721e2956ee0bcdb9999ff36d74b8d4ef036afbdaea5f977da2b94d0aa9136abd6dc26348873090cfe3d4bdda4d962f9382576bbccf8ba227af4ca8e017f65b469d2e3d35132fac40cdf03bf8f6beee66fe9214e1bf684e0aae75e4141d9daa1c77ef409f56424b01acc7ffda11cb9bf64a9aa71b484b49b9ee82dd8178dd4adc91d8d176f83d2cc7516d2195917fc246ebdc0dba4cb5a54ac6169bacbcd79adb72d593fcc3fa289f1e4bffb4612ba7a3318e607b0b27733cc70a2e2b4099056731ecda3212d1719a6902cdd6a05bd70d389da1dd0d0b4f6c4968676fe33c6e32d791c85b16cc9f4289bdd09acadd9f902d9a91f1559bd40eb6b73da7a623048140f73454e4ccb4ad65038109f6eba9fa01b0a3fe1af228e2c4134be136db2b029879e101aa8ab264e554818450734eb5a900497d906e20d36eb3848b092c778054c5ecee767c00185ddea39160e4513be858bfe5c7c7febf97ee8e2b2fb477bfb10c11f3b756c0da1d87e3121ab4454016b36fcd8f6d2633c73d4528221974b3f21ed3d464d47bacaadbb4647320bf0bcde38b0a75b6c3aac8b72d3c2c179417d05858ae4bd72d9c16713f7c116dda3ff8164710d4d14964b33b00b268007f8cde2eacea5108fed77d7bff70273f351b4e160d28d02576dd5f3fc3ab264c5927cddb6f9a81b852d24842bd5db5c5f2d893b2f013fc75426ef2414bad1b845ba7833c88a8ce76fe2644455be2ac1b9d1e31791693fd65f1ce35fee9d17b42b444bf1277f2646a19d76952b3fa3846c3d258f9a1835a709fc21472b0f7de7a729111e850f27f88764b3ab4baaeb6cfc644b9b6a552a61a7286b5af8011ede05845cb9359232f02ad8b3605b00cbbd83069f26b610378055c004a456c7c44606125b7b076b3f955117e03eaa514da82a9650e8b9247902c5048ff776ecaaa5ea57df61d726ff1754d4b1393933599edc49617836ecf78cc7dd45750b666b73150496e3999e339243f5644d5a3e57c6cdef2ea6c967f8bc93c27aa56ba5352666ab6dbccec415f610bcc76879793935df8e594f5c6b80dc0adcea1a1d5854f447604c54dad61cf0ac91d27ef963e6889075163e89cdec0aebf32080efcc58280b705a029511f21d311c1644623f82039e096f7e1d2518928847abd479840b65cf10d15851976e47444d64c6d4425310a3b5efe9b584ce7aa01b1f79d6e3092486f91fe75288736e852c0132561a7616f21b7713ec53f0dc53432f53eb4ad778dbe14664b55553ba342eaf94e9f76320f8f658b4c5173ab938fbbfe20c9987318c1a5104efe41419926218d30b0c97a366e60f6d1240e7f601a1b119df36cda11bdf7fb531a27979c9823efd2a75c70387f0296dc7382f570fe59568afb406a48e7c13bcb40204c92cfe13b3980410b229767a5412a7db82845da135cb6d5b2f9f5b22518b2115dfb02115fa1c4c3177a55f5c194450f0f0a518df7755b0b12eb412f5f6ee2256bb95d2985bdf1257769718de9b4f4281c3eb3407f175c0b43fee6b94b00875dca0983ae763624bc4e84e9a78f778dedef5eb078ee87a34941005c15cf42ee05cafe098005b1770ccce4e59d9d3f6eab9fb2673766d9b70ac11cd6d8b9d00809e58a046d95ff62e78a8e5525af54094c907019ec661600ec2c4ce5337371a1daad0e37f3a5cdd96a3d985456a588b5c1f61f36a33c6444c3b67c445bf95e9035cd4f77191a95a7e4c20715e55dbe43196809123499148a930321e7b2cc7809cf517fc4b2b0b49e57cde4b6aae620fe8cd0b38358685ab80061c1c126a1f3a96ab34fa957236cc6c59ed962b3bb006a1c122da796bf6bcf7dbeb64f4339c63d3a437b5898be19f6ce62024cf9b9c89964569f176fb697430e553a7c0936056183223fdab2f910047ad5e64098a44a2edbfd3007b0b5e4a5d1e6ecb44f137dae2dfc45e96f03e75c900f3f84e2653efded35a3c8b27e310dc361c0740524e52a1bbecce57d59c4913313e62bbb63c95a93512bf09228918bbf921cd5c62b8914b7142d6abf8d632c3ac44ebb6936c638d56cfaa7cee463838a921398acbbcb44bce621bfd81fab34a8ec33810eeb89fbc3cc469990089d2291e1e873b31398f2799b8d62d429b998422ed634bd7a6de8e991ba8492c001fc5df8b0014fda377cbc5ac74e40d50773ab5c2b4d08dfbf3cca590a77f4db0380fe7af822207aaf99c38676327ccd9aad50b2d4db5aedf74b1cdc50c484d455429352ef0aacedcd9792dc26c66081c28ecabc445b6f1f547a24403e18b0468c8881bdc3e82f7bcce254944271c3ba06c80555c8f3d2d051fb6007507eadf8fb991f45c0c9e9ff08838a425a96d72fc20d642c2eef45b4fa43e7b380d8b6648695c0b9440cc66665435ffd3df10fd786f7638e13706f6c5651dfe5f125158ff3d1da84cad23129e11d79d0f95548318b1c794990174daa895e4b984c175136185be534ed6bff9231c215fbf6bd297e24f528cda523d62b44aec15fdfb36281d804625db07567fdb06779325987f69f16f19df737d5f65d1abadfae70a1a4daba5a87e4ea3a09751ece2ec21dd24f719b1f57e795819689c8f2e83beff593735825a1ff8e4e4df9d031dd66120dcba07e6bfbf1b0946b3585a5eb807c1632a75353e8f7b8c4f8ff0af978afe2bec80d3b94917773564d7efd92a79cad26360b599be49bc657b132b25f459d58166110fa626cf1731be419105b4bd235176d60efa939fdd8dc213c695674bca27f161da4514f646f33557aca06189698f2953674ee73be89e3fc4c014877c6bec370ca1fe446686200a94ded3382c4f4bc58cdc12c354a486463959cb91c2ea0ae965f912364c5d98acd40ee312178b479b540875fb2a0164b7134564bf7fabf59add993b08a904452152031a784cbd36e19a47d4c9371e7774d3433fecb5d072d059b01ebd3279ceeba80b356e3628874008d801ed74717c70a93411603f1faa3924414665a95c475ac42de8d616de8be5c00fb90e5ad13079e54d1c7000905b62742ed70555ec406b49cd4aa6ea68342aa7763530b180e4f790475eefe1094426b7de9e0163a4990ea3494909c6c6de6b7462d70c8f2dca3152d81c93a8c184b0c54da7fb604f835df34506731774e6b8f2361586ccc17f35c8e21795ccb68a5cd73355c98a17c9ae35ed22f6c0a36c4da30af96ce7347375144a80dd851fda4971f20e9d6d18878d74803b577af4fa8f34c05b380acbc5282eb63f9345e4dc1f9f0cf8808a204ec789ed31ac9f009790d5c9b7d744ee3b29d911014c12b53ff691fce0ae5d53dfe1c7a367e694fcd2f688d46758ec308f3f9736701dd825153df883c0dc539c9dc3dc7dc9a9a35f453c306fc57faf76451bef45889e4ab0a4a4a6dbd377996c7cf80e0e7192234475d93f3f813197ea2d3fb112c2e97cceef20000000000000000000000000000000000000000000004090c141a21'
      },
      {
        'tcId': '20',
        'comment': 'signature with omega+1 hints (causing a buffer overflow)',
        'flags': 'InvalidHintsEncoding',
        'result': 'invalid',
        'msg':
            'c806000000000000000000000000000000000000000000000000000000000000',
        'ctx': '',
        'sig':
            'cbb10acfc660a8f47b48c09a8ad95ebdf7d5699a417096887ddd70508e82d3a49a69ee8c0a2aaa6d89ac126675f6c955ba4b8f234ffbd6fc0bdfa6bb95cafceb72c1b047fbedbbb192a571cac9398e9c19909852709697bc3def2d3583aa7874d032d6b1d36d681535833ce378a7be08b43998c887cbde0b6a8ab0948a5506d59f604ec85ae84bf72eb1d36769c5f2eca3b38ea6917edd02d28840f0cab3f110b027cd877f92e59b0328163587e4606707b39f16e5140a7156193ead8076d084aeec93268cef5b9ee0756e0069d0e9fadad1b1ef71bb49ecd95da70d3411ab40931c0c30a2c4a3a8d87de2040ac64df2202b2533c4be396f9e0e9d383f3573982cf7e05b67cf6f53d15454f48aa1825b22ad9dc9ef1ce6db827bd0059295c2409d1e5b75fe6387c795bfe22f6528825570dfd8d58fdd90e609e59de312e7ad90e1dfb1b302c90d1c71c4a5b5c0034a0c8b8a18de6fee029ccba1bffbebdf3ff82d99ccc329982a8f04f0cf7857c0826a6c7a9505da3c705f7c8913ffb099269d8e3eb679685f22450fcc969de7e743af0280d40c2861743d56bb92c992b566df7a29c375d836b38a8a6e3f89102735e51f4c65861bde29b6d692375e9e5344ec26d32ab5d1247225e7ffefc6226093289d0c6a8655d9ed7eb5a845bc6b4782d4cec07961ced24be1b829f57a05eb93b18adb5a18aa5d72cecd2c6592614868a845b6cbff9b876e544c5208b3097efadd383ce2ad971c252d67c6a9f2ed3faffbf845164de52bd195c2b2d3df673cf6d9b2690aa7e4050cfe404da6faec1fafaeb4b9064169af0d46bb30b55c80b655f0d6472ded24c802af74d014a14dad2fd88941747ee0097de87d85191584d8c4b051aec8653373ae2a1c2cc16c354a709118633f1367838e491b11213531bb0c3bf6170825cdd94d44ef09de2bfba62c7373b479d64bb45141e130c9de3b0f794b40bdf3bdc0f6fbfa17cecf021586a914422e83f06debd5d02ad2bd64263abe226d43c247f42f36d2d47ed550dca03ab844048a0c96e725c249527c60b866063b9b6b4a1a51f7ced09ca394dd01b784a30ec3477bdadfea46f34d376603c4da1f07a80bac5ae436baab3592ea9f9f3b6bcefa27dab57584505dc661c24a89612d29012d3dc9432191eabe5a30ebfab94ed93fef419759ef42462edd662d3c8137d13c530b489340892a4cec72783f0c7c788a24d43c331b3a63d75951e4fd84ac251df2dd183569fc031498c0ee826debbec605ec230fc1e49eab7ebeea6767181cc3b47f1dc7dddd058c51ffe0f87e6648a5bdbca0c0686daf6bafe5d158eb7de470adf4228c24ea70d8946573117bc19c8f25f851edbdf4fb1d69500501f9ec5f1c488c781ca8041a8767dfd9275b8dda148c468104b8ac60fffae510b4b0d31c9699d8d58eb441b3d6702d153b0702d81b41cdcc1e8943d0d5147c737e85af4f014bfb2908488372ba716129d63aa66ac8c02f91d48603763fb05053abb58e299d1cc9f01bfa7222c4bb37f6c69ac41743763a0b1b416227dad58f6f292ad13b7b42987f1d95921f997bd3aabc6158fecffdb3ec953b77f37effbc754cd16c22915dea3b800692e7975d4fcfec46c4e213e53128876495bdd1e5fa1a55e21a31d9704c9b08a43fec1193bc8ad23d3047060eacb17ea591a49aba6535c1caac0bb98d73ac36d19d84e6e42a8e85601f6376d1c7e65eb0505d7948b439fe34f4abb99c4e759427bcd100521263c181297c131f22d948555ebb2b229c81e7a00bcdc3633fb9d4e7b478f92f369e3a3a9db10cbc76be2e7a2932aa610002f128145ccb01716f1aaf5bf0959c4dab108353185dfc4e77d4aaf3f4e0c69caa0a1de7a2ca9edcbaf390861c486992c3bb02aa1c9b5c6a6a22c4e49f50d5e771adab52d693e8c2bf9af298ebf64400ab408c365f1a5beda25f8e1d2d6b708c63f5f1f667061ffb735960016dc393dbe7fec2a7b46dc4911bd46b06e222f530bf997b1e31db8aacd7f80a267549c6ae8b600eee5fbbe2c764634dba1d473ce148af811a7ef2b2a42b975ff5de88819230a59b5d903296597cea937affbf552b80f845c2a388a08bd4a4002efbf48ff70dca76c101d0b74b95b758b9521d98b8974f889eec2c3d79d9ccf6ca262f736de6e3ca93a551b8d2c5fb8b73e944bd05e62503cbe7cda823547d7446a8a4616becefbc8e558a4de3d62ba91486bf4033d4491642790be60ddca75eb5a68fb36b0c6ad4e70364b077ab8fe7b305caf7c70061aa8b466020845363257badc2da8861cccc504aa0bee7c48f9ba403350d4d46529b08e41d30af6f69b7fdb6fbec8ab6ea3e4eb0dd8c7e3a77de8ab47610e7ebebd9f5015bc7b7876c5fa0b891a0fe4015827012f10260943c08f389aa67891f0af67d5e71742bd852dd1160a9df66da04827cbdf3de6a1eb8e4e24bd2b1dc680a1073807795a2e9ebea30cee0bf6479494b7f5211e233f2844a663a00155ed9482943132d9fa0c966cda5f1f64eb96e456053342027d14eb3c70062c0db2094d693fec31d06241d886b9dd9ff13584a47a7b843757a75a6e28aab82caeb3ef256c70a17a6180dd890a8e6f4c6b96711daf9f799b113d87f6bcbd56baee9dda09f6f67fc1b1e1e64fcba8497b20339540cbf7ced0e21a554c35e257ab64cf4761d12dfb457dd9bf2f5ae9701d87c8d5c367b047f378556708645684ef9e58eadb8ee3e4b97a86292bd9ad8acef3a3a9aaf0f2039be4640a953b2cd8b19fd5d469cc1328443c4c0ac481f98997f359fd561e11ed2f03f123302c8ef74c60839025e11997f82988dc3448ece0640473a1738551a4f7e68afc84c45cd92583950da4a8b5a043fac1dfb1343b0a1f706a1e5e8492467bbd1924fc3d430978bea871ef59062cd29e2ad44becc9caad78b5dc3c49e38b8b26de0d957e8e73699e5d2f5281108aa37f03b12d5bd50d904f0caf4f4dcc74adcac837ee04dd21f199fc42ab39fe6229002ac48dc4a60fc35eaa653c30bd275b4ab7d32a5e4d09533e7a3dc0e826d8c812ebadde3ec7eb3987c17ef2fb00fc1b6ac82d650f56646e9a11ab2e097e0697954f252a7a9a390559b79ec5d38da9e5b0b6f027c158643837a1d4ec93b50ba3de8296e022463c6424ab47561950e8122637dc682ddabc523780323049b1ff5949394844856b95e06307ef3362b8481ac2ede882a2e91299433d18513038cf205ffe1687e8fb011dd40864b602602fcb8391d81e05f6bfe5f09bc5055b2696f32a771321b30cb79fd0b66a2cb0a5208c4797eefbd81e27a67a6a0bb39c309a71557c78441d76b3fe7ac00956c184e9646984ffb2751f61f72382842ad62a032b8de6e2317cc2f2d193ef498a133badef5b1869d85edd1f94a4f458cf21f0b80c3f2ecde7ca19a0fc7c7f7a8986bd023a02a61ec667c0c709b1f89ea5ec07785d72a1f2169a1b5b1522d8292ef30a677662080c91fa774f28ee40aaee0f8afea96bc7d858eef054b93f3deb604c5f9929b1a5092f68a67462ae7fc60c11cf29ca950df68d4060edae6fe254160525fe2466a9b97144e8401b230560ff5b3ae53322905c8d7794d2d4d63ce55eca3c1ca0dc97df11fff1adae8d065e3943bc8b1a20ed1493569c8f730b1adf11001a3cc9cf23d5919a4725069fc58eb1f46415a57f668a2d5a584ee41dcf1423869922f78e7292a846c3bc2fb81ce36da0526967590aa548a5a291f5eb69e67391b0e257bed22095999a70b2d8c6d39f23551bb25c94584da70150dd01e1d3d5bf26809059d713368f7ff0fc3c8657c3c98871b27ef04a958e8d8ce255d831c28e8d7a72b74adb806df346cd6342ac6b4de114c08acf7b9167505aab8d6b5742c0539252ffc531046998990c727f9d914f9426bb024af1e32bac4ba5d1072e50adfdb49feaf9472f82f74459a660963e857ca46db64d945d19d6a3f667dbcb253c28ff5e79ad9ac6c9e11012db47663bf69e1be7e1f829920144d0e8bebf9557333bf94d8707b98165a2fcc7dce2460c5bb5966d57e535b234536c430b540c32bc6473f7b5994d4cc40633fe5f3ca0e6ac7d1e65c55bc15bbf643a97a346e6abb500e439a014af2592298572cd408c14050656933d4b9c74d45864ad3d48bfd0c7be151c82dd7543690e09a4c450059d703461192ee3e9823dfc6a047493302256df5e5f59b820614547ea328e78250730ea608191685ae747d323a9c60b2c470a724d1fea2f789263a8683873bb81ee692fd1c26110118bcb69cb7880437f251fa8338e4378e34434edce0defb0f0049b44572402e71dad5f56b63f774aa435ef79883339fbcdf52bb6a9463f4fefdb94d3e151552792403f6997c160727023a9ded4bb38dd34b4a54a373ca403720be4703d9fc3d1fb1b7883f58cf0d875871e6be474631ccf3e209d3d4beb5a6ae2815559b706bf583fec48ee1c0e95e66054bd7ac2479d1d773dc4e36e526ed70ebb02e74d1726fc9b5167c4496eddb822edef41994e84ae1172c1abe3b31c800c1baa04c71b4074634be600166026e1bedb081d3a632641a9e77766e579c3236741b3d4448576498c6c8f20439657eed16767a8b8d929ba3abb9c3d0181e2e3d4e606a7ba0050d1f262e67a7d0e4181f85a0b5b7bfc3c7e4fcfd080d19222b38'
      }
    ]
  },
  {
    'set': '65',
    'publicKey':
        '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000',
    'tests': [
      {
        'tcId': '73',
        'comment': 'public key with t1 component set to zero',
        'flags': 'ValidSignature ZeroPublicKey',
        'result': 'valid',
        'msg': '48656c6c6f20776f726c64',
        'ctx': '',
        'sig':
            '0a4133248382bb1fe24046be1eb9fade39090c9428222eeb9ac835c76ce6baa4c40121b2778514c711ac2981d174a16b000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
      }
    ]
  },
  {
    'set': '65',
    'publicKey':
        'f5408337d0fee65c28851226a5fa81b58464632c78e2a9bef70d330f2e3a5f74d9cf676aedd1067c91a5dd5d4edc46f868a93ffec9f44e254e44f682a153aeadf228e8db7c5fcfed30cc3408e261ab896876bee56660d2a7c1d7eac20c5754255206a178f7156295065ce7876f90c48f44bc37f3a00e32eefd3a4bb1e298fe283d106eaef92a33a594253a2a0790976a1d04636f8672d28c06c852ea8bb43b84bff512996e7616963d5b9a2906466a152c7ea9be178be35405683b44367af85d2daad87630c1e21ba5490154f0141780f5ed0407cb0b975dd56d5930f9b26413b843b83f3693304b0038bd3e4bb398868060ea18c9c67099376470a50deb052e4056743fbcdf0341b192663bd1c21ba3b3d5666e0d0e29c4e1ed0759ab0bd9d1d355011b94e0ff0c049b03ddb7138640667144fcacd7265f55a07e5387f1abd30c037cf14d436aa855f827049215440d8007f61460500d943f57ffb6bfee6fedd2fcec52882d7d8da1aab29e892c8beac3df3234b4a7d2eca3a45c6623c52bbdd07c1c94314b706988a52029f8f8b06e874b741d72926652c78c6ace2cfd8864eadb2e4b39cafe6e03e4edbafa2747db9bc42f92af8b031e3e380846b1bfd15ade88c285d6a6fffe91eafc8b17de6cbc68575f323cc09fc20e49e8efd76f9568bec486b78df4245428d8d0d5f53873e11de65fda4c770b521a8c67f5c51d48cc26358954514447881fd9a42e5891dac7e1db5249d7861b322111e5fb929bee9ff5e9d5a2667ba93e63fc03040d2e82648f89e89dec1d1d2dfb9efeceb7940f7dcbebeb5a239cc1c54d8f7d52cba220d0634e15df46a58280bc5a48840bd39274cfde150f9ad9a40f6398d715350925f0e0501944409f32331a362bdaaafb3d8ce71c964332d6afb7e684f99951246d88081c86744ae68133f22c53a4b5ae258f230a98491d2d43a79a6d0f4d54a3b62013965ac7c82d0507125a38a0277f81cbc1d46cef2a131c6f51b88ec0baae0c82a6a0e72831cb06f9116cff5111d597e01057d32805a008f52c9aec3311139bfb35982789ff83bdd0c31e9f1080e8ed8eb99fde66bafb29e3357389fe3785b60c78e229ef073e1b65e34d848bd4d8a4f251551e2d38d2546afbc205d3c6dab34d2b962b1afb44f1d22fc10c6744fcd6b636afd3cb414b16c2e0d708fe9f51ff19120bde693b028b6d1e6dbe37b4b8b3bc7c6f7a842701603869d3ded572500f085502efc8d3cc62b30e5cdbcb5e86d9c0d42973bf755df539cc0aea58f9148386db67bd2bf70cd12ccd96d5c66fb271416b772465228dc44b079178f9b766370b66a79b871faca246ca6f8f63be9f0668297ac446cad5cf4a83318b1b00ecbd283f0eecee60a9a37a27abdbdbe382e307970002837dfc0bd3934ebd008918fd4bd383c02c9d37f694996e989a49075767ebc4a2981ef5275455e026cb0bd70946cdd1fadaf251381d324f9efbb860d1b280c29685bab97d010676273b45cca12ac3966aae342c84e2357eccf252577743b8787967b40b07ef2d3d9e6c1a3bcb059cba0fdb7f0d4f815c242b8e14acd3375e608e9230ba3cf8718f43882a3e1e661a2bbe81830d34741f33473e263b3790abe67acf29f5df44865b2ffbc96975fd62738a64112deda5a2534fb0a23b3b3024df986391badf9041c593c313a7ca1e1fcffcb65b07b9a99337b4a4acf616cbe1553eb9541f38aa6247342905995233a28172ca13396b2a9662970120f82b92a213f43de7a232ccca3268265c9ce042d50915430a6c455f32277da42f9962fb9163b623231ebc080fa7b8e9f9021fcf85b98f9c483e4d2226b9326a5bcb2e7449ef029ae142d3a0f0c28bd4f7e9c51a12e1336f24dfacbc3f808a8f7dd683027bc948763b808fb0037394b8b41bc9b2ec7887e67584e03d11b15ca203b2bcb43f8881638c4e4eee7f846d09c7f89b7739df22b2c3acc235032ba8f7ae27b5b9d25733143e80a4cdde6770719c1e66ec2ce683612233e88fafff84c0745a98aa1254c8219c6c556348c2b5d1beeb61532d6bf7bde153271dc647460beb65fe0055b33fd6480dcbb9d7d471952cfa5be260c39721a8c5c89b9e966ae2dc9036451ec9f2c49433b2225e13f23e20c2bfba81a7b3a555883449238f7d48213e9f10ce19e76f1bdcfc73ee5524bd7d8be0a4b46784e238233c04fb99383ec7726f9717e1179dd14fba9ad6c2ebd1699f0ab0e57e6cad23875b029e89cfda06f51266ecd2eed4edafb51e82f2a506d57ba74da611774ca5fa2fff4a976519de425885e7d09219cf815b1767d4fc5a72c18918991a285086a6a766614a4d245387da50f28dd778fb33ab88c0918feba3768c55bb1f07aec33cfeed33d6faa4d34fd7227b365533c1e67dbc89f0b20195cf1cbd480d333ade1c9bb28308085b72ced430268c1492a27050c43668adc9cf8b8509447cfcd3c8f8d8eb554f704101786aa9ebca86991d250776a37a1f56fbf7d08e591f978da49c3870625879f70e2418aec5cba32fa8c346fa9038baebc35ad0068a4d03537aee14c2e71570a87490377fa8dd66f995aa044a522f0c7025a7ab2dd5ad30a64268dc112b7f9fa156df64d631f55f1d6edc55cec570a9c7372e29e02c8d4867bae249431dcf6ed2794a0183f0f7501201feca4a81d334c642fc8d38e9a90fa77429665e09e214797dfa455ff47c4f219d3a2cb0176bc2236455123c1c5da714ad29d580fb194f87173a18dc',
    'tests': [
      {
        'tcId': '138',
        'comment': 'index 0 is exactly gamma1 - tau*eta',
        'flags': 'InfinityNormViolation BoundaryCondition',
        'result': 'invalid',
        'msg':
            '496620796f752063616e2072656164207468697320796f75206b6e6f7720686f7720746f20686578206465636f6465',
        'ctx': '',
        'sig':
            '17198d5817aa13eafa93344d5497c6ab86cf34f230c838d37408c903de62d4f10d91372fc79b5abe01a0431d523389d3c40070e2821b1f0e30d6ce7b01e8954ce7a529684d32975841d6e0e7901b6aa915d3c78b9b17ca2e639de8733afd0e542f8980007ec0a23d307d17ee5dced7c4be180df3d5d75352b9abce7a1e2c367b9d22c65e22ee7a66b412b8f1c7609728cafa6fcc3e65565a028720027e2f49abbad19aa5540ceb2e8ba310300b41334bc082c422211397b1b4c78ac7a36bb16aad2300df9dc6d8adc50dea91abee764fd39288696a8d6332fa369b36cf76c0d4c41658e90364c097c524ca820bbf43b946e9d5d8fad275bb17254d600eb47990c74cada004fadbfdebc2d1110feefa1b01375bf74d66b6e0e566e11bca4e8640c675da3c3299636f674ed74b5647e15519884149c03d11b9edb208c0e6c9de35635d0aa339623f9c361ed70cb96753b3058f96c734eac4d32130844dd0a2b771f3c757a981f744ad597bf4bf92fb2e939b7c44ea9cdf0beadfc63b30a1943fa62f2c75c9ec3dc4d9f35ee11b91ef12b215b477e889c5da83a2633964a81438df8094d40253ba85d2949fee741b0dfafcec4fa51d5a180e8d2a9001114a2e2b61a4e446f5df1b2145551cbbec34e741d047e9a7a2dea6677c88de8399603e8eaf00bf3364636b15a8e908a3a86e602f2c0193a8f15c78fc33a73f74ff29f3db182497d8fcdf1cdb3e80212a374f8e6be06c5a984bc8919209090468f0aa891097c510e10193da931644990756165123d815cb8f986fac3b1a47699252ccb3f454914fb0bb1ff8860415ccfd1803a0cd11a873d89f113a3d688b6d385ca66c641c039afc090fbef8486acf5c8b97a13f37e5597b072dea1f1368d43544847ceab22d7574bfd7931f63ed85341ca892693d229742ac14ab196971b7798819a800f81fd8a8f9a68e82d0055d93166c22328be773dd466d9f3f77ee1f621e1899f3c584c643bcd2c4eb6b90523f28f72c40907abefee15a52f766c78288d3d052bc2cfecab08e7d32e76411f2ef30bc28298be7ecdcfb11368ab4523655f5ef5a67427b063dd66491f1d7e8a6e3427665f812d79742e339e2cd2e8dfc02361d2173a8b223cdd533f8e125b680ea1af8567c686deeeb0c342acf569229f19b39bb3994ffc332d35140e1ec7758d01fa87895d3aac9d1699416e63e166988e610d2bfe4f97dd78a419db14e21966e133b65701438ec15e590084162419397006429988c54269727d3b381426e14a47cde67fe0dd6aa9c21d387df2b3f19b8823e5c9fe036b9f21cc1e09cb3ddc84d4e36a7723c400520ef68c35b5126ce1ac8651e281532d1c7afb6f89e5bc164bc32ccef5c8ff1cbda8b6eb55d746fbe3f5399848cf34838bd9974bf178bd5b1381a6d1097e730c0a6a56c1d0769a74e297204f281c8510dc4fadb19b49dd166340521a0a0db663dfed4835c57cbc472b8913c9a0e2302a238f767c2ad9ea9a6b4fcab9eef823fc3badbd2659279c56429d305a6807467869849cef6b3e22f666be5d39adf0023f72323e91a8c978dee4640fa62cdd144db434d7b33b0d12afa2285aefc6440472f0ea68f43351713c173dd0abc476692740ea14906f0a9439b5b5d364354ed9c5ac749317d2c6d087deba65b91ca866597a87f0fca6316866f8e267009c885348928e5c3f13f58e568c30a5f12d8904e614a5bf53df2ec93c43e55a1b2cf3c4c85e1031178087b51acb87146a8c8b1f9623b3ddc1a9dca19e7463f76c6f3df58219054d55723f93673ad05ccfb3fc9eef77c58aa823adfad492375c4aef6a2662987d46d1e83849b19def8ccce3b85d25bd71e45d9acab83b033c255aa7daa521d4bdf1d00253455a859d83354c48c99564681d1a97ab6142e2bbfed826ce6b6fc772685ed83eb57439dafcb9bedbc54204f797554d7809860cc43ebdc9046724e1f73b94522c86e4ce7c27b151669f518c993f1245da1a2584b5a12e1ab96a1f76c3e0a84c578a05790f4dda582a948e638360dd8bdfdd63bd003da67cd52d68c853bd63b114db644bde9b34bc8436c2a57535dced0cb9b57adf53009be4a5860a9428f5c4fa61b923abac9494c1eda6859dcb1eef685f01e5f8c71d4178367dcb50b2475cc7a2e24df9e644bb0379f42df5771dccccae53fbaa4f1496cfda6235972660d119556cbb4e0dd19b967af33bae70e5057cd7c944a5db8d73319157e260f3099a2c5eb8e799db578bad1de6deb4db7d36ffbad96889c11288f21d389204cb42632ce8e605d2f6d371f2d1812e291fa79615ded4323f14d589b449cd32a8ae67a8ab53e2b6513e8fd88cbcad9d9cf604aabb1a53b7900c224da5756e9b875e86ed3e2e11b50078978c99a5509c7dd8644616e0e10d502b0e2b726e6a5410b88b0cbd9ea97b23ac8a83100dc26dccd75a0a96f0939ed9826f00f1affe39d91a03728fafd249b4dac3093d9230a468f1b108660809f21233aec363b63274e40e503ae70b265b2ee1c45204e78730f91ae769bcae39ecf4b3251b78b7100b2c1deb3fd416b8fc2403a3b1ac3c1381620e59e992b887bfbcfe88b6e2a77f192f64b756bca3899e56264f13397cc798d96785e311577b9b0b931e5944742c2d987931c9b16f216f36ef0284e048c77e73935c39d53021497cd2d31bc23824d1e4c26f4b56ca87f4b261540db60fe8a5d86a6eadde9c4b094714ad8705b11c84fa6d309176ab05bc7859d1181b16c75966e94c5e93559ffe59afc1ea4198d2075228ba2e4fd987dde74203868f859de5de279a6e05fb49f42700aa220254d53ee5cd9aa9c73bc4967f7dc1351dcb511f64ec49737fc0c45ac02ba839eec3b070b276e5861a597c72218c56c77d98b7dc1a0aef2353c6016437cc7c94bcd8d8941f71102ea6a85d09e27e78fd4f23a328315d16baa101d24c7aca50cba8cd90532c67e5aea4f697d5cf3447e781f49e0fcd09b21b8d7b7b928712cd34880896c3db761e925e4c3f5a9037117fac65bb69aff720eb8fe41cb5be7365852664375207e542ca9300932821346b01a8c5ae4c49efe5af78e17491c9504a9c84a54ac1d2e98e0024631d4907650a48c0d1771883dd19e89c908af6b64afff17fa425548dbf934c5d0824b46324d46f8d6c3796e56220eab07f5e6b9357bb11c2223a431b93851a0137f06b946c854dbac82f99a07cc76409d033111165d89d55939edfc4da034e1545904b908871c07e568d944c856415422d2f1d15aa1cfc8037e2d23db3169a534097bdd2a1afe02ac55d347453b2a6ef6cc1c6640b8f0a27c50f52e42c99fd6ec0a0c8d0e035ac80da501675f16ad77c48d0ab101c40de18bff1cd86620f3b914cf95c50aeaf0daad0b39f2a9ce93df04e5652c829b6c4ec17e3074f4db651d66989721015aa611406bfd225e1103cce5e01f67c10f4f3bb3669261e158b3e00d8498e6551fba6c2278fb73697bfda60727b6d578966a6dc154d0e26cffe47640a8ef3f06c4b0b15db7dd810835789fc226654fa2d82c9cc4311c833f656fcd809cbf638425643c03c8deda9bf3d3ed39ed42b90d8200e4726bb6a4d8f9ca1345b8809e82f935d025b47ea08651e4562187ea6d66576bb58bc876de8d4cfec606e4c662e86ef9a7617ff092859a5223747661a8be911f8e48e34c391ba8756f3d7e808a425989ecb246f28530be3b133ce8211935a28bdd2189649c07a6bfb41189e7988533f9dfb76c80de5874fcef7e5c320df173b5b30bcf6d81dc87aaab76dfccbf3207bcbd7c3c5910fb3deb660fd5c425c26cca2b011f3b5d2a3b8277fa23338afc3241da05f6d8402bd85d685e55bf7ad8f9a2684886d6717fc995047fb4f34225bcc4883de6d0e8c53102367a53a858705ca8641a24138ab930345a2e0fb7c3fb43a7f7957888f31352a441f0bcc04f2a551f6e1a900da8dfd89ae10ba14e1df5aeebdd8ca6442128b6f94f1f6ed4117972d9bfb8265290585918b78934b0824e2935f43f5ec823ebc065f87589320dc0a009a97b24fcf02edc1d30aff80f55674c3f6d9e30048546bff91b94c61f5b39ece344f30e15937c0b538899761601ad1dc2a1461914dc70bcdaa9ef58342ef0526b097a36dfed9634967fcd60f4780b2303404b50d1b03529f19f851dee5f123544671b509f00efc454ee15c7337845f5d6e915cc1063d90a9d252274cfd23bd24bf7c23864177063b27775cb471f934cacbcaa4a79dcdc5d84ea4d7d19c2d650cc03650ab45f87ca90d97a8b9d9824226544b532c897c57dedc3f7856b08b9ae7f485052094235ef5ad68e6631d5dd2bac7c86105d4d8a7d386f795b28513623dcbb93c1da8eb33a0c62cf883066f045697f447cbb5b6ea8aa92cbc1ade8dee32e5c101cb2477acb92fc562285beb87bcdcef6cfbec6c1bf12c056ab07cf346898e29d8ab2b09a5f9da498abf1ee2dfba3a2c2002c7dbcd601543f27085c4b852c9a49ae67a4fe2cf18ffffb1eb51c16325ef627e0ead94f495fddfc8c9d6a3cd46430df3c3b1728612a25262dc10ca91eb4d02dadedf17614e5d0f807bd45d579e76528680b13505e9faac0c4c90b2c4256595b708ba6b9d56d87c7eff55ca6b5b7bfd0e40a0b1721304396c8d6000000000000000000000000020b161b222b'
      },
      {
        'tcId': '139',
        'comment': 'index 255 is exactly -(gamma1 - tau*eta)',
        'flags': 'InfinityNormViolation BoundaryCondition',
        'result': 'invalid',
        'msg':
            '496620796f752063616e2072656164207468697320796f75206b6e6f7720686f7720746f20686578206465636f6465',
        'ctx': '',
        'sig':
            '7b33bd3606cef3aa67e5b1b94fd3bd7f01953d2369f7e2b99712c196dc26629a1fde5404aa87f7dddabecec41b6322313c2ea4b3ed7270184b5d11f87b2364063dbe501b0da5493e3114abb75f3bd8ac5c17b117ea448b31fbc4a45c3c6fb61f89e398873161f3d4891ac6a641a7d713c86f206c800438a2031e8abe990ac6e2d09f26a9507a237700645fb3fc77004ccce38f7fb9c2f9f85fc8d960426814749a4a500ed356f1e156ee9b9118cdd3a8011762f3f98341936e00f6613d6de5bbc25654d761dc550734b66dc6fca47a8a01a41d6864372c457f45ed224cf69e4d7a838ba5487597d0b7315534d28e15e35162864c8973b170f7e68e255575284590b472565eb6ccd3c8b607f37c4649fddcd102a54ffe79c6d2b59e3ac86788fdf7281f5759936577b3fbeacd948a067725970886c2a38bff001969dc4422480619b8587a08df8a638c9a14d10fe294479b2adeff0d93f13d59795962eb7f43175b5db1a661a32a7ed88c26897f6e8896b2388a7cfe78be5e179eab4ff26bb554ef07b25422352f2933bacb72c105bd872afa6ed958b08629301ad02d1bd77d44fe1ee9701eaa74076f551d968b7d9ff21aa9dd709492372933305756190eb4d1726597337c5fd3df599d3972957d12fced8ccffbf5e3e5505d3500cb50e58e9de1b69b9add56a270c92261ee334f297f53789b41ef593660b134a4fcde6f922b4a197346f73f7a85a1f67ac0c76188e016864caa36bc03e286b6d0fda165536ef66fad90745aa97e72e546157e97b1113a5df3c7c7507cbe46c509143b7d2fa1465caf9e9f62e4f008d6437ba7e0ce48e6a6d9a3c73f47743915dd3acf8c6262c6d36c5f4a76701fc5e53672a2030ce32605dd96c12b1abb957d42abfd610696608f8c7ef93a3290a6b88dae6a48da23cdd273659e084fe5abad312ccaae70f1561aec753ed65904f67bc96d98c4f3ffda6903510169ef5e3a7dd9cf6625331e2546481c3e9b668ca66558c930a97983492ce9caa2dc562f528f6063b954bbd6e9c9768392b424f84458506647e273efba326d6f83bb4f51b7125cbb6b484246c3a072122977bafa7d22cc933e179ad41e410a62b69e91171bbb76ebd91fd2df35dcd6ff03cc470d73bc99091aeaab1a0e634f52b44aceffe1d80607395a3edacf519b23047d60b4a1488fb7b9f4382e93413bfacd383e0fe9df49632e7866c03c0792c0c688b23bc633a28283b0f42cce282b48f588ff15e63e89a68d18418bbb1a2a1c6bd2b7f7845083c224c538f4887d7c4217199a9d5cc086f2c9362c6edba2684bf8745752e5d1a03753c028c7ac43a7f993e3923371ea58223715d320e968e1a918513b92abb277c7d98c0e8ec2d497db998958e54382ee09524c281075a03823e07ca6c3c0763a4537dd5e05d423c046c54c4549b35b29ea1c25a2b39142146fd60ca072de802c8b9bdb3d7cbb738b33c1d2fc05e2d25a39cccad4cf8ac65a283488ca0259e1ac9e70e0e66ba6e29a6f2c0226b32cc54934c5fa0b9169bea176a7c680e6bea9d9a9db54c4f2a896708efabe4c1008be6bf32b085335b4fa2ebb19f19ec9fc56e18ca40613b9b3fa4ffa8a813303ec235cb0a38b41eff9d21d7fb66462288a79fe5308f10475edb0dc87abad030de0862512e6de32ae570f7479d2d4c5152ff0350dd733f85fb8a1d2e58348d541727a30248c104ea3338d10458331b07f55779ee9cf0cf54f44e0590c2e8a2a3ad6c2d1d32735cd6602b47d31bffc08ab178493fe6f859eb701fe9f4c14a0e7cfa1d32d5ea88e1891b880d0ec79a4d63b0e16623eebc4da630344001f4e6960ea6d7815d8b83b04f5caec1dce1bad0d65b658ad3955300c69e9fbe76c902c3346d23470025d1b48be4504b613cdd234d65d7d0f656c0104c2f4650cef77c33b3272e00b2d59d4317b51a6ce85aafb66b9171f741645996a495cd6a0c2062e848136ebe3f2ae42535dd0ef1b2ef24fa994246e1079ff241314829f0f4d475f1550128ed944909f6691f537d24793676f80d19d070adfd811faa071cea19e0a762162d15dd4e5ffbc7bcdcae6db82ac0f4fe54ff573425e987ec01e9c2a5bccdc91ac56a544bc68942bc8d85fd575101e6416210b4533d27f3309b7abb65722e38203a86ffacf0a530dc969533bb887364da29b32fc44f3295926d3f4b3f4f09a81acc852532e20648e2415ae839a52a798fbf5fc37e65bb4146ee2071cec7f0b8d23afee3505370a5124ed90e0c4139ab4c1b4aa03eeeefa17f5b9624f4df7244a4168e28e16d7a0c8afdd989ab4177adab3efb94fade6fcc00e1acbfbbcd87b672a67dab73cac7646ccf555603bc42679571ab832c5896a0a2420a7a6444c02f46cceaf81c7a85d6843ad705cc7839ee4e676f6e06a17b6a390260be7b5c7478d095d7503f24f78f57068b4c364fe750fb57434a7c5285d8c4734b06a47503a061e36f820e9a6f58cf90501fcb3c1cf00497e4d83332780b94fc0bc8ec812ac134d60b8bf1028e73325dc2626bbd3edd9a3a6a274e6999c0a823aadeaf451f0ef2d8c98879dc3de018f847573032e218670823503e80918e87a7887d59d64e4c22a76ff048992b1cf4cc1d26a323ba9e07e303bdf37e3dcdfb23721bb6d1b41f346e844646ef44cd525675f887cb843555dc6e762e18247818ac21e9cd9722e85f9d6258a825ec1e610e0cbb7f25336de57fd575e40aa4a0c9860cbb5f3bebb96526fff7076c8ef1692c85a7d1fbb39b0d4a036960546250e44acbefcdcc5c2d00bfda9b4dde90c4d10de3560d05fd4ffb7ed089251edfa8ee44e726dcf5480e66d4bc7364105a26029ddbc747a3b0b72b573bb694be164e2ef42385a4a54acc1b233dfc127039676fcf1d981629fc022e8ab42ea6549879a697ab2483d2a01f3a99995ba82a0a762cb9fc122347cb37603d337a91cb8ddf051a980a0a07c9ad9882a8ba37d06ddfc4982317a9be97760d07c71b6d6c699e93fced29eb7d0374405fc7dd04f1f06253b48757da9cea6cc8f2f9d5c78f4d2b916f76c44dc7ec2196e95e5c86db32b98468769d98f45d4143b97f6f4f304fc6d82f49af8e33565ecefbd18dafc2eae54262401784de23e92c855a54cf3c6f3c44006e1fbe9679d7ca6aebb0b7e62ef926f035a7add334f6ac08d1a5a1f98e7383651f8d47ca534271752533be60c26544966bc31f96faf0f8fe98628cc199f1491f4f4a5086b0ca6d0a5e2e5f3799b3250714a2d0c9f9b4c4afa1705e71d740768fce762e17a7194dbfe3b05cb33888d5e03881d85bc32e48ecf8e60d78ceb198c8366b8356bb9f9c4d9c1c66f80de4587d4d9df8335da88895f2427a0134f009f50bad10269b0ba806d068a26b12a9bc4af772ea780cde735ec9e3947395fc3f62f9dd975b54a76c95cfa1710d12811fbee54e3c357d7d330f311e55f5c943d029a5a96e9b0c0513ca5e7136ff1057da9e737dbfb820498fdb8b8b38882ab808adf8d84760775fac7f16e4748083376baff4bf7b9d971acbb5f95d885d95bec7d65e3a66d5b8e34cd895d95cf91446744a2a4196d2f88d7de1fdedb234979affa33247c8f27ab7bf74ebbd6857c4a71d4de0973cc0910fde48876e17fdaa5a299c76dae92eeb32ded5edea575c24451fac641cab87038af5edf2a6a2bb087bac4d127bda2d1a0a11cba46cecc5519f1cd6ffdea1571fb38d3ed96e9526936079bc0be1e1eea0259636159e3e34c26f3374ecfd510d0a8277656318c4c9fd39ef090bc4a43f961019428bd4899302f90716532ba831cad4ae2a8dc9c49330f5bf18cfa2192459e7c3b73a5e031f399d819eb1b41e205324ebe589b346d060642a6cf454f425d47fbfcfb44cb98b849abd9a15ddadddae1e3a28e5d1c366be6a3b6eed63ba464478485cf5195c0d9ac10cae94df880865e6209f0f490a7d4b8ac080a99805fef18657e47c3bbaaa719423a65d5b09f999bdc8714426d95691ce8ba84435af3e87eaa809c4dc58236126b7e46cdf246f126811c5e2d8f3481d3bedea2e108e58a587265f4541876ba6493aa824615b9fa9f427c3115d1a0be5d87982f2eb2f61484bc1d476c967b9f6e42b168f80f8d03474d97c239ce8d0f4e59f7ec03c093f7092384844260cbcb2297978f27c7c115e6eb60b7bfea8deb1b193b69ba0c582de1d02349e7efded3902f93842385e0edc55b749fa18145fd557a101cdcb833d509c9ce40fba8f0e5df2bb06a57fc56090ab9c35a115c0a1d0d0e31d17238a09308a595e92fa9e32824b02d893bddef8d1b29c0ddf7df4e1fbd7aa59861fd255abf362b4972ec8e319ade7625409b753b4ac0b49c952d8372c84447e0bdb16ffbb21fa450c04f5dbaa28db6323b5a1e76ac38c7593d8596d95a1544ab20af7ddbf945196dfda5206ff3e033d241227e915f94648856373a58619eb559fb580f0365dff0f50e28aa4dd0043cc0d9950517075e39eb26325d911fb30a79b4aa41e3642f79b3c3f2a83f3e319f13509023c9e6b1ba46e14b0e845079a87bdabf9a319a8d856464c6d84a0497f54add7d1d37a4092420c38a1a39ac0d052f9099a0a5abd4172c2e6478c8d6000d5d607476a8b5c7dceeff3b90cfecff1c33424557748ea2c75f708aabc9cf0000000000000000080f1b20292f'
      }
    ]
  },
  {
    'set': '65',
    'publicKey':
        'aadd55646f3d2618ec77112961bdd8c76364fbee72bd5705838b67d30ee734e444eaefb0cd6d7149dc693d6828e229f44441d977700b956c5ba947ad24fc565421591167cfe01d4d29e945de5fc10c5f1a44f1eac9c971e2cd0804cb928ad4066ebe20291f87088727ad3682a08ecbca36399bd5a1f60b29e1700c1a5f5844d408e02eca1e674809162b7958b0fdffbc4a88abb3386ff87573622942975c6a2bbc458b9eedb664a1336fa059bc39cff511a6b7fb7aecf27d72e245a85b76df0278249956d16f4ba8f34c48de4f907f4d026bf122961a7ee511fd5a1200100c160e957a0e9fbbc26d543da7c081daaa79c6d9393c304dc4a4d646acd87fde6085acef23fba46f36952acc5f962c6b67dde94d4368edfe18fcb20a0d6947cd1b13f579d946ef4cdfc0f1e5b48a155ca581ea1331818d9db9a9717c7614094a91b91ec5ca15620c2b1c5de9df8393200eaca1724b6f8563d76716d4e0ee9d01c5f8f76deb3963da3a55c55fb094ee3c3399df2105ce519140152f59d8414168baac89fdd56b1258039153e9457b391e44508cfceeb4d192b2dc4990592f5707e14783a15c21269e6094607dd66c2b7d28790ed7d944ad2b298ecb6f912359056bbd1949c00734dde4d09c5f78d135f5762ec7cc995fd09b502c8857f99e32e7666319147c018df8573e9866f5b511d6fd46dcaabbe8697697eb758e9449b3d925f1e2e991ab0e92e9aa741db76af1a79b3a6574256d0c6caff383c7015bdb1f34b0acd6cddbace54989ee5a45bbb5e6cb95559ad7ae00a1d906a96cca0518717bc05aeb59da962f8e3de25e46c756fa27e41d09479980ced0bc22feef6899bb1fbf8fb4d394d0ec431c907ceff40f0ced1004eacc9048fd63c1bcbe3ec7ff4fbdc1d47efebf3547e786b2a4a5b22aad6f8f887ba5672fa6161c0667511f87bebd90ac16fa4edc0dd9f93d263d7ad96393c1f7cf5c8b9a9aa47b5c8a11d2d079d1001740a65a9275e4f2b55c8ef1b660104af5e55f4e3fd7b8ee3fa6e5db76359774f7ac6e5f8433e40e4dc7b3e345d16e35fa7cf4cf6b2e44cd2fc1fda1916eed4d21f5842e6b76f16856dffd17d174f9e22a392d86f9328a0c40084efd42e3e57dc99be9ff280afce24519d5ec5dbc33fb855bb97a4392edf5fe1db4d5bc9163c9b6aab8d4d1538a670c4bb1f010bb111ea24506d4bcd95081f16cc796cf25ec919625491b55edc0f9650befb854076d01d1b495f6e037385da7f6421e6502876a1a6e8f53d08d538a6be806da4bcee285605458ecbe9c26c7b39f932ec49a8a5f714976f1b995e6cc445b2bb79aeace039747e5440da4b4c76b31a41afaad133278fe2ab6e08646aff3a9ee99a1d7cbef6474a15c0119d11b33deb74491aae802d586d29041bc241bc0dac0e9de8cda3853de3530d610ce3f48ed18b7d7093bb88d56dfeef60e742c13b100eb86a5d7b31f15d97ac5b14279f28fb2f5b7edffd20af4627df58a0169f30bef54a4e892f5e065f2c0bc43eb013e90debcc5885d4ed0af21154fa2ba93bd3280ee4143932452beff33883ce8b009d54339a3446937dfd6a0ae441cde69f461f79b2bf1968af3ae408e4e57b61bfb002cfa93a0282303529d3f5aabf32d0fa5736a7b92358296a3fff7ec567b351c4d476bd4803e274d83d66d9600c30f5c84dd314f0c740e05a330fc4beebf1933d66421c3fe9d868e748bbd91a918cf89f2eee16d1f3404111ad0e1d89966acb32416bbcdfcdfece18e2e0d846c4860694c802455b24bfee458d3d842803634d9bef89cb88dec0ecc6fd12add0218fd78bd3a6b434d5c266e238fa0476a32df27f7b3065204817b7f5d0149dfebbbafe9d7acdd84a5be47780c4bc6dab5d5dacbbaff2a0407cbf91a88821e3f26c3831d65a248a5dc6bd05a7a3953871de7d0e654fe81b1f547bc7b1ed08514aa11fa1f4b81f36d63588ad8c37daae9cc04af4880f28c278969e36ae2e35423fd8a139c595534138f060f7fae0f923bfa8a9fd6dfa45fe98c1fc7850469c65da8d032c8ec15a9498c9c8dc1f9cf7f627043d96d56ca5d5d821b2eddf67e9faffb8aee40e6cbd859e5c5324510fd2564008a3da87d745f7637158ff17d619d959c619ef45ae72851d1108981a9707483eb3c74c741c7d8240511ccffdd8647965a7909af6bb03f210fde99f4ec1e00ed1326b46271414205d1d9bbf6ccb44e030ebb39a5f9a2c6dd74e51a4004f37d0f41b4c2197b85d44492a7d65fa64ef970472142421e8c0ebe5525032f27dcff235ab3392fa1ed7eb0545bf260c8f8b26f153c753b4319d8928c10a9f99d5afeb9ba0bb4e10530af0b4a0ff2a2baa698f5fd59a467bb426daee76db6b97c303531a5cf8142064feb2c6f00fe22570a057f18882a7896d3f4014cc44147330898d1962a1fae3b9236a6be43b59c7112ed2983e8b411ba3c91bd7a57035132ba8a68ac37ef5638caff44ca0e0b9c06e3fe695c8553c1a2451c7a654d69f1353803e6818212f488935e5b4827942679895a8bb15224e232ee37db14c6e16784769be7c08062d3051f385c7fc9ac8c3c8ae820b6085e1e329b72f4db2b5d0e4662ccaf05e6e2fdbb70ace739e7c38e95e1c00890df4ff2dd3a631911172cdc51e5634b1df4e3e6dedbea92d722d530c3ad5facecfc285582410d7734dc5774119c165386ff4e2e24df0cf963e3604546da4a6f3a06e91e0cc5984a1a9b0db5a1a5f60f6b96729dc7f320e53cc0ef',
    'tests': [
      {
        'tcId': '134',
        'comment':
            'challenge hash starts with null byte, catches strcmp-based comparison',
        'flags': '',
        'result': 'invalid',
        'msg': '8900000000000000',
        'ctx': '',
        'sig':
            '00b30a492fd7f72bc549033389e3eeda94695b941280cb1b9dfe0baff1213e145f53eda2fa8b2401dfae4e1fbc71eba6055ffe23d1352a91c89a935fbccd193305b25d4e3d20d447ddf7715cf02c51df07b40cc147a73d81ddd041fb30466735f16a5fbf35290cd71d24187109d6059891807285b3b1bbe93fd95a42e63e1d9ae585b094d4b882220d68e7f8a554dcd476a7c7b727ebcdf893a0d7e741124905df5d5c5aeb62c99299dc455b35f6b9b60fbbd8f56842f91888ea29249f7af462d871bd6eab0d5fe6f7404d53d6c100964e67eb84f03e9ee6576021e3ad166b6fdc386357e77d0e8199af3a90e6a16bee3eb3750bcdad8e884fd32d226199b04648a714aee037271d44eaf8cbdf018b8338c2fd2dfddc793696b9f34745e4c1614aa28e9ae092e55bd681a8eb5c6f93f20c4da50a9bf99537f76eb536b66cb40913710e6aff0279da884ee2725d32287daa1d23736ff56ca34ab733783c37ce04f24cc75ece8dfcde5cf06770db9a1c990f951baf24646d8b0326ac492fd426b4fe0b9fc03472f476d285978d6a7ea0c213d8289710a3daf983267c845d3935c7c836b3e9e1b33f1b9b05e6c0329976c9cdf396e4a648021850efaab71c64369e1a1ccb0494eba3a5d97f50bf32aee506a90b0a87d88379d16543f40e81271e8aed1347c10b5ac3b5673778e66a58b8a3361ac2050910ecabc2852666fef4e594692ab0b681433642bb35cb06eb3dfc0a0b0313e0ba247f9ff2df024e7d3b651817af2cf1f02c97d6d24cd933787d64db099bc787fbe809ffdcfa249ed0339886fab08c4c8df2dcaec21017104f4a0bd10ad8a182e747d9507ac3df5709e7c266cec3b05ebbb4aeeb13f7bbc79e76bdd904e1b51c201d837f2145d40b2031ce211754b3fd537259be1f6adb764a8db9553a59915f5a95e42f7314008d64d4f66b3b98e1ef131628a5d184641e03f1969197e84f67ebe8285b883dcbb04259f60b62312b1ce763184be099682a8551bf3de01284991229f0f28f824a7724bad998d1ff956c6d3f836e6243b06f12a5c2cef0095c35a0836f95e8d7aabc992b610ec9ae00310d29bea8284861d9e2b80f08c99de80a2f65c21bfbea4ce5895bc7f95dbd08e72a44262b940980112a435501933cfe73d3097cce6d38ce3568f10853cdcc854ad540958b155b6b91e38e325bb97b0ea6fb7a7550e0901412963d86bcb91c29a8b617ce67760351c276f955c038583bfcc3fd71a22ff562967388a934957f33250762c9cb70869c997b0e71c10d83e34e3f5d45bbc487802d234e095b9ff311a0999715e87c5d81df25c49a405a5259b1130772bd85dfd005cdbd86b0f238ac3cfb7499987c11a2d5a67e288acbe4cdca409e9b046f107c2e2355a3df77f6edf7ae75972e12560a3dabe1af17a4222f0c355f2486a9295e63a0701b1cf46590faeebe461e1e99affdb318cd1ef3344ace5f4aea779b7d04390a002c7ffcd8ce4a6bf54ac9cd0092143ce087ad2fb0cede4315620514d7db940325a8f8407e7e5ee539f8d8853c5e9b4d194849f6709533043c7267419472e7c7ec327d20dd7b26ff4e8f32c7b648ca4d78b6832add1caf95f2c279127481a484282180e6b0b9fdc3c5a4457c26a4af93f9540176e240c651ade95627ff757b3ddf59b0b325123d5c34da94402b43fd6013b2849c61e4e3f79163d7b69602b0f76036b5f195be21002fd08aa05ecf63cfc754b8187c424709f9c2ac582cb760ea90617434c361a391d020f87f82a77483fd73fcb3631cfbec4b04c843ff93db7e17ec90b0087f94d281b04df823e3401963087488bf1682a11f41a98660a760d432bc7ca585917a8e01b31cdac526b328803ebdc6f151216ce5f1e5bbe37f2eb7804e8b12dcd7f4753aa827b93bb7c437a29d3fd4e5041b58a133bd43afeea9a84be68bd87e64db9d23cba1d36cfd2a2c1d353d4ae457052a994e6f612b166af4c80d0565b117d3f8afbcfb1aa3797bee24afab94a5081ca812aed8b8d7afe0b54ea93b684d9bbd39de9a9343c43b272560ecec163ca2cab98ec60f2841ff7b231f389a4e9f02647262ad7a738b336bfc4979bbed4e13e68534ed982ae1187848f36d46197250b59aea56102e6b6ec5ef718ec9c5f7176df740749dce22ebea5cd3ec2e09b936dac94c5ed73a15324661698ab3c30ed1c5e21d7c751f21f3f2ed3cf7e339f60b03df92e09ebe685a6570ce2b144fb3bdaf024503aa9185ce8521b3d6cadbb5c8f030d0d72519fa968355f9b4eb1ada567fe68e4a5736fdb4eade32378431e24d0ba8ce23f2a8b15743accf465b84f7a20e5141d99feec3003b1cc885f5afc99dd6273d14546178c70e668c2651f847341cd0c224513067cb4638f574d077dff4904aa2a75c3f51130219fe8b6a2e58738ff56435f271784a96b160b2b4b4bdae30fa97a763e5f1ed33a0291a0718ef1e334a0d8903500141468857742901101c6f0b791a605018767bbd0a02b1b85e1e7f6c36ed43dad1c050cf7eb2e231430dd91ad18f06bfd635c4614cbaf299b6de0a9725aae094f01943daef43e23ccb35a60d475822dc12973a91125f6e67139686e845c40d5c586c0782a449b73db011dc34edbe0a9dcae882ea773ff1056b06274a571ae0ae32c1de347016c84778dd195cf45f837b8adb266cca58077c179e8704353ed09ff99386898191ef78db32612d3468d1ad6bd11ed6756a00aa293522f5f9b1b5cc5fc255e865863a406968f9d38a85cc14193107c76b72a039316b49a5931adf5761d342614cccb8259d6ae8130039f4fde1f1b0d3215ee64beef6396310ba493fafe77f64fbd65ae8b0a500bf5b11bb7564d5c74514c5acf34efe077065b10651b08338884257590cafe2c28256e30f20faf3aa141599f4b85f61df42f9539ac1383d8a64ede1317f905471ef14346b122bca50f39d5e3ab2fe36eda0f171ce019778a4403ebe2cf6404c40dd947dd336a518749d471d58b1bb9e687ec6d1ef5fa8b22ea31f0d346319ece2f653c85774a9c9afd8faa3ae076d771ad618eea0a5ba15d8498a1c6ea07f0e93244019b2e60fc269bf05455e40161ca6cf10dba62571fe9052b2f19a9936ee9b331a5cb90a9f80d94256036906919cd3d2a85f9862a5416047cd2885c775d88d923e70219ab90a0d68d5150467c2317386263f0cf8b2c1ec1d0912f41c5742fe8ae61c0f2ffa253744af6d06a762835204e7758e41dbfd800fdf4c187046d544534765a94fa81e7cc9a2a39f35e57bd4b34620d84d7a31c4b7536d0a2a564b8ec5bfaafdd0697cf0f52329b9461f6a3d37966b9d1cd1d6135db822374988a3b8f4530c72b46ca4beda1c8c47140c0fd0e6ea781e8c076fc8897595abd128a97eeab00fc331f0d4e50a32f2c685358989e3a5f0448a5438cc97e48daa0594946a8b5eac3c3aebbf209434e06b6a7225f83939fabb7e48ab5d8ce2500f2f9c9623a38a4d21b5b10655c939f774aa64cf460c2ffb87b97ea07ade6b019a1357dd2ae602c58c7d638eb1d5bfef86c2a104e4280533c300b9d81dc37e290e640916ba9eb58dda49ed5f5df044ac76f1d63a149e1e188ab218d51b9954d987c183fbb8f9a8edfda33b3c2cae997aa46a0b7dc7ee64b9c86560bf67fe5d588d6c2e4995ede14765bca72fbeecce565c1356a33d2ef5176e4f0857ce812dec6c4c7b5a17796d93251cf941edfa0fc6d28ad5fa010f43490a23e6d4d3bccb70eb625f25e8db7027771f8131f518aefb73b6d1fa3da1088d1da59d5dc8d5317c619eeab50073992f422f4e0d03513dab81fb93b261cbbcefb712499aead4117b1134aa9b79581db0e90a6188e31f212d5d1f9355622c7947b80f74f2aef52be1676b4d6dd2d55a8234bf58649ac9fc007d140c6b1060c91c03167fefcf101ce80a7d93da4c9566bfb57fedd61aa1cc3d06cc6eafb05cce44290cc0734393b5a0a467281e8f08bd9eae301dfb03a6fb36776acbe54fe8808acd47a123d95e3291c1303d42b35c4d0636e95e35a1ce7e8f54958ccff7605124df4091c13a32d642b659bdff623ce88fc04e017cd9ff5f9e2a63b90552c91b2cc8a387fb55f65be4a82fad349af0b606f9f2f77da46d2a08d9647dd762902b1dd9072f2f863edf1fc027e9beb320c96c3d844261e426d91066792d6f2c4bb7286080c9126d63e09428bf416d6a1f5b0e437777f303e7abc56a1416c88bdd15a2307a31152d0c5bb46cc2eae4d17aeeeb7ff9338b3ba9c847e478a8e02ebef068f9ee1a2eba032a153ac043dd5ae2be6e8b3d2b14e480f4e136b8f3d4e333bffeb0c1c082cbc0a07ecbb26e0d639390de08516fc4484fa86299ec69e8f508786abac4d124e668c010487a52fbd615cfc93bfda58dd8c730df8c6b0d5dc197a407944de7daa3efdc7b48002f739799a5eabb14f30b6689213c09b105568a2df8ac3d55b3053ec0af88d7275bb265f41c3b7cf14d37f038f4db44cb7b392adf9302c09cbe70678eb4fcf7e802508056b3c930ac402220f7f4d9ae89424b32adac246a255f00f959273f459c06cc4ead3306b73cd0d42075874e1c153b445274cbe80f58593f5bb9c4f3f70c101e1f77879ee95860a2a5b5c9d206165d708abcc4d4f1f2fbfd000000000000000000000000070a10181f2b'
      }
    ]
  },
  {
    'set': '65',
    'publicKey':
        '424b2f267e58d5b3b44d71acfc6a656bb26950d57c61db1c880bcfa1feab443f0942ab8bdbad7d708abbc356078f6d99a252271fe62c74091eb94afb9b9264c50a888e0dfed80cd5fb2cbd3667e60d539ebe44930219cd4faed15dbb3455a264802b9f49bce42ee7550feffdd4642a55ade693868a460cbec03f4fc99a4e30bccffa8a475e5395396674ebb81a94937587880f6dbd27bf1c4f5a9ee43cdd8b0e53b3b7fb49c73adfbc2d4f8c54303520c29bf97e26ee57db342d957c893936522d0942b41d82ee3772a00570adfb545c1143922b0496f826a0a970064b36ddf534b5f8e1c1cd0b5565ea846b45431f0618143ece89777bb3f61179ad20295fe0a6e062ae6eecbc2ef38f2ac1a22dc93b7b126336223c55b61eb8c0795542bbb2dc65e722eadc6866ffa9683beb8a999ad7a83e5e6e016c2e4c35f6f7649ad3bd52ec67ec1c5c6e7b9972771218be9554bba7727f0b84c44b9b0a8bd831fcff2c9779ccd4ca30c6ad75b04983e41de893ee5f39ea7355180b709c7045c22d33a083f6ae07a114746d1bfdccbee5b9043879bb5a2e120e2a4636283f4a1cd4924a2de6a4aa3d99ddd88f48aaa4e88bfd1ea769d82c10779f2ded796db542971ca289b76863ede5997b7e9ce183b43ccec278b10d92b87442ce0435bb1625171db5554b470239c50d2a0c3a41b2a38807db070b47bfb3e7d10f3cd979d69963c8d79f8029cc4a48eb04fcb3d708844febaa8b6ddff01ab64d59358e6505c4ec1d7cbb14ed2212df458ecefc03fe03037b1505a4c9444322f5f98dfa91a4cb8c45860a2dadc7515350bb6d431e49a6bc8f5ba956e682b0e513321a97d1962602891c9078f62a8a9646a31387a6f09684264837899e0d8ec7d11c565901298b20b345081690eb4c562c1aa3a25bef06566cb34c79bc0b25e4095d6ba793e81311e41a3329152686f00d4897f84fc4edf4b26d545365785ead8d63aef64a87c0b91a2e5500383956cdf5f6e37cf9d5482d1c8e3a5be38f17259ac45c9fa1c4bd3bf177d312ee52a6da023c05722a8738274dda8d1b04e99831cf57c87282a256c565c296d0524a063a3a41a48a83009978d98d8abf61af68e8013b594fe151d9bec199902c4c70b49584201743c6b53103d2fd24bdf078dc90b5a188b4f8d772179988d0416c94d4c57c0860b9d7b53d4cd261f332a1851565d52ac37f008747cafe320f363d9beb6e4117db43fd8aeebe5e0ce2f54e3f0367eb3cc971bbe0c301a8e52f96094936035c6ee3ca2d13db483a0dd04dc16247de0e0894ad7cb7e1ae7ebd4f8f900582b20021e77f70254501c6ac3dd15d43bbb7931c5283244312158c2eb1b3e1117e194f0a1e4c783efbc62c9f81c21562d0d34a5f042b5eaaf32f31f95c5b055f4e7a2070fb096f56c415549cde74f3864e8b9fc27e3299724b4639986044b55928fd6972785b280c25a3e21aab814ecbfb0c3cbec0914907ec907f25a1d88bce3d319ae8222a35945db62af7cc75cd29c1f5d98fcb93f750dc3031076979bb51dfc37d23e8eea78073a24d3e26c68e7bb10e459f2577b90080359ae0aec10318dcd9e0f9e34029c31b3e54b1855645db420618783346dad5b55eddb4f977b326a655525ebe2195eca9cec38a3c0d2273b77d3e68f1901c2ca5149734a51177bcb089476b18cba09fa8b9b46d94a2946f358e1decb1998652c58a90852423e2c85e79d19724461627e6390d1a81fb1a72f9c7edc4bd747dd5c85217b5856141028414ddbe71458f0a0b2b589df2e1b051783b8f718676b1defbae98ba496c2a935e92eeadea0a8393ef59f9e914f0743fe65640ddf9981cea6dbdd957a534ad4e790efc974ee89938ad99d53c5b680775399326834729bb37b082e795f8d87f52e6c8a8db68e515c277bbea82a7570d4280896c987a0608903e306c632a223c55f0ea3682039c4a3f5440f4b5ac3e6ed2b2dc900cecc72b72f50e49b2629ad30f0487b2707b86286f8c4f55659b25f9bdd7a6af460cc3c57a3982663bb717461581e196894929d84153d87a7f482d284b5b894ce1a78216b2a011f2b88742cee52d5133e8fe77edae242f5af91637c37ffca32430509b2fe4756303a9a3659fe32528af1e10d8d43bea991b2d109786cc66d35b1d78df254b92cdaa40f91a987e4a922ca81050e5bc3530ca85493bdf2a825374d0a8310a6860284ec3ec732326eeeffc42bbd42bc91b73e5e7c6b599d016490637629f3876c3e42f8db590e66a85a7838c818f78fffb4853cbef09434989803545dca87657cf7c7e7e6afa71382bc10fa0bb6480f243eea1b861101006fa0cff3275621943cc58eb4dc3a0428a5e425670fe82268de71c511d8ffbdc11b0d0f961120e971015ad5f448886b802e3fac11672319d487c84f1001339cb969784cb57344f2807f8b425f1d73caf8496d742ed237f4c9fcd5a4e84fba7e27fb1a8ae12c4f0427ae24e910d951bd8c35d61f8a678db01caea8ef789a95b62ee1b8c5d32c6baa536ba88a1070ea61aabbf59294e3f6f974c4c91cafc5bbf6b7ecfd57a18fb7557d71e06e900d281b0b49aa00feabb35714af33870edd7ac2393d93177f79ee5606c9df176f025ce49a6e5ff51a2a412ebf86ac0f40471c96ad4c119df230be6173df530ed656cbd8069214741ecdd0271c603fb6c4a8614ff878d33e726cac6693e938ca3fba82c4995c14a2d4af9014fe4c4c50b794cac596b52189f66a7106fb325b526ea',
    'tests': [
      {
        'tcId': '150',
        'comment': 'invalid: hint limit goes backwards (limit < idx)',
        'flags': 'InvalidHintsEncoding',
        'result': 'invalid',
        'msg': '0000000000000084',
        'ctx': '',
        'sig':
            'b758a81fc749d43b833fb34a9d7ee11a2af146466ac8d7e66116dcb0fa08729ccc0860cacafe3029051b2adc39388dbabe7a9ca1daeb31a54885d8f6d8a9c5ddd9f543cad4eefcb6963fa2bdd4667240db38b2de7f1f87b7b1bce0048b495771533a254be8a6f27969c5d0848772c82f981825f0042783245f450e837cdbf49c0acf46228d529661451c19521df33c7acf109e88641a9bae05978dffdfb5c472a85045c76b8321f4606ef374941d63567a893af39b2832fb0b415cf152c69960f3b28d121355fd0b3a6c9b109e58d7b630f02a5c56e93647439b8aea41dcbd8b4383d26ef929205ca2a24a0c42bbdda77e68ef11c076f28974fa763a14ea4763d5bf7c6d512182714b162348d3c0fb3f834f4fe603f579d6dec957fb2603bc8a415d850262ee4a0c94298cf54f8438e8dd8ce0743a12cdd39d8b4e91f5c0728f45f8eeddfce08e96af6ddf04cc1f6292eb673b0f1ec0a269cd2bf3e3bb902d4e1960b5d4ef4787829668dd68f3088337b4eeb9915e5295d30b0806fb7cbecfb02b6a9bb4c57bbab65b296eef19d80279fbd8d77ca3d0dfbed206b795a91bab8002751f3ee291246fd33499698d36a2a53b040d04f6599acac17338e5d46ce671ecc54244cf1ee8a12d1671b4704d6985f9b2754d91b096e86594200d1492daf37c3c885eea5aa3a0be57cf7e8601279587be8639c59067ae414031a046a9deb87b711d440bbe168db6b1ab44199775637508cfd6f9e81aee250516ee348bb044b372dbd6acf32456dc540af254181dcef9eeb8e554d040039f9419a7a690136178c5ca9f7894a712e1c08a0e32cf67ac8baf48a578a0068ca72f6bf1d84152e73902faa31854ae3884473577f706fe1f8a014dbee9420f7a95356c592534521e1df37133dc710d741cca0a42e8a3aad6d0b18a50ce0fceefe0c80ef78d3ee1d57b37e1ea6eb29608aa21a37095deb88dc8602e8a84564b978747b6694e181349d7c178a57bce66391ba851133318fd66b783fb45df5503446f8d6e71e0935656d51c401c5a963ca3464afbe4dca1de2e27808b650ccf43931c41bba8b813c5065e665e1583f35b8f8bd550daeed8c5572468dc8067de764769d6c55c6bfa5fe54e7cb29fb4815538ad715c26b54664b1fac42084213680b984c35772f55c2b99de969be47c398ab410d94a3d7654806ba4ed5b2be5fdeb3f2c2e13854720224b322ba55247ed68fe2ec566c215a9c4900428824627967959e58b8ce34b228908b70f55aece78cea54a7234f8de3387ab1e792e6dc88b82a06ea54f65c45003b83d2830c2ce2e912b6f652a0ee686ebf0e67aff53b7987361c0a2725aeb68fa731c6eff07eef445d8e6320246400b223ec5886f4ca533c8905756360818993d8c0f5e9e6eaea584dcc643f6f71fd32260dae4b60b28a4201e03f6ea14694dbbd4150999ab3fc3822c07c1b119ad56d52095b9bb29bddfdc2e0176b70b03673caa079b2c2928464df045242e56ca0659e33d992f60a07428e29b974dbde93d9a04a7f7a1ca782e05672879a44c8f39ecbe8d71564dc332c52e3f614c3cd4131ef22776f36325101a9dade0c93ed1249830dbc5eb5f02261d8062386e00cd9f0434f87daa99e56c3023da31fd11c720ef7a9c0c29875f058b52e02992b6faeab1ed49b82d97cd9e800d373043bf1fb24aeb198f41de325168be119612df21b9e49596fb8cd8ef06b7eaa11670ccf53391b114bac03bd81af235d96a23eddd49869fef94c5dc02a6b8fc926509194a3d1189ab4f6d52918717d016780693450483f9e16a437c0f40a58b80a857a75d9b99002d1f5adabc3fbbe22e9f06663ad76a50751d6518683bd8e7e6524c5bb503751601c2ba2d365ef51ec4ba1b897a2693bbd15487e1a029bd1215b686c0b624dddda79d0fc2d4c2bc9989ad2b9d1d5e3574fc9f4cbf8dfb7de5294f46c41f5c010b64ffe7134e7dd37eea94fc2e5f72319ae436541c6274612a13877b35a64104ddc84d681b5fa97b9ffcd788dc6272d3e4804ffee560fc8cdde016c7b4dcdaf1e386852b69e5acd51c99eaa1707331ebcd7bf49fb76933b50208186445c7b6f170f70c89d287a90395530aa395bd93c8482768a45091f99930bf3b8ed8b0f5805ea60c2d3ee0656cdeff2866f36aa0c87792c31ae8fea43f9be058c284f08b87674abdfe3954edbdd1235d8ddbcad6064f9791002d28657591ed5825827e15465372d062033a4ed8c682257a3040ae3b58a4b13c8fd4d5c9e34a6a3f66f25bb2277942bb1b10456aefa5a28fb5c220247b5eaad9cbbc3ded5696bde60910c3f88eb34138fc6ffabf4b24f3a044be2b60ef8705db96407d515a97ffea5041300b90a8eb2cda5398cf3e5c5d76f960e335b1dee68a676653880b41eb9b1bf66c0c8bbca006a88793b8da0a3870319eac13f749e6919716bc2b3860c0f6e1c5ba864dab64da1dac9e84510bd7e619217fedcb70f6956452675ee60382d697f5e709befaa58d0ff3f844adf73b71b4804a90d2adcd8c2bb78fc3a2ca06fc531acef34ca99cbf06da088767c7b53d424f43205936896db2456a65d2bbd153bc73d2f8843e64f93ee0036c050d4b60db635c98759fcfa41241a685729d344825a5bc49219796fb2a5870fb182843fb72515bb820c9855b190293c7c7caf25420379ab3d7af7ec67286868d87da4ce177f07a3012317a505a71e76331b9e996fb56d7bc49d72e41ec0dc92d9fc6a9f8ec64422bdd74c701019b953ef28f5bad7a1fb046a75076e810876c9718168e63af5e49439e3b78d7fe9b379453e96b68706ff749fa3d6fabf4d6a670bfb04f7ff06dde293b0012025761fdf65c4b9ebeb68c508df2afd610edbda866e33d5707ffd17ace4cb3b4605029f1bc7a927d91460e0bb2357e1537b4b3977b0803f07eb173bd4207b0b6a8167d46872abd2ab337f17188ce26e1b896e943ea13e3b0fd34f5913747966d3206dee87af35a3946bc00ed7baa8000e5bcdbd27dd5d6293fcfda6c77bd0e1dd5b8898699437a01774e919109dab2128bdf604c956459f0aedd04652fed082184820fb5181483abdb70017b6ffdb601842e71123afe3077c824d3ab90ca0965cef4c576860dabb41a1e78f402e5262d341cda06c5d9f2b880f96d32f69672946636f5b81a40bd26577bdf599faa304f3ead64fe7992f8bb8ad1a6a8d9570572f7e3b5f8c9a45de910b2dbb243311f42f0604c447532aa013bc744dc58bf24d6fa34900be2dfda91f578cac5da3aaaab979fd7841f9052ad3a6bbd6178d656baa5530b14359bb671f44221dd39398f4a8fbf578ad5f1a29fc97a54e3b8c8ca023147b46f1e1e693fa1da776d6438975322a7dd5d657598921131e1a102786f9abdf42d5ff6ae5aabeaf6bedcd7b9b115de80107cf5302085b9218e4c06a79f7d4a9572fd2d4b8a38ca65cce4b21639c498c4d76ae6aa57922b7bef57ac26c94a6a4102f652a8c4264a509778598a7fe9a77dbbee51b4f6b8f98daa074c5a450e2c7d49019579f169bb627ead6077e4efe196746b9b34b0649ec724cad1b284fbeb94c5b008ea72cef105bb72f14234f11b3988690178d76c2e7df5eb254187fd5c124b0e8a2577cae3feafc33e6eb26ad09f89f7034fcdcc35178f599140291b794eecbd52b18d8e4b76da525d8587aba0aab0341ebeab100f1391dba0bc3eae982348313205616eb16c939cecf8920265e8b15824fbbccc9c4847b95cf601ea88d9dc9a892c66247119d1e22904b09a3d7e48c7452638d6725b909442dfd46e959dfe4ded4495c9bbe485009b3ad9efa85c602bff737b167a97e91bca9aeea8901606f3b63593c489a4e6887686b81d88f4835c0a440f39318a11f80639c4a4d3288e23ccdacc1a82d88fb73f40b8c0ee2fef549d22a6b0047e9880c8bffa06b0fa66528e1e9a63893abb9fca76e5039c1adfca1f828c10827c1e73cf4793158a01d87cd8d5a2527d67089e9a341323bc50576ea20ba58b0db85c7bbea3e7e8e912e77d13691ef5ccf07923abc0e1e73feae297d23acd89f4f5c1dcab04ddb311eac762f516aa767f61e5c378f8f4a1f53a0136c2e0982732245c86a715fd9505a0d6956001b9634b77acdc1b21f3ce5004cc2a1d4d86ded063963350ee34e5f3e5969eb253772ae767c79be4e3f89fd3faf20b778998fbdd22aadd044a8bb380e54c387a6bf1691efa4215492bf6739c9d089e47c59655557da65a648d12eb62861c2933735762c2ad56c8b115b858d5cb61a7b29d7c4ba09ec046be274d98a846f652434d8b92c3825b8f3f3708f28ae4d6da03ee99f2900a486fbb586b1ebc789936ce992ab594e38d2d962b3b135054963912a2f95d6d0fda4e61df56f29f9962fd2ac5d23dc8573aa84e47f88395db283c23d5d3a9ebc5cc2a6bda3c4b3fb59cb0515412d9acc08944eeaadb8d5e00bba6fe42f37ac5d4cf8870ccb75aa3321d661e1eacf1b6c302f2ba31c0ac10edc27e1d1b3ee5a32dd5ecc015794a6c283cf5a63ce2cfe357c2948ac57a918ee3395dc250603cf72865cf46bdeaa6584647cad20cfe179207f240837830348fa2bec7f6498eaacacfe00106f5a5b2e221849399d6da000000000000000000000000000000000000000000000000000000000000070d10131900'
      },
      {
        'tcId': '151',
        'comment':
            'invalid: crafted hint section with last limit=255, strictly increasing indices read past hint section causing buffer overread',
        'flags': 'InvalidHintsEncoding',
        'result': 'invalid',
        'msg': '0000000000000007',
        'ctx': '',
        'sig':
            '9e06ba9502d30952b7057bb727c3319c14957cb4fb9c57a398ff565d4f79db4bb162734f0385f275acb7112c4538673b9ed083982686cba1a7910c16a4aace4b24f08379682b5811fd8b6533407218d239ab40ce11481b3485f78913eedfcba0ad8775cb5f658fa51670be22858809eaf396e22270e7a01328315c58b7242f6b0079506a769ac7beec3d54af46a4595f849e90119ba25fedb35cfd4c3ec00a300e5e5b8b9b142a0e87bbe93cb65aeb576879e2bb2ea9a1056141052a1f2e57d134a2127564b11f58891277543512cc084706270560c284fa43e404f8098d08d7d88337d4c005b6506bb27f2d64b55302cdc89fd0691058082a97f9eaa213847c6b451543132a67a43112b2807bd3e53310e3bc90c5e1c5b0886d114005361784e8421d53f09f9bb1309b497ae23ba4cd5b8d5f3bd646b6d5771b05f8bb4d0c8acdb50fe622f1417b8730c29c717b0fd5a6fb5452f049769b4a4fcd408a59f0681f2a1c1365e77adbbd6ff4e6374592c57b1ec9f70afa5609752db407b3ce427aefdcae168d1edc12cc1bf2f87c2f5c24397c49877c613ce2faa756100878c04ddda3009f8486be2dd89bdb03862a75ea253d332a090e2aac4ade57475e0dff06a3deb073413ca9c3366411590459ab7328068a59b3cf38b5643ecf1886563073f02b8b71ab5d864f9fa9ad1ccc65577baefc7021944e60ea282626a1833de0e542e05ff9cbd5521ed6781f6ff9e8d20b4333a081ec371eb23dd4170f8f54c4380b20b53dfe1ae3804a3c668f7f91c91ddaabf85470912002a7096f0fa59fcd73260eecfb5dff0e62a5c0768116fca8982d756e72fc1f083b09af385a7354b8b63c3956dbfd9398acd3202d75ca55cfb3b096f09f81b9aac044214cd17a2a9e80ba3a0875f4132211d9ea7b0920bdb8a9ee4301eb4530d1bf4d41dcd75c05b50b347753793f57183cbde3e4c438063f8bdff9c5d27ae36800c65aed4adf1e6c9b440cb19990e191e75c02e94c876aaf5c18944c2a69c7f672bb8c66bed118dbee6e80c26979b7d19148bf608b0b5894116f86467d9670b19342e5e39e0261b4bd1dd3acefc4a5f50a4ee90884b0928e2ebfbbc57e0b7379dc622eb3cbdef5d6d5b8240d8389a7c3ce82d740a57089cdb173b7312fee6e9165ee104b3ac440ee24630ef6078f9544d4d54c6943b8ca781eba7824b0e5fe8143d4e75e3652746d097f5763e74292ef00bd276c3a7553a237c6df2c8a245f9d92a57df6cfbd2beb9510a506119886b3299b875de540d5b922b47d6bbe2b38ab81ed23e718c4ce5e1912d8def1abe9f111ea795c9caba3fee9bdc13dfd08d687c8f684f62f5ab0dd5f780487ab1bad027ec213e9c70810e6164b977b2a0f5e12da654b9d4db4f36fe0057f49a8056b1b860e9f53f39bce2d49470140a813ac94e48f2d75e2868a78933a90c79b40ef5b35a891a16b17f3748d06b8040e2f755bdcd06db5e94a23e67a38e2af8283e1d73ec95cef7bfbe4375c230df4028b324032349d29582a58da69fab45789153eaa06dda10b82d220038432d21dcc7ce4432ab4596d7dee0873f8d2e52da7ad0ba6f1712377aa83e33bea89cd3be31d31019b256c3d21609898908682ec7a60182ed609ab25ec489c6b0f0e6ef270f771dce06ebf5b8f187158951b2bb7bbdf190c772e89916cc29ac1d67c44dd1202eb400ffe993db91c6154e14471556b094c053a13f70b6ea5ffdcbfb0eeb0d7e172f7a561e98161ee186392a9f074838c6b6a1b6d0176bb64e77f18dd24f61a941088ae51b812156f94523f884c79ed0b3e078a6431ff205966bd866edb45f4aa2d3b810771e982e66f4a5fda1849da4a8dc344745a1ec3b46c308bc8837f889d8efb5c56722ef82d1a9791a330bbf90dbbbbd9b40c55303d9dfd0d0cadc874148257d42fd5929b0a7ffcd73e104f5fb709bd7b27732f7bc614986c8bd489c2c4cd79925ed638e9931381f531435a5bc8f8ea3b8d4695efe907fdddf7790d867cd6bff0be2a0876d32b325937762b6841962befe46bfb3fae045f655dd8491d9ef93692ce6e095e5cd2267755afc719bf8b3c3c7f8899e5c5728e560c3a45f989815b515a38441fdc0be954351fdc12550a07868a322f6946a7fd761ba825f5deed69b11e19019b769db1235b2f8f82153bec5ca16638e4537bd8eb17e6e5f2ffe76c703d2b621bd108d977e7cc781f97440b8f135f4b10f47b4102662a28d6006f8cf8238b176fa3b1c6f09912ee15094173139c0b57f47077614f4ac6e8878c784aad3035dd00009482e0a88bc1bc0074c95f7d348db48eb791813e14f4dbf27eaf30da358e3cc1bc058766b66c1d9d7d9522efbbaac48adbe29b65aef63384acb5ada1d887cabce30ac4be4c726dd60ab5d3b98690f4194aaf713aa86f64a285bfc13e27d4078a9aeedc8046090693abe82bcacce30aec7d1dc95f402dd974464799d9fee1bb031eaa625c7c1a7cbfb40f7ea6b4c28e10c505d2f3fcfc3b10941b760b8e3f5350a79d9448064989efff12052848e4acb85044ce3f68af2ebe441fa00fb7d889b88aec5a56dfd8faef063e525681f2be40bc30ceedb5647d59126554f7a0f026c182b1b93ab94f5f5589c56a67e61758d993d9b5741cab82bc8d761e0b6019950f6bed614f0d506f75785daa93a084c2a52f260b88bcf517491738fbe5b03f6d1f332d3d702b4f8369a74c2b95a8ebf2cb6a1f9854ecc1e258812cd31f41e665cb9daf4d02a607d1c10ee19e27b7b23ec604205a48f493d7024b98a3471b46314e1cfcc772fbac545daf7f8be0335ad1fbf60c84d8a4a7f9704c81b9458ebf65acb41d0345b8e39914d26eea581222d5c71b43247fb37c9385fe04f2380f5844523b8ddf5625ef3b5a61d41979de2d8c6f946702045d70e8b1581364880f9364dc8a201705c8215df991361233717554384b5195cd607e3672dce6a73e34985cc97eca7bd6154a8d6748df6a79ca4f901e09ea36202afbfb966a4bcecdc49cf261eb490cf670116fc18fadcc7fcf5d5779e3a2e846a532abbcd311c65645617b1a9cceac8a922e17d980eedc3608e9f6c45683ad4e20a9ce373a15aa4b53e91c4da47af109fc1e3edf0e4c23d252912ab03249edfd86bf01ad7d9dc157f26cbe7e98709e6fb249374901ba4deeb05e0ed0d8d5251ca0de6e1417ccb914cea37f8ef81c1218d1f81965535d2b57494de54b05d9de5f3b44b95168af5051bba410719ec42f376e8913790bfd3154b47b34c01250cac1506ce95a624fdc31e78ec18c25ec27ed2ad736e16782bcfdd7f056acfbaa7573d52d1a1e2caa51f664d1f5eeff92214a66783eaa836b3f6c4df6f846f3fab424e810ee261d4fce18b8773feac881d9c2341b8889b11cd80e966d902da5f9abab2828a55f552e32976966916363e369c49d5e8c1cb5f45b258e09da9ae26f37b231a17129154f1e651c5e24ba39b192f202c1b4683eef1096086955985ce946fd48bf76eeff515b716126cda0a40b3cbe3598614dced673ae5450d1376868054c040cd8d965e451271dbed43b3df9b0cca6fa554258b3454a8da87720c682c437c6718ae154616ef681aed02635e843c43cfc07d1e190a061835dbb9ffd559dbe723b104a2f314944bda9c61be663aada3d65b5ebc73c30b900f637b8fb78aaf91a9ca006b8830e3ee099c761e4a557ee29cecb281670bb4a59629e0621c59e1cbf8b8e58dc8d837922f1b34e1c60bde2eab1077777e6f10d2e361a36c5ed0f24c3122c07e80f18af6ce47cd9f5df8695efd3e11b73a6580f2b6f59b909f4ecdf1fc4fea949b44e56b054f031d60d442d6871a26d438a5d6be67159cbc79093d06a21fb37a712caba08f9e4fac4056bb83928038a703d74e82ec09a642b697fb88bf62dd609a2dbcc2aa38cfaca26f3b6ca28c8aedce3cd59bac6df2b780b3d869f139f57f40333a7adacf5715eebd5a7bb90dc3a5a512b345ec1d83dc5481a1d5f4a9ed641581a06c15e64434d94b7e0818b0760b96d3d79389586b1b9f1cc967306669df91f69bbfa265ebd4ab9bd6ab6d64351d20f597187a51b96a0522b9810dc004493959efb51187f7ea478b0f922f22f5b83da649342288fe451919981801e7ffa18610f763f08535018e8737394e6284e32823e3dfba44500ebc5e9369e20d3895781ed92cd13dd7b7803e1b81bc94dc087917912379f8c164f070dd53790115f3e5bd4b0303de7ddd21b9dd30ac0c5d1c9b95b8b9c9961a1044cfa7768deffa8780e0aba64350a03b398b39cad33939774292cca226ad5cdac1fe9b4b5597f80a7a9f76baa5096cc018832581c7c3c16b1c39db7a8c2a99d021c5e0ed4288fd8a0c7ae7e6db26cf64f60437a3b43fa2449e0c5f65f8b13c0fb69cb4577236456e99b1d151f8ac36e9ccff2f3768894971ea97e1311c3aca88dd32c9de114b192b44b2638aa29d5191888fbbd65c2b22a5ad92b1b2077b24b461c67e772ba4672156059536793f259e697a471df94b765225c52f7cbb86b316db19cabd87f765a6deccea116c9c8c87011d151f8e6ca80959eeef520e0fe40bf23a5c8d2dddedf000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f00010203040535ff'
      },
      {
        'tcId': '152',
        'comment':
            'invalid: crafted hint section with last limit=ω+k+1=62, reads one byte past hint section',
        'flags': 'InvalidHintsEncoding',
        'result': 'invalid',
        'msg': '0000000000000150',
        'ctx': '',
        'sig':
            '9e06ba9502d30952b7057bb727c3319c14957cb4fb9c57a398ff565d4f79db4bb162734f0385f275acb7112c4538673b9ed083982686cba1a7910c16a4aace4b24f08379682b5811fd8b6533407218d239ab40ce11481b3485f78913eedfcba0ad8775cb5f658fa51670be22858809eaf396e22270e7a01328315c58b7242f6b0079506a769ac7beec3d54af46a4595f849e90119ba25fedb35cfd4c3ec00a300e5e5b8b9b142a0e87bbe93cb65aeb576879e2bb2ea9a1056141052a1f2e57d134a2127564b11f58891277543512cc084706270560c284fa43e404f8098d08d7d88337d4c005b6506bb27f2d64b55302cdc89fd0691058082a97f9eaa213847c6b451543132a67a43112b2807bd3e53310e3bc90c5e1c5b0886d114005361784e8421d53f09f9bb1309b497ae23ba4cd5b8d5f3bd646b6d5771b05f8bb4d0c8acdb50fe622f1417b8730c29c717b0fd5a6fb5452f049769b4a4fcd408a59f0681f2a1c1365e77adbbd6ff4e6374592c57b1ec9f70afa5609752db407b3ce427aefdcae168d1edc12cc1bf2f87c2f5c24397c49877c613ce2faa756100878c04ddda3009f8486be2dd89bdb03862a75ea253d332a090e2aac4ade57475e0dff06a3deb073413ca9c3366411590459ab7328068a59b3cf38b5643ecf1886563073f02b8b71ab5d864f9fa9ad1ccc65577baefc7021944e60ea282626a1833de0e542e05ff9cbd5521ed6781f6ff9e8d20b4333a081ec371eb23dd4170f8f54c4380b20b53dfe1ae3804a3c668f7f91c91ddaabf85470912002a7096f0fa59fcd73260eecfb5dff0e62a5c0768116fca8982d756e72fc1f083b09af385a7354b8b63c3956dbfd9398acd3202d75ca55cfb3b096f09f81b9aac044214cd17a2a9e80ba3a0875f4132211d9ea7b0920bdb8a9ee4301eb4530d1bf4d41dcd75c05b50b347753793f57183cbde3e4c438063f8bdff9c5d27ae36800c65aed4adf1e6c9b440cb19990e191e75c02e94c876aaf5c18944c2a69c7f672bb8c66bed118dbee6e80c26979b7d19148bf608b0b5894116f86467d9670b19342e5e39e0261b4bd1dd3acefc4a5f50a4ee90884b0928e2ebfbbc57e0b7379dc622eb3cbdef5d6d5b8240d8389a7c3ce82d740a57089cdb173b7312fee6e9165ee104b3ac440ee24630ef6078f9544d4d54c6943b8ca781eba7824b0e5fe8143d4e75e3652746d097f5763e74292ef00bd276c3a7553a237c6df2c8a245f9d92a57df6cfbd2beb9510a506119886b3299b875de540d5b922b47d6bbe2b38ab81ed23e718c4ce5e1912d8def1abe9f111ea795c9caba3fee9bdc13dfd08d687c8f684f62f5ab0dd5f780487ab1bad027ec213e9c70810e6164b977b2a0f5e12da654b9d4db4f36fe0057f49a8056b1b860e9f53f39bce2d49470140a813ac94e48f2d75e2868a78933a90c79b40ef5b35a891a16b17f3748d06b8040e2f755bdcd06db5e94a23e67a38e2af8283e1d73ec95cef7bfbe4375c230df4028b324032349d29582a58da69fab45789153eaa06dda10b82d220038432d21dcc7ce4432ab4596d7dee0873f8d2e52da7ad0ba6f1712377aa83e33bea89cd3be31d31019b256c3d21609898908682ec7a60182ed609ab25ec489c6b0f0e6ef270f771dce06ebf5b8f187158951b2bb7bbdf190c772e89916cc29ac1d67c44dd1202eb400ffe993db91c6154e14471556b094c053a13f70b6ea5ffdcbfb0eeb0d7e172f7a561e98161ee186392a9f074838c6b6a1b6d0176bb64e77f18dd24f61a941088ae51b812156f94523f884c79ed0b3e078a6431ff205966bd866edb45f4aa2d3b810771e982e66f4a5fda1849da4a8dc344745a1ec3b46c308bc8837f889d8efb5c56722ef82d1a9791a330bbf90dbbbbd9b40c55303d9dfd0d0cadc874148257d42fd5929b0a7ffcd73e104f5fb709bd7b27732f7bc614986c8bd489c2c4cd79925ed638e9931381f531435a5bc8f8ea3b8d4695efe907fdddf7790d867cd6bff0be2a0876d32b325937762b6841962befe46bfb3fae045f655dd8491d9ef93692ce6e095e5cd2267755afc719bf8b3c3c7f8899e5c5728e560c3a45f989815b515a38441fdc0be954351fdc12550a07868a322f6946a7fd761ba825f5deed69b11e19019b769db1235b2f8f82153bec5ca16638e4537bd8eb17e6e5f2ffe76c703d2b621bd108d977e7cc781f97440b8f135f4b10f47b4102662a28d6006f8cf8238b176fa3b1c6f09912ee15094173139c0b57f47077614f4ac6e8878c784aad3035dd00009482e0a88bc1bc0074c95f7d348db48eb791813e14f4dbf27eaf30da358e3cc1bc058766b66c1d9d7d9522efbbaac48adbe29b65aef63384acb5ada1d887cabce30ac4be4c726dd60ab5d3b98690f4194aaf713aa86f64a285bfc13e27d4078a9aeedc8046090693abe82bcacce30aec7d1dc95f402dd974464799d9fee1bb031eaa625c7c1a7cbfb40f7ea6b4c28e10c505d2f3fcfc3b10941b760b8e3f5350a79d9448064989efff12052848e4acb85044ce3f68af2ebe441fa00fb7d889b88aec5a56dfd8faef063e525681f2be40bc30ceedb5647d59126554f7a0f026c182b1b93ab94f5f5589c56a67e61758d993d9b5741cab82bc8d761e0b6019950f6bed614f0d506f75785daa93a084c2a52f260b88bcf517491738fbe5b03f6d1f332d3d702b4f8369a74c2b95a8ebf2cb6a1f9854ecc1e258812cd31f41e665cb9daf4d02a607d1c10ee19e27b7b23ec604205a48f493d7024b98a3471b46314e1cfcc772fbac545daf7f8be0335ad1fbf60c84d8a4a7f9704c81b9458ebf65acb41d0345b8e39914d26eea581222d5c71b43247fb37c9385fe04f2380f5844523b8ddf5625ef3b5a61d41979de2d8c6f946702045d70e8b1581364880f9364dc8a201705c8215df991361233717554384b5195cd607e3672dce6a73e34985cc97eca7bd6154a8d6748df6a79ca4f901e09ea36202afbfb966a4bcecdc49cf261eb490cf670116fc18fadcc7fcf5d5779e3a2e846a532abbcd311c65645617b1a9cceac8a922e17d980eedc3608e9f6c45683ad4e20a9ce373a15aa4b53e91c4da47af109fc1e3edf0e4c23d252912ab03249edfd86bf01ad7d9dc157f26cbe7e98709e6fb249374901ba4deeb05e0ed0d8d5251ca0de6e1417ccb914cea37f8ef81c1218d1f81965535d2b57494de54b05d9de5f3b44b95168af5051bba410719ec42f376e8913790bfd3154b47b34c01250cac1506ce95a624fdc31e78ec18c25ec27ed2ad736e16782bcfdd7f056acfbaa7573d52d1a1e2caa51f664d1f5eeff92214a66783eaa836b3f6c4df6f846f3fab424e810ee261d4fce18b8773feac881d9c2341b8889b11cd80e966d902da5f9abab2828a55f552e32976966916363e369c49d5e8c1cb5f45b258e09da9ae26f37b231a17129154f1e651c5e24ba39b192f202c1b4683eef1096086955985ce946fd48bf76eeff515b716126cda0a40b3cbe3598614dced673ae5450d1376868054c040cd8d965e451271dbed43b3df9b0cca6fa554258b3454a8da87720c682c437c6718ae154616ef681aed02635e843c43cfc07d1e190a061835dbb9ffd559dbe723b104a2f314944bda9c61be663aada3d65b5ebc73c30b900f637b8fb78aaf91a9ca006b8830e3ee099c761e4a557ee29cecb281670bb4a59629e0621c59e1cbf8b8e58dc8d837922f1b34e1c60bde2eab1077777e6f10d2e361a36c5ed0f24c3122c07e80f18af6ce47cd9f5df8695efd3e11b73a6580f2b6f59b909f4ecdf1fc4fea949b44e56b054f031d60d442d6871a26d438a5d6be67159cbc79093d06a21fb37a712caba08f9e4fac4056bb83928038a703d74e82ec09a642b697fb88bf62dd609a2dbcc2aa38cfaca26f3b6ca28c8aedce3cd59bac6df2b780b3d869f139f57f40333a7adacf5715eebd5a7bb90dc3a5a512b345ec1d83dc5481a1d5f4a9ed641581a06c15e64434d94b7e0818b0760b96d3d79389586b1b9f1cc967306669df91f69bbfa265ebd4ab9bd6ab6d64351d20f597187a51b96a0522b9810dc004493959efb51187f7ea478b0f922f22f5b83da649342288fe451919981801e7ffa18610f763f08535018e8737394e6284e32823e3dfba44500ebc5e9369e20d3895781ed92cd13dd7b7803e1b81bc94dc087917912379f8c164f070dd53790115f3e5bd4b0303de7ddd21b9dd30ac0c5d1c9b95b8b9c9961a1044cfa7768deffa8780e0aba64350a03b398b39cad33939774292cca226ad5cdac1fe9b4b5597f80a7a9f76baa5096cc018832581c7c3c16b1c39db7a8c2a99d021c5e0ed4288fd8a0c7ae7e6db26cf64f60437a3b43fa2449e0c5f65f8b13c0fb69cb4577236456e99b1d151f8ac36e9ccff2f3768894971ea97e1311c3aca88dd32c9de114b192b44b2638aa29d5191888fbbd65c2b22a5ad92b1b2077b24b461c67e772ba4672156059536793f259e697a471df94b765225c52f7cbb86b316db19cabd87f765a6deccea116c9c8c87011d151f8e6ca80959eeef520e0fe40bf23a5c8d2dddedf000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f000102030405353e'
      },
      {
        'tcId': '160',
        'comment':
            'invalid: signature with ω+1 hints, encoded so the extra hint overlaps with limits[0]',
        'flags': 'InvalidHintsEncoding',
        'result': 'invalid',
        'msg': '0000000022e4842c',
        'ctx': '',
        'sig':
            'fed9beadeb5b48c65e7a7e263e45160ed5695039ad4bba85d9cbeac120911638580970eb92b529cd948f9b64901baca037a65f4d453c32b653af2e6392ad4d173063cbd56837c338f08e7e154539a13c99cb612afa19a574941b3eb0142fa4f621cb389a11d6415ec16a67b2ccc4e40928d04bccd753c6d66d31ac89225d9d0f8dd69261a7c38628f5b3d4a27e500a5fc43d442bcb83d967ab315076fdc522b27d78f617106bf8524e092cb824bb4b13151951081d9619c70696be7b17b7838cd6da535d0f73fcb7df6f5b68c4ff26a0593cc1ff14730f17a6d9546d1352f0f79d3603f9f18c9dcf29b26369e49aa6a1c3f72fc02d8ae5c533f5674a0b2518bdbfdd8123d1103636a5f1530b9eb50f38ff536156aedd81b1ddca33a139fb60ac781ad55e8ffc2847dd196ae330fdd19055ee5797ab14087ca34eefa2dab724544268a35908dd129d771fb7f1cd1988747daf0b5324948dfe7204e593e5c0ecd0818c64e4960c2244a2ec498cd5c81e43c49a962576c2a717d02b48949aac9ff419f87d82d98cdbb000e4689d56815bbb090711f6b2d6636a9a3c7cc8e7e8b785e3d870a043d0766513d4b8d31f2b5fc7ac7b79108141c6664aa56907cdcb93bd0c1d3a2832c566116c16268c1a84cfcb0e511751872833ed49721bda3f56f66eb8bb2ae52610c36ffabf7f897761abc736298a949158704791b8748a4749ef84918bafd05569ad40d7a4ea233e5a5a751419580c3699bf370b52a8c45ce1b975228faf9d32fc0e78a18df1ed69d1f54fb7f6d4867fc5f35bffe64097622978ebb8c6bb0f175643a45067d3d15be5e40eea0e5ad2d5209b7665db218fe4b3bc289be683496b27af28754db025f678b1c38b9e024ea32130989481e46d0508ec278d934e3426baa316cf6b92593e2e9f757d08248011c0efd381cbed5b9c7714e400bd8a5261110ca7a34771237199e38bb4e3c1baf321d34a63150fe52f3d3b6e478d4b49ae1cc09c5be9492cac686f98170a8af520fc2318c0e36275b6541b0f2fe1d5c0c9f85cc2ded70bfd34112e05369640b2bfd8ba857576f72aed9dbd54a9da3ad0482ff80f8e07d8d9c245e1b1a8605c6319b32c168899385c22494e5de4dbb97ac7dd11062b79d02afb354b9f765df6753715ce86ef6fce08371a3c098c3a682bff2c5c38ba6635725bc075fae9716edd252e8a123113ff1da957675c53fb200b405daf529496af33423fc1cc6f57a4c0eff5844f4eef0105d0daf0edafb99d55d2af6851929e925efd24c2fd4c61e794f4f2f069510f34cdd862a23c29cede896730449d87d9dbd26e3f05df3282fc9ba0704d08eaa4ac1b1c78a32fe504adc809296e53905294eeacf758faaa78b4dd9dd30929b893f66d92dd3310a06c5e6cd3bb9b81f0246ff39948abc38959389aac17178db6f4c4e3f6eeea658ac1325eadd918a03b3175dc32f992bd51b4d4a1fc68f47a8907662807a9940386103844ad3cefb63f74c4d04f75160d51640366f280db1f871c1d6fef98a1fbbcbe16292e0eb680be19982603160b022e02f185158e5168a9c137d61c9f1483c37d2f35aa7c29f78adc2cb875674e9df246e0dc12a0b96af9f1a99d0daf5cd4e47386f4e08043d30a257991335aea0940e4d5e2fd41723ebc9a9a198fc7d0bf01485dad0fde4f0ad639d9c7826b0fea7f5fc5503db1b54676350c2218579805483f7fea4fffce077e4e5b0beb096f3711575d9703ec223f0349c2ed63f11098de8c73bbebc1b4d012d011f40a1e430b7e910ffe8024e541e96f05c600bf4a7a202b2c6f6aba29fc9af4636df6a404001df1a9b9db78fc68460dc333e75683b9f2fa1f8f6f5e005363ca931356557f1cc16d600d48dec96de15065e87d0ab56c8a8a8ac8d0a9c0deff6c2305f2a418eb5ec3a473c7cf419db05ff3a8b09e2f1d969241f65ae6885266953f231c5bdf52b7ae777d4a5edfdf58e808b7aeb913e38e27200f15ec7bd3c47c8485fc4f40a13250f111a37b588ed669e01121e82f0cf25b8a25b80fd00534064f1b716a8a8906bd894b2c03362c9fc69ac13a462b476e6ad79d74429c2264f0f737bed66d8eb70afe1263762ae4a981c5ade7ff4dbb62403b233bd9fd98d7049de1708cf4dd691721cbace8833855e86b9f6c7beca567ae8e8daaaad6aaa6eb28516d3495833bdb24fcbd673f9d3365f5f0b7f28bdff27e7d09021ae70a935138f94094e460f3a5fd5dcd692852c5bb00c3412d5056929c99370694ae437f1ada7ce8d5b907a9640816400e81087fd4b27f8f34cbdfc125cd6a12ea0ac77ea0a21513da4a801828cf0451bc2817bf00aee26340ad8adc43d9e8680aa43f9336e353089f20bc58ceb6a651c7c0a7a4e5e3176de554423136c9b4cc4f2d1d4c2f4d95cfc619a0102db32e5d65cf284968d4fdea513a2ce9df9af9b81bcc15b5d118e2ddfe7af02c67efd0c5085140065842e5585736fe8c75f4ae73469a084227d02e75540b2cf34eec3575d423f5e8f36feb34bd68443a13edf835c04ecd2229af57d0784fcd399e03531a4767a2efe9efb9bafe606abf6c98e3c2cc467a2efd9c0f0d1c9adaad53778ec36aaabdcb4be383b625d41e5afab6be83194fff130b83692f0b42b28a010e2c2a22bfd2f55bab6851a482eb8216b2aab0e4b7679d11e695e7281a5bc9f919723cdc86e7927e10a680c519749b13b8575f5e3d0f2afa2285e9f54085dd222dc391d4538e6ebb2a7c40f828b355b0e08bec63e9630eb7ae2066d99a2ca4638d37264d47f3e202c10a81cc40e310e4063dc4a4e05040f33b0383f7cd73d8af2aa1538aeb2f7fdecff7990343e3b63e90344205f6e6edf9a82d3e3ddace7e2fc7fb28710a4a0154067f5b970ae5bb54208215115d42a395c678374c36d4a8d2fbe960485399fe863eb26780d354b78af2b5e996cfbc3b9aad9bc7397668166c924dbcd5fb8df251ca12aca5fb18bbb3354c11e1e5f756b29456a9b4f9b5c731015f16211640831d6532f30f158a75a4b9f4b654a0421fe8e6ba8063e029a788548b71573fd2187f04be5a155ed4c15bc0a48f332686f89e9739a60741489ef06dda333d10495a1bf658ef262c7d4eaf4676088e4ef450fbd72bd27137402f472ae6076b1f8c68c808f0901953cb02ad80371066da71de55d8412afbf20544fa09f91b77859b3a1a8ecb41be88c915be6387e50b7c44d8b149aaa6494c45d2ab5d47c373d152d1695a9a1572caa224252d6973f859c7a43766f63010b6aee2ba254089f051b958288271a25d34d890e4525d86ab08b6ffdba5a538f2fb92834b772982ae18952716ad5ed36efdee5838a6a67ed7e98c239770f1ab98a633d0ab2777046611ce6ea34cb083d5df7e045cc104a7f6b168e7ae3baedde19b9990f86f9ec9c7c0be25bd36afdb7bcccd7622f7635469400ae41b40739e493f529e82d713d2cd98628adfd2054c021ff95e7fe8f9dbc5a89015897e52cd61d826f85c073bd8bdb88d1a308e13c99cfc726531f97ccd45fd8e74c349260da947a41ce72a6ce33faa712bb6cc80b32834e9bf5deedbbb2bc269c4657e7d2f028cd5f13c5e00e3a1183a86d831b7bc8f633fe787225d8a7fe6c1a78333c1a33b6a92a944354fce89ffc885f553a1a8455b6cd59ccc6040319484e29037ebc1196dc41384ccc21abe5ad790cfd3baeb271c9444622d00ca30bb3f0b5192cbc9e136adfe4dbe37ae00695014c6956b437937967b2816b7ab4c3d7afbc613a358b46d7bc4b9ab3188ee0401ef319ba2b9250d19f55f1d3ccf4fbbf3d0164392ce87ea9c6daf5436024224865f382dfeeae406bda19a940fff3b22eb4e29938b3d9ad27d4a0c8e209ef2e4ea2cc5e0665432443fce75ead0ecef657e9f29da11d048dfc642fe255211c4babb199324099beea858f630e8aca2aaebee5cc3924032c3deaab26a279ee2121c9cec830d3ea968bf0092e35650c33ca6d4f2e61f26d54ca6ee49df0c24f31d500fd8ba31153b20b3da4c8e57605ef06f619e5b2ca4e03cff94703e9357bb0dd6177ef879c83361d35e61fa543acfe748d05b8423328cbf7aa2936dccae2e0a4cdae1609c3d9a4ad07e34544a4292d5b1f363a081c7ff28d16a9fbd7cf98b34554c35c664eeaea00f59ff6d881c8b53aebd2bc68583f1dbcae7d30ad896108f3c88da985e6856f17af39a8789ff19700bebd02ce86cc866f42eb986e631215a721c3571b29c431149255330c512662160721ac2880d6831b662064e2dfaf14ea3654239b77c2f77d225736654ec3e2cabc9e0e4ca59520106379f103583fd8b2522c00372d12ee5cb91dea046c7b7e90f9342d59dbfc3c531222b78824e9be35f3337feec10e8ef8fd069f135b601546d25b15755dfd85683fa2f88bb5f7067813d8e5ae52ce481695f2ea825f4c5bccc74038326b542feb64906e2a887407f9d34908a907e8904957f4c41a2c5edf3430fd5abae089260a6447f4a701d4ee75c788102eaabc3def7798f76d3751090d9aca0091502ab4b249e089e1f20be08ae1ed70bcdd880309f5a0f0cc6515d616bb224a804233d5113080b183a729db0b7c4e30a0e2635bdccd5f71e385e8286df23252829424b5d66747c83888b8cbbcccde0e62e3b44526d757a839bc5e0e8f20911172a3738'
      }
    ]
  },
  {
    'set': '65',
    'publicKey':
        '2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000',
    'tests': [
      {
        'tcId': '161',
        'comment': 'signature that calls use_hint(1, 0)',
        'flags': 'ValidSignature BoundaryCondition ZeroPublicKey',
        'result': 'valid',
        'msg': '48656c6c6f20776f726c64',
        'ctx': '',
        'sig':
            'e7d6a414228e2352a661b61f52a6e6e53efb05ea73d31bad30e8e06a8ce991cb62c0a2c7e20cf293111a7e94a3f59271000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010101010101'
      },
      {
        'tcId': '162',
        'comment': 'invalid signature that calls use_hint(1, 0)',
        'flags': 'InvalidSignature BoundaryCondition ZeroPublicKey',
        'result': 'invalid',
        'msg': '48656c6c6f20776f726c64',
        'ctx': '',
        'sig':
            '704bf18046e2ac12be279a97302202ce6f8d8724d069c1cdcaff0a4ee036223921df9b0cedaa9f4ff9180cfbda4a32a3000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010101010101'
      },
      {
        'tcId': '163',
        'comment': 'signature where the 0-th byte of c_tilde is invalid',
        'flags': 'InvalidSignature BoundaryCondition ZeroPublicKey',
        'result': 'invalid',
        'msg': '48656c6c6f20776f726c64',
        'ctx': '',
        'sig':
            'e6d6a414228e2352a661b61f52a6e6e53efb05ea73d31bad30e8e06a8ce991cb62c0a2c7e20cf293111a7e94a3f59271000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010101010101'
      }
    ]
  },
  {
    'set': '87',
    'publicKey':
        '17a508179b35057099111733da28fd1a2265de7d8ab22d5279f13bca84cc42a5b8c9644c121e7e1b81723c5295be288fb6c36bfa188b6e08d913a152350947fa2c8ccc3fd01b319f65a2058a1dff54133946cfeb408d0b6dfde6bbebd7e0591cfe83b8b5452ceef6c855f7d33e06a0d269345089ed0d3ad67d84d8a4a34d16836004cff125469e8c3387abd788b620e30c1fc23909117a0e34c42a6631d9791347b1b2a3c9ab3082416211afb7bc3f6ce630a7019af19f736cdfacb1e7db66b65ef56844d2a2b0753d09283a7a0b66f77596384e95f7ceddd1c4ba20edc11f1eaab695bb963f6eda1c383754aa372a0d7729bfa6e0f142131c2367ba3f89ce3de6c357f9a7225b7cb85f6b3e8a3a122e8501fd1446b8152a415c19dda1d2e4590cd994f6664b4d1abd7381468c3a085abe2741a0cfbb81880664b271677245c4a471bf8bb8e0192eb32e4fb5e8560f3c50d6b19a353e486d0fcc2a35ac046286e707e095f61786d92212686a65d39b6863e0f8cec1e1997f2f845e4878ca9df650c746765296790863e51d012d32dffcbd746aa2276d04c0a57cd1b3d6ed06c0d66a0897aae5c49c97b6f19ae829baaafbfed28a52c05963c6eea9eff69528294207f8cda75280f7c486e6848791c8e37015479f2e13c28a9fe654dbde11689875203aaec51be3da7cab1cf31e4ec476c0c830cbdd04ac02167c0a6fbfdd6548b1fa525d235c7e3fca8d63e6427503b0a45c0bfddb428b837c32e8755441077bfe1c0142bac357b012a46545bf4148d465472dcf89c9d73b62357087e229f53a450d3cce41c8ee21a9d54b61e34a794f5b1406a70724ab0c3712c49df231ef30a956075e907c51b63dd1f9453dbe60e25b0f3cc0354dfd7c9119313919e77cb2c92f544d3e5302b8827603e936b567e99bfe9904932585a9f01a5a1b5bce07565f1d84c6b1c5c86259e1fefcff18cd06861122be6836be21e40be4eaf6bcabee8f634f95520aa914bb51c54dbd67d1b9dc5e38831e786c283979a963a3206b98e339edec4128b0502d4d47813869713e431a529a03c7f54b50123680f2b7f256f5d2b40642203259b9e85c62253d5670ce372193f28b5aa48ddd643c54756a2cff808c109f74772961d8db6bb8a17547c8f29c7f5ff3ea06740b867d84917e07f3978ad0281a20689eef58467e768b6178a9b36a567289fd39762bb3e4254031b2798a4550857f6af369d484392cddd7b48eaa2942e2cbfe754d5ee2da2b7fa71222e4a525ff5224d551a778ebd828e4e0499adc74ff0d59a5abc78ad6a8abafeedb3c99045a14423507f85597b1a7f540982f7d72ea13449110b442d54b78029b4c7fe3b49396dc6c3b7d58792538fa907963de10a4b724548142541cdf1512e0f7ff1b10a93de63541b8cc3268b4de20ed26739ee8973b6507ebe48965602c35fa3f7d4278146b598d7d7044e16e97e9351f7c51ac25573b7232ae2432638e9166190e7f7a7dcb5096ecb5d10017cdea2a82b4f56c7385041c6919a7e36e11beac77ec3f25df44e7b596c1542c1e376de3667c0e903fe25b57c338e9d93c5570c484f0ddab4f57d38f292b23599d9efc7a9fd9e078aaddca0acb1a196d6c45d3c8be6f39e8cdbe3299e370b262e0bf6fb5f005cae2b12879289d00bd8039de6a571c310d87557f5c9a4f64a0bde7177a8464722a04bf87fa2cb0e312d4fa6e536c61d65dc2c1baf144b0d1d1d75f4c860626ff773933efa9941d105c53a1d92c4f7c7bba4aa969590acef1e50901870f59715ac14d9846d83871a77367be57c63f88bc2c02eabafe678f44925a3e605979282fcd3f284736a1d346c033cb782dd615e886683fc37cd87a91422857774c63c6659096eba393c56225ed8c3485b4f89ecb07d53526281a6426ae7d67cda52fec5ac32320caae9b96000bcbe9e8782be88cb1ca6dcaffb74ef04c77e03a994bea2c89e4fcfa44cd0c9f4e30705a8b7b20df8c76b05a4479400e07db03d243e9fe4c90d34e9245f1e574be9a388f5355482077e4e98b919de024e666fdd7d51ed2a0d58a823e7497eb07303cf1d6d5f10a536be980220de5856727e5c13981839cfa19740988e7771a2b984f53ae3a5916ed881a4a90fe524f0bb3778355882864f8961fade32e656fcf9f524e748c8196a1f1bbc57bf8da7b36de9b0080f0c7bb8487a2b7bb7a81a8ff43a2539b367c9a48c70041520f05ca3dae316dbbe3118218216f52b7bcdba7557c4c9d861803a5e2ee01d3682e1261d7cae0a99fb8de909eb2bc1e112aa43cc2fa9c76a222bd85faaaba5d9ec2198ac45a295181a324a0592632b89e2752582cd5e01e1a610e7563faee10b76d853109e257e7c0c248a9fb7933f514b07b4f4e3a4a3d2cd22e8cc45ebda3bef5948aa050f01eff85ae98d19f69c51e67ff89f2df0c5268acfdd325e84591317e05cab4f9e6358f249c4ddf4019fbc8f511549a733898a50efa9e0793083de0b15b5bf78d9f63d8df830d42df2fefa27b89e0ede2a702eb9467118fc0ed44edc63ad1b1935877c34843fea06fdf388bbf83e501723a13cc6cc2efbb9691fe28fc1d45270591e5bdf7aa1c82673544ee29d9e6c9da3328f21e9729bffd7f4e56de585909679a74037105fdac3f51ae35f69d9763d2e4cfeb1d4a8fdce99bf1aa21f866a9f523b2a9549e12258a4d19900cf5db37b67da19b23563bd1d701c6106fccb28e4689c62e1a6cf1abd763d7239c2258b765610d4478be9f1650cb8d18923592ad0024076e52f9bd0a3894fe97bc0a1646b4c37f62c27f32d0df270260f47c49a5caf110e4cf80168a7d54b1c70bed9bd5d9a143ce869a05cd44ee266aecd6bfedb39be79e7c7d5c11a99575ebc0f389cc55a4fe1469a2d61b70bfe4b74e3e27521a037d2b9f4fdb377231e2ceb214ba90f6953865c683215203ce963875c6524c01b789e0389a9f0c386eb236f0dfba6c95df4f28ccc7ae7cd473f9dcd20817cccdd211bcbc78b064e936e4ba2813df531128428ddf410e6ca07044aeb4cfcc0a16c995ec51c8af16a541ce18dbeb69a26635632dcc24ee52a5eedce38c502cd0e356ec31341c893f92e6063c3a160a53d34b85e92357a8ebaaad8f206771be43ee48cc409825a7094bda529ee18776d9e67f1fa1c1419514309d70ba2443be2f63b6943478d6c0f56dd058731e53de4c30bfc7d915e9284a56248e81944392881666680d4991f04269ec9a83b24b458ed59a6c274de452ab3013c103a4920543e6a7d22dadfd764f6ea39d49b910ee0dc216e547aa5fb4382a72a568ebe83ec00416fb5830dc21c24ae72416602870cb52c3a8a1c4c12a4b287b9b800d31c287ca161f404a9e598a5358d28b3aae43e534846bcd0d7a9c7652ae01e6698c79e315aca8198f36de45af7084b1cb21ca2ba0ee3a547a7343a10ef9e3fd17b0a4060badd1409a0562cba25b84fd578268fac53cfbca08e6cf6e5419f57262eb5813c1d1324e0df1d483ade08d8f6c62498e262485ac7c2872b11b42e5c1b797fc12e838b38a711d364d45cd1ed35f7faffdf4b0fb0eaa312fc3d5af77909b0649cbbacea10c9831273922b5b05172face9ce6cf324edf6e2f5f5fa0a9f0463eee938b30adf3e55664f94d274cd87dea901a7e08e805',
    'tests': [
      {
        'tcId': '5',
        'comment': 'context too long',
        'flags': 'InvalidContext',
        'result': 'invalid',
        'msg': '48656c6c6f20776f726c64',
        'ctx':
            '41414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141',
        'sig':
            'fd544d3e34ffe17c347a27e09141e80251e7dca1e8f3d226f3d0afe48bccccb0a2029724a25942de396d66d7d62b8cac638e131bdef8908dae9d0cce2dfec34e912e772cd28cfbb8f5c92bd05552da7bf0e06a3623ae1f2b02beb16c4df832d74c48e8c27fd6b7e67a9ebc71bca5139f5b614e49e7220544ed930f4918c5262eb26217246edfb50eea73eaa85676127bb9bfebf34239e8f6a159be3630e02ad810ccaeaee9035b6b7f464e3f70c2cb0ae60748c1b38201e5f4126ed19964fe960aabebdee7bf5bc00125ca9d04570691dbb037dc6db940d5689b16828d73db1098776905f679d5cda58e67448e8bc8d7215a81353d4657fd478ff19efbe5315b29f94193ecfeed43b0beba9c4d06255764bd980d34661902f58854c58f07ea4677f6cd9c348601d76e66f2ecf9c86a321f06dd585fb5b9cac17a50d18f28bad74b2749c1a143fb35053a546ef5e68394d0024a0587eafa35a23791418ed0c8e14e572bb1c0002ba65ca01b0e08b0e054c8f4611bd73d8888a2c6dc380f384705058f62ddb7d0b8f4844d4125fc4bd286fb513ebf4f1152d225792954a482172a4f33fd57a9f7302bdf59b3ee19e42cdcd3ae27b981b0b902e91eb9e84623f3bb9436a7463253e5d2e2e0cb8a11065d78ede565866758ce5202f2e46ac259e566e9d18b607dc8a6e1440264549df73945cd2df996570bc0a12fd9ee4faf5555896b25e413a5a1aa545d27bdb0bb2759c5f798304010d21b6b4b1d83bfd55ee022e6987b05ae498970990cef890927be6f76b5c7aa1ec3567444334c0a7a9e4f3adb321d5ccc24013552352cb4dc5295ad61c7548a0fccae215192896cc15b96f65fc3ea83cabb505a63ced78ca7cfa1d2e8a12e91d31f10d763373a438cb6e527ec2cbd06cfbd6033895f71ace2c2f091401e420259978e73729aabd6cad8da4e9eb6c8d8e39a789cf9b37e84d1b38c8baf13758dd5a29a6797baef2b54756dd3ad68cae4f7638a803fa6783e8d830a42e454a13e8393d8e7c631ab8680fd5822dde3073f4d2f2e9bcba12a8c1f7282e8a4f19ab4c0ef1f7ebd52f6d1bc278c7d6d1440b2ff2b706893aafefbd2d46bb6e4b49c0c0c1617541b90968876df160373dab50e8e8605415d7b9a509ee8bab502e5144b884ef45b05f64d96cb70a3428ee0842c78220f8e5407bee35c2f2aeba68052b1dcd053c57f1a88e7709ccbb667603317fe9fcc40afb58cd38badc4f0136c2f60848270c6ea8afd4be9ff1d214a8dda6256dfd9d18d793984915120a489eedf31eb82550dae3b7c6878f0e79e4512ed19f0b67d08145627b069a36ddd80fa4a380aa92e6b0e591a96755a783c91d2e9611424ad9f0f3cb66ff3e79cdbf77dcf80c3701e1da0cd1e70a33d5754ce9a3a9843e9d2cdde47f11c65d430399cb41401f86cc78959b42f7b7463de3e6cad24066b6a6c25fe41a75ddecdb8f7d24eba99adbabc864e4d6372cf1a88c09a44eeffd6886a3505835685e13f0c70b63b6906462a9027541172b35b2fa9868249232f97f2d7dcfe48d1f890f77f14f6f16a5072de8c417331952d96f093734e562520d4643f3289e5f276fc3466d3ceaba92fee67b21a2eededfa31f3b5aa47777b2cf53b27afdac507b95ab59760cb284ef231f4558b251f7549f13e48a90876979c71f189ff34fb69f2c08a02259586feef717635d7d10ea7934376a50d8c212d4429392f6235241d0d7ff084c866c3fd76ef73abdb40769cd9b965016beef582f765feab3175e0fdde8b71d207f641d5ed8efa56f9fa8970e472b2f5eb6b98e928493ff2b5ce118bd04d155450f768612515d4809e93ea006a41e881e98b66a99683cf4449e92582ab70059a8963abe5989c3a10301152df95b2d17132dbc62043bfdfc38bdbed6c0eb02c2d2057dd495f7040c6b4446f9d63015ca9013d3519cbe4ef8ebf53490b9336daa650c7bdca437789cd30c63d9a094c1ab6cc7545c615284a6739873fd1cfce2a959b9896031eb9241c6d0db0c7085617fd6512c6e5aea2532600bfc9365b2f9f74774406712cd99d6c2dbe898064e999996616781c9841cb23ea913ebd1d0127f96273ee8cf63f915bb5578852bf02a9a79366e59567f98a438906db881f6ebad5d6f091fe302f5ee5ea36ce3341259b479b847da892a16d67550550a58471bfa880fe341366e882d644e2ae209ee69d1817ad5350cddf65247a57a1a8ed75b1edab2c63550a1c694eb1eb8ef30df4f8be2c0785e13752700fc1bbea959a712bf77272bd77ab46aef133a9e3812139017cb94e19148df5288182ca756c7fde5ae6a62879a72f2120b54f9717703002e71a6d28468f0926f514554420f42feea8c7c797b477080a355d911114cdd0ef6d6119fb617da1ff648228c2f8d54508235a0dc53091d362aaeae84bca933591c146e2e59819b70829559828b6ae4da5b615a01056edb55b99799b1c20539332f82d06ef58784e6d07743134a7b9727e75450d474182b49b2af4d2565cca8082be7ac48c1b17f519a76f1d13928062af34a9be27ba1d6a4c4ae6b4ac0dec08f11cc55f8e1b81191c301166b2fe73ed6c576d31575b6361e8394f7f0a30faf2e312adadf4789c7b045ed7258bdb0776601c3fea21fada1d154650ed05743e7f08201120c2f96fb131af0954594710cb5b9c7eb3dd0690fac1477ce913df7c2ac36e4a60d0d6cade2634499291d85f2a758bf65c202fb627dfa1f35f40699f3f3ae7be271302aa06461d10dd3690aff17ee62e717c5fd9a7f33ba328465fd107c4a3aae688672ccefb069af98046513956ade8b4e20829819ff502d0665e99a421f8d53782a73901a879996e538e8bd650518bcc2cd1e0b1457ccdb0c4eefca13b3045543e8b67fc9025f05c827537e827959577513fc48be9918e0f9f4595acf3563a97215473d3181353a211762c178efb6a900e782c50b38827a7b34d52f0aa3d2e398232a685899ca4520f7bae1f00471477e6ea2e844871587a5c6003445639dd699d7d30c01237bbde78b820af92e86d60c3de634fd56ed9502b22796cc363b4c113b2f2f2a6823ebd3c097c73e4b2de5f775da5414d22ab7da0a76bd34b5b792237571f94b24c55ae101e68902ab77fefed78bb554c51a3667d9039ff61b708643d32b6e9aa79d601a1daf7a3d5b37ec815ddc6836b08966b4b8d87d3f6d0e48eaa951ba10caebe2eb0cb1c9793b3d3ad0c965fa44fc7e951c34d4018ce82e4b5a317b3a580b4eee2c7637a3d3f38c317249adb497f6c7088c1cffea17f6b871f8c8e3d11ac8a060e7b74d6358cc741b18f19cb0cf5df052f66ceffba1e7e13f4eec0779fd68bf390b91c150f623faaa7d5e4bc6edc86f9a23fe6fdf7dbfd9a8e005b3ed1c046a74ce48263f60e7e576c1ae9a4faeda5d0dfa1ccf8ca7dbaeb9043a10e5aa3c8c86d13923821aeded744785a3201687d151cd1890bebb099e07387c1b4d57195679e081bd8167f34f3ede016a9a72e367931e1e92546de6194f0510f647f374a0c9bb3e5f5b422efdafa51fc233dc7acb49063858888f00f1cd5fbf2f61e71809145fe73add2030644159ff46e5dde146728b47be6e43ca1f82da7d396002d285a67b03588a6503c86fadc5193ddc684f7fc222f627ae4223ba133bb2728a3a93d0f2da29c8b22a2b6c3c97e0a1f496b07c2a451c27aa8fdaaa77b7d73c98a6f2363a8ed2811c597d187684bba9acc41ea9686542a93cd0d27084590b9e455aa4cf1af1198ef73ebdd2f32cd15b37d89f14f67a28e32f6fdd94d91cdaef7d40a90de57eb505ef6397a0944accdcd32dae49eb7543859cf49222014385a902ad497b9cf4a2f0516aa0e229ca836f7f2565a03c268800346615665823e7d3ecb5b40f328c0d8e307287b0f630acfb9c672c323af43a4476658601b782173dcac214ca63a7c022260cd737b3ef050b3b22c787441c1a1c3c82ae27766ee839aee4c80578556204908a2abebe7f0d1cdedbb863bf6e705f8862e15e100fc9e30cf0e4f8f5a16e985b5ad3efb589341107470bef1b781a49fb0bd5b7c5b4b396fb76bed3210ab1ec6e43e479555154d2fedebcab14c9d0b8010a2fc989123fb83c29fff3f6796af8d9c1ea3ad7c647a3271dd1aa797a435c95925b3aa09a5cf46d7dc24896d24fa7cc0747903a215c80e98de08ba4b30bf72b100cac0a1051656dfa2d3d791acdeb08d328ceae4d342fae72f8c914105ad6aa40510418e953f6f48b1e8823e1e4d5193bb6d52370d2baac0832d856123cc7dfcff6e7da5aa294a1ff51944ee3a3732208dd4c31b8008a63f560d8dae0e06a1c78e163fcb35045603039c54f5791c2df849ff3844a88e1af0b3835cb91a9fc55be34d4e9a5271d7eda26709ad6671cdf9f5fa0de9525748750d220e6f16fca88dfb1f0555bbdf28f31885febc85f8554b309bc74e902284229782c6d8ce74b9194a1b0e9e6efe256f8f529ca5d278fba3fe8f2232f9a261b91b7374fec05fadb734bb0b04f1327846c78b827beeda11d041386734d90f62d2884f8295d1866b7e549eff754cf22f28e9406f05a35dd46df3d04da7b1b8774976e208db649a517410818562e0f2535a0f49942d0fced3f73aa2da7b35c687f6cd5d488f9793b33be9d1de2410d6bd349e9197744cb5ff888c8fb307fa162bdd67034876b820957e41bc8bdb5ca49d0bd7ed18f55714de21304f826e6139908d30052e6c0947a056bc02fe18bff11e451b839be02602c3e71803a880abad17e7480a4dcf3656adef880d6520eb7f9a1366a1703b924a5f556fb74fce39c22a74cdef3d186aa38ea64c76937a5cf9ead53ac654c3947635b4571f85b8284aa0571251fd0b3a6883fcf0503ff8ea64700ab27f941190c399160462e210eb0e303bd01f7eea29f1c3dd4b604d84fc73243627e56718d732a9c6cfa89b642dd1b63307410f31787fe91a65ce9e666d5afe5cfedb0e5f1e0467731707120f078ce84840e33fdaba507a7f682fa3d6669fd668ac0571e532582a4dd29778ce0c31012ef749f3764a60479d46a8c913575ca737d4d541237aa39736b76a81723957b6be87c682e021faf0e8ba33333bd00893bfc3118c4785d7871abf5eac490fc01834dea1bb9146efadc4815b86fbf358038643b269afaed4294ed7dbbe2b47c1d669dc3af99439188d115fccee7f585d4b9c3b41c39ddb01405c5b17de27d2d00d8092a54fcac65360d84f52cc1b2b9fb246eb231aa0e06e45224dec2184f86c6ef9ebb94409618a504299c5e4fc6c3760299c6d7f07533ad1fb22da2fcaaf2b40506c063e0be29432b80b0758d1a03af33e1158b0b5df7583fa2facaa3094a700feff30c5b13d692e779a181bb05b8902a6020187b526d36356aaf9f2835810db587255f9b8a9442862dba873d3c8bcaf546253653d888577c75d8965f2c576a7f8754294e5cf458d3ace97b976ccc29fec5863e171153353d26364a9f10f5da18977e24985ad1231d61cf4f3ca1b15355f28dce005be928a2dd21f4d6fc0d8b71c26830e59f16927889be99c6fd78b72d9e7a8c0cf7fcb4f098a80bf1433b9875cc5cfe60a5a86e763bbb0f501e7c24070c90d196129105cc17a0d870291fcbffd9db6a028787beb5be2425ea819764c9906a444c097cde65939d6341d174bf493d6c98893c51fefb1f4b180366544dd8936f61abf7203520bb0dc2551c6cd935932402fa1413c9893392be23a0383d56b5e6b5e14fcdf95f8712afa4f995afd9c9702c7125b48dbfc35a036ff6297488d7f588b1353fbabec3bd2fcd449fec1fed66c53391172db8f642c8ae14fbe90b2795ff650cca5df0c278d1416d576850663ad4c836099f4d9dd4327fb48daeb958366572b886eb0bdb1db66f826dea7750b1d6947cc91900cefdf1ce308874e0fc8f3eb1d21f867e4100b025217487d1aa51b97e23caa41ca0cdde05df8128dd990404efbac0bf54e36ded9378e27de624a70b3ad711237e106641a80ad4394c5b68d497dc5fcfb9ca7cf868f6396a542d57524566bb967c759dc7aaea6e076b97e78b2e70e6186e305fad825a9ca1a42fd84fda502e7089495d300c8903b7eade093dba09d1706839f69e7c37c40f143c8990c29940ec3862f122606c621d113d33f34769f6934bd8b5c96ba19848937fa343647bfab5a51a8c92f6c5b5ca8f548c22bfda729e0bb8d8a53b99f23b5a9abaaaa3e8f41824e33e5b8fecf9fc1331300de2627100f66340ac330c210b44f773ad98a481a205fa2eb3e4e5aee1ee1fa1aa17688bf648f8131b18d42b7cfdbee75e76a03cf476be83f094907333f46a60eabb3b7f32d51f40044d513558b7b0c6a77421c0024fa161abc64239d308d97b183782bc50f6e90d22841b66035ac8ec448a4f3c2bbeb475296000b1443585d61717987a5295168d2f33659789e8485a3fb868d144f66868f90bdcbd7020e1b2b383e4b5c6f88ddea0710383b467bb9bcdeeb0000000000000000000000000000000000000b1014181a232f39'
      },
      {
        'tcId': '18',
        'comment': 'signature with hints in reverse order',
        'flags': 'InvalidHintsEncoding',
        'result': 'invalid',
        'msg':
            '0100000000000000000000000000000000000000000000000000000000000000',
        'ctx': '',
        'sig':
            '8243e3f28052056de7cc4b042fe1d959767644a1b000c5fc3cab98cd8d86670c2025a62784c13c5eb0f71b9546dae058ec5027d4e6ef29dd36e8ac6ba1dbea78cd5126919dec30e8bf50e9034aa5582d522bb97d30a7dbfb1af52d9cb655b7561a17a9df3d09b277849b0f4106cec822d715bc4dacea258f60f4b9adea3b394627b318d2f305dd612fa0826791b03c0a55f456ac9b8ddcbc67c88b6e07375e3aa5114a95afdc98e1167e7cb1c74bce4c835d1b47cd1be95356cf6abc3c9b36dcd2ce4b0267a1e0afc0cc9b7e3d0df7111efe0f936c79bb2ec2b3e65b0641373ba1096bd1006f19e0fda9c7d8082f5e09ae1673cbae86caf98cfe853a2edd27c48fffba468dd6808b0996cdc5eb50f7847f80e51f353ae9afc4a0008248901c25b5328dcae28617d3dcc9556f3e1bd86000e1630210bc8a6ca56d4f0bd61ec09b0ed6d4961cb56ff253039bc8f3b4f9e406ce7e408e8861e599ad05e238d214fface8605e3a3e2173d4b5e1456edced533cacf7135e0d212c4934982072a924074dd6ff9eb3985eaa4e108799c5609b936e2a0dcb32369ccf34766462dd2e310e561fbb09800719bdea3eff789b64b3602c2303286499cbf45cc769d8e955c2a0bc87e6dd60a94284fea121540966d1a8cb893695279771a12eb8b05e33cfe1ce5566337bf90dd241d9c31fb07c6205940b77f158a7250c5698d6c5c251e787bc81338f2171bbdeb3dfb29b2e9202c29365f33e18fe927ef0919482260c01b2fc94c90222ba4dcb14723dfbb3d6fce66da6eb6013bc455848e5c2e3f52f1bddc5596d4a5f18c8f9085b3f25b4d95f8497b818808e5628f94f03b4d838c013a3c2bae7498ed2f23449d77ce94069d2d1c50d12df6d8fb8c8f72b03bf04a3df67ce2990b56595fec781ecbedced215fc0d0b5e34c10819c242a122a4deeb607fb9d3dc68ead4ee07726082d132beb524ce9937b66ef218c221d77cee77ce255b5f18e7cd7c3e2ef9afe80c7bb6675128c90cf6b483d96bc6156f2b7a4d4c98097d2b3086519cacdc3bf35f8127cdd071136b889f1111c0db2953d4d47f8a9de23df6372d65e25b4f8887b4553ad11de8ffe01264ee810a5caac6cb214baf3ec4e5062bdeb0f892014e3551e1e8f5fa50defd5bbc7ec14839b1660d2b5afa5d67a945989f934205902b3c8d62a2190621c6fd3f47be0a69f68b61a5ed1b2c4ff03c7c22fb67a621a64889b1bdf1c27ca1c7322e6233d433cf9bf0ef2c3877bc9780fea6b1a7cc15af6d370e57ef36ddd0a612f1f7e25efdc7762c70c9cd925e545672ec8acdc77872745c7fee82c572d34c9341ba176a2f1e4e629bd1342d00d8bdbc12eaf17e3c2399057ff2a6ebc7834cc80f3ead92b86e0c9cd0a909eb074d97e7783074374454eeeee970e8aa7fe4c27eccc340adb62fc838fd23554554e62c0e4ee0a50a1f2cba806b6172dfca4e3943d4af28fc4e6beb054487d47f26d0d56b8c0f70393eba137c5f3c278438d264d35ff2225f4b8400ee97e550d7770637745cb7ca1cca4825cdcb9c9eedea9bccb9e7c9c2f43e5b95892422514890c465a4784ac10dfd3c3c5ecaeb4f74d7c7c1f41b2ef8a6e27879ce049054a3947e2f71a36c11f439af849bedddd2d4e23fa71857aaf34d8a082d034b3e6a438bd195e07c9d9a0d66a10a7c6a93bd9346314d8ba8ad5b2df800db47d38266b5052d82f7585ff57c9a4ab2f5c09f95b2e050b57e3135fc1b3832d86bde221baf6996c9a95e50984c7a2776a948f4ec98a21ee77507932e8da0fa1baaeeee4ccf34ee03f62bf3c267b3e02c327ec57c17e4cb2ef1be78e22c4090ec356c0c9d2b729b44e5d74d1583aa73de3d2187c910c5f30cb41586c014e1e44fa91c6155c646ead2f60e42017156326d8a4258addc65dc2fcf63d80c9d504d77222ce363b313bf396cffd8cfb802bf6c2f99e5e440fdbb374900b569a31f04e2ccbcaa29985e60c980b75dc8167e6526825005b07ee9dfe7df419ca5660315a5ddd47d70aa0a47e9e914f0160fccf4980a77a36fb78f02530dc01a88fc2e2be50d20f6066410671ad48bb65f4eee60b296abe47aa86967e454a4892c46d1b125fbf121c2972575de626b5b3320b419a58c844f6d0e4b4aa7308cffd4240aa4180f97b1241ff641d09c90bb40d4d4071f85b913a1a35421aac0be77db6c53e964537ca6ffd8795f21345b62d37a50a6544420f7142d54e6440864a0726172937974a12d775f69037266f501a9120fa31f71dbb64d562e11749260d4d3b3ddec8049199e0c34593dc34b7f5f51cdb963205ff57250d7bed8856deebceb18e8bec50dc74e9b3bfa359f43fdca881c9412fe5c791a7b0e0313300d6bd0b9b7177efffebb7aab23af990ca0fdea4957c2412ea51a7b72efc6be1aba08ed7bba5097be312b4cd3e684e47ef0aa96a5bc18da275bb9ef77f9ba05f4eb5fe1d8b88bfb7a8edfee8705dbe213005052d6c137ac399fb29c5c146bfb371a1f994f0b0563e5aa443167321318bb002434a79b2705aa24cfc36f7f748128bf7e38041a64cdc5459f2446ba34ce73959fe504587b5f5c2f91d2b5b9ded36724cf7f375cebc67dc5f3c5eb37a9d6095250c82d414544726e22392e9a7859898aacfdf18d2361f55139d32dd4786634ea2f59b0ea8db2f03ec335a3d8add4491c3377e3d5113b59e79360d816ec53834c8994ef04f634368d3d135aecaa1d54da5b63b606dac31c5969007e501360e60559e6f01c25a608724b13b978835b4cfcb69ca2deeb2d8b6235ebce9b0123ffad14c4cba462e47c54f7a5a93c5c8e1abe257e21ead4a6216a06aa454a15f8780c1632895dc497062048f04085e360918eaf7d800d4dc7b9907adb5a1efd1a982375792ea5c27d73bfb9f837dec8077cdbdcbadf95b02aacb8b88a725df65743db5a59348bbce2bd46a80bc9485aba23500f03890e8d114153bfd037a87d1ae27a7576d86bf435373d021c85a2a31cb1d978127f89fdcb7ecad2fef36de77ce19307e4ef1ad6fbf2c23224613868c184b318b77430c5e783ed0745c9b76e635fc808cbb62652baef12c848730893b7c6c3c713711f6d7819c8bbd126be7c743e66dfeef86b13ee6d74735edd1884badfa8dcad7107d86f841f69aeea05b28d75670696ee81fc34fa3a822b31a945141c56ae5154a56a04353e6a3c120d47ca11144d460005c75789e5251a225155d3655f6566dbbe26e248532ee4b5345c97b9eadb6f4bf629eca64d269eec8487efb7f7557052490d8fa144f5c0deadef6549cf5c167a02f208f2889d8cf9f380cea5960394ab163cad4b7a56dfdbc67be3f0e915ab030bc5018ac5f5a636b219aa00c077a22437d975689cee84b2b2555a3d5ff145ddf2a0e27b724265cd60c4db153e9975cd8ac5bb5658e5f61cddd821c31c349f770536be773ddf11b42d44fc22d5f954617b49a74e998459f230498e428927e875afe309779aca4bdab38eeb03fb8345b58ffac10a7b1e862e1fc9eb44def447a1e89ad707d36cd9d74f5f38a36251bdef3adc807ac384976b7c82133ff8d0ad5041116c428a45c9447934945def2f008aeac3477cafe3508392bcb5fd3db35a589f38c1b944e079aefbfadccc22061227936566c1b662c62d3816324582058dab11512eb1d6bbafac7cf7bbc4ff88801431ba5b14146fe27456e67fa285b81ebd34cf82fea2977dc70979b82f03d7e17815cf783b54e6e5096609653181c94dc8183c8b5561a8f8a3790f22c261ef3dcb7eb8c7a3eb0f432f016c92e0ee5084d121cfdd34b214bf7715de4dd6bba38d05a90806787cda65aa739d41d9511d7e0bdd9b6395f8b205be597590980a17f631d877a801c469f2e81fe6a44b915d89b04a3b35f087517be09cc2460af73d34b9c898ebe8dc48176316b3b747e1a8d6e0fd7d19753ca03b5c3ef1d0d9122e7c5fd373bbabec86da39fc3a223d3de048b2519fbd892634821dc195c011c078eddacde76fcc1a728906214e12be5901da2739751c2a5aed665b10a55b265e80c75e6d11e1d8ba9ae2e27fced1234b11ec8296eaafc0cbce4d65f1750a6fd82cd3fce774d66249d0d4e21272330cfbe89ab722ee78ea6ccc3113f6829e7d437b307b6eb0cec0082511ef8c69492ed46752523d5e4bbef2799eb76940f4035c101833f7059fa4c9c7765aa0d378c96982e47285aad8a2c5dc33303e2063166c10a8158f5e9e0b86fe152035d767be0dec7b4fc97313bd50c27bbd2323aee3d8b508a2fe395024cd8331996fed16f97ebf70ecbe997de5b8bb888ae8e522360097eed1c96fb2ad50af4a2a8961be88b46aecbcf31c573d5f172074f20e98d68be6129a1360a7c8dbc0dd74a21d936deb873d33e66f8d8f6ba73d8a05a473272b249025a8ad5740f7f37aa5661efe6558138d8487644ffc05f952777083ee67d180b80b1128a3a1b93dd3aee189f9eea635a49da7adfa127b7e2e5567e3e0d58efb6ae588d336bf38121e6f5494e66bc1a9e1f975d596468563f2af990bf08ec933016e9c50f086904f30ec130bf4a735d7b414d1726aa03222ccddef29b4ee69062e217928a00eb0dab678ecacd601ef33d6482e39bfcb04325289f7316d38938460e023ed12f38c38e08fdf6c75341909902408a5fe8786c25716683661f0060222db5d9a1188e9624d6eff0bbd3164adc28d6e09b339c0d825a6653503bf7251972f208cfdc0bdd1557f2f9892f3db0a9efc8409bf6c83b2e31bad172cb2dd95ae311d873bb80e642342814bb71890b5ac9e116f0f367bc85a790839e8dc1dd52b167f6abb3809ef2e8a34f6dde611aa4f75409f6c9e0bef4353d1c2c50df590130365e20204ffe392ee3438d644b8eea3f4a92c3184e232745957ffb88326b7846d4a64eda2cdd5b95412235e6420de10158930f675900f9b558867afbe6c182e37cbeb3625d88adf0dec9c8a3a096dca43b3c7e9eaa54384f4f987354407f2855f4ee5746ffcac55293d9187a668ec72c12468f588b7088b069b20aa03cd1ff3bd9af26e922922e327ba6a424eb0aa9180cb60da4c45a6b76aea03258818d9010ffb6ed4fd0e4453188513a15382e4e057708f4ef24d57d00968009c1022f3a40acca9dfa5523d7fd3e63603f198a5c72855e1b6169a333925fa5c4325efab41ca4800149dfdc8ce7635836978f797bdebf875294128f3ad72ed91ca8b52476f4c7e0c67082113d2dc327a4f6deee33bda8a7db96672b990614edcc7138cea1a006867ff22528f8eb7602720c58564cc8a9cff02b404355a03d60f03fa07cc74a6ba70dc4aa8f2122e5b7863af835ce5fa0e80ce1e62534615a240aadaf1e09f8d201559e19879f6f7715cc459229784bd67a3db8e6d65cf4b149b678a89661b3d0a2f22709347e28ba2bc4d4c408c7df1861266ae1fe47a32c22eea95164a42fdd9070e4403f5a8cf39bcff30f97b7dbbe54cfe09f1dde66f84be59754555e64af1d52508e59b97110440ae59da8cb70f2e7c551d3e41b281b80bead47668dcf8e7f1b2abc09af9af89f51c8690ac965aa2ef6ef565a532c7a0aba5520c41c1d365326a5d5e6f1b6796ccc828290e18a502c2fd403d915f96e01cf1936703ef01a781d7f48efde73d99e80f551768f1cab025f176cda4c9222a074426af4f94547b5108b89534344424f1985558111b570ca48955ed1035af01a507e93abb177447f778461a5908e5e1040b9ebae6d1d2f303cfb463d9784cffc3a95c6631b318ccd952ae9915c6de13374446cad492f84ecc36a4a95d520a76ada6a5437ee4719e73cf997b5a3a590a68356419888ddee7ba6db7288c36d5aef6030123bbf029f8ecb8302155d4160ff4c4c82cbc3f97b463791bbdd561431ca1fec380b31b5fcbdc920e634bd2b42eb8826d96b605a69c60c92a51359ab687b90b78ae6d94e51b64d721844b8b73a71fd1f201c41f2871e3a6e5d0b0e0050437938dc298f241974ae1c00e90e72e04c6ca294416c2ea243174076463b027addf5c423a93bbffa08893f9d401dd970ab0a907ecadde16a41bc95d492dfb8ad2d7ba7f96a98c30afe47011501608df033bf1d49b1b5135542ae8b0f6e556e0e49a9883e4632c6da8f6f4734e2754736280e0979faa883c5815033896644361363045923b8774b8aae0241f2ece112daf259ce072a1fb2c236913a52a9c2a9ad0b2e3a74a3c612a654f313b230673161bd54f9c0c907652a4a1e13677661fead894b893f8245525e6e39d43e5cef2f5686b07c94dfddf62d35f9c256df6c71ed2e4aed383cc6841b3ed6de8019ba6464c6db9c7c7156fe67b899745a65f0fe624b25a2763b7453233d522fd3a2073309ad4228452b84367d229831c86156df0e04aac208b9433c46d8fd03f252453505295ea12278724d473e261c1b05edcdbcad15e3ce847c6f1f04dd9241dbd7cf816f52332e250efff6beb7b3976452282708d4c6917f59422af0dcb9a89a81775b410900000000000000000000000000090e1518222d343e'
      },
      {
        'tcId': '19',
        'comment': 'signature with too many hints (causing a buffer overflow)',
        'flags': 'InvalidHintsEncoding',
        'result': 'invalid',
        'msg':
            '0100000000000000000000000000000000000000000000000000000000000000',
        'ctx': '',
        'sig':
            '8243e3f28052056de7cc4b042fe1d959767644a1b000c5fc3cab98cd8d86670c2025a62784c13c5eb0f71b9546dae058ec5027d4e6ef29dd36e8ac6ba1dbea78cd5126919dec30e8bf50e9034aa5582d522bb97d30a7dbfb1af52d9cb655b7561a17a9df3d09b277849b0f4106cec822d715bc4dacea258f60f4b9adea3b394627b318d2f305dd612fa0826791b03c0a55f456ac9b8ddcbc67c88b6e07375e3aa5114a95afdc98e1167e7cb1c74bce4c835d1b47cd1be95356cf6abc3c9b36dcd2ce4b0267a1e0afc0cc9b7e3d0df7111efe0f936c79bb2ec2b3e65b0641373ba1096bd1006f19e0fda9c7d8082f5e09ae1673cbae86caf98cfe853a2edd27c48fffba468dd6808b0996cdc5eb50f7847f80e51f353ae9afc4a0008248901c25b5328dcae28617d3dcc9556f3e1bd86000e1630210bc8a6ca56d4f0bd61ec09b0ed6d4961cb56ff253039bc8f3b4f9e406ce7e408e8861e599ad05e238d214fface8605e3a3e2173d4b5e1456edced533cacf7135e0d212c4934982072a924074dd6ff9eb3985eaa4e108799c5609b936e2a0dcb32369ccf34766462dd2e310e561fbb09800719bdea3eff789b64b3602c2303286499cbf45cc769d8e955c2a0bc87e6dd60a94284fea121540966d1a8cb893695279771a12eb8b05e33cfe1ce5566337bf90dd241d9c31fb07c6205940b77f158a7250c5698d6c5c251e787bc81338f2171bbdeb3dfb29b2e9202c29365f33e18fe927ef0919482260c01b2fc94c90222ba4dcb14723dfbb3d6fce66da6eb6013bc455848e5c2e3f52f1bddc5596d4a5f18c8f9085b3f25b4d95f8497b818808e5628f94f03b4d838c013a3c2bae7498ed2f23449d77ce94069d2d1c50d12df6d8fb8c8f72b03bf04a3df67ce2990b56595fec781ecbedced215fc0d0b5e34c10819c242a122a4deeb607fb9d3dc68ead4ee07726082d132beb524ce9937b66ef218c221d77cee77ce255b5f18e7cd7c3e2ef9afe80c7bb6675128c90cf6b483d96bc6156f2b7a4d4c98097d2b3086519cacdc3bf35f8127cdd071136b889f1111c0db2953d4d47f8a9de23df6372d65e25b4f8887b4553ad11de8ffe01264ee810a5caac6cb214baf3ec4e5062bdeb0f892014e3551e1e8f5fa50defd5bbc7ec14839b1660d2b5afa5d67a945989f934205902b3c8d62a2190621c6fd3f47be0a69f68b61a5ed1b2c4ff03c7c22fb67a621a64889b1bdf1c27ca1c7322e6233d433cf9bf0ef2c3877bc9780fea6b1a7cc15af6d370e57ef36ddd0a612f1f7e25efdc7762c70c9cd925e545672ec8acdc77872745c7fee82c572d34c9341ba176a2f1e4e629bd1342d00d8bdbc12eaf17e3c2399057ff2a6ebc7834cc80f3ead92b86e0c9cd0a909eb074d97e7783074374454eeeee970e8aa7fe4c27eccc340adb62fc838fd23554554e62c0e4ee0a50a1f2cba806b6172dfca4e3943d4af28fc4e6beb054487d47f26d0d56b8c0f70393eba137c5f3c278438d264d35ff2225f4b8400ee97e550d7770637745cb7ca1cca4825cdcb9c9eedea9bccb9e7c9c2f43e5b95892422514890c465a4784ac10dfd3c3c5ecaeb4f74d7c7c1f41b2ef8a6e27879ce049054a3947e2f71a36c11f439af849bedddd2d4e23fa71857aaf34d8a082d034b3e6a438bd195e07c9d9a0d66a10a7c6a93bd9346314d8ba8ad5b2df800db47d38266b5052d82f7585ff57c9a4ab2f5c09f95b2e050b57e3135fc1b3832d86bde221baf6996c9a95e50984c7a2776a948f4ec98a21ee77507932e8da0fa1baaeeee4ccf34ee03f62bf3c267b3e02c327ec57c17e4cb2ef1be78e22c4090ec356c0c9d2b729b44e5d74d1583aa73de3d2187c910c5f30cb41586c014e1e44fa91c6155c646ead2f60e42017156326d8a4258addc65dc2fcf63d80c9d504d77222ce363b313bf396cffd8cfb802bf6c2f99e5e440fdbb374900b569a31f04e2ccbcaa29985e60c980b75dc8167e6526825005b07ee9dfe7df419ca5660315a5ddd47d70aa0a47e9e914f0160fccf4980a77a36fb78f02530dc01a88fc2e2be50d20f6066410671ad48bb65f4eee60b296abe47aa86967e454a4892c46d1b125fbf121c2972575de626b5b3320b419a58c844f6d0e4b4aa7308cffd4240aa4180f97b1241ff641d09c90bb40d4d4071f85b913a1a35421aac0be77db6c53e964537ca6ffd8795f21345b62d37a50a6544420f7142d54e6440864a0726172937974a12d775f69037266f501a9120fa31f71dbb64d562e11749260d4d3b3ddec8049199e0c34593dc34b7f5f51cdb963205ff57250d7bed8856deebceb18e8bec50dc74e9b3bfa359f43fdca881c9412fe5c791a7b0e0313300d6bd0b9b7177efffebb7aab23af990ca0fdea4957c2412ea51a7b72efc6be1aba08ed7bba5097be312b4cd3e684e47ef0aa96a5bc18da275bb9ef77f9ba05f4eb5fe1d8b88bfb7a8edfee8705dbe213005052d6c137ac399fb29c5c146bfb371a1f994f0b0563e5aa443167321318bb002434a79b2705aa24cfc36f7f748128bf7e38041a64cdc5459f2446ba34ce73959fe504587b5f5c2f91d2b5b9ded36724cf7f375cebc67dc5f3c5eb37a9d6095250c82d414544726e22392e9a7859898aacfdf18d2361f55139d32dd4786634ea2f59b0ea8db2f03ec335a3d8add4491c3377e3d5113b59e79360d816ec53834c8994ef04f634368d3d135aecaa1d54da5b63b606dac31c5969007e501360e60559e6f01c25a608724b13b978835b4cfcb69ca2deeb2d8b6235ebce9b0123ffad14c4cba462e47c54f7a5a93c5c8e1abe257e21ead4a6216a06aa454a15f8780c1632895dc497062048f04085e360918eaf7d800d4dc7b9907adb5a1efd1a982375792ea5c27d73bfb9f837dec8077cdbdcbadf95b02aacb8b88a725df65743db5a59348bbce2bd46a80bc9485aba23500f03890e8d114153bfd037a87d1ae27a7576d86bf435373d021c85a2a31cb1d978127f89fdcb7ecad2fef36de77ce19307e4ef1ad6fbf2c23224613868c184b318b77430c5e783ed0745c9b76e635fc808cbb62652baef12c848730893b7c6c3c713711f6d7819c8bbd126be7c743e66dfeef86b13ee6d74735edd1884badfa8dcad7107d86f841f69aeea05b28d75670696ee81fc34fa3a822b31a945141c56ae5154a56a04353e6a3c120d47ca11144d460005c75789e5251a225155d3655f6566dbbe26e248532ee4b5345c97b9eadb6f4bf629eca64d269eec8487efb7f7557052490d8fa144f5c0deadef6549cf5c167a02f208f2889d8cf9f380cea5960394ab163cad4b7a56dfdbc67be3f0e915ab030bc5018ac5f5a636b219aa00c077a22437d975689cee84b2b2555a3d5ff145ddf2a0e27b724265cd60c4db153e9975cd8ac5bb5658e5f61cddd821c31c349f770536be773ddf11b42d44fc22d5f954617b49a74e998459f230498e428927e875afe309779aca4bdab38eeb03fb8345b58ffac10a7b1e862e1fc9eb44def447a1e89ad707d36cd9d74f5f38a36251bdef3adc807ac384976b7c82133ff8d0ad5041116c428a45c9447934945def2f008aeac3477cafe3508392bcb5fd3db35a589f38c1b944e079aefbfadccc22061227936566c1b662c62d3816324582058dab11512eb1d6bbafac7cf7bbc4ff88801431ba5b14146fe27456e67fa285b81ebd34cf82fea2977dc70979b82f03d7e17815cf783b54e6e5096609653181c94dc8183c8b5561a8f8a3790f22c261ef3dcb7eb8c7a3eb0f432f016c92e0ee5084d121cfdd34b214bf7715de4dd6bba38d05a90806787cda65aa739d41d9511d7e0bdd9b6395f8b205be597590980a17f631d877a801c469f2e81fe6a44b915d89b04a3b35f087517be09cc2460af73d34b9c898ebe8dc48176316b3b747e1a8d6e0fd7d19753ca03b5c3ef1d0d9122e7c5fd373bbabec86da39fc3a223d3de048b2519fbd892634821dc195c011c078eddacde76fcc1a728906214e12be5901da2739751c2a5aed665b10a55b265e80c75e6d11e1d8ba9ae2e27fced1234b11ec8296eaafc0cbce4d65f1750a6fd82cd3fce774d66249d0d4e21272330cfbe89ab722ee78ea6ccc3113f6829e7d437b307b6eb0cec0082511ef8c69492ed46752523d5e4bbef2799eb76940f4035c101833f7059fa4c9c7765aa0d378c96982e47285aad8a2c5dc33303e2063166c10a8158f5e9e0b86fe152035d767be0dec7b4fc97313bd50c27bbd2323aee3d8b508a2fe395024cd8331996fed16f97ebf70ecbe997de5b8bb888ae8e522360097eed1c96fb2ad50af4a2a8961be88b46aecbcf31c573d5f172074f20e98d68be6129a1360a7c8dbc0dd74a21d936deb873d33e66f8d8f6ba73d8a05a473272b249025a8ad5740f7f37aa5661efe6558138d8487644ffc05f952777083ee67d180b80b1128a3a1b93dd3aee189f9eea635a49da7adfa127b7e2e5567e3e0d58efb6ae588d336bf38121e6f5494e66bc1a9e1f975d596468563f2af990bf08ec933016e9c50f086904f30ec130bf4a735d7b414d1726aa03222ccddef29b4ee69062e217928a00eb0dab678ecacd601ef33d6482e39bfcb04325289f7316d38938460e023ed12f38c38e08fdf6c75341909902408a5fe8786c25716683661f0060222db5d9a1188e9624d6eff0bbd3164adc28d6e09b339c0d825a6653503bf7251972f208cfdc0bdd1557f2f9892f3db0a9efc8409bf6c83b2e31bad172cb2dd95ae311d873bb80e642342814bb71890b5ac9e116f0f367bc85a790839e8dc1dd52b167f6abb3809ef2e8a34f6dde611aa4f75409f6c9e0bef4353d1c2c50df590130365e20204ffe392ee3438d644b8eea3f4a92c3184e232745957ffb88326b7846d4a64eda2cdd5b95412235e6420de10158930f675900f9b558867afbe6c182e37cbeb3625d88adf0dec9c8a3a096dca43b3c7e9eaa54384f4f987354407f2855f4ee5746ffcac55293d9187a668ec72c12468f588b7088b069b20aa03cd1ff3bd9af26e922922e327ba6a424eb0aa9180cb60da4c45a6b76aea03258818d9010ffb6ed4fd0e4453188513a15382e4e057708f4ef24d57d00968009c1022f3a40acca9dfa5523d7fd3e63603f198a5c72855e1b6169a333925fa5c4325efab41ca4800149dfdc8ce7635836978f797bdebf875294128f3ad72ed91ca8b52476f4c7e0c67082113d2dc327a4f6deee33bda8a7db96672b990614edcc7138cea1a006867ff22528f8eb7602720c58564cc8a9cff02b404355a03d60f03fa07cc74a6ba70dc4aa8f2122e5b7863af835ce5fa0e80ce1e62534615a240aadaf1e09f8d201559e19879f6f7715cc459229784bd67a3db8e6d65cf4b149b678a89661b3d0a2f22709347e28ba2bc4d4c408c7df1861266ae1fe47a32c22eea95164a42fdd9070e4403f5a8cf39bcff30f97b7dbbe54cfe09f1dde66f84be59754555e64af1d52508e59b97110440ae59da8cb70f2e7c551d3e41b281b80bead47668dcf8e7f1b2abc09af9af89f51c8690ac965aa2ef6ef565a532c7a0aba5520c41c1d365326a5d5e6f1b6796ccc828290e18a502c2fd403d915f96e01cf1936703ef01a781d7f48efde73d99e80f551768f1cab025f176cda4c9222a074426af4f94547b5108b89534344424f1985558111b570ca48955ed1035af01a507e93abb177447f778461a5908e5e1040b9ebae6d1d2f303cfb463d9784cffc3a95c6631b318ccd952ae9915c6de13374446cad492f84ecc36a4a95d520a76ada6a5437ee4719e73cf997b5a3a590a68356419888ddee7ba6db7288c36d5aef6030123bbf029f8ecb8302155d4160ff4c4c82cbc3f97b463791bbdd561431ca1fec380b31b5fcbdc920e634bd2b42eb8826d96b605a69c60c92a51359ab687b90b78ae6d94e51b64d721844b8b73a71fd1f201c41f2871e3a6e5d0b0e0050437938dc298f241974ae1c00e90e72e04c6ca294416c2ea243174076463b027addf5c423a93bbffa08893f9d401dd970ab0a907ecadde16a41bc95d492dfb8ad2d7ba7f96a98c30afe47011501608df033bf1d49b1b5135542ae8b0f6e556e0e49a9883e4632c6da8f6f4734e2754736280e0979faa883c5815033896644361363045923b8774b8aae0241f2ece112daf259ce072a1fb2c236913a52a9c2a9ad0b2e3a74a3c612a654f313b230673161bd54f9c0c907652a4a1e13677661fead894b893f8245525e6e39d43e5cef2f5686b07c94dfddf62d35f9c256df6c71ed2e4aed383cc6841b3ed6de8019ba6464c6db9c7c7156fe67b899745a65f0fe624b25a2763b7453233d522fd3a2073309ad4228452b84367d229831c86156df0e04aac208b9433c46d8fd03f252453505295ea122051b1c263e474d727815adbccded041f6f7c84cee34192dd0e252e33526f81cfd7db082728526497b3b7bef6ff2a42597f91c6d409415b77819aa8b9dcf000000000000000000000000000090e1518222d34ff'
      },
      {
        'tcId': '20',
        'comment': 'signature with non-zero padding in hints',
        'flags': 'InvalidHintsEncoding',
        'result': 'invalid',
        'msg':
            '0100000000000000000000000000000000000000000000000000000000000000',
        'ctx': '',
        'sig':
            '8243e3f28052056de7cc4b042fe1d959767644a1b000c5fc3cab98cd8d86670c2025a62784c13c5eb0f71b9546dae058ec5027d4e6ef29dd36e8ac6ba1dbea78cd5126919dec30e8bf50e9034aa5582d522bb97d30a7dbfb1af52d9cb655b7561a17a9df3d09b277849b0f4106cec822d715bc4dacea258f60f4b9adea3b394627b318d2f305dd612fa0826791b03c0a55f456ac9b8ddcbc67c88b6e07375e3aa5114a95afdc98e1167e7cb1c74bce4c835d1b47cd1be95356cf6abc3c9b36dcd2ce4b0267a1e0afc0cc9b7e3d0df7111efe0f936c79bb2ec2b3e65b0641373ba1096bd1006f19e0fda9c7d8082f5e09ae1673cbae86caf98cfe853a2edd27c48fffba468dd6808b0996cdc5eb50f7847f80e51f353ae9afc4a0008248901c25b5328dcae28617d3dcc9556f3e1bd86000e1630210bc8a6ca56d4f0bd61ec09b0ed6d4961cb56ff253039bc8f3b4f9e406ce7e408e8861e599ad05e238d214fface8605e3a3e2173d4b5e1456edced533cacf7135e0d212c4934982072a924074dd6ff9eb3985eaa4e108799c5609b936e2a0dcb32369ccf34766462dd2e310e561fbb09800719bdea3eff789b64b3602c2303286499cbf45cc769d8e955c2a0bc87e6dd60a94284fea121540966d1a8cb893695279771a12eb8b05e33cfe1ce5566337bf90dd241d9c31fb07c6205940b77f158a7250c5698d6c5c251e787bc81338f2171bbdeb3dfb29b2e9202c29365f33e18fe927ef0919482260c01b2fc94c90222ba4dcb14723dfbb3d6fce66da6eb6013bc455848e5c2e3f52f1bddc5596d4a5f18c8f9085b3f25b4d95f8497b818808e5628f94f03b4d838c013a3c2bae7498ed2f23449d77ce94069d2d1c50d12df6d8fb8c8f72b03bf04a3df67ce2990b56595fec781ecbedced215fc0d0b5e34c10819c242a122a4deeb607fb9d3dc68ead4ee07726082d132beb524ce9937b66ef218c221d77cee77ce255b5f18e7cd7c3e2ef9afe80c7bb6675128c90cf6b483d96bc6156f2b7a4d4c98097d2b3086519cacdc3bf35f8127cdd071136b889f1111c0db2953d4d47f8a9de23df6372d65e25b4f8887b4553ad11de8ffe01264ee810a5caac6cb214baf3ec4e5062bdeb0f892014e3551e1e8f5fa50defd5bbc7ec14839b1660d2b5afa5d67a945989f934205902b3c8d62a2190621c6fd3f47be0a69f68b61a5ed1b2c4ff03c7c22fb67a621a64889b1bdf1c27ca1c7322e6233d433cf9bf0ef2c3877bc9780fea6b1a7cc15af6d370e57ef36ddd0a612f1f7e25efdc7762c70c9cd925e545672ec8acdc77872745c7fee82c572d34c9341ba176a2f1e4e629bd1342d00d8bdbc12eaf17e3c2399057ff2a6ebc7834cc80f3ead92b86e0c9cd0a909eb074d97e7783074374454eeeee970e8aa7fe4c27eccc340adb62fc838fd23554554e62c0e4ee0a50a1f2cba806b6172dfca4e3943d4af28fc4e6beb054487d47f26d0d56b8c0f70393eba137c5f3c278438d264d35ff2225f4b8400ee97e550d7770637745cb7ca1cca4825cdcb9c9eedea9bccb9e7c9c2f43e5b95892422514890c465a4784ac10dfd3c3c5ecaeb4f74d7c7c1f41b2ef8a6e27879ce049054a3947e2f71a36c11f439af849bedddd2d4e23fa71857aaf34d8a082d034b3e6a438bd195e07c9d9a0d66a10a7c6a93bd9346314d8ba8ad5b2df800db47d38266b5052d82f7585ff57c9a4ab2f5c09f95b2e050b57e3135fc1b3832d86bde221baf6996c9a95e50984c7a2776a948f4ec98a21ee77507932e8da0fa1baaeeee4ccf34ee03f62bf3c267b3e02c327ec57c17e4cb2ef1be78e22c4090ec356c0c9d2b729b44e5d74d1583aa73de3d2187c910c5f30cb41586c014e1e44fa91c6155c646ead2f60e42017156326d8a4258addc65dc2fcf63d80c9d504d77222ce363b313bf396cffd8cfb802bf6c2f99e5e440fdbb374900b569a31f04e2ccbcaa29985e60c980b75dc8167e6526825005b07ee9dfe7df419ca5660315a5ddd47d70aa0a47e9e914f0160fccf4980a77a36fb78f02530dc01a88fc2e2be50d20f6066410671ad48bb65f4eee60b296abe47aa86967e454a4892c46d1b125fbf121c2972575de626b5b3320b419a58c844f6d0e4b4aa7308cffd4240aa4180f97b1241ff641d09c90bb40d4d4071f85b913a1a35421aac0be77db6c53e964537ca6ffd8795f21345b62d37a50a6544420f7142d54e6440864a0726172937974a12d775f69037266f501a9120fa31f71dbb64d562e11749260d4d3b3ddec8049199e0c34593dc34b7f5f51cdb963205ff57250d7bed8856deebceb18e8bec50dc74e9b3bfa359f43fdca881c9412fe5c791a7b0e0313300d6bd0b9b7177efffebb7aab23af990ca0fdea4957c2412ea51a7b72efc6be1aba08ed7bba5097be312b4cd3e684e47ef0aa96a5bc18da275bb9ef77f9ba05f4eb5fe1d8b88bfb7a8edfee8705dbe213005052d6c137ac399fb29c5c146bfb371a1f994f0b0563e5aa443167321318bb002434a79b2705aa24cfc36f7f748128bf7e38041a64cdc5459f2446ba34ce73959fe504587b5f5c2f91d2b5b9ded36724cf7f375cebc67dc5f3c5eb37a9d6095250c82d414544726e22392e9a7859898aacfdf18d2361f55139d32dd4786634ea2f59b0ea8db2f03ec335a3d8add4491c3377e3d5113b59e79360d816ec53834c8994ef04f634368d3d135aecaa1d54da5b63b606dac31c5969007e501360e60559e6f01c25a608724b13b978835b4cfcb69ca2deeb2d8b6235ebce9b0123ffad14c4cba462e47c54f7a5a93c5c8e1abe257e21ead4a6216a06aa454a15f8780c1632895dc497062048f04085e360918eaf7d800d4dc7b9907adb5a1efd1a982375792ea5c27d73bfb9f837dec8077cdbdcbadf95b02aacb8b88a725df65743db5a59348bbce2bd46a80bc9485aba23500f03890e8d114153bfd037a87d1ae27a7576d86bf435373d021c85a2a31cb1d978127f89fdcb7ecad2fef36de77ce19307e4ef1ad6fbf2c23224613868c184b318b77430c5e783ed0745c9b76e635fc808cbb62652baef12c848730893b7c6c3c713711f6d7819c8bbd126be7c743e66dfeef86b13ee6d74735edd1884badfa8dcad7107d86f841f69aeea05b28d75670696ee81fc34fa3a822b31a945141c56ae5154a56a04353e6a3c120d47ca11144d460005c75789e5251a225155d3655f6566dbbe26e248532ee4b5345c97b9eadb6f4bf629eca64d269eec8487efb7f7557052490d8fa144f5c0deadef6549cf5c167a02f208f2889d8cf9f380cea5960394ab163cad4b7a56dfdbc67be3f0e915ab030bc5018ac5f5a636b219aa00c077a22437d975689cee84b2b2555a3d5ff145ddf2a0e27b724265cd60c4db153e9975cd8ac5bb5658e5f61cddd821c31c349f770536be773ddf11b42d44fc22d5f954617b49a74e998459f230498e428927e875afe309779aca4bdab38eeb03fb8345b58ffac10a7b1e862e1fc9eb44def447a1e89ad707d36cd9d74f5f38a36251bdef3adc807ac384976b7c82133ff8d0ad5041116c428a45c9447934945def2f008aeac3477cafe3508392bcb5fd3db35a589f38c1b944e079aefbfadccc22061227936566c1b662c62d3816324582058dab11512eb1d6bbafac7cf7bbc4ff88801431ba5b14146fe27456e67fa285b81ebd34cf82fea2977dc70979b82f03d7e17815cf783b54e6e5096609653181c94dc8183c8b5561a8f8a3790f22c261ef3dcb7eb8c7a3eb0f432f016c92e0ee5084d121cfdd34b214bf7715de4dd6bba38d05a90806787cda65aa739d41d9511d7e0bdd9b6395f8b205be597590980a17f631d877a801c469f2e81fe6a44b915d89b04a3b35f087517be09cc2460af73d34b9c898ebe8dc48176316b3b747e1a8d6e0fd7d19753ca03b5c3ef1d0d9122e7c5fd373bbabec86da39fc3a223d3de048b2519fbd892634821dc195c011c078eddacde76fcc1a728906214e12be5901da2739751c2a5aed665b10a55b265e80c75e6d11e1d8ba9ae2e27fced1234b11ec8296eaafc0cbce4d65f1750a6fd82cd3fce774d66249d0d4e21272330cfbe89ab722ee78ea6ccc3113f6829e7d437b307b6eb0cec0082511ef8c69492ed46752523d5e4bbef2799eb76940f4035c101833f7059fa4c9c7765aa0d378c96982e47285aad8a2c5dc33303e2063166c10a8158f5e9e0b86fe152035d767be0dec7b4fc97313bd50c27bbd2323aee3d8b508a2fe395024cd8331996fed16f97ebf70ecbe997de5b8bb888ae8e522360097eed1c96fb2ad50af4a2a8961be88b46aecbcf31c573d5f172074f20e98d68be6129a1360a7c8dbc0dd74a21d936deb873d33e66f8d8f6ba73d8a05a473272b249025a8ad5740f7f37aa5661efe6558138d8487644ffc05f952777083ee67d180b80b1128a3a1b93dd3aee189f9eea635a49da7adfa127b7e2e5567e3e0d58efb6ae588d336bf38121e6f5494e66bc1a9e1f975d596468563f2af990bf08ec933016e9c50f086904f30ec130bf4a735d7b414d1726aa03222ccddef29b4ee69062e217928a00eb0dab678ecacd601ef33d6482e39bfcb04325289f7316d38938460e023ed12f38c38e08fdf6c75341909902408a5fe8786c25716683661f0060222db5d9a1188e9624d6eff0bbd3164adc28d6e09b339c0d825a6653503bf7251972f208cfdc0bdd1557f2f9892f3db0a9efc8409bf6c83b2e31bad172cb2dd95ae311d873bb80e642342814bb71890b5ac9e116f0f367bc85a790839e8dc1dd52b167f6abb3809ef2e8a34f6dde611aa4f75409f6c9e0bef4353d1c2c50df590130365e20204ffe392ee3438d644b8eea3f4a92c3184e232745957ffb88326b7846d4a64eda2cdd5b95412235e6420de10158930f675900f9b558867afbe6c182e37cbeb3625d88adf0dec9c8a3a096dca43b3c7e9eaa54384f4f987354407f2855f4ee5746ffcac55293d9187a668ec72c12468f588b7088b069b20aa03cd1ff3bd9af26e922922e327ba6a424eb0aa9180cb60da4c45a6b76aea03258818d9010ffb6ed4fd0e4453188513a15382e4e057708f4ef24d57d00968009c1022f3a40acca9dfa5523d7fd3e63603f198a5c72855e1b6169a333925fa5c4325efab41ca4800149dfdc8ce7635836978f797bdebf875294128f3ad72ed91ca8b52476f4c7e0c67082113d2dc327a4f6deee33bda8a7db96672b990614edcc7138cea1a006867ff22528f8eb7602720c58564cc8a9cff02b404355a03d60f03fa07cc74a6ba70dc4aa8f2122e5b7863af835ce5fa0e80ce1e62534615a240aadaf1e09f8d201559e19879f6f7715cc459229784bd67a3db8e6d65cf4b149b678a89661b3d0a2f22709347e28ba2bc4d4c408c7df1861266ae1fe47a32c22eea95164a42fdd9070e4403f5a8cf39bcff30f97b7dbbe54cfe09f1dde66f84be59754555e64af1d52508e59b97110440ae59da8cb70f2e7c551d3e41b281b80bead47668dcf8e7f1b2abc09af9af89f51c8690ac965aa2ef6ef565a532c7a0aba5520c41c1d365326a5d5e6f1b6796ccc828290e18a502c2fd403d915f96e01cf1936703ef01a781d7f48efde73d99e80f551768f1cab025f176cda4c9222a074426af4f94547b5108b89534344424f1985558111b570ca48955ed1035af01a507e93abb177447f778461a5908e5e1040b9ebae6d1d2f303cfb463d9784cffc3a95c6631b318ccd952ae9915c6de13374446cad492f84ecc36a4a95d520a76ada6a5437ee4719e73cf997b5a3a590a68356419888ddee7ba6db7288c36d5aef6030123bbf029f8ecb8302155d4160ff4c4c82cbc3f97b463791bbdd561431ca1fec380b31b5fcbdc920e634bd2b42eb8826d96b605a69c60c92a51359ab687b90b78ae6d94e51b64d721844b8b73a71fd1f201c41f2871e3a6e5d0b0e0050437938dc298f241974ae1c00e90e72e04c6ca294416c2ea243174076463b027addf5c423a93bbffa08893f9d401dd970ab0a907ecadde16a41bc95d492dfb8ad2d7ba7f96a98c30afe47011501608df033bf1d49b1b5135542ae8b0f6e556e0e49a9883e4632c6da8f6f4734e2754736280e0979faa883c5815033896644361363045923b8774b8aae0241f2ece112daf259ce072a1fb2c236913a52a9c2a9ad0b2e3a74a3c612a654f313b230673161bd54f9c0c907652a4a1e13677661fead894b893f8245525e6e39d43e5cef2f5686b07c94dfddf62d35f9c256df6c71ed2e4aed383cc6841b3ed6de8019ba6464c6db9c7c7156fe67b899745a65f0fe624b25a2763b7453233d522fd3a2073309ad4228452b84367d229831c86156df0e04aac208b9433c46d8fd03f252453505295ea122051b1c263e474d727815adbccded041f6f7c84cee34192dd0e252e33526f81cfd7db082728526497b3b7bef6ff2a42597f91c6d409415b77819aa8b9dcf02a2a2a2a2a2a2a2a2a2a2a2a2a090e1518222d343e'
      },
      {
        'tcId': '21',
        'comment': 'signature with a repeated hint',
        'flags': 'InvalidHintsEncoding',
        'result': 'invalid',
        'msg':
            '0100000000000000000000000000000000000000000000000000000000000000',
        'ctx': '',
        'sig':
            '8243e3f28052056de7cc4b042fe1d959767644a1b000c5fc3cab98cd8d86670c2025a62784c13c5eb0f71b9546dae058ec5027d4e6ef29dd36e8ac6ba1dbea78cd5126919dec30e8bf50e9034aa5582d522bb97d30a7dbfb1af52d9cb655b7561a17a9df3d09b277849b0f4106cec822d715bc4dacea258f60f4b9adea3b394627b318d2f305dd612fa0826791b03c0a55f456ac9b8ddcbc67c88b6e07375e3aa5114a95afdc98e1167e7cb1c74bce4c835d1b47cd1be95356cf6abc3c9b36dcd2ce4b0267a1e0afc0cc9b7e3d0df7111efe0f936c79bb2ec2b3e65b0641373ba1096bd1006f19e0fda9c7d8082f5e09ae1673cbae86caf98cfe853a2edd27c48fffba468dd6808b0996cdc5eb50f7847f80e51f353ae9afc4a0008248901c25b5328dcae28617d3dcc9556f3e1bd86000e1630210bc8a6ca56d4f0bd61ec09b0ed6d4961cb56ff253039bc8f3b4f9e406ce7e408e8861e599ad05e238d214fface8605e3a3e2173d4b5e1456edced533cacf7135e0d212c4934982072a924074dd6ff9eb3985eaa4e108799c5609b936e2a0dcb32369ccf34766462dd2e310e561fbb09800719bdea3eff789b64b3602c2303286499cbf45cc769d8e955c2a0bc87e6dd60a94284fea121540966d1a8cb893695279771a12eb8b05e33cfe1ce5566337bf90dd241d9c31fb07c6205940b77f158a7250c5698d6c5c251e787bc81338f2171bbdeb3dfb29b2e9202c29365f33e18fe927ef0919482260c01b2fc94c90222ba4dcb14723dfbb3d6fce66da6eb6013bc455848e5c2e3f52f1bddc5596d4a5f18c8f9085b3f25b4d95f8497b818808e5628f94f03b4d838c013a3c2bae7498ed2f23449d77ce94069d2d1c50d12df6d8fb8c8f72b03bf04a3df67ce2990b56595fec781ecbedced215fc0d0b5e34c10819c242a122a4deeb607fb9d3dc68ead4ee07726082d132beb524ce9937b66ef218c221d77cee77ce255b5f18e7cd7c3e2ef9afe80c7bb6675128c90cf6b483d96bc6156f2b7a4d4c98097d2b3086519cacdc3bf35f8127cdd071136b889f1111c0db2953d4d47f8a9de23df6372d65e25b4f8887b4553ad11de8ffe01264ee810a5caac6cb214baf3ec4e5062bdeb0f892014e3551e1e8f5fa50defd5bbc7ec14839b1660d2b5afa5d67a945989f934205902b3c8d62a2190621c6fd3f47be0a69f68b61a5ed1b2c4ff03c7c22fb67a621a64889b1bdf1c27ca1c7322e6233d433cf9bf0ef2c3877bc9780fea6b1a7cc15af6d370e57ef36ddd0a612f1f7e25efdc7762c70c9cd925e545672ec8acdc77872745c7fee82c572d34c9341ba176a2f1e4e629bd1342d00d8bdbc12eaf17e3c2399057ff2a6ebc7834cc80f3ead92b86e0c9cd0a909eb074d97e7783074374454eeeee970e8aa7fe4c27eccc340adb62fc838fd23554554e62c0e4ee0a50a1f2cba806b6172dfca4e3943d4af28fc4e6beb054487d47f26d0d56b8c0f70393eba137c5f3c278438d264d35ff2225f4b8400ee97e550d7770637745cb7ca1cca4825cdcb9c9eedea9bccb9e7c9c2f43e5b95892422514890c465a4784ac10dfd3c3c5ecaeb4f74d7c7c1f41b2ef8a6e27879ce049054a3947e2f71a36c11f439af849bedddd2d4e23fa71857aaf34d8a082d034b3e6a438bd195e07c9d9a0d66a10a7c6a93bd9346314d8ba8ad5b2df800db47d38266b5052d82f7585ff57c9a4ab2f5c09f95b2e050b57e3135fc1b3832d86bde221baf6996c9a95e50984c7a2776a948f4ec98a21ee77507932e8da0fa1baaeeee4ccf34ee03f62bf3c267b3e02c327ec57c17e4cb2ef1be78e22c4090ec356c0c9d2b729b44e5d74d1583aa73de3d2187c910c5f30cb41586c014e1e44fa91c6155c646ead2f60e42017156326d8a4258addc65dc2fcf63d80c9d504d77222ce363b313bf396cffd8cfb802bf6c2f99e5e440fdbb374900b569a31f04e2ccbcaa29985e60c980b75dc8167e6526825005b07ee9dfe7df419ca5660315a5ddd47d70aa0a47e9e914f0160fccf4980a77a36fb78f02530dc01a88fc2e2be50d20f6066410671ad48bb65f4eee60b296abe47aa86967e454a4892c46d1b125fbf121c2972575de626b5b3320b419a58c844f6d0e4b4aa7308cffd4240aa4180f97b1241ff641d09c90bb40d4d4071f85b913a1a35421aac0be77db6c53e964537ca6ffd8795f21345b62d37a50a6544420f7142d54e6440864a0726172937974a12d775f69037266f501a9120fa31f71dbb64d562e11749260d4d3b3ddec8049199e0c34593dc34b7f5f51cdb963205ff57250d7bed8856deebceb18e8bec50dc74e9b3bfa359f43fdca881c9412fe5c791a7b0e0313300d6bd0b9b7177efffebb7aab23af990ca0fdea4957c2412ea51a7b72efc6be1aba08ed7bba5097be312b4cd3e684e47ef0aa96a5bc18da275bb9ef77f9ba05f4eb5fe1d8b88bfb7a8edfee8705dbe213005052d6c137ac399fb29c5c146bfb371a1f994f0b0563e5aa443167321318bb002434a79b2705aa24cfc36f7f748128bf7e38041a64cdc5459f2446ba34ce73959fe504587b5f5c2f91d2b5b9ded36724cf7f375cebc67dc5f3c5eb37a9d6095250c82d414544726e22392e9a7859898aacfdf18d2361f55139d32dd4786634ea2f59b0ea8db2f03ec335a3d8add4491c3377e3d5113b59e79360d816ec53834c8994ef04f634368d3d135aecaa1d54da5b63b606dac31c5969007e501360e60559e6f01c25a608724b13b978835b4cfcb69ca2deeb2d8b6235ebce9b0123ffad14c4cba462e47c54f7a5a93c5c8e1abe257e21ead4a6216a06aa454a15f8780c1632895dc497062048f04085e360918eaf7d800d4dc7b9907adb5a1efd1a982375792ea5c27d73bfb9f837dec8077cdbdcbadf95b02aacb8b88a725df65743db5a59348bbce2bd46a80bc9485aba23500f03890e8d114153bfd037a87d1ae27a7576d86bf435373d021c85a2a31cb1d978127f89fdcb7ecad2fef36de77ce19307e4ef1ad6fbf2c23224613868c184b318b77430c5e783ed0745c9b76e635fc808cbb62652baef12c848730893b7c6c3c713711f6d7819c8bbd126be7c743e66dfeef86b13ee6d74735edd1884badfa8dcad7107d86f841f69aeea05b28d75670696ee81fc34fa3a822b31a945141c56ae5154a56a04353e6a3c120d47ca11144d460005c75789e5251a225155d3655f6566dbbe26e248532ee4b5345c97b9eadb6f4bf629eca64d269eec8487efb7f7557052490d8fa144f5c0deadef6549cf5c167a02f208f2889d8cf9f380cea5960394ab163cad4b7a56dfdbc67be3f0e915ab030bc5018ac5f5a636b219aa00c077a22437d975689cee84b2b2555a3d5ff145ddf2a0e27b724265cd60c4db153e9975cd8ac5bb5658e5f61cddd821c31c349f770536be773ddf11b42d44fc22d5f954617b49a74e998459f230498e428927e875afe309779aca4bdab38eeb03fb8345b58ffac10a7b1e862e1fc9eb44def447a1e89ad707d36cd9d74f5f38a36251bdef3adc807ac384976b7c82133ff8d0ad5041116c428a45c9447934945def2f008aeac3477cafe3508392bcb5fd3db35a589f38c1b944e079aefbfadccc22061227936566c1b662c62d3816324582058dab11512eb1d6bbafac7cf7bbc4ff88801431ba5b14146fe27456e67fa285b81ebd34cf82fea2977dc70979b82f03d7e17815cf783b54e6e5096609653181c94dc8183c8b5561a8f8a3790f22c261ef3dcb7eb8c7a3eb0f432f016c92e0ee5084d121cfdd34b214bf7715de4dd6bba38d05a90806787cda65aa739d41d9511d7e0bdd9b6395f8b205be597590980a17f631d877a801c469f2e81fe6a44b915d89b04a3b35f087517be09cc2460af73d34b9c898ebe8dc48176316b3b747e1a8d6e0fd7d19753ca03b5c3ef1d0d9122e7c5fd373bbabec86da39fc3a223d3de048b2519fbd892634821dc195c011c078eddacde76fcc1a728906214e12be5901da2739751c2a5aed665b10a55b265e80c75e6d11e1d8ba9ae2e27fced1234b11ec8296eaafc0cbce4d65f1750a6fd82cd3fce774d66249d0d4e21272330cfbe89ab722ee78ea6ccc3113f6829e7d437b307b6eb0cec0082511ef8c69492ed46752523d5e4bbef2799eb76940f4035c101833f7059fa4c9c7765aa0d378c96982e47285aad8a2c5dc33303e2063166c10a8158f5e9e0b86fe152035d767be0dec7b4fc97313bd50c27bbd2323aee3d8b508a2fe395024cd8331996fed16f97ebf70ecbe997de5b8bb888ae8e522360097eed1c96fb2ad50af4a2a8961be88b46aecbcf31c573d5f172074f20e98d68be6129a1360a7c8dbc0dd74a21d936deb873d33e66f8d8f6ba73d8a05a473272b249025a8ad5740f7f37aa5661efe6558138d8487644ffc05f952777083ee67d180b80b1128a3a1b93dd3aee189f9eea635a49da7adfa127b7e2e5567e3e0d58efb6ae588d336bf38121e6f5494e66bc1a9e1f975d596468563f2af990bf08ec933016e9c50f086904f30ec130bf4a735d7b414d1726aa03222ccddef29b4ee69062e217928a00eb0dab678ecacd601ef33d6482e39bfcb04325289f7316d38938460e023ed12f38c38e08fdf6c75341909902408a5fe8786c25716683661f0060222db5d9a1188e9624d6eff0bbd3164adc28d6e09b339c0d825a6653503bf7251972f208cfdc0bdd1557f2f9892f3db0a9efc8409bf6c83b2e31bad172cb2dd95ae311d873bb80e642342814bb71890b5ac9e116f0f367bc85a790839e8dc1dd52b167f6abb3809ef2e8a34f6dde611aa4f75409f6c9e0bef4353d1c2c50df590130365e20204ffe392ee3438d644b8eea3f4a92c3184e232745957ffb88326b7846d4a64eda2cdd5b95412235e6420de10158930f675900f9b558867afbe6c182e37cbeb3625d88adf0dec9c8a3a096dca43b3c7e9eaa54384f4f987354407f2855f4ee5746ffcac55293d9187a668ec72c12468f588b7088b069b20aa03cd1ff3bd9af26e922922e327ba6a424eb0aa9180cb60da4c45a6b76aea03258818d9010ffb6ed4fd0e4453188513a15382e4e057708f4ef24d57d00968009c1022f3a40acca9dfa5523d7fd3e63603f198a5c72855e1b6169a333925fa5c4325efab41ca4800149dfdc8ce7635836978f797bdebf875294128f3ad72ed91ca8b52476f4c7e0c67082113d2dc327a4f6deee33bda8a7db96672b990614edcc7138cea1a006867ff22528f8eb7602720c58564cc8a9cff02b404355a03d60f03fa07cc74a6ba70dc4aa8f2122e5b7863af835ce5fa0e80ce1e62534615a240aadaf1e09f8d201559e19879f6f7715cc459229784bd67a3db8e6d65cf4b149b678a89661b3d0a2f22709347e28ba2bc4d4c408c7df1861266ae1fe47a32c22eea95164a42fdd9070e4403f5a8cf39bcff30f97b7dbbe54cfe09f1dde66f84be59754555e64af1d52508e59b97110440ae59da8cb70f2e7c551d3e41b281b80bead47668dcf8e7f1b2abc09af9af89f51c8690ac965aa2ef6ef565a532c7a0aba5520c41c1d365326a5d5e6f1b6796ccc828290e18a502c2fd403d915f96e01cf1936703ef01a781d7f48efde73d99e80f551768f1cab025f176cda4c9222a074426af4f94547b5108b89534344424f1985558111b570ca48955ed1035af01a507e93abb177447f778461a5908e5e1040b9ebae6d1d2f303cfb463d9784cffc3a95c6631b318ccd952ae9915c6de13374446cad492f84ecc36a4a95d520a76ada6a5437ee4719e73cf997b5a3a590a68356419888ddee7ba6db7288c36d5aef6030123bbf029f8ecb8302155d4160ff4c4c82cbc3f97b463791bbdd561431ca1fec380b31b5fcbdc920e634bd2b42eb8826d96b605a69c60c92a51359ab687b90b78ae6d94e51b64d721844b8b73a71fd1f201c41f2871e3a6e5d0b0e0050437938dc298f241974ae1c00e90e72e04c6ca294416c2ea243174076463b027addf5c423a93bbffa08893f9d401dd970ab0a907ecadde16a41bc95d492dfb8ad2d7ba7f96a98c30afe47011501608df033bf1d49b1b5135542ae8b0f6e556e0e49a9883e4632c6da8f6f4734e2754736280e0979faa883c5815033896644361363045923b8774b8aae0241f2ece112daf259ce072a1fb2c236913a52a9c2a9ad0b2e3a74a3c612a654f313b230673161bd54f9c0c907652a4a1e13677661fead894b893f8245525e6e39d43e5cef2f5686b07c94dfddf62d35f9c256df6c71ed2e4aed383cc6841b3ed6de8019ba6464c6db9c7c7156fe67b899745a65f0fe624b25a2763b7453233d522fd3a2073309ad4228452b84367d229831c86156df0e04aac208b9433c46d8fd03f252453505295ea12205051b1c263e474d727815adbccded041f6f7c84cee34192dd0e252e33526f81cfd7db082728526497b3b7bef6ff2a42597f91c6d409415b77819aa8b9dcf00000000000000000000000000a0f1619232e353f'
      },
      {
        'tcId': '22',
        'comment': 'signature with omega+1 hints (causing a buffer overflow)',
        'flags': 'InvalidHintsEncoding',
        'result': 'invalid',
        'msg':
            '2b07000000000000000000000000000000000000000000000000000000000000',
        'ctx': '',
        'sig':
            'f939af2cb7dd8e8b7f0ce4b1d32f557237d8d424c59d381ad66157fb06bcf7a057d52e018d59c87a99a19242bd733eb62e7bdfafb440fb9e25103c55521615f9108f11016cf73356eaa228711d5088b5c38de1aa8294c64e53f388adf25b6908c2b4ff391f5c5fae1a9aa79fdb867a51aead45d381ebb23bfc83676aaac1cb0f0c4a5081a1403cff5afda4748fd8c41ab8bdebc257b7a211968add7471b10e72beb32fbf92df7ec70bd4ee6c7267b10d73e157a18a3cb5ace2b65aefef560bd89130f15ee223fdd5bbb9502bbcc103dab62d9fda16134c72573366c2c6bfdf65079ea2f1837e56b8c3b00df969f5665aeba7ffbcdbdf2699adfc7d643fcd9edd18e73bb2c4999bbf0d55541b999f0f3fb33d30f409bcd62c99150084b931c42dd36f8ce2ee93c9e2ba6e5a547b714b560d9f1b76455303cf171e88a8ef3e3e7ba358b452beb7ce6422ab16962adaad21b43b6f57a99732d046e7b8704ebcf7fcbee481b3329e1fa9e02de35dab5fab07af21c0d52c57e99b1082d79bcafaf2f9782612d7ea955878f522b4d74d80bd35e2740088f438258591001f24c58dddf23c4fa9e83a7564b8403c2c858b67272a61305c35cefaca78d5aa755c1a449460fa9b686ec21c1b6dd256724aa54bce1a01fb9ad24d4a227967ae062dffe8d07765e43bb84eaa1d15ff6d38ae9e371bff423abf488ae51ce55131d0caf8bbc0981a2248039439f6cf695d854830763969d1fb84c45e79655a3004a548e11c89341c7763ab4227ae7e0581fc6d3700c27820c501ce93c16f863ea50a5c25b11203d4379a6220e9cee93398cc0914f1f7cdf79760c6ae48e3a84451365eafd021608c9b21512e788d2544219a3ee4e45fba603b6d0393620277cfadd80ed4e29d8647cbfe6cec624a722f4a704644333fab18d727fed94bdb850e8177ed7a211da533e07c62c9d4263e7cf091c84e59dcc2980adff73c299fd442a64c1ef06f3cca5e36331f32ff374af866e775ccd433accb095df25bd00e19436462d5e92ae3106c67bd8b6ee8b33a2860388d4d8e0b7fba47974064f5557e5d0c3a94ff783d9796818b37aed96510f18a1dfd03b0d4717851810a7a47bf5c334ca48f867a49591c766159b09ae75540ab10d93c7c559fd10ccc3a218d1a89dadf95bfaaac97e4b8ed60f705e493aaec20a5182cb861501bc608ee21f959f29b874cd77cc5d166645167eace927c6c3406b491139ae530fd595ffcb7e1322faa6385694e6c447bd22902d765fe3bf392ec7d9d9b09575218c7dd2c90f7cbb357e476f32a7175dcc4f7c663b34e456ed0f8f7b9ea3bee91172f57406cd8986b4c949fcfaf8ecaf29ce2ba1618424456e901439944604ebbc2c0b7fcb77afbb193c56fd7e2c074e1411c97990306569083ac9b718af7b4f1490f15ea05b7e73f8e86a0b798f5bebbdaf4c08a94a6a0aba0b690490c860cde3647d9ed8523ac65be33e5c8fcf044d62c662a61dd01a8ae49fb56b3d4878cf3c0c4a93ade30d544f76c38f7dd29687f37a2af933642115c2952f22563e4a73adc93bebf86ff977a23d50319615eca5d1b3e6642a3f69cf8fe9d5cd507539ec104c02eadb84579c3db4ab3432651d34fa7cec0c5bb4dbc16df6fa2a703493c9004d9bbae2be40259a3b352572d8a74ae86fffae2c8a63c2d74deee41efef8bd07dabd956d3154a3bd4e60e37d97b89fb7d14780179e19cadbcae054fda19221799d91eec1fdc72bc836c13ba4c42f52bc04442c82d3f0ecbd00e611091f4c9d2e3491d4045189ec44a8d07e3bf51ffbe59e48b1d1cbf738247689f459744637540795884e28c5a3d48a48c1eadda076b78794d0f281f41dfeb50c0b4503f9f1f14f68872bc603053d9914751fccfb80cd5258ccffbf75724111292e03ac28f7373577c7e6c6c80ddd45cfe778bbae3b9ac13caec792d103ae988379e4e7854d2e840cc50078dee8c8dbf6460f31de92236a886716ea5123c96f48e095c445e0f291f5290044cf75b9610b1329c560ce327b541efe7b32fdd0209b6fa5e88bf1ff061b955d3e8c6945f85020f909718d66426f731446c24eb226bd0bad7030e071eb0df3992af86bdf1ace76995f89bb0b4e47ae3c762707931ff3d8815e33802bb867e768e7ef3793df70f588dac73ee6e27ed5b2671a0a080898b2b9fe20cb37904698e6869061f109d3d4f50ee46adcc24127a6e9f6a7b520b4763bb7485fcfbc278bb22c0eac2d963398d62f1f18f48df90b8503b9184eb90efabf4727b72352a010d81ff32a0aaf1c6033e156e3e7041bbc39d80e6d838c18cc7dbdaa181ef74c6fd4c2595b01743615fdc2829b948354a8b81e0079dda6e76c50b269611a6245649de0485c91ec6112a9bc0aa925e7f7146627d434184598c27d2457775073f340392fd44095031aec0e6ff77092e848f5c472f982e0004bc0248b25c3397ae2702733cfd9bf640fe179a6b9276420ab780858c23d409221a8f3b38fe686ce6e68006c11043015c0e1cb87957fde4414d36ef2db4259754393e8f9ae271b3930f68681ac51c1c0cea7ffb617e0bba29cb14e011bb4bb53b4ab81503905b5db2f8253bc3fa57d31187ee8794a38f3e3f5e8a5a5bbf7602ac528af19469ab9851a009497153358587093cb3e002b99f78415fb3d0fc49c2e955a1d36b088f08d21eed0ce04543ea455011ee90ee9e47ff8e7027a9e383f249203e2eae90f3e43f05efd4ae990cb665a5c882113b4884df4f6fc0088630ce1604b1dae5d4095b28a51ce4c6a8e9dab1d6b2ceaa31da967b225ead5defcaea6dfc3d7d689dab369638d789acda91ebe79ff7ecb5559ddbeabf5226618dd53027bcaf51f22e52abadcbf81364687d32fae1429b52001e9b25bcfc84932be3ff947dee1323f66f942f904706cd5f905dd7797a2549223380a4e093cf0d3a253bcff6fb4ee3c610b8a168f03c9e559b5c0e2cd9ed7d21e4c97ba1f1eb71725408a4e8ec5c25e3390d076e08fd4b5d80ac04ff94c381ea5f1473f4ffde50bda0f58d1e54bb6051651a8c5d0270262decb7db46850775f0e43c7842fb7a073e654f55b4d791e9861da2b3f92682e1155846b3517c976ad9c054128c1951875bc40f33cf93cf18b44a545b0da34185f2580021692f57297d7c790a3e22964502f8fe7cd03ce0252b52d5080c4ac33ac2b2e1f40cf2b93df0a97814ae23347abde56a827b02839234cda1df5109e4b65ff6b141c68f72828fc13e92a30f9e632bb2c46a1ad4ee9442b0c789d4577c0caf6834f66e721e7cc140d60b6844071d7f7405f402547ca60f1b4a752eada2aa93c51b49a34d3606fa085702e220e07d61aa8730a27d155bdf61023d20081525cc358de329444aebe7a38941a8a099b65a4aac6b7f1c960763c26dee825b114e32b9e9ecc7570546771bade0712d8e35ebef2fd7c945ae4fa034d1518adeee10ac5a47be25cb280f09fde32e70e031c161dff2a529fab31aa52e6886a129c52f9ef2edc61e10b2b1f238ea15d40c99d07c1fb4903970ad2dc5709f3e5303ea92ef387a92133cc673468e36d792abeda921b6a0de018206480a895e2a57fc119fe6eacf9c5e511a7bcba59e74837214a0e4247a299cd94d53696617424ac0824c204775735619c922eaa5d7d5ff50a8b2715108f6db3dd86500f85bbf224c0c74325ac0c90b5f6f6366d69abdf1e834836e98dd1c7d51a2856a4ca0b7cca1253e28aa35d9764dc40e4520127bccdaa22ad638f920c0b4864d1440b34588f952957c769355165dcf13c2b42d660745e5566ec1a70602be1fb95030d6c7f162f13850a34a12b9f729b9250dcf68a7f3194e8e6368f7a2c40e859365936ffc0880bb818c7b406cf5a89c454dcdbc43440dccb2608baa931f69db2dc5b334e7cd35dde10c6d35ff62d168931a4fbb3f970eee382bca6c3d4ca7b739b082691bca160be4c675083008cedecea2f6b882b338df23a9dc5d9fd9ed39a84f9734c778e08e75a264592aa7fbd2af145405cbb03fd67f38ac840c40bc49cffc9c537dae44061ae4507a1b72bd59eef7e5ebdb276fc8775d84f8bb4d33a731b077f3653d1331bfdff04274e06543ea7b70c5510aaf485261ffdfbd8dc5f7c53a4f5e04b2105c2cd0360029bfcf95ccdf31cd8caaa417629eb1840f365c0c8325ce1a84862d71ae1b47aae9da4e4f7900787c789a4b4b3425dd190a91ce9f0552b99f98f5f8a79bf0b2fcf9d5da773970334212de70e33d2d58998c8f20b0e56264259f82ead020ac7d21c5a791bf2f1dbcb4c8b724a2349af0bda4a6f24b80fb614d75d84d2bed19dca2230275b28f11590231163907a3bae05b8e08ffec1f66904b4530c55e7909ac628bd7bb70d7079980bcfde761cb5f45a4bdf7ccc1d50becae35f6d22b1f3010c03fdca4ce46896ee17b630593e262e316e3be3f7dc293aa2f5779f4617335820c64258cdafe432b6c50d63500c519196e2f03e581157da3972f39ba44a80816e0043caa5ef4465dec72789ae7b80a2abbd5aa951e92a2c1dc413424840eb519075f1a3599dfd0bfc2a55c11f1a9592ebd6c51cb8d553e021e3fbea0a64258a807cbb81131b4c61497eb5accbde0f4466e12ee95904a709dd4090309a0662e667e0f891f02c674d541971251bc803819e9791b0486e69c6396109eec87d6e6f8d14c23fc6ff117ea0c5bc28721cfe6e312ee8f62ea9c6519ee242f581c0c96763edd10f4b457db8e01c77443138f1f69ce670907335c18a9ff7b249be0fd019201a78a8ee24a356cf4780a2ae0ab83d6ca15a3f030f66e63a93494d9d0c0ae67fc1125418e304029b0cdee3a802cc06c41d107a5b962516ed710985523225deeb817a655bf80b6ab0e7ab9ca4dc1323883ac8ea2bb9ad8ae4c1a04158edc7975229166077c181af618b70f1f3e7106f7356ac8780b488b1ab0fe14e26d92b9d55cfb4bb19039ab1b1c2e2bc0425f6b0f74d2c55634a387d9fb6eb2e6fd6ff3bb6b16a8af994f9f731e651998bc3d55b1251f2d4e571dc7c4f2a287841e7fc6364e6f46484cf4f797918e1e9a09873e19bc6b59b5c1394af7c2571e30da78cf24dfa8beceda8244e6734f242a39e7837be52da7d0185e5343066d600869c8cfacfa9aabd5789be7b8f2a3328e497c01bf0a59ef74aacf331a05be9e5511d6e29094e88235560fb7c3611bd8e0aad16dbe065fbb6f3412d0dc55ce38e59c9573d39205d3fa516c3da2369a5680b825250b76919f914433b067fbb330a1e1d736e11e35774d27d397f8ac9af3e2fc67d25f9cf444fb9ae53b954b2ee90c0d808551a95c99b9395f06d7e2ffdb9c8acad1c4de696a03fd3a41be80cf2f83013ad4cee68ca221954327fdf32b3faf675e7817c323b916a3bb72bb7ef7f3a24c36de94e047cb189aa055e13e1144416018b7a3ff742e4fcabf7e60229509430cdfc7ffc258226c5eca8104824d48bbd5c01e3293a38cb37b329a5b694d529431caac02e1f6d953c48059286e9a6686b2c8502d7fd466c96d965198b8edb33a29c6283ecda803214fc980b7542a9afbc776a4a16df1edf30743a1f36051140d5ca1687ebf485ac90c1ab2c141884e30c845533091c85af1675bc83ce1f7a86e5cd7c8c092b7187ca94c3663eb707be93ff7f35c92418946638a4a9a159a8ae6b47756dc7fd6e96f1e7e3742517096de075027ecabf2069f364d6efe667f5ee67101c39cf03ba6513a1b23466a9750e1aba46ec6dff6545959b09b08fcbac3d0c89d9335c37d95cea7b26e2b580d54ead56813ce13ae0367564246bae5f088d115244ce9ceac7f669801ed74391fde3cf7f0a836d71197bba6b412be3707851ec27aa84af4925b49232a4799fc435c14aad314925ba9b5545cf95d31f1610d838713e8cfa8d6b697de8cc7127c6fd719043aa39d88434602c759571badaa5669182c7cee9d81d592eae4a7eda0eccd3f6a19f4dd070ce1be5946347aa65274e59676e65fd823eb1138c30f141383c52093d5dafd39c03b7b23fe31f696a5c4711349ceefdff6c1a6613ca121b5281d5132205a22b02d22ea086765fe7f013939a8815a41cfe2529f0524e7f2c23763aa8fd752a1d6eef6ad4168dea2272a61381d4a6ab003d6ab518034a0a69a38bcd6456acda639a84812960364a0749824165d141ba91f2ad0473c9225551910f50818810fcdca8ff56925d15ac0609e075904f896eee487f554beed7648f4e6f6a531025f1a0b5a5edc97c7edf7ea363b1afb715593b0068dfe4a396611a239b11c2243ef30d19b8dd29802f92a12cc99a3711ab0c86675416c4a6a2787eaa2335eaf7eb517c4d30717d499b4751bc03fe954d7cb2f33b177e46bda5b5a9639abc0a2ed722c3e48e133e9546a5f28d75b3d37d07da8936ec2e9f6e46b1a1c6a797e7f8dd00b0e5181989ea6a9aa272f62747c9cbec6e3e6ec293e495165bd0d111b4045506f85d76fc2cbd4d6d8e7ee3f486084868796a0a7b3b4e8eafe2732383c3d5ddadde8ef08111c222b33414c'
      }
    ]
  },
  {
    'set': '87',
    'publicKey':
        '2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000',
    'tests': [
      {
        'tcId': '66',
        'comment': 'public key with t1 component set to zero',
        'flags': 'ValidSignature ZeroPublicKey',
        'result': 'valid',
        'msg': '48656c6c6f20776f726c64',
        'ctx': '',
        'sig':
            '826756caec6c900c71090aa3c0611e417923ebb49d5a8914f06b970de569f77774d589ab6176dfeaa62f0aca7c83642c797586cc4c391dcf79f9a0f45a8f6ef2000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
      }
    ]
  },
  {
    'set': '87',
    'publicKey':
        '17a508179b35057099111733da28fd1a2265de7d8ab22d5279f13bca84cc42a5b8c9644c121e7e1b81723c5295be288fb6c36bfa188b6e08d913a152350947fa2c8ccc3fd01b319f65a2058a1dff54133946cfeb408d0b6dfde6bbebd7e0591cfe83b8b5452ceef6c855f7d33e06a0d269345089ed0d3ad67d84d8a4a34d16836004cff125469e8c3387abd788b620e30c1fc23909117a0e34c42a6631d9791347b1b2a3c9ab3082416211afb7bc3f6ce630a7019af19f736cdfacb1e7db66b65ef56844d2a2b0753d09283a7a0b66f77596384e95f7ceddd1c4ba20edc11f1eaab695bb963f6eda1c383754aa372a0d7729bfa6e0f142131c2367ba3f89ce3de6c357f9a7225b7cb85f6b3e8a3a122e8501fd1446b8152a415c19dda1d2e4590cd994f6664b4d1abd7381468c3a085abe2741a0cfbb81880664b271677245c4a471bf8bb8e0192eb32e4fb5e8560f3c50d6b19a353e486d0fcc2a35ac046286e707e095f61786d92212686a65d39b6863e0f8cec1e1997f2f845e4878ca9df650c746765296790863e51d012d32dffcbd746aa2276d04c0a57cd1b3d6ed06c0d66a0897aae5c49c97b6f19ae829baaafbfed28a52c05963c6eea9eff69528294207f8cda75280f7c486e6848791c8e37015479f2e13c28a9fe654dbde11689875203aaec51be3da7cab1cf31e4ec476c0c830cbdd04ac02167c0a6fbfdd6548b1fa525d235c7e3fca8d63e6427503b0a45c0bfddb428b837c32e8755441077bfe1c0142bac357b012a46545bf4148d465472dcf89c9d73b62357087e229f53a450d3cce41c8ee21a9d54b61e34a794f5b1406a70724ab0c3712c49df231ef30a956075e907c51b63dd1f9453dbe60e25b0f3cc0354dfd7c9119313919e77cb2c92f544d3e5302b8827603e936b567e99bfe9904932585a9f01a5a1b5bce07565f1d84c6b1c5c86259e1fefcff18cd06861122be6836be21e40be4eaf6bcabee8f634f95520aa914bb51c54dbd67d1b9dc5e38831e786c283979a963a3206b98e339edec4128b0502d4d47813869713e431a529a03c7f54b50123680f2b7f256f5d2b40642203259b9e85c62253d5670ce372193f28b5aa48ddd643c54756a2cff808c109f74772961d8db6bb8a17547c8f29c7f5ff3ea06740b867d84917e07f3978ad0281a20689eef58467e768b6178a9b36a567289fd39762bb3e4254031b2798a4550857f6af369d484392cddd7b48eaa2942e2cbfe754d5ee2da2b7fa71222e4a525ff5224d551a778ebd828e4e0499adc74ff0d59a5abc78ad6a8abafeedb3c99045a14423507f85597b1a7f540982f7d72ea13449110b442d54b78029b4c7fe3b49396dc6c3b7d58792538fa907963de10a4b724548142541cdf1512e0f7ff1b10a93de63541b8cc3268b4de20ed26739ee8973b6507ebe48965602c35fa3f7d4278146b598d7d7044e16e97e9351f7c51ac25573b7232ae2432638e9166190e7f7a7dcb5096ecb5d10017cdea2a82b4f56c7385041c6919a7e36e11beac77ec3f25df44e7b596c1542c1e376de3667c0e903fe25b57c338e9d93c5570c484f0ddab4f57d38f292b23599d9efc7a9fd9e078aaddca0acb1a196d6c45d3c8be6f39e8cdbe3299e370b262e0bf6fb5f005cae2b12879289d00bd8039de6a571c310d87557f5c9a4f64a0bde7177a8464722a04bf87fa2cb0e312d4fa6e536c61d65dc2c1baf144b0d1d1d75f4c860626ff773933efa9941d105c53a1d92c4f7c7bba4aa969590acef1e50901870f59715ac14d9846d83871a77367be57c63f88bc2c02eabafe678f44925a3e605979282fcd3f284736a1d346c033cb782dd615e886683fc37cd87a91422857774c63c6659096eba393c56225ed8c3485b4f89ecb07d53526281a6426ae7d67cda52fec5ac32320caae9b96000bcbe9e8782be88cb1ca6dcaffb74ef04c77e03a994bea2c89e4fcfa44cd0c9f4e30705a8b7b20df8c76b05a4479400e07db03d243e9fe4c90d34e9245f1e574be9a388f5355482077e4e98b919de024e666fdd7d51ed2a0d58a823e7497eb07303cf1d6d5f10a536be980220de5856727e5c13981839cfa19740988e7771a2b984f53ae3a5916ed881a4a90fe524f0bb3778355882864f8961fade32e656fcf9f524e748c8196a1f1bbc57bf8da7b36de9b0080f0c7bb8487a2b7bb7a81a8ff43a2539b367c9a48c70041520f05ca3dae316dbbe3118218216f52b7bcdba7557c4c9d861803a5e2ee01d3682e1261d7cae0a99fb8de909eb2bc1e112aa43cc2fa9c76a222bd85faaaba5d9ec2198ac45a295181a324a0592632b89e2752582cd5e01e1a610e7563faee10b76d853109e257e7c0c248a9fb7933f514b07b4f4e3a4a3d2cd22e8cc45ebda3bef5948aa050f01eff85ae98d19f69c51e67ff89f2df0c5268acfdd325e84591317e05cab4f9e6358f249c4ddf4019fbc8f511549a733898a50efa9e0793083de0b15b5bf78d9f63d8df830d42df2fefa27b89e0ede2a702eb9467118fc0ed44edc63ad1b1935877c34843fea06fdf388bbf83e501723a13cc6cc2efbb9691fe28fc1d45270591e5bdf7aa1c82673544ee29d9e6c9da3328f21e9729bffd7f4e56de585909679a74037105fdac3f51ae35f69d9763d2e4cfeb1d4a8fdce99bf1aa21f866a9f523b2a9549e12258a4d19900cf5db37b67da19b23563bd1d701c6106fccb28e4689c62e1a6cf1abd763d7239c2258b765610d4478be9f1650cb8d18923592ad0024076e52f9bd0a3894fe97bc0a1646b4c37f62c27f32d0df270260f47c49a5caf110e4cf80168a7d54b1c70bed9bd5d9a143ce869a05cd44ee266aecd6bfedb39be79e7c7d5c11a99575ebc0f389cc55a4fe1469a2d61b70bfe4b74e3e27521a037d2b9f4fdb377231e2ceb214ba90f6953865c683215203ce963875c6524c01b789e0389a9f0c386eb236f0dfba6c95df4f28ccc7ae7cd473f9dcd20817cccdd211bcbc78b064e936e4ba2813df531128428ddf410e6ca07044aeb4cfcc0a16c995ec51c8af16a541ce18dbeb69a26635632dcc24ee52a5eedce38c502cd0e356ec31341c893f92e6063c3a160a53d34b85e92357a8ebaaad8f206771be43ee48cc409825a7094bda529ee18776d9e67f1fa1c1419514309d70ba2443be2f63b6943478d6c0f56dd058731e53de4c30bfc7d915e9284a56248e81944392881666680d4991f04269ec9a83b24b458ed59a6c274de452ab3013c103a4920543e6a7d22dadfd764f6ea39d49b910ee0dc216e547aa5fb4382a72a568ebe83ec00416fb5830dc21c24ae72416602870cb52c3a8a1c4c12a4b287b9b800d31c287ca161f404a9e598a5358d28b3aae43e534846bcd0d7a9c7652ae01e6698c79e315aca8198f36de45af7084b1cb21ca2ba0ee3a547a7343a10ef9e3fd17b0a4060badd1409a0562cba25b84fd578268fac53cfbca08e6cf6e5419f57262eb5813c1d1324e0df1d483ade08d8f6c62498e262485ac7c2872b11b42e5c1b797fc12e838b38a711d364d45cd1ed35f7faffdf4b0fb0eaa312fc3d5af77909b0649cbbacea10c9831273922b5b05172face9ce6cf324edf6e2f5f5fa0a9f0463eee938b30adf3e55664f94d274cd87dea901a7e08e805',
    'tests': [
      {
        'tcId': '151',
        'comment': 'index 0 is exactly gamma1 - tau*eta',
        'flags': 'InfinityNormViolation BoundaryCondition',
        'result': 'invalid',
        'msg':
            '496620796f752063616e2072656164207468697320796f75206b6e6f7720686f7720746f20686578206465636f6465',
        'ctx': '',
        'sig':
            '0235e731b4f74c04bdff7456d9e54a5ee46bec0a2df25460e6775cb6bad23d4a9b07e45d6ae08a0489583c1a3d0c6608e146136e6ce04d731ecbae7b4953ac93780010de2be081f6e3c5d783fc2b155888169c45f55fa4634740be3d7948936718d6669fa50e1d46f907de8650a4878fdfe457b312983c605a85d56efd558f8444301beaaaf38258793dc5a363e76be06c296b8c1506cba462ca8eca555eb57852280dfba1ecbe7d66d87ba1c4e72dfea86d2199d07d0e9b2a92b5d67d44c57749159a9a5ec835d8d96269a4ceacdc81562d6101579b4ae1049780feef572fa1210898af23344e399db812b16ad2e4b0fd9e5084a431b703ed14e8e8c8602b3471160a8891233805a5bd2d9f921824910407f82c324d6651adc58d1386b10064bd323f33a70c16bff1b83e2a50e69b710f6e556df18667447263c79155329b1447af40aec8f4aebbb24c128af9df0a009e25c9b9c8d0d68baa63a3eed1ac60fffbc6ba937fbc06e281a2d3793f36068e2c6d74ddef087683290be75ebf19e5f47ac54c7389ac9017499aac4e08aefc7d3441b8da173885ff756776564300a31e52697c4bf040ac388614d16ac1b242b38463caa16177b70c42bf0e64107c8c5423170a3237f25773dada5c209c740fa3308fd9bb28068a50f54fd6b009e8056115c5f6bc1facbf25e2f29157f70307df9a29235922814d461eb87c62d8a0cdf0b2967f4a49347a431c4c3e43e543ef4403be96a305fc7f7f055c7de96aa8642862e0a1dbf4cea06deb17ff79f610d08c9d0f42c9861948f92516f4de2e0d5562dc4375f77564d748a16a57b1604a99a06f4b854a554f937adeb83bad663167ba7d9e917bbbff96526099a8b6568d70f60cbedcb531f6210dd26c05abf3d3bf18cd601c522f2826b8f9a94d7c09cb8340686ff81d911f7068abe1d864b5201c10b8c741e04fe76a7c725e15d01d1a3fa6158e5d8e0dc5ab4b8207f5ab9b69c3faa947d0b08a0d6e5f0e1e038572dc0ee477a5a1f7dd7d7a914549889e39a5a7d04d36344d6be4fd345c0709e69e360da10de5ebccebf8a77d1cc442cfc13fb3c2abb067d10212a0b93d759e14580868ee3f2ed94889d5e595d54f8c7b0205dd02f4805eca1629a40c06ed116bdd0cf475d3526828365b75947d88819434b5365326b68a835a02a151aea37a356121d74251d6029e4c815296490f1c0ab63fc0b19bd32b9ff9a0d983e612c0fe7d95e292e099136fe3da2af2d922a4a09563ea75c608809da328a6fce9f34c16dea0802640a91b3741b0fe1e93b6dd81462f0d0e3fc3c7a15fb71b87db70893157b3349017194dc1fb996a7d451672924d3d0b960cf8839e0d68bbf70e9088eb16f9cae2df128f53dc6c5dbba7412db66f59a82e63448e148f4d14fa1b715b77223dd268a52a1c67a1040d05b71583b2a937d4b2b6cd75edb17e731c85af1b851296c25e78d7c4c392b96b785145ed1d305bcf7ca7586bb4ea37a02ee274a9780024d263a3dc47504ae37d547d0d0abdd90c3e3f210ce362788b093598ba51ca554ad9331f72a607b6c3e66da0450278e9fbcc1f296776793fcac6bfea42f8721a6c9de5c9d0cba5cb840caa9adbbaa17ab1e45a2a70d888aa1d116652dbc6e9b8c894ea4a0288e03bd8618b0ec67de6f4f444aefb3f127a164961b7cd776b965df4834856798f624b6b8406759a9d92b38a361ee4405125f1ac7354e880b507c7c8ffb0d1388052b0d57323967a7e4839ac78ee4f341a70b1360afff557d5a0e6b3ce0a718467a3f7b0bbaa2a44a7106c544b8c37190df96994c259e2f899c1445dcac7502bf16f12d606bc40c289976670133016a9269506d0cacd7597adb20fb0d85aac6dcde3f882711045fdd0991ed0eb883443da5601a4731c53ae6db4f906f82b176be915ab897540762279a60c3bd126e31290f7cd2d6f41e37597df09f961c2ddbf9af88ff01d3ecaad1fd046dd7941d7f0ae98c86f04f1c51ef4bd9938bfd22d0d6469974cce598e8889f6722748fa5d52c00785f7f66bc9dba54d022737cd32f9b1b81fd7bc6f06cdae8716787fde653191d1a5daba983560ebafe8e031c85784f098d08b667b7aff244e6ac2695a1bc96dcb6c01c69bab432e28bdaa967e5185f6541e5127b9422481cc2bd39e1d330ae3cf49cd7e66ae447ab8d61b1d437fa2445f6c2b917255e5f0de127e2a06139694521d31c23f23f8d8cab7064e21abeae2b9fd8a3b85f6c94608b0bc393b6f1b58a578c6fc5c3be21e5e972527bc1d1745652b8edaeb60975ba42d17e7c3c6ad3a6630c914f9e48d5f1adcda99c83dea09e20a7b379bfb659707ff740258e92da52ad2efb9131fae3f8a679dd6dcf5c26652ee89bca0c7545bfe79a8eff1209fc99fbf94ef15fab2e52d6860abd7e5d42024387676378f7a070f0db96b24da7b9be6b558d2bc3bb0464bfa2781c409c7d865e7ceb736048bf87b620fec80346e71ed537739ed4e0ce00a2a68db330cb84f3ff2299d1b14d3acb64a7b58f8e792533b3d3fd12b7fb2167895453c1e459cb695e2bb0bc7e6e00fe2fd77e50bd70a6d10ca2579eaa19ffd5dcf1487c04c823e3425f8ab77e81515742e18f7747b481a107f7a7dee290c7ca0209312621c8cc2ef1ff7a6f3868751e7296b065448c7ed8d5acf82fc7c45f84547b6874d4e97fec45907eeab70051fdf1f61b6c605db435e957f89c6637f2ffcac0079369e25130ec86242b0d21c408ecdd4267ae1ebaa75a097c653bda7f3166e26910a32bd87837b809996766989af83621ae1a63f726f087dd1f658d3b12b433900d9b1c14320bb6934c563cbe3ea666253518718e47805ea1a046ace94f3c6b94d81f0768e100a4753f6098be08ad744ec00e0e7ee452e9f210fabb5aee7b3db7c86ecc251844a27ab23551ac19f4aab780f8202ca7a22c9396faabca62aae91c840824e1a97d06ffd81dc1c02a2fdbab5175f46ae07c215fa5443d8ada6bde67e2831beccc276a030377af28e3362e07a6e7b9a44fb854a59111b247ae2d3836d8f23e980533f514332d29048c83480f32714af43719532066ba9570da767de382e447522b240652064ff5e66f4430042baa42cfdfc0de1a776ccfb4b05182c38aea4634e2f2738bc2ddf6611a79aa019c020b6ab6b1b5c6ebb11ee3f7da19d6b54e5a6eaeabfe0f58b61939724b924f46a74f323dc0c2f565b981d553a8e1180ed2a3e05ac1b6ed03d64e98fa1cbcef56b36a7692eb25d68b9b85f4ce2c9cbca62982e56d7a688ab984a162c017fa8a9e35b33257db7c615eb8c927d5cb5d48b19072c81172aaf7a723e2d80b4519af1e6e5a9f52236da8f637a8fd13a67856206a5c87503e3bac2cff55bc56bc4041eac48f617eec10dbd8887be36d5cbe1fb6a00ad21501328772ef50037a8f46af912f932f6d7bb7f8b68e8cb0ff533827fe19fe19fa16c4daae82affcf40785bd63fa022b7dabc37590424421e177f4aa8f24308cbfa629d8f1b68b1e4acc2aee86cd1cfacdce5ad9827fcab6666cc6068f74572b3869d46742e8a8039d5cd6bf77d9a349d57de8bfa0dc93b25a9b5b2e262beb26f3ba882f47281277ba6890b4fb02f2fde70227146d0268a91e4e5e986c272dbb16bda9aa31322dcd30961adcb62333cc1a48e1d51f4b8e557037ab3f11308125034082221a4598e71672c2dd8e5c6ee87dbf84ef8ba05a732acee60e6be316964c9babca02bda2899bc497eaaa44f15c51bfffa65c79ec956d9d2f278c89c665939d91bbec3c6109d32a1cabd034d5a88c7a931928bc848b7a476b581df49512b48d01b2fea85e796fafe2fcb8702b112a6afff18fd44f8b75183246009e8c94125169a0d823a5118212130fe09cb19bd550526ebc6347a463d77f4d5e3999c15b0f92069cba89813410250310b1a2f1ff7ec9cae1c7426b70b944afcaa89f6be81e346aaf162086f75e507a5fc642fa9464f912307e5c2705cb6ae72c37f0ecd32d01eee949e7d3b546fdae211d26336ee91960d8f3e0dda25fee28fab22457dbab51460eeb59d7af0229a3ba834b6d4308d685ff7a059d7d456691e50cc13bae20f5a40ac856af2ca605077f5d682150a314121d8ed8ae8ef8765dd43d42eb0f46c18dfbe83c7ec8641f33d30d7cc0757c63b985e887cf6e029144ada88d35cb56de74444dd37e1996f7a025f315ee4d7006b59212ca00c007c5301fbb068012a3ef8cdb6070a1d59feb2e82da9e96eff25e91a6e771feabbc457c3f6ce3d4ae1e7ffe5695091bb5966526a8ca693595162cb40470f76ec4819fbc2b3cadddc8a705528238fd127be67df31b2867015e3383aa747e5e22356f12a62b763fc536d85b6b7857c8d7cb4e5e7cf2047fd59c9b92d943630d6d7065a99f304bd1efb3951c1c05c4995737d355f82b5bc5e211b1026f9ba0e5183aa175d84b18caa6ad01d4831465176f4298b9411d6587e455a2d472266822ace8541a61909277552f65d901dd997cb478011247175332fde3488e6c277fa71ee231c5cad17951ec3672e0d614667619cacaaa5f1ce9153bf2167776dd8a01a8a8c5a0106fc03f8152dbbb263e8c71614b4ef84879c27811a63f06d7779420d766cbcb21a92cd15cca275cccd5cba0d26935d4ef50640a626751191518025c1037efe2a6a2fb44088e9987a62a4429cf5faee6b132f251232676d59bb3f89ffb0fd3d4815483311edcdb16bc2b8f2f3d7a7d63eed3f524c24fb561d21b58908cb0b539242d6da9571a3ce6b4f41bb0728a960020f70f25da56f0792b4e9d4dffd2a4c15e6f42cc1fb17a58eb72d92614f7dfce0ffc296d04151a2fec816ba8c23dc60084d05818e8c1ad2faf3e1d0ccea3336ed2626bb684fd29b9a6153bb23d0e4ac265e3fba471e5de69168346a25739571cd197381392b3341a96f6d6a0283c920abdde7cea2437f46e84ff9fe238ffe553d2eb662009e1ce9bc6bf09223492959857394450cf1208603783f8e313e156672ef69601c1110c5db33ff48e7d1dc062ef0ca70856bbbb7a878095aa165a742d897a33f0493ddf4c07447ab383c2f90f2fc29ebabf2dc1f6035d472203ab44e1d484581b98bef81233af0e4b12444630eaf0b8c8ecb581b1e46e83b6d57de7acf8feb7a19d1f9d2546585338858d60590b3274d363713ca268f4e49914f3fc8b6d38d57a4f76b248973c658573e0421c0934e492b9712925f7ca274831c44df8bdc362ab6d27d06145bed946b3ed35dc98c89e31c2657090ad7716d04d4aa1fade5c6d2c3c5f387091a2904604a6087f8470230c0317515d5a6e3eb3125b1032b0f14fe40266384c4165968d0dbb828bd85944977a5d2434ea305bbc9c02532eab75ad5641274bd0266203498bf80fb3632e056e69e2a41fd3644ab383b9a8cf04b4b9eba27a48bb628c2413eff36728804a319bb2d4fbbe5c3dcc8aba530c8408e8833e5b0951690c1420f1187668644c11712bee4607073368ca09c8e38972bf6bcbc658ded7ca7e3bd1321817e56dd375432e46570a1145d1ca312359d822fc825db8e9ebcb920f4a781d9ef1dbec896668fac8183842e04e5cc373317135f956b815ba1e95e0c1f7b2adc97d51b80b3c8da3f9ae8b953cbd82523a95d8b1fa64b3ba0352068b136a88f5ced009d23139a10e3246617ec4f23e5840fcf8541e454a32e720e4e96e3ea6e26ee2d343ecd90f565366d8a1a1f57408f6ab03c57d3fca6208eace348ac4b14b6aeee9473fa70f3570e4ed54b26ce35e438bc33b1c86089fe60bac69bcfa8b1a61ad42febbad7505f98e654bbc5ac44461ae0fe2b68aa4b444d85817f9ba355b82aa2488284b2cad6aaa7940a929a91cada9c7b9a5db04b99dd9116b562f870d53edb8b4e9c442adc94ccb3e045b0a59f57fc0a196670ea6ba694557224956f0dbda3022a7ff9162527ccb0d656a934499b1003a508103a706f1b7028c592f5579851c0a7d2afe263f83d480a707ec870c94c408d3e3c1f6cf37abc078c297331def28b36dd7d5f962785c7835e24da8159fdcf3312ec87a996eed60944181c7b68bdaea2cfdafde722ab6b0b4f10a5da2f3dc7cb5406cadd3667048a76ea8febe4d881f6a46eb5d8a61ceea8c927e79e2a4d3ee50b1e3403ce7dcb65be264b8e3d47e20f27803cbdfdf3da3d52e470cd6b8d57a29d72d0a71a6dcacc13e57a880fccf7e497ec89997786cafa214ef6340aada65c81a63a9ab04b37831fbe04c6551bc940c6a4c459777ff3acaad903c0f289fc2fa166596b71f819834112727727e803f8368ed4a037f4e14f385e5a34b35c545ff1a936106fbb5ac2d23ab008ec48a1bcca7d8e0fc180d90b829d857069accdc93d0cfdf07911431ab701b98acaa4637577f0fd5cdb0c1f4aa14dca044284ba5080a3172e346998c1d1060d195c69aebe04052c2fd3363fc6000a1c84b6be1a347f9ca1b3d5043a5c5d6f738bcccfedc3cff7000000000000000000000000000000000000000000000000000000070e13161c232d30'
      },
      {
        'tcId': '152',
        'comment': 'index 255 is exactly -(gamma1 - tau*eta)',
        'flags': 'InfinityNormViolation BoundaryCondition',
        'result': 'invalid',
        'msg':
            '496620796f752063616e2072656164207468697320796f75206b6e6f7720686f7720746f20686578206465636f6465',
        'ctx': '',
        'sig':
            'e64ca54d06cc7b7e42463305c8add1c0aec4c0fdcdba398e266a39016dba0bda18fd3750ab5d4f1b5d5a273a2ba9a2268395e3f2c8a433e814f42d16715a3fdd6bfd673cfca09fad3ce1be31db10220c9281b7d83c2d14468b4375cd88bd729ba62a5ef839890a3cd8f99aa5426a023e49f848b22c69700524fa0cc8b9264cec70dc8f8d96456235fc1181d3b8c293fa0cc6bdba9a9e80b9deb9481752c834f0a8b4753d03c2925e0bff418b4790b98cae72f49034acee1c017d01827c3cf8a972e019874a0694e22eba1304cd67cb6b3a9eb5cfbfff776fb6ce62274cb7fff255ac2d78d6950bdce8dd9f3b5aa332dbb82eac197d3adfe07d93daf72ad620c6dffa4b269e57c786fea07b130c766b77b1d896327ef0e7bd28981566de7cc0e738d1dd14d2cf24bcd3c7ca264a98504dd3c19ab07a910184a01955a6664be206a0405bf0d73e0fc4260487cfe7a2813fab7f24e2987f6f9d8d059236eb71e734ed93e0b65018c53c8da90c502d70a91555fe9559d2dcb5d10584ee1d95d98126446e157110dfdf601b324759539b61b4f72f7edac0e574b4a294ab700c646e307683f4716410d6edbc901c6edfd871f3e35ee41a36cbee0742277147cce8637ae261dca35241d343b50730231bde66e27d401b52d9e6fb9561addf9ba3b26b9fdaa3a1730ca6bb83c7be92ad779a9281213f55f3dacf8e775e364eb73c9966e30aea0adeb2c3172b5da2c5750eb494d3654d35b82e3a1d292708b0c27ce01691a66c84c0bd50cf8e31b174f8e68fda6fa4542335502a26d6c13b6529c69246e18471b2c0e6235617ae9a091697727d6f06118d86b507b51fac58b9543f45628bdbaad7ff63e8ba040eaeccf777677da396a7471b5515df92c06db9c9da229b484efa21176b5035e760e82fb59da003548331c686480c89e1b0e90631e82497f2204171d46d164dfa203bf8f6ba3e11be018b933797ac3a9e63eee10a6a88f8ffc4fb13f2ed7432de12af796157b4a8fe1b4a0424d1e3ec4d2ede5c70d6682115a54124e7c4af84918d10cc6f414776bd6dad7c4919808bfea24cdc5bb8d7cf7e91e2d8e7f5f3121e1a4012562ca278d45d91839a919e0c2467a262f6164e629324a511c4fe88a609b7fbfc91128dca5ecd7c3a6637bdbe9ce230ab1b31968f5b7e7a359e182922810091df6c1c3f29d5b0f0a730a042a862d0271e29545b9bf1d0a761fa8dd0a74f444e442776ba795b5a182d3aee03767b14aa816dad867cd59ee0f5de2423b8b234005c57dff59e7d12ff17ef50a60ba78b8a608881ca7141a92ad51582a9bc6f31335d22cf2a86bcbaefbef9b6bc620b5dae5db7284171a29adf9620558142a6fedfa8fe1b30c1ad126c1948424b4c60f6c4162c07288cd45f7a535ab939aefd3501b6e18d3f5dd59a29aad23be514ad77533cd39a0b4c5bf0a070e8c5d7577f278408527dfdaf8d497afbf622b1c9a6da7e264dbd954e0dce1cfbd1269f5a9ce82bf17412c30b15699d15cc1c3d1fc6ff2ed249916e008e9d47df949d376958f5b573bef1c9acb2ac56524d2da9c05dc10d7abc347ee822cf32b6ca5f9dda1533dfe4bf8e2887e98962ae090649859c778dad5698f52c2c14d50a399a3b6a0dc13176864c852890c990584c7ed644ef1f2768d5ad9c7365d60e047cfaaf73312f2cc2ef565ab4a546952dda5d5aeb54c5decf467bd93cac2dff73aa2401fc973e2c66c62c8f415cea0f0044423244bdab4fd2df21b24aa28b19d14cbb7648aa3f7b708f91564bef5721eddb5a4e77245baeaaf4da4d039d6378f4cbe796313378c85dd0e8dcc82eababfc3c1328fdd8806555784de28a33a5a7e677649ca68224f023c3e2a58028280c6f4b36f373d484491442d00f04823eaa6493b6d718986727c6cc650fd17f413fb3bfac79b9fbb512ac52765f1f99a4961962598cce1e9157bae68fd847c2641551e190639f59dd3db3e3f6437689653a2535d2560336e6e5bf219e1eb0a14fe51c7dc429a4e12e5a67905a3cc58f8fd0fc4a5f7997d302bb558129d97c57d28868a12e76cece3aee4f61779a796395ebc4df04275674622ad9e56d8ddf494204b9ec6abca5118987b13ef23adf25cd6e70881ea4a0ca72dcf56f47dd0306fe2289ed7c75766abe6b7eeb5813c23381faa978534f6426b0ce642438c6236f0e85fc732b651e35e0a7b6b6b31a35bd4bc3c9cb0b6039ee34572456984a612ae356bbda3d6e6381a839c0be24229329998230f2aa58f3803e5483c463ea8cd91bcef006d4053ea088663659bb06b420f22b686ab30499a33b633e88c2d92192f729172942a9489f2501bd4d9a173af889968202f1bec19188652cc1eddb4b534140370a47058483373df445cc87ac6cc4055cd860e56fbb15b58a04f3058da01fd7792e03860ff14b45c7a7bb78848d9289fcf80c31a2d6386406b7aed445b00ceb466180bd05202be270085b6105542875b7c22db9ef3492a2a3558e4ff791ad290ac730c709be7fbb668ab5abb6b57544f423742db8acec9d3456ca791d8f057c4fcffb7591c6db0cf27368c74c6d48c1bcd8e40b0ee846bac7ca11c4dea9a0e9daf3e606a51da606c1910477873ab041d3cd741c28b03824ae4208705d05b18b16e7cb97070581b270aa7f36f9baf59dc80e90d658f1715c094427fe8269f6a701258db1e8553105bb01c25f24c84b17810373da5b322a2b599c04528a829208a4b9a2012e410b90d61a4faded58951375d9277363737405de4b0bf95e58bad99432064a98f2c025e2b19bda533a17ffb51872e65371002edb57dfb17af974e0783e97b6709f38e8b718a9538112f264236283395ff2e28fe93fb5da9ebd3ecaca89399e59b7cb3925b528dd56b3ee6dbef8f353be719d0a3f07117429faac2e3876cd166881a00091bd4481027e1ae68d912ab4cb28edca2897798129caa1c61180ebf6f3d926f6b4d20333714c0a7ae71b0ac0cdd18f0196e35f6d834c57f4d06854c1fa9e6ec2e56cd65733bebf549f2b950afb48093282c3c5c0d0280c7e6a0680c1937d76a74913c2500e0605442503fb3e62a2fb332c3e95d716a80ac00f4b80618e381cc791214d30129302d1c053c8dc9c0d2e7abdbee6151565d97bbd336b1ff7f0100ba310f7caaaee78840e87967bf0fbb76e37e587128131e36fe2f0c6d1d8434d664c55f9bb5087dc90892b1c1135c92483bb53e09b0fd1f17bdbf42fb6b7e8a679a9a378fdd9e959551b89d79b70c985db01acc19d2138718d2f00329510f898b04e56910b42b7e66d5e6dffde1c6e006aded89c3bde24e12275fc1363ca216c0b3763b07a3155477683d98799b35a37f68c5e64fdb36c36087bb3c82ca959579db06454b9a7898ff61458dd20afcedd628b91858cc6a2459b8e816305ad70268ce439a46a3e498339cf0c753a7caa72bdf78e8107675737c906aed43a4dcd08ec8cf1d7434cd4bc2e2acad82b8de4c09821070712b8623b6ff7a1e2c9f21c15299daf8a21e0b35a8c085e88837ebdddb78ab856dde87cb17024fd2941d800271c36e24d035b5c9a0bbb21fab0c83daa6079dbfd3bd82d9d9ca3748550df505917648269af2fa6e672573440d29f2dcbc492091ee0c690643a72fea6aa57845adc2ec725b4a8c2fa4ee8dfa547717dd83c1b4515d518b0a7863da396682e8c2a4722a1280343b6807ea6976d1e974591c0adaa8effc8261d0fcae3f4fb814a947eefb491231e0fdc1a6b0c4fe349d3a98070a13c9097b5cdfa6da06fa2113a11f5bbf6cee63408ef8b3c99bb8b8c1c8110ce17e583d51ab6d70f4d1c0ac7dcdc48a7e99996bc8d76da18ab4824bc66c758937f45caa0560209031cff3cf9c0fce04ee46be2bea5ce1cd04c7de919e44708a9f654aecb743479054a569b42b408399afbab7f60ac394047e013663914e97118dc98d7ae56d9c760534ed5ae322de0f3afbe7134ce67f7a9dc16131f11edeefccf1bf3d1c0e5cf308caee2e782547eb708ec8559e7b972b5ffafd3ddb4353ce470889f9d039c156cf876b101dbf17c78bdb1210ed5bf243560ffbf9895e3c9c4212dea8070e6819eb61a8e702bfe1a2f4716d605d916011da7cec37f7d34f6f7e883a9fa2e4e41e342976b6d31afaeaf570f3b7d3ec18ccc7f2edb8ec60e603a8650db0e3ad3a001774c1cb88b83a91b6fcf2d74dba3a7ccd3a094b0ecead00eb204694a6f5f9dc56863e5ad15988bba8ae05bb840792dc2414fecf6118672a69e09999dfba9bc976f2c7ddb85849d19582cb2a7d536b764cbce0d8aa08824369a3d46dd2e8a66f36dd98a95a2c15357a79feee28fe626b209444a04184a36bce26228e38df99d09100f25f968ff8012226b06f79471d948b38df6cf62929758f3c182dd17a601c8c566947e16ae09c26df0c3617d48ffc29506ccb27c8884c71ee9e5c8146253c5dc6c5a55c26835ede3e4dc1d5af32f94238e8d38908de543d8358cc488aaeec89379213276443191506e6dc90f0ff4df5ca74a14991b56038d0d96c1b8571577e2b5d9e3caf45e16c82b66899a0f120caec9b3afc06e430c2bd17171b200bac7a6e6f552a5c53a443a3bfb29a728459d823ce2f5f983ead43adba927670b70cf9a3bc767748682eea8944f6ceda7a308a117bd11913df05028fbe9d5f1c80f89ae70a7154ecc751e5dd56d771c1c94613734fb60f00b8da2b4cc0259f4e7a0c89ad391870d2c31b4a0b4507d3f04e2b8c9339236b9e67008442c6e42a1d6306661e79c33599876ce00c4bf1cadb8dd573f5f4100cad6a4c7cb0593a3748e62873a8aae800df264c19a3bd3fd2ac41bbd77e153fae98fd320c9a00ae89a4c0bf78324b2bb2fbb9d43d38e4a9c501d335e60558ee4a87806e5df8850ac901c98d142ad8921a7a3ada3c434811376e6405ec0ccf56e62747058a4446ed94550bd04e7a91a58af108cfa388fae09a922ac62b06f504fff997ea77d2306e08fa373f074ebc1472969d823315d75ff9dbe6790464dcd4197ddf6703b94c1fa57a143d2a6e6601540db06fcca220f5651a63c7b28bc72c0be71f2684f55543ec213d2c24ab5c4832c14e1bbcac15a26ca06cf572014a697032d37ee82f8d4f8a28f559a27c2b1a6d72e05977d693b39a7d864bd7de86685a3a6e49873d37584ad64af53147b9933fec9ef83456570c192970a0d24a11eae826ac0dd7aab41aa12cda824583307f6cf87d7a8caaa5236c057a467364320c44a387bafe2457667efe0fdf3156ee368332d7dfab7142b93d8755b1b22b7fad36549ca9490ce2d558760edc8619c8881c40de29b237d299d3851b377e1790161622c2933f5bff17b918b53f6ad71e6ef7494249b106b0aea6015b021011fd3fc39ba3ddb73e4a87438d18152416a4a2075e3db6ddc547c575cfb9464b2077e4bf44f26782c0c83cc37535de0bf3420437dffacd9694dd1d2c51c93801be9feacbc777ecd3acc44d179245f51836e368d0a39b18df36cd4e5dceda5d4ca7297f7b86bffcd25ca72ee6b526fa5c71329b6cfb45069028c68b28ca7c8c21a028b5baeeff3270630ac3435410279ec5b95e84b8ac900ec2eed68c6f6de0302df85125ff2969b73a3038c2b594316ab8b354d57fc7cfe4798870567ef41d614f9ac9f5e05bc8291226237e167ee2eb13a491f0c36a6dccbd87bbeb172a9c5e5cc3b66478850266c6a33d011b409514680c7d3048c32a8abed47646aed48906d34a76ce1b41eead64db3337c6908ba977618b71aa6de20a0e089f213458e8e968a330b7d5b9f9ef7c935164aca4555c82578c7636b56a211a951844731926581b418eff3a369c712ee529d4d07c5f21c9da49814d9936ae0a7cf458d76cf503a8772f75a716b8d2503bf52f98b4cef5277e7cbf59e7c27c078b629b4201e63c6b9ddb36b78e7dbb544029ce14692670fe6d415a717705cec7c61cf5ee7be3c9492e2cf309f24474aacdb6453a22a0b2211e49952154fe12ab992f13bf86ee61ca1bfdd92057dad40dba3b2d969d42c44c837456dfdf76054947e344141062afb68b676e00bd5579a6a5c48a86f292ac761071ff1444e2ce62196dca3dfdd700e8fdc5602ffb69418b1ab4c04ae5b3d230fab11aa0e24f9f1dd15272d8f423aa436e639f9dd9c687873a9a6a257dbb2dd6a38945a8a6000dd45d5729c1036da1616c954c8a935c44d31029c1b9fbb2d139656cdc1ac95b5156fcd106c3a17ab5a74ed76b916d56b73fa973dd1028bc9c834340a98792b1e8223328bcda58efef5c2cd14e6ddb4cf3d8c6ae49d6ace53cd1ea3870de6a911b3de52674dfc09c8bc8432737f7141e953dbac099e1df807c715d5c716a259f054f9bacdce0d91f461e0ce18f12b47e5ea9eec1d1cdfff210f67054e51e5a3b8408b882f7f53596be0e4fa173a4f555d616b92b2f616172a30627d9cafbb818ea5b4d3ed00324c55616ea4b9c0070f2c2d377f9ea5c6d0d8005159658ea9d2df0f359aa2c700000000000000000000000610191f28333b40'
      }
    ]
  },
  {
    'set': '87',
    'publicKey':
        'a85910d5e4e4595544110b697c26051da85c051f1d915974ff7366932f8e422f91d476c89e18bdebb890c4e9a76179ff02761a9ac5fdd59bac93fd7707cd6c590c2f264d9cf4202b36b9a5e2b11febbc2f0731fd16251c35bc3f187508f61b81f205c811c9fbe55978ccf336bbaa4fc16198c1e1f9b898e8c15f7aae26c455d2e4748baf77510cfbbb3767a6424942d0747004523e8e4fb4b0988a9b8e23f62004955fb7bc204c0b080c948de10572eba426a3f8abab526e36d6d3f6798bd9bbc1c67eb53c58f5bc2f4aa093fb1e15c0fca4b52d70ae107f4a76f85e7f9a6eacfd38f2d9e02e9e8d6828b344b40e3b3693bc03d4142b4ea6bd2666647f53c995c531d4936bfdad14afc06c15e2ef8b395adb100fb6972ddf52cb6bd0dc9ba0861c85125728d24451ec0f5645fc06c7788bcf3783aa8002616e9b7b195f04206d67f34c7825f52a378d12dbe36182b0a87d8066139f95c47332ce6b01ee7aa3821e79cbda6c2e3f58469267332e18a17d9fd2b36ebe4ca7ab073516de4351ec7dafd4c40572427aa02f96ad50d9a1794de8e4d2fba8bea1abffdc05bd97e65db331be1c4df9dd165c95db51c5be0b07cce7f86ac782445c9d722101c4c5826c2b243b4580458e29d78e3e9245d3cf1cee9647ac8ab0f718904e54ba0a32f2aa3ae6105d1163b834dca0d3978603ce0278e2579e6a436e2b60b2d57a39534e43f2436baa3e92d0562474d944c3b475c76447c4bf4d71b7349ca7bb84c11ae5eed17cfb840828eb68cede4e961932409e2e8a097f5200e53f05866ce914cefa02565733ea4e7e7cab3b354dfaa2efef3908124df68e92a493c17a93a57801506d0ae5956d0239d7e29886512ae97c34e5d1eaabf45c1e2b84a57e1f31977de9eded53b5279e7d175a7f122be37f7c693640be9c32b79e62e0e42868ff53d5a093db7e7966e8bad31eb6666877f74bb223c8c33d7d9aff1115791aefe66c6c9581b5152171899489349975a7d865464ebbeae2949a0d95445af9786d84f4d00e0b2b6cdcc986f7c4d041e6807baa6f2a867aa3a0f4ca5acfc417a056c384bbbe5f9e039f223bc2d9eaee9269acc00bf205ca6feacbe35a1039fe5a42d2c8da88c31833d1af4081a2573441e9c213d0bdc156915085ffa33b4f37e386fcd481bd3211d8ff45dde37b4cc43bc6c9548745d0562e5f12e79a2147fd2ebd9b35df81bc07e389197f006cf87fcc5adb6cfe3d15e0e1f8f59055f1a5c27da1f3741c5282b807658737ee564e9cd0f6cfd44ae381594caafcbcc2406419fca37160e5bc4b612feddde831d9ef034dfd6d2c0f42ac466e8682bf2136a4c08289379f02dda2bd1d325672bbaeef26a8e4d6e1fed7f4e972acff2677cf429f2bcbe5ce34009485f15ff0406155ad4b86d0a0dffe813bc015101feff8996f387eba06ccb40c007cf481c08ef52007d2a665c4ec22f01e6b9f404e9dc9386b46b81969ffd3cfa7affb38eb51759aa627dd8b2174bd34860058f4e4fbdceb026a02ac3a75d006b4710f9a1b95b271888d06cfbffb02da30f2cf9aabb6cd64b667af25621be47a73ab7caa7659487c287582758b3384cd207eb7fe712cc8310fbf205f5b599df8cb6b0a81912e5aa952da962ee6accf02951f626b9809dd84489d13506941901a3b131d5cffc6e26261a8bab2d6426b963a4ac3a21612361b9dcaf249648aeb9295cbeebda58bb590c109a044ed2a7a1daaaf4e5ff55c263152d7ca93e3c38ebe981ff293c1e53b8a5ada5f7fff89cb658cbcbed5f3c993c7f8d672966dab0f0f2e9149f30f2a56bea0648acad0c18001ba172f4ec98028e5746f99a2c9362314fde86b60bc34412dc289c64ae7bd63ac838f02253bbf36899fbe88adfdf7f88eb149cc28756cb0fd674d294d22c3ed67d0960d185b7d037e409ca3a37a06b5fcb44d357d23d39bb6effb288a0854240138eeab501a4313929b760588a80f77300606712f144b31897fc300c2697c8ce7aec135cbcd33c17cf089d7fc24b523fb8f55da2296bbee0002ab320976a5565dfd0e86b5ed4588e873278953df0b7f75ff9ca6b0a80ea3d28cf7ba12f0fd218fbd6dfb7b2a93d794b98b78dc6408d5fa57d1f10cbe3cbfa27a4987f2522e3f4526391b2aea129293c35dad681122dd6c126cc5672113c09ff6888f70395e728cf19a16e85d6dc6d625259ff8b6c6db7b5a0df12eb84b3d5a1f2cd85d04ac6ce6a33969710e2f8e1964070872be2fbf9b144db27b1292dd2ed7ea579f0e5629aad7acfc6cdd9e1f27a5344da2464d77c9c373c81c629b0a706307a5813dd429b960dc3643d0c7b979ef4a97cef4d8bd7a7045dc3908326b88feb3350ca0eb8cd7a4b4c2117ee075243083ab71edd42e420de009d9ec48910a8437d807d10e631f42467aed3eed926208f372027e79f80cc01694443b1468d6a2ab3f19d5de2f5a88847c3afe1bbd176c6fafff419060b72ee2782b046da19f5723859ac163014e6fb4c7f815e5937a73bed826724bae3211a06410eb1fbd63dd44a1a44896daada66d3e96e6f63a122c762fcc304a6df6c705dc308ccf02e8d897befc66f33a92a306aacdf1837dcec0b93ba230439faaeaae15cd7debfc147ac0acfceda5a2b732ce4ab7f5452ad2a0c91e462a1aa2e5d98a05b2d5b205d6189f40134983d679c330eed6988041529c8923dfc4198100cadf231c4d4a322a680ac2832c941d2645f37840b5e1a3a2f549c9a1c2d5350678794394d856efabe85f27839a50600ff7d532d1de23e96b8f48e6b2b4b156eda0bf81aad8abcca6ab833aa3606be8c18136a1ea058002220acb42ea38208298b61cd22795c0f0e545200af90d54d8da8f72dcbf6876bd85964d9cd4c63884bb09f516b779464069f339a1a78e30e6158791f92a698c92ff865971860e28a37c1e2afdfa5db65974b8fc10d6699f48ff921f375a309c8bb620e230600f1dcdd5afe6b0acb6b31b515e0642434df514c4fae820d1279d320d8321328c38a2420d912319c479cca35ebe83ceca19e1015728a93164f979e971ec95ea52fc2a538273cb62ba0703f315666a32d713bb9997cab34ccbf7d95c20b30d4b2d62466d06ce798216ac43513123a543d0e8e21dd5240d9a434f13b9d7b0f7fde860a7d906f0829649379e5f65319ad1f62eedee71147d64340bd62f1f615a75d9b7f416c7b2c5789ccb40f21577eb91e5e28be8d6146b7ee0342c3c6904270146c767ba280981b385ba0b68ba76dcd70be26f52e0804aafea9a3c8923f7ae18cf30dd3e3fea3ef8b8422a2cdf2f0dafb4c88c2e45919222e2f602207c65713259033e286b1508020dd37e7597bd48be90f25659955787e8528ee9a0d121d967ff899062636109a879a2a54a9ac0a125f6ea8cc86a47cd35e6b29e993761dbef7472970178572296639ef684a7471f74d6ab58d2e9cf4cdc2634c81a3190f476c33d7fb02a93fad8ec2375bd6926431d5ff9666682314d8ddc951092a9016f7624b1acdbabea01b6969555e0f268f7b90c366ca980c575a858bfbb9c9042379c7cce6be767f2ee7d77af57ede906415b9602f5340bfcc59161e527a3d2ab67bcd775d73223be8dfa4dcd7341157c10a70904877833760c71e4a5f2e338cad90eaed93cf997186c',
    'tests': [
      {
        'tcId': '147',
        'comment':
            'challenge hash starts with null byte, catches strcmp-based comparison',
        'flags': '',
        'result': 'invalid',
        'msg': '0500000000000000',
        'ctx': '',
        'sig':
            '001e26a3dc42744250d12b0a0db531edf9da4db5937ecbc1b3de6bc29fd359a4b8e1c592dc43b713e25ef313b045ee2bd5e30ee18494a379e38bbe3d2812cd41434ff0290f92071b08708703df3e39f89b8c05a7ab2ec0439d4df71124cbff919454f5b0e52333b8389f10bbec7a8ce3b682d38a303cf49e843c3f256cd84898f4f2a04da1ab20fb9dc7320ee8a26f6de1c359a38259bd3df6f1c9fc54e2c756474a6e7f31282804d7ed0a6c6c0c74880283daf94284148ddd05193cab40969ceccf9be6c31fd8ea11e09c389b354837ea002329635500bd57ef774f173bc425f82fe1da362048850e6e856ba300942f5d8c06433e278c0e523cd7e26df8e922f7cd7636f2cdd3577e13a9dee1dbcb8e92d9c9f3ec4839d7b4e611f8798a39785b665095dbd7bf47a859035c9df00c3182a17693b3c9228094e52522e2ae17a89cf4744c1e00afdc74a4407335012607fbde85f9ace867dd943ad39728838f68280b03a8decebb3de69d1ecfe6e742f17997c941f36ecc30ae438feb58ccac4e1f5186a95f99e26e9a5f07adc3167ea1203a3b75693cc879fbaf0b3e5098deab6e62e62e8f041b6b7c0561e561431a81a98ae3fdd1f8919dac62a07734c71cc3be0d82beb8e22e2c4a47f6032ae90cefcf35f3f0d46dbe50849cf96645e5a79f5a5d712ea15bf13a2067b3afeb9653b3b85311e0a72f10820f2a83494891128d9b5a2b8db4f48a527357e8b65b4b71c7827fff7653e53c5c27aab84f4158ee49f61e1176bdfb3363e29ab72abd32f9e753430fe373ba3a6eaad809276d3962b85c51a79bb3fc8c3d7ec2d20e6c6ffd9892b6aaa8cd46c8f2e148a61575f6a10e09c947797de5a5f4d1377e8369b8753f1542d0cd3478d1c0cdfc13886daeacc04b528396e85468b1e1de0da5b9e3e70767de987b780e6b76bfb921b757f1b4112a568b9cd22ed6457b3b248a8fd4f0da104bab74d980b395a918ff4d49b85af5cb958614765222f793bb495400ebe1e7f1370f22f72fe8ecc7f06973151cbccdec716de168d0f46f6bb719af5ab0f6041cbe9ca63a293bb5508dcf893f4bfa9eb941a1ff63e6a802a9a73d8fd6b8110f05be2c9402fde9f757fff767d64824d1cc024303d08ef8d3d422afa7e3772e0476c9da503c7d284c299ac0152c9503536416be9ae299c5607a5a148a48ae7e2e79a1cbe528bf872729e238ee80046920abd82d8da3e29ca6300c5519c365cc9e8764bf8d34f841df75d3c402fdac62f117c0e3aabb0f0ae91705833bca99d35bb97033422e3831701ec65dfb749062c1895c2c00af2c7b2cd2f194edb241541c7fe80fd4ba7902866547d4069d0be05528b2e78fb4eaee02fb9c8b8990f0f792a6bfcfe94c1fdfd6e52082e89aa5ed82675168ca8aacdce94ab0f14988c665fb2ce9691c898169afdea086f0057e9a5560a34b2604100a908b8d35c51ab7267aa6e09696cce41e96d897818f1a7ba864e4eabc29585f51dfca43e32fd8edf380ffbe2a539a31315a7a19345c4b4256079a4b2192a06b0891e191ac34b4840249c2654ecdd3b92deef60f855628e674f9a3f7a73355583e1a946206e4fe51c7d0941ad3353c2150e9a3043c354cd4f949d695fae0b703f58c43f977ceb97fbbe5938a7bd8fde37b66c4c7365ce0d9061727d0982b5d7f7fea07156e294c69fd58b4152e4bfaa0ef1329eb385861dad6b8e424198ad2f703f733e289163d105ba9571972bec0c48e5cc9f22ccfc3aba187d3a527b8375c7c830b6e71f10922bad8bd238f80817c4108e244d662e7e4e2f3db2d4e98b589b02d8551f55d5527b4d92d0ad3fc7e00c63475badcdc9e88c6e3dc0c79d5779611fc44f5456fae9a8336d7c53685783f1f9e4a2cb6df687e2ac445de568ec17407fdec4446841e34fbd9d9d185c34c13c6931279f39c30e696dec1a3ddbf0db6ae2629c9d595feab40ff78ec9df4e1609ff576f111c6ad4377e5c9c3aa32c676e8e718821c49d7207fb5577089d9f501738e26cd52629005631cf0c465cb9f87de2d21c176e34d29803f71a76e96b88f30eac70a734e220be0ea5cc1f778fd4fa7ae3e8b6c1efa7745e0e54d246d38877f30f8571c0371a7c3337b950727d4f81caf7eafbe5c044e308ba04657e3cb3955894767a91f4e082f8affcdda261599eaa939c398962d206f7dc1a5f7a3f220c85c0ffbf5e9773369750d612de27e48a1b8753f2fed0157a94e2eaddb40da44e315871e279ed3c91d6133b468755ea01fe8238d417f869078a7997ecb695499b3e17599315353af8746c6de7b75431fc9b4d131f91eda11daf19995d89638f2734a0b99a25511fec3d2ac629b8cfcdf8a406bcd43d13c6ebe6d7bbd594c96e564b7fce0e7033b698eca6386b9310d47a8eef18578bb2172d77a16005ef2a6780c25d1eaca2bd3a2bcf8b38a4e2b94547700d3929d8024373b5acb449bc7a749870642174f9b54dc6eb850905060d500749aa89ea30a0805ef1d62e00acd61a02246a48e2275b68c8d4391c1d8764ca0cc39f9ce0654ccbd4b07b12a16fe695741a06c54ae872251dd45682752a36aa86f37685f8ceb2f7144f86218e9f2128966715a4a3a6fd55c202fc29df96d8daf43d3339f83be7eb7e18f168e4c1764761187adeb093d791e3e2abb4b53fdf28cdba2d69081e460d2a7172dd762aa92262129f4b8e9d2eefe2e45f94ab39a71d8ce88fea8eb17ecbc7c7b68889d4c7e018a4d04dd2c16a3965831015383b868d9e677096e5e7fbb781ab0eda7bf8b6fcbf137c7056c5bcd06457c85d6b34241b8546bfdf904a4aecbc9013d6f165adf4802fafa5f7b1739c7e1a2a05b2b66905c6dba41c9236ccd2bf9b9668fb32f9c3a06210d3f3412bab6eca7ab315b5b68e0b4c7ae7a09e754de35ad6ecb23e26bddd8beda175361baba34d26a96780ce0a8b6960d736ca66c642b53a26e04f7393f361286659b1cf251c639f51892a26f895b1e9381ebe0547892b88aa5236ab1bee56ac04fbf64c20c3ffb864d3531358da17318b5e94096846c5da56ade4e905787e426ff870d61947502584c860142554d1a01ae786f687bb65c3fa3caab3a51aa324fed632732396566edddcf02181a65dfe3a8e83116b9b001a98314577f8900fd1dc2c74eb76757a50852d954447963ff91bef23a0a2bcccd50d545b982a364cb80bb96b96a6b578caccfa20f03c91dd66b3f63d76ff3d3cd0b82b5b4d0a402b014d9f47d4e1308b9e93f550979edc6b349b74481ecb04d08da8ff95ed0bb5d67394f883a8f28c3393a7023ffe12f7649305aadaac1bdb88ed6db81c214631fad91e90d66e38ab714f0239cfaa2742a500572e0bb31bd917b176e50229abc6d68d56a6dcd8a2e4be655753b572351eabe9224a196a572c24b0108026eaacd0289259cfef21dd7762b82cf6593d0b1039a79aa1f04394f656d5c63c49dcd9e594f508a358b3904962ed5bbf3f57580535c4ac920ca7d427328a6d92e1d0ede2f8c5078e6f4919f053b8578418bd3346351ed35b089920d975ada8c3ce6ac11f9f8723bd2ab0e4f6e5375bb84fce3269f40acf721226035dc77231b5ae11e72710ecc3ab8907211ec5a46f5925fdd486e3987f9ce4a5d9cd8789e83121107f574d366513fbfaf68d1ac71a9d39cd6823ebb45f39e519295ba05cd91c39a468cc5e6a965050202ee3660e77da7d0d92470029eceb1ee4dd1dd31c70291760304c9868388a342ca1f89ba5bc13a36b0e8983be8280c7f8bdac7bd8f8b26a1b17fd660a844eb8b9a940acebdccf3a98f5af4b5bffff6fd6145a6fb461ddb6ad10e17e9be5f1737068d4dc43a93302b39dd90cb39e7bc134ca1abe16a5469413bf37a0d0e94348db09cca2e32f05a6d99108606b8b8765b9e2a7ea2c999f7f1ecd55582d1404df795c1f95dd15c09769a28790d2c2d1254c02a5e1ff7ba404f7ba913d1232261233038a8f5cf71fd373636e49875be271574732f85818e95e58b13fabe8236fe4cdebcbb6e3aa68774916d6d8a71777cc1f2ee433b8d6535949f30f00cb94ee5b4d33147f036b16283bdc5272f68c56b1261fbaa48229287e7dd2dcbb899508f2d3e801c2abb5ccc156398ff4cf404aeb1b6ee31443d4c55b78c22fb2c5857c367032e595675150f79da2068821054164388865316e70bab960ce795e87d0163df40eb0658ef51aaaac1992afbd7ea77527f35583f51522cea565fe504f9d0c0699a320a3c8758f682760c503940cf7fbbb5931c2ab2f35d557e7d32fb129ea58917dfdc344181cb0e50dc8ba41fd53a0727b004b95d43f76f3ea0bde709699c6540652f79ddd8a362d662788491aa152ffb509e087bc395567554aa15e49f440b0563b2335c6a68ef6456533cc023a2a5009ea895d11397cdc842fdf7fda8734bc9b00fb8d2e8bd9d45faabb204a3ae65816087b780e6bde2d335a4e3180d0fd226008d808f1156d5f61d35bc653879025f6a3c8966b1f2251a0dcd97781d9700c577c435fb75119cfb618f1f11035c3fdf19f707c51bf84ed27dfd3bbd69fa9db3165f85b7b4464cac7e52364be0ab4063e2663e99e950c040c2bc38fb3e0b6f691df5d629fae178e70bf61d89a52b047fc4628db564ea9274d2e38b05546c40ab1531dcd2b920425b8bca68faf7198466908269ba3dbaafd25ea652c9443113f2e9eab7dbf0c8cebe36de3ebbd62db46c3f11f44b35d0f35a2699700aba999cee2ba59373a600a792b776cbbf7e83281659fe26be9722883ce82ab729c8687df6d5b4ab1e4e50e6fb6e995413dfc10538a45cd4254a0b974ce407ea818e55a49410bd7f5eadbf71bad492340c53bb8a34197d2f3983bc44f535a137f084d230503774b49f9df0af84b77744c999f36c0b30479a2493f852e1d5fd67f457da12e495346c85ee8bf57777bae55691dccf12e00d207977651900a074f02499e5068bf4df34485606505dfcd14e2442235bc66360f65bb4f2511e4932655aa9af8ce8124c666dfc891e3a33f14011aaedd08e2de2ee59847276fbfb8cde8644358759a3dc728795bef1f95cb58df083f1f992abc91b71912d3225d3be52cfcd7066b72fe744c6d521bf436299b60585460e45ef2508de16ed7e04ce71f15f5bc5bbb5bbdfcad7b316b678118152618e77acdc174a199acd42acd8cf6160fafb100d03b0e0dcf2ecbe49d9b09d15169fafa827bb110becc86b27f69c0329a69dae9198a1916f4391d4fb8311f148f390afebb5cae5c5aefd1a2ea814b32220602baf83eaf9529cd90c886c8dd1663f953715de0381a1082b42768a6d0fee6c8550a0cfb0fbecc79ff48096dddd0b16325ded83485b0e2d975aa7f54457d2688699899665c8d45078c3af3fa3b3d8fb361d68377fcf56d5d1dfd4e73409293d6b97c8df1c90c78093409c7703e24225e55670f793224adca47023ed8700c03a31e8364bce218ad22d9778c143d89c41c05ea46b0f681b9100ef854dbfa7227cd9f5d8c8e5a6224fc3c084c655c55686b52e29ea966b496b72095c0cd651ff8bd1fe51f387aea058f20abe1a3cd231a3bcb212cb0b86f29e2d32b04170296a3c33890bb069b9fe9455fe98f668008fd067d5d686abfa196b1a61aad07614c75ebd1a20455be84a3bbb53cffe14554a42f247b69caff57aff3cf9b7376d85e83af4166dbddec36aa202ec8b7ec7e0152a43b01aefd1b16aa5bee386bf7aaa9b72b0c7454680a1795bf1b14ad2b8679fd949684354801e81938e7df6df548eb427f4a559076fe64d8bc9cb144d5521c20f501362aa652099600118420fad63389a1a94b75852571b1fc7124338f94a8d686b348307fa03e722c4b1a858573433be34b3c0b31dedd16f5abad969f225c0e0acbcb84a8ba98cc7a3924caf3e639c5b51f87e037ba34b773283b5a66ccdc54ec450c184a48cdb62245e27ed81559a6e87fe616f82e817a75067afb49aa11a9c8b8c24e64bcfd9901b7eb08576621b8aed00d518823b12323b977936e6e13fa936f4cd602922dd87d04193fc18cdc5ecffae98860b4dd3b6c9720cdd27ad07e915458f67215464d1e453e141fa563ed7ce52086580e15e4a9482341b5deb855650d959ada3c32dc31186e7ca58c35329fbe783b909cb45f4c3736736617a8d252cd25047f899ccaba8695203bfa0b8ae6cf257b88c068693cf0a248ae5c158193b08f814a0c5b902c9620bb9f5630f0926b7edeeaf60726fba2545d1dff27196b6ab15caf13ea8d8f2f85decf3c42c13149c5c8d167dd676977f03eaf0f41ab9a1d38feb937b4024dd36e60944500e19349a4d54ba6fc7b2684272fdc04f48ca7dbb5c4a7aa85026e55484a92aea8ec0bcd4e0a153fdf3f38889cade880205be27ae20e1b9327397102202d4434918aae1ee51f9ffffa91aaae610537a7d8eb9f7184e6ca4aace505296aec1d20b2f51658489bc0a3b676d6e9ab1c4d6e6325ba44654589094a4f90000000000000000000000000000000000000000000000000000030a10161d272a31'
      }
    ]
  },
  {
    'set': '87',
    'publicKey':
        'e45ffc8cc73db885dc662e62a18cd8e3803297117fa5658814a985b5ff1db7b468cfc82bb929f1d86b77ed14f5ae16a65368772ce51912410105e0456975ae91fdb643b512f124d5e60bd68b8c7e31fe01c7b0dc65ae470501cc565a6e1dfcfcfd12565433c4afedd511821e2e9610c45275e2836dee35ced69d7efa672fd1e4318bef5eb6e897e8b451aa202ded042b2aaef77a7be3f699146da229a8bdb3ffa496445967e75217bfbc9048f9956443d8731f833eb30de10dac96fffe7cf65ea0445c3e31e8601e133be6a100764fe3196e267726441f31751fbf9a6f5880644f4e7275e57de2b0f105e4db055d50dd1c9c934fddf535b8de28b0c74c0449f222cd2ed0bb8fbc775ccee8c940665b40f712f4f7e00750e9e1e4cd9cff25d1945c3e9bca53ccd4f12eee7581856ebd68f26845956e3e7beb761f0fe75bdd31bfe2fa018113397b387bd59d62a68b8af7fa245ab932e69f778e2ceefd21304fbb8099ea13d8ea57c1813197a2f75ae251075b51dad38f853669e9d5f98a3655098941993a1594860fba71fe530ee5c29f58f2978af688ccb75a5838a359c112e98e25a8583ac8dac1f861fd58e2afba5de5a52e020904f5b42bc0874e35befcf3e6119684768f36e008f04712177cebe627607381e56eaaee161c1729b8de51dbde474d48cc68249ea27162b87993e60c84ed6cc6423cb3676d9eb50b2cab5a3a049ef131381d623fa6fbcbc9db1e7cc025ea0418b9dad2cc6ccd4e95fa2cec24feeca70318a751716b7213f63edbf65a63338357f838f94ec071822c24851248885107b3d1c4e924678c7614ea1af038104619f2ae372940becfa69e29cbb5ff6c3e20a47be4a4f74bac34c133c00a6a706accc6ffd3d8e4fbd69a99704e1283c850d8c58d1e5753cd9587b83c4c346cb9a58137213ec10834c66adfe2bb5c501a8ef2ecadd1b677a3df1a6deb86ebf0722c4f5030e20f9018dd5b6fc53eea24fd92b7b5b4025feae996d3e48fd4c650d82dbad7eaf936639698512f26253d2ef6847c8518e8565cc9a5495c6fff57cde7323882c54a7db470ab2daf8ffd2bf794fa7c692d9e7fbd532eecc1d7880e2ca0b3216128be28b4a9f1d151fac97808b0bd98b7b43a612a9ac865812bfeac6f47460277840b52a3b087f916ca7cedc0f768ea2bd19ea21155f84b4a04c4000ad2ae0587154d560bc0a477a4f9329a8984dd31eb1f2a05e3d918701d630cfca9af61ef088d2c5581acb463e439902e5d425719e956b8d6df7305b28e0ff27d3ad0de2085d292499b19a3390d4396fb3bac9a8d8cbead2a7a4290fc9ac6fca045f98a614a45a39cbe24360f84d14f8e472712aceb74dbf45b53d49a0e4737e476ffc4d5b2f7cd247aa186d3b764ad9e9cfeee456a73c291d8de3912414ac43911c372173ad7b472af35c6853ced2fe7b5fe0a89565ab33baa6f65cdd928319d7065e040e7a5e84f9aa903f7648094bad07136b16927b8ec6dbc2bef0cc2856de1e795923e1412c49f24deeb6c21f6c8a9765c9c7986e0da4b4c67d8e0d0c8d466824fb923d8573148990cd2ef133c78ceecab72ed9dd285c5a3766852d54534207ffd34027f6c76ede8fd1a32d72c30048bbaa797d5df6fde27d087de5721ad7b7fa3e8d3f70d6bfc3ab2e252335368bbfa15acb5cb37d4694e8b23cebe25de9c925a221a183b904d3f85df9929a919c54d6f87457373a0d6ecc1403e4cbbe620999435e80696634cd1a8e4747e9825bfa336e5bbad14f73640f1b9febe800dbaefe1630c61fae635b074c564eaa9db189c9e7302873fc64e6d497bc5c29080987a07a21d4af210703a4fa07f2fd816f12fd1e29b4c0f44afe9bd4a1eaa8a7ae6f02a5b4258f52caf6127f62632a67cf4e8310be56a7c28c86b2e277600c3e92c8d23d42586244c571e90568df202f2f6d81f860a565f9eb91a3c78372e2a8b1be61c5418cf49bf2d6c8955d4a482a9919b7660b3f9a4404ffc454ea073e1e4b2689ab2cca4e46bd7004a6c491fa26ee7a57d60f35edb2b821e6266442c8f335d452d524c772e0353724c23c7dd15b7aa155e91442022140c5fcb0153147edcf3e8952f6f0399a3c88066a72756c9409915de63f64fa797841c57c796c6fc550ef745dfe9f179457f94755ae5a2506a764f327e550be3dc14dd41f3b04b147d454938c63a8d69b2ea4c5710ec0b36e3a6c72571fa5d59dde036c42033df35af056966ff0cd1204008971aa6ba9fb97b685ab9ffa2a9d1778104cd2c3b326de1fcbc242e94d0311c3275b12850ed30ceead3a2ee6d060508411d4396f5421d8b6d067cf7cb5e826785fbe119e05e21bd879b64f57cb0cd1972c2815f20abe7ce6ab34d0f471af44baad179e90644122f5f33288e689ddddc5ce833e9755df1e73c65c5a201c4ede2ffa6b19274927719d2d38fdb7a65aa43708b7fa9a94aa7d3210253d78d3b181e1020d0000bd0a1dc05d447f9f58ebeb84c65b36c8afcb83727a1508994e826957a663b0b9b8a003325ab6d6d6462ee4e106019c0dffe10323b7bde7d82a38f85fd08786e860ba66c161b64b0708c363de5c6af62d8db3c243d1e1b712cb1d59e942b9b6b4295a5a500b182cbd5fd1bc6ce9376d91b47a2284f1fbe0ad1c048cc2cfbb4afa3a9eb9697503b69feca990eba7e9441af9ca44cb3ac6b5ed66e591c201fe30efa8a7c471dc613d6254c263a8e132104bec47f1aacb3b2fcd4051b69b5e3fcb1c147a65c2f90c4b5188bafc521cab03c12a309da50b5a7517727ed41228ed123fe1b152f6a6319cd623bf34ad7b8e064ab993260bcbd405f5b7fff9b2fa40ba5ed5630242539e5d96823e89dc818a13d16675ee3079d976f694f5acc9760ae789e9b3391b289e0e22a7ef17cc6a4577157b6d95c09baa4fd532e3ee0a290810ed35e56bb19d9b61fb98a97c617425b06093d98a5cf0ee2dd127f0eea600b9a0c67fbe761db9b77e5d5bba9701da1b883e521a0cfe88451f57bd36085b67e56f061f84a2e6a152a71bce6e522daab6a0a33ce22e537fa9793d28b617e6c0a4176a83aa3be578afac0f2f5547c5516d218984755b7445c7143afa4e551fce0071bdb873b34e6b9e2b9e79ed0c69d288ed6421f237e860a0c6492ebbdd2a44c2c4f368dbe99941b1e8561d859d3859f496cee3d741f252973f8fcc539c409e35cc80a5ed6df23cc3a65601313f5d681fd9540c5291a9e30a72e38c96413c47c61ff84fde78d011b01b4154d1b920af003f7abb1e1999dea6a766cf9fd2702b3ce0ee57af931b62124b0861b163a3b91aa4bea28076c3432df3b29b6c4e1ba588def420071fc157de90eb2722ecc9ab00df3c669383a61a91bb67bd287ce349b4745ee7a479dbceef166b9acc412eb579fcd6437307edda253d606b7be7599c38092bc52a8598480edab8b82b1d21c565d2137ceae0b6642619b16133d91205d6355029e9cdfeb9a28b373d95916b6b707d4c712c09cf36daf1a511b2bedb1aa70ee58d46a0666bb287784b0a3840c589a7a04d5d6f2216be90aa4a512d5632f5c9bfe7b8b13382f999b95d367c7c46b968074ce315197a5ff3545c7b77a804ade56a95b5c24cdece5937b5c0366d93ad03da9bc5db1b551dfb91e9b343d2b57b763439686d4a3',
    'tests': [
      {
        'tcId': '163',
        'comment': 'invalid: hint limit goes backwards (limit < idx)',
        'flags': 'InvalidHintsEncoding',
        'result': 'invalid',
        'msg': '0000000000000147',
        'ctx': '',
        'sig':
            '58f6e7a1fdc430fe23caee06ac55fd87335fac2427917e203e83912434e002912706b61508db6ce21c16c9b01b84068291ad535b5f19319a1b270028b1b06edddb0791d3967de5b77d65b0b54cf9a1bc439ba157497c237005f5e0a3930b5c6876a362901782cba563cd32745a34dd5eac47be8233ff14a3d611e5fde24a78eca43d22f56b56fbf41006b29a37d440fe52ea68dcdf35d3a0bd3caf4fe14e670ead95cc4d7cdd844b3dcbae4fd862fd84492056c7bc2e9b8a520c97675605b3759c24aab8f18c5a41861c5af66e1fe07e8b2c2c0e11a6e551f6d85099cde9beafc370c28051134e5bd0a880c716f60f00a8af586ab5c56f2d7e66118b5c23c8d18dceb9c76b863b144106258ac08c2e1687a90cfed3b7b4fe4445e73d82ac58921ebaccc46dd9ac292bf4a1cd34d74dffcfcbce39710ff44d56aa94c08bffee0b8a948e719f3a045fec182491a66ed5403e719bec8c82c5d8016c19ffd4d96717f0c6a3cf38f602cfdb30311163472ceb01ea6bab8871e0e6f5889052e74380bff7113139f321b3a8c016b0e958d34181ed3a2942714f08bdafb46f532faa550b5110a8584a3de4644ac613075f1bfe116ef317459f280c6dd9e184a49a6b86cca857f21c1efbdf0d64986c2a56e40e9ee07ec994c4ec55184f52778ea050780221990033376ea6a82ac91e6778bbb5236af7d8fe0ad9a88669f6fb9f19050566fd14dee5c025ccfeca16d13b9bf6c961e584594256a75b4236dc59b937afa2b09b91e06e6060b4912eabc7b439b38b2d580492c3a006dcbbe104e9eeb94d50cd99654191d0800d05c2c07ce6408ce136611e19377a2aace47403a35c13ef08ddc9a894ae7190a73c57661dd402e354b9f9e39a3b250a5e066b10fd149e4e0406a8c1a29a72928ae9090beccea32966722ba3f8bcadd78de1e197621f82643fde62d94b43a1a53db39e5773659fb25fed3c965db16a297a74526997cf246843464dd6d3663de7e038f03e3225473ca443f78f201fe5d45df967dbd4489c2976c47cd258cd27ea434a129ba78335e7dffcdb35bff5e761eb397285d61fdd1af11a856ee4b8827dc18cdf045db06b0dff442513d8f4b03af33b073681caa5cc4928eda31a41a5a3e554a17fd103b72f284544fa682e4c7049e27c75da579977c5839f9cc0c3fef79a0e19acf4e4b44b85a6473c2462f3a56f9df8fa8d8d45df0ed63907ef11977ff4e20d7767304b3b2adcb771d7b4411e7fb04f475f0ff16487cdebc0201a174dfca4ec2778857bbc3c572163a349a62c388eb68991ea7f4710211b1a610ea0aba2305744799248f9c5a130cc8fac80f4d804f379e9a0809703195e0393c7b6676a4f22b866e1652889c61c0ec0d11e49c02fd148496632e74b1415a70cf3db697a41e1a636bd3b166027df627dfe415de395dee9bd96e6de44038421fd648e44dd937e34c04c793b3e615f7b78befc4c15b421a241abdde86b828ea6047de352e8cf1ec06f190eee019e7d098fc053f48b6260c9fd500e69f29358e7247ee154e973ac7e29a92afa45ce4e8d6b5e31ab5e17c503d1c920afc8178e91435d704d54d0ef2a021f764dccac386e340e6c2f6d9e07e112c5a16691b62e823c31bada689d19588b825e9e31dd5f907bbc392d8ed9aea7bc2e6cd1c3c7878c90968aba07b6c9b48c401851b50267ea860b65eb53d2e0f9d68e20a3081ab649ebd6ce264d97f21f7415277c6bfc00ee6703d8e1e95a551bf5d2c87146aba8beac97e732513b0b08c1ba8a13fa5b4ba44d225b6f7cc3307d8ac117416a0bc09ab6ef92fc0e381f0d1a7ddde4c779d7ff90887413aeb32b9acb5b95b16cf127c91a1c57e5624abbd1f92e17e147430d3072e7abd9791adb4b4e144be9dbc03b0218bc48bfd2d01aee3d970862cde87cb77de4ab88a7f49c2f740bda15651b9c9d9c70c397571e0989c0e9ba515b9833371e4419a09d9065d1be216931e7f33c8d1f7341dc5253d361cc62977426bf2a81f77a5349722a0a53981e869d870313cc98239b388defb5dfb228c00208ede94ccb20b3cd20ee9c64300923caa13df0d5610be20cdebbcbbdd81688ce5ed7fbd2766efb37d8f51cbaee1aa36080989cb84a67818ea17e44cbb28f9dfc8f014e7b0f3ed94ee83e0150b40e8f4faece28e3259d6d1e9e2d2ddf5285986040c699dcc5294f8f042f04c555bed7ee58727e25b74254efa5a327a6a130f0369d51f94f6f4efbfd67d1a4a7ad6acb61dcac6e0f99e700db31bfc3f00451adae62ee4eb4bae100da05fcd4e5a8b13424a4b2e07ce0d28e198e50426a16f30d1d57de29cf15bcf8c29aaea2cb763e75e0f3e1499267cd3a70a6cf54c6110023081ce38ed9f2689cc9b04808826145f1715bbd0c1a352969e1a1162b9b3741dbae29137af309ed93e94ef4b76da9cbb548006a70b5e26086475b59dcd1479241fbeb8872645c090e46339a3121f7d6b185d268c1ea51b49e9221f860747c5cb1b7aa770f7f99bed1a2d89acaeabe3402e3f1ac9cd17692a7d7a0ff4da2b9836da9d5d097077cf608929537b07a996047d6dd9d65a3ac7120906b44e4b208b388d37f6902583b6e4b4f1f91a24a41d850510d0d07735f9be3b96efd89eac7797aab74b7d91acb747f8838a8d60eaf5e7aa2e29558846493b71af0198721bba8ff6480faa35513a3e755929f4d1fb9e24d5a972acc374d247056c84686d0acb136c69e1cb8d28e683815afaabcafdf91b5549cc83c040b9315cd3e461664ccb14d6e847c5334c374516933f5a3378114f9cb52ef7a022e3c85e8b8598901f7c6b06790b326028d637b170ca9c79fbdfdc55eaa7b0b7079b4389f9e904f95ca44db4b24048f57c3b8e2a78142b40b5e21bc2b991aa0ab0d61eb4100172359f486482a05a78ba51fecbdadba4b948959aaf8b5dd55f69dac99b3c602cc7b55020591f5e54a45d8cb0823db02ab0c4eeb7f8a476e774d0b6dc1ff1ff21e858f539231d5bd2093b1ba430fb64f385a1ceb9094fb02ea2130f29f4b78c1431a7c47861046be48ca649e82f985b9f72cfc88eb896e8eafe8f9a3f99353b42fefc8030a1998073973b76e6eaad45f4c4ad59b7dd308a006886023f15664c129974323caf53741de05e984fd1dd7735ff28908aa094e1dab78812288da5fedbb60c8855e36fad8efd8772c617b015b68a66041244678a27f59f31d859151277c7fe2aa53676778ccd9d591b0bf9bca169ac5cecdb7345c154abceead83b8ed0842d3c56d35d58b0f1e64b58fc71a085a2f76191a30fa76662f088aefe2586fbfeff88df25a988807aedd7f1cecc54db73204f4c6ed6872587db9606bb0773c66e35000e0f8b144345ac1db26b6d0bc9d12a9cf03e225b2b87c173c0a0c0760688997351642f7d82ca758a380f405b25614f0f79cbd480a6b5e19b2622dc473706063e32dd4ec830b65174394d8c03e175d40878fd456bd09662862c68ecae111ee8ad7bc7ea5d6302f5ad522a29dda19806e4dc797d7fa961671af6ff19ea269b866afc95d066e3bd254de4d839a4c751b92ae4d2f04858c790f9c8397ee51e3d3261bc206eddd62d622871909071f8c70731c4f987e8b34803e7af5a30e5ea669cb39b8e5bc8d8e77f855b20619ce843c68b13e5ce67ab4860296ba858a1b64d644c3a3a0857ba284f43147ea545f5e15217bee0c125d54ccfa9b723c274f25231bc11a927b39eb99c465655eb83477ad78d146101c0761e8221580e1e9b4c199b4bedb894462bf3b11d19915a9225ca904fba105d18ebbb519cfc8fdaf80c501bc7129f3ec8167f64799c8cca791d2c4ecaf511aa408ad59b77f754d236a30afe5ac5a99ae0ad9438abc06a26dfe9337c3aa8dd5ccadf3be75fddc9e573c1d9b64e474b2067cad43cb985b57036d96747becc3ab1dcdea64ccb794833b3953f1bc74901f33b8f2c213acfd32b97fbac234a84117f4266c91ed9376632b17c62c29053c81eef2f7e1d7e16f7f1bd84c8ac8f9b4a219f779a221e999ad6c1ec2c64af0c73f0f77a27d247f381c4877a67efd9bde48a1fbd601a079038763b3ffbe488edf6fb95eb381dbb7850726b876e762eb2032b021bfefd18909c675b2fd7ad7de8d98df5314eee72a6b2c1a1d49fb79b9d4e01f0dd2f951e5516ebea632a122b44ce2113da4be2788edf6b124e5f4747b5141f499634955bb9da6be59793180b450f066f8d132378ead5dc4d8f6c0a9ea541a31e4eba9b48ed58de16c12da67e9daaac0380f995aff9e555f381c84206e106a5cc389d6ea1c85d7b58cdc1c94d1755955e4b6098986e7fe9553b9008534b96207ff43372721da76fc6c944e1db81f96f93d83f114f3c033444bd2aabf72159e281da777cec388d8d4376660621160d5c15783cdedb3ea139bff4050fc245442bbf23d89e2c8fbf781cf464243b2684d9231e318e85c924fabd1c6f4ff030a32c638e42b85f340a997efb4bd06ce021c4c22e620f28c74a27501b9af03c6949305ff9d751eb8a143415daab88cd2a65d8eeebf09024beb6e8debb30a7f4c7a19e67cb44852e79e22c77acda2a3dbcf2576479301934cdd6b0da67a40648ee43608adb2ef0130eeced3801967649d1f2b6d35d3b2bee00571a0ebe45f0aabbc5d163cd4604ca07eee6e69bf87b918c53457430df5f4131b2447d8a0414eac1559da80416590f742fe01771b0ae0d281d9a1c486721fbfdfd737545d82687c6fb5d4f4a6690bd8b764ff0e9d2a2100887b8baa80bdeb6b76888373f396648f5245b1cb1cdb60de6c0ede5df61ad72ae25604f64369441496ad3a4056c59912d0578cde85fc68cfc1c5e5a3387b503cc84a2c7af76ec771b5c3b5507fd44fdd419a2f82203461c1f9224903e10a555f80cda4edff2c5066607608956d22a995d3f62f13654b72cd28b9df2cad84ec0ef35aa2ff2ee55e0cd7aa485d542587d3d4d5a5dfa172f809bf5bebde5c492cf14f39676754aaa1283ec4d6cad882a02906f0abb62c347c216064ba9a721309239277e38669e15e0565c6ef9d57b5c273bac0eb7712049b06b7050f48b2bb58320fa94777c8d33418473ecac275caf2511480346141918134b9ca7c9ec3ba99bc71cec1387155365c4d52c16a8fe0623f3a9bbe3beafcab12e945487132257be7c93362286b4e99e6de657cf0dacf9247c48e79a7dce0799181960eeb49c012c7f8688792218353ea0c68457d717d1498c7e76838231cfe901b8bed48c61320132c39e74c6e7586e86ab9676f39c46bbf4c174dd5eb1b6187ae434360c97885bce6d8fbef061ccdc451184e0abdabba7da0e511ac3009f12e3092177fc0e040b5bc0ecd84eb1ac6ce5fc185f561305ac11bb608296ff8ac7fe8374c6ce4309e3fc367d0bf0fcfcdcc22bb47aa5d6a68b2146cfc71e5848e4e2b8a90298f26958d77eaeb0d5c23e9304d6b4bcde6a67d407ffa763f7de93a6f775d9a76c38f75a380f472fffb72cb7e236b310cbc72ed61fe0f1bd25e9de754f655fcaf1bb58453bfe4bb9ebf8119a88cc468d96a66353c385582a898743291379103ce3a2983a29cd7fc974e7de215c71470b902d528eff6336d84ba1dcbf5704eabb467136b4c7f0657fffea327bbcd77f71f00b82fec103974d6cec827db7ae1776fbd7a26fb9c5835fd733d8a065f0f6f333dd664ec56d4eff3ca791622e3f803fff5f6224d4a119ef451c264c854f088a73aaf4e9e979f9ab72b27d2dec9d537895c5d55f0a8d355cc3a1c30382dc0e672187e6c57423fa7730fa44602af71ff1c6d769a72039dedaf535adae80f5bba17a42f8d8a361f9ae87e943d0ebefe780c31ccbec9f3c20ce55fe9e80fb3e9abfee34e2bdad0b58a5aa2ddd6e22f33d7d91d7faed80203fcdca5116bff1a6a5e51022fdae2f4c470c17797523daa9e4ca4c28437d70cda3aeea8c4327ba1ebf8c0fdf71ba2c133f6cdd3404d7e9bf9d5e3012b97659d8f32d67c3dff02b3700a4f7b708183b2b24915d4367d1abfc35421e7b6b361b17f3cf5629c82e8ee8549e3e64a5122bf9990c4a47fbe988dc1e0a40ac868da14f54685dcf74f593528ac91eb63da7b9deb0b34ef484d2d6df101cb8e2f1b39adc37cbc25b62acaf8d5ed93e6d9b1fdbb75912a3582133ec67089c4b2d82283c1b419be6dd8e94a2bd24fffb4a6887b4c77468b54a115323def21d3dd225129414f0fa0d9a14c6a2af2652141036376c585051092dd4b62c2192c14ccfc667b547c48f9ec8e9dd26f13195eefd5f4508c9219a5e11ad61dcbdcfdba5b93f110985437cd99cc91073d0a58066ec6209cc5edb8288e223895c5e1c67ba371955af1b2242dada0ad315b3ff0c94f157112568219c56b6fc488fb5a697784f80131c7efe738a3bf0ac179126e62b3672ffd3994ca41bb05121b2e657eb3e7fe092125386a090a2a4c50cdf655569bc076898a949ca0afcaf90d21494a4e5c607c8bacafbfc0c4d4dcea0d929395a1a7a8d3dae50000000000000000000000000000090e15190022333d'
      },
      {
        'tcId': '164',
        'comment':
            'invalid: crafted hint section with last limit=255, strictly increasing indices read past hint section causing buffer overread',
        'flags': 'InvalidHintsEncoding',
        'result': 'invalid',
        'msg': '0000000000000007',
        'ctx': '',
        'sig':
            '591f88bfde7da945eada046fb24d720ecd97dfff5bcaa06e06e4e1f2bd63e764bc03b56716581552ebb1f4ee01b02517c52c545da6255164e3581fb28a22378bbec85875a7508ef8fcc6c63358f8fbd5a9fd6a183c85f9a9872e044fd5eb8a5b40f164996dac9d94e95be48722bf4a6a10ce6d1cfc3efc1b836a7b3177572b82462334e699d5e5b9afb62f6bcb559a1ea7dfcc35db481fa25ead152d35ce8f1c2831c560c299c5f52d18fa09015c3f4734474fde152541ec9e1d1ebb4b7aa1c672521b8214cba2471212f8971dee961b314759a1d6a28e97d044fb767ccf16a3a9b1eee2c374cbebe2c4a67195921bbe93aee989ebc8e36f65331552251105d98da062476d94cc8f33797fb1fb3d11994b8affc06a932398ea430f366e1b042324838e7e63b2513f53b82ab106dac378b239fd322062a832ee1696dbca38a28517104e879ca006b2b1b58e85d50621ccb4b3d9b85090bfa0649ff7ce012156d13861b19248cedd9e4c36ca96acb453d001e84ad26af96f1c4bb184c5e4a8b30d5efa6fa456a8406f6c3e955454c458e5674b6f52f7168e91a2baa20f85e30b95ac36c47651edc078c729696ce54b1c9a078320424ea7e88e9c5bfba42055b4be34305c844385fe0c7095962efac472022c7ea3c5322e03640501ac9e2e99e2e857bd8214964fcec53e7acf707c660e3714b4c5dca300bc19de5de376747b2c374630505c6fc2e6399ae70e0a9eb079d5348db939dd78c4933590eb7bb2c6d9be44e45f7bcff4a3098bd8f17be9e4fe93774f3555f382e23f43b8da78377d64e704b58ad39ee332367c15d8827dc8b019b9c9d359c4df8e8b47a2818f417e99d6bf47e38fb71ddf878601275d0ec8d3ce96dc04fb44e45ac3d31e709bc6f38e92f54d70e2b28d6f878167d7ea5c949f7ed64803e5c4806aba2f3f0467c9f8b9f0e036aacd679cd6dd0fef98d0c86a97e2aeb0ebc2e175e5037fcd42202dfdc06b3118b1572a2473e8e9a39b6cef651288527d8839a67aad6f7743f35cdaa03d5a7bae4208e390ee7fdc5f45ee6d55ed09e87c0fce05f84bf18366a8ca5761a3a1133f6d9502be51957409d9ef70a1c0cebd262de1111caf53e5cc9b4aeccf3fe49d21557e78c64f72fe2deea23d1a125fafa7e213aabe7bb1dbded9cad3fb608f6f7d816e03975b4e5f47a9adc6ef8da8346c3b0e8c8654aebc30e731c58280b41324e83dc0c73c450402f83e9781d57d2aa6ab8f9ae5bff610f198447c4a8a0fb0d87e5540c31e8ab36a8fc9775ab26cb3ab74a3232d4195df05dda9bf0ec6e7925179518a16fbaf79c0a15ed5217653355e9d1d449360b4831249d7982bda4cb138964292fb9be709cc5ae87137a2fc30a6312bd29f651e4fd46fa74707324f7267af3b8f4ebf90592c0562c82acc350acf65c213d83361d0f043e015f7e46d01ce890f1b3321e2b52c9446451bb82b26af6c2e8b96b0bd18f99267c29cdd8eb4d3bf451da3995e72d74704ae48d0ddde3673cd3e55ec512872d85c846c4271f1f0912bac1197345ade8173eaeae1cc3db71ec7fe2935966f8d7de765a408dba177e24b88c2af4a215022a27dae4d0e34fccac48daf846d51d3857c00b2bbca82266ba8471c7c73a5437ae889e066631e128f1e311d057844d675b5e5fa9f26d4efac83b3fc488cc582d7955675b1bfba39df8b3ff7cb45be2813b0db0f9e7e28598df3e0a4baef2bc5646fcfb11f9fc70d17297605805492f05166ac64287ae63bcc0977f9da230430c7da55288c3eea19b74f41b81ea58b74bc626cb376596ab724244e4d157816bba092c1aa64480407694bbaaf84be44f9c161fb0a10ca2c7de4b0328ad470c16aafdaeb1aa677811d6978af1e31a96e1311a775b50fcbe73f7c7c13693667eea4c913d4a3842dad06e671c3fb2d52e8ebc5ddaa99438f21c95763c72ca5323af8ec8f5a159fd097bbf091068bc378006d596501629d3e2d4ab71e48ef2ab8d441de5ebba47b31fc364d2337649e04b2d333c2d59a6b8888b101febf6d30380c5a16ed439b5c20fddcbad74c47d9705093221890afe9c8eedf5f62174cdcdb4430e63de86dde01c5f1e5f0201ffb8a955eefcb5a56b0a32154ba9ca102cd4cb2ff24d9d284e9060bce54727ef2fff74f19d55e3a2b91fd5ff7c0f5f82a98e205bc9f98c179d383342fae01ec8aecb229be0bb937b4bbbfc23a9c8fca20f465f8192b202906826e97595bc30f81d9bf97c05f1f8f37aeb229aa6293297b13a02ec9af784cdd8bf12dfe089f20e6ab674aec699025d172d5f65ec6b1b9f78e1f03a8150b23e0628142775934b3d62f7a96ac37b0129d06f454e18f189c1b79f9156f9130e6277a429a7c65b5a460470c85e10b15a682dfa346be3d17e02232b73d66af8b8305afca2ffa7a5cc5513ec516fce5fe1be999c986850bcd47ab72facb541071e0e185d2876dc907fc6f3d8cdb83b7ac9a0f86bcc8688ec0cb8953dc59228569c8342b4ad5f2a3b2212f309d543a0d179fd92c62578ba73bdfcdb50be2b755abd5c852879937f8cad85c73e45f76069687af96ce52277377521e8612491b1bbd79f64f859e0ca6370b6c0665e81515b70597bb0c1ba25c7fe1f44db091c7044016c770e0284c0b44009e6fd55c362b9053367a7f331c4f6fc7926d6af4f77ce469170a1d9caee33c616a2c779de448b904ff2c1813cabf26552e8c53b4f8cc0bed0f6d43ac57336f2d8e9cef3a3460f97a9583e6dd9c62b1882d2f90a29f2ff631e8fd26916ab8f5d98ed9cf5f0f2ecff060325058c126371544e11ec1f07f4d524b29824e9e6da175dfb9ddde86f8a7308917b4af2331643601df4976e357ef7be0bdc9f69c315152408a0d9d4bd78a698032902d758683a5b8c3043fcc8df6c2d53aed1dc2dbefe29308f7e566dc9c1b28acd93054224638ca233c712b31f2309f81f938d8136db69028ce0f187ac51cf9b93e169b99dbd22ccb0877f05acffdf21f86ec0e617fc47cef1fe78bd0585a4a35d8b27cb64151b9c91bc76e709875b134890781fdc841a1fcf69d72f50de633b0cc7da00481f9fa5226dd17ce98f7f087923097005087940e5373685169c46c896ac491b31fc40cb6540698d57a6361a71a875d1bc038c47dce744961a4c0a00108c75bcf1e19d9009b3a9f2ce53ecfd88c2c70a2ea87e4c9a70ef339e44cb0f72bbe824eaea966bf01be5e05c377c50254198d3ce05171e44046f32b9aeb3cbecdb17f05507076b6cd79942c6dce347d7f47fc99077b3bbaaa756b2e6a6addea8b78553eb02a77bc7b9e58b9b51291a78ac5fbb28ed4c76dd5bd99eba064cc60babd8a2453a6344f1290ad19b598363e1d903ec15e4416f4c7e8b72b8e3c9627e662cb0e30eea85aab0536c0906c304ecd34031db7e87350f9a1889e2e1a925acd48acddc1ca35bbaf2626d57fc8926dad3308116be4c5e39c552992de637478297ccf7cb20dd09906dd2c8955f77ef419e450fc55aec08effc3f9697c268190e12fa2063315aca294223fbd406bc8ab4124eb8d5cb7865cf6e0d420d0d3bea341ed161745cf668b6a9e776f048c0908615f558ae3c788b0d7f9b3b1b8336e5230d77be2943a22d1475189b31b9b2998b52bcca551936aa2fdeac5b2d9a18b6d06aae6b358987beb005f0a47201eca9430033c1ffcdbb9bd675025a4b7dc4453745c02acfca39a93999997b3f2546d41acb6350d0132b44cb3a51de63d4b8c3d4c0b1b4ee03bfe52f144af7361b808ae7a7ff2e8ba181c2c8627a33fb7ccad49428bcc2da9233ca7e5c4e49d6f077bbecb6773d6f105851447d3b293c91b9b3ea680412f549c93ae3860a336da9632369b950c973fbefc272a9dbce7c32de11aa506b9a1527674d9bdcd249a8521bdddc961158f06fe4c843ce974f63111bfbdd3ccb753503a7b209be0da148be5eb7264991a3eda0c6891364923122b265a2a240e06988f00cda9981f601870137f135f12e0aa4b6c1c97f10af4b26b7bf9a12e6a9eca59e30e238e08053971bf6e0399dbc6ffc1ce55525fe796342d65637bab79d2d31213437e3cd91f0a8dfc0dcecf2ce329982e16a436142fcad62393e3a62c5bf3ea2b88464f43cfca05a53080517bafd8947a48f82ffa669f007481c9d4d9e3bb9dc779e27a17f5433e665463d665e9f9f643ec7c5e38ebc3090076013dd11c959782a20093340d738db8353c6bf0c5ba0f0e64b9c352227d8bea757a7561a65aaac6cbf2ca88ccd609c7b7912bff70047b735249811ea58801ddd9b934c10936339f5cb4724249c17f4304a3373e9289147647c83e03ac1c41c7c3b26916d8006180e9004fb76cddb73468fc364a4140dd103b02a36a0ef0fa2c8b18c0ce4874899df38372e3d636a268d6963f3969e955ec23a3b6aa3582c7c656abae7b06905b030778cb53eae8991c6a0574041242c737a8f2215d24258e885d1a67a10baa1705ed5e8f4fb7f231f7d7204b2f16f8a93bd2188e404b3093e14b9981c6e833bbcccfad00fc525dcafebec0bc9668523075e58de440e4472f73a848b96e6f8a6d4d73fb419639a1f411d333ccb1cb8f86f8839a0cc4d970cb78bbf32f56ade5cb03a6cb2a085394680f81e0d0788f1acc06c40c9556d7553e1d613002b28a3d0e6bd7481e0fb816505d801ef9b3d584cc416c2edcf9a3616d43757596342a83d2c4ba0aefc2526d973a578e5228f9e7ca209217849a416d95eb14b2557b336e99e3608d207bfe0933bff07db548f01d44b1346a6dfb6874cf147116f41a3aad6d9f4f145526c12c1bc8b191d02ed560bbb450d655096a44a08e6f8b85a48e99740803a0bdd2d70e045332aad7eba49adf4c7c7ca0e6b720d9629aaa664245f1c9ad60ea275203cafeb23d8b0622956f056e8381091b14e52617ef62f9336b4498c6c40ac6de9cb030411162f274e0f9118b94021c14869636a9ec3fc12f9a3862b2f0e4bda3fc3136dbc14811c5502c582770101176c7c559981d07e75d53b4f647498cd4b11f466fcc6fc81e282a8ad6641f3d2cb5fbadde0317c1c000c9b4152a3443ef76aa7dda3ec01ac60bca3d32b81c38c4aa3c07a2206f93eae7ab872479ba46892fab3323f481b12d0dd9a740021be548fe739ddf35648e4b371351c4ed67a64d4b7986b8e58aafbf4ceff55b4849138658426d18fa25192e9013fce273d3dd8d935527390c55766d60239c55efdfdc76fb325b014de691967b5821db4c0c6d643129bfbd5e4bf82e83c2c5087fba46fe92fd2c5673f4068c8115fcea4fe162e609f9f7a7e0b884edf31e6f7748ff2e015b22a26c844b17fd56c9ab9f335d7cefe71a8a09602cadc44bc3b044d041aa94e90587a449704fd8e13494eb7180d6c8ad6e23e472b578a6638c0bbdb6fae17f8d64d22b18474eb2c12a0d541a3510b069e306fab106b1d24e663e19bb6071ac0efe5ba41b021c531e2ea64563fbd4f4cacaced7f610b694f26669380437f7e3b885ca12873f946cf6682608a250cfdf5c219e45fbe53dc5d1a7d95506237bd287abb40cdafe2dd442b429834a3e04320960b0ed98a0c8aa1c1bbceb5d89109982b5c2f51eac0b2bc045b6bc9ba22ee9e9723909288499d7320a98ce0f67f87a5f0fe7548d9e3cc92a18dea477808e81dab8f0749a556e9a3df61759effd19c11701c8f8261bbde7c59eb9f302e5207b49be74859a76aad6f121dfcedafbe8e5c246a5173d2b02ed15d14e9b8de09249718547db858c43bd42a8de8245f70125ed06185c37fa9d82e627440f2e60561d7185a19dee052c387031a575d1b029a199d9bac0677338acb9c2d805f4102be15c44eee2daf139b718b62fb34d8508fb33fa8f2617cc8d33fb8a93d905cf043d28437a698298025472558db0021d89e1ef91d4416c611c6a96f3a6c381aa3597412f3e59409ea095b24c55fe07af9c801695f1ffa2a80e6a728f727cbcdfb2e9cc6ea8106eb85e4bbd053891fed5c0ca06a52a12972fa801a3299c06a04f29285750849eb3cd77593dd4c44a342d7877cf5cc93775d68bb0bc9a236a41dc05a93dc0323ed04d98c293aa3ba7d6494c57384a54fbb4549d8c886d427ad0b21a01801c82022b9fd94c29d22a37d50daac6147d98e878b1bd667ef22ffc51ced4d18f79f29013fd6ede416d368f021997b6e0d8f35597518303a747d98d8e4b49b9e6a258e2959cc40e210928d12ca1ebe47498205fc421cc4e4a4fb6b780a265e08cec4541e04375a285c16eaed0485bd77654b3076f20ada8d6725245294a1aa9bb25a1ece083e9f2b12381b05f6f966eba6c875f5583b4c0875b3bde70fcf11d44a0bc2421baa56643b68d1cc93397ce7b358c8117c61f64888fe45ae222b6acc577e35ab47bc902e77164b2e659ea8c82a6776b1279a530c8d2dddedfe0e1000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f4041000102030405060749ff'
      },
      {
        'tcId': '165',
        'comment':
            'invalid: crafted hint section with last limit=ω+k+1=84, reads one byte past hint section',
        'flags': 'InvalidHintsEncoding',
        'result': 'invalid',
        'msg': '00000000000000a2',
        'ctx': '',
        'sig':
            '591f88bfde7da945eada046fb24d720ecd97dfff5bcaa06e06e4e1f2bd63e764bc03b56716581552ebb1f4ee01b02517c52c545da6255164e3581fb28a22378bbec85875a7508ef8fcc6c63358f8fbd5a9fd6a183c85f9a9872e044fd5eb8a5b40f164996dac9d94e95be48722bf4a6a10ce6d1cfc3efc1b836a7b3177572b82462334e699d5e5b9afb62f6bcb559a1ea7dfcc35db481fa25ead152d35ce8f1c2831c560c299c5f52d18fa09015c3f4734474fde152541ec9e1d1ebb4b7aa1c672521b8214cba2471212f8971dee961b314759a1d6a28e97d044fb767ccf16a3a9b1eee2c374cbebe2c4a67195921bbe93aee989ebc8e36f65331552251105d98da062476d94cc8f33797fb1fb3d11994b8affc06a932398ea430f366e1b042324838e7e63b2513f53b82ab106dac378b239fd322062a832ee1696dbca38a28517104e879ca006b2b1b58e85d50621ccb4b3d9b85090bfa0649ff7ce012156d13861b19248cedd9e4c36ca96acb453d001e84ad26af96f1c4bb184c5e4a8b30d5efa6fa456a8406f6c3e955454c458e5674b6f52f7168e91a2baa20f85e30b95ac36c47651edc078c729696ce54b1c9a078320424ea7e88e9c5bfba42055b4be34305c844385fe0c7095962efac472022c7ea3c5322e03640501ac9e2e99e2e857bd8214964fcec53e7acf707c660e3714b4c5dca300bc19de5de376747b2c374630505c6fc2e6399ae70e0a9eb079d5348db939dd78c4933590eb7bb2c6d9be44e45f7bcff4a3098bd8f17be9e4fe93774f3555f382e23f43b8da78377d64e704b58ad39ee332367c15d8827dc8b019b9c9d359c4df8e8b47a2818f417e99d6bf47e38fb71ddf878601275d0ec8d3ce96dc04fb44e45ac3d31e709bc6f38e92f54d70e2b28d6f878167d7ea5c949f7ed64803e5c4806aba2f3f0467c9f8b9f0e036aacd679cd6dd0fef98d0c86a97e2aeb0ebc2e175e5037fcd42202dfdc06b3118b1572a2473e8e9a39b6cef651288527d8839a67aad6f7743f35cdaa03d5a7bae4208e390ee7fdc5f45ee6d55ed09e87c0fce05f84bf18366a8ca5761a3a1133f6d9502be51957409d9ef70a1c0cebd262de1111caf53e5cc9b4aeccf3fe49d21557e78c64f72fe2deea23d1a125fafa7e213aabe7bb1dbded9cad3fb608f6f7d816e03975b4e5f47a9adc6ef8da8346c3b0e8c8654aebc30e731c58280b41324e83dc0c73c450402f83e9781d57d2aa6ab8f9ae5bff610f198447c4a8a0fb0d87e5540c31e8ab36a8fc9775ab26cb3ab74a3232d4195df05dda9bf0ec6e7925179518a16fbaf79c0a15ed5217653355e9d1d449360b4831249d7982bda4cb138964292fb9be709cc5ae87137a2fc30a6312bd29f651e4fd46fa74707324f7267af3b8f4ebf90592c0562c82acc350acf65c213d83361d0f043e015f7e46d01ce890f1b3321e2b52c9446451bb82b26af6c2e8b96b0bd18f99267c29cdd8eb4d3bf451da3995e72d74704ae48d0ddde3673cd3e55ec512872d85c846c4271f1f0912bac1197345ade8173eaeae1cc3db71ec7fe2935966f8d7de765a408dba177e24b88c2af4a215022a27dae4d0e34fccac48daf846d51d3857c00b2bbca82266ba8471c7c73a5437ae889e066631e128f1e311d057844d675b5e5fa9f26d4efac83b3fc488cc582d7955675b1bfba39df8b3ff7cb45be2813b0db0f9e7e28598df3e0a4baef2bc5646fcfb11f9fc70d17297605805492f05166ac64287ae63bcc0977f9da230430c7da55288c3eea19b74f41b81ea58b74bc626cb376596ab724244e4d157816bba092c1aa64480407694bbaaf84be44f9c161fb0a10ca2c7de4b0328ad470c16aafdaeb1aa677811d6978af1e31a96e1311a775b50fcbe73f7c7c13693667eea4c913d4a3842dad06e671c3fb2d52e8ebc5ddaa99438f21c95763c72ca5323af8ec8f5a159fd097bbf091068bc378006d596501629d3e2d4ab71e48ef2ab8d441de5ebba47b31fc364d2337649e04b2d333c2d59a6b8888b101febf6d30380c5a16ed439b5c20fddcbad74c47d9705093221890afe9c8eedf5f62174cdcdb4430e63de86dde01c5f1e5f0201ffb8a955eefcb5a56b0a32154ba9ca102cd4cb2ff24d9d284e9060bce54727ef2fff74f19d55e3a2b91fd5ff7c0f5f82a98e205bc9f98c179d383342fae01ec8aecb229be0bb937b4bbbfc23a9c8fca20f465f8192b202906826e97595bc30f81d9bf97c05f1f8f37aeb229aa6293297b13a02ec9af784cdd8bf12dfe089f20e6ab674aec699025d172d5f65ec6b1b9f78e1f03a8150b23e0628142775934b3d62f7a96ac37b0129d06f454e18f189c1b79f9156f9130e6277a429a7c65b5a460470c85e10b15a682dfa346be3d17e02232b73d66af8b8305afca2ffa7a5cc5513ec516fce5fe1be999c986850bcd47ab72facb541071e0e185d2876dc907fc6f3d8cdb83b7ac9a0f86bcc8688ec0cb8953dc59228569c8342b4ad5f2a3b2212f309d543a0d179fd92c62578ba73bdfcdb50be2b755abd5c852879937f8cad85c73e45f76069687af96ce52277377521e8612491b1bbd79f64f859e0ca6370b6c0665e81515b70597bb0c1ba25c7fe1f44db091c7044016c770e0284c0b44009e6fd55c362b9053367a7f331c4f6fc7926d6af4f77ce469170a1d9caee33c616a2c779de448b904ff2c1813cabf26552e8c53b4f8cc0bed0f6d43ac57336f2d8e9cef3a3460f97a9583e6dd9c62b1882d2f90a29f2ff631e8fd26916ab8f5d98ed9cf5f0f2ecff060325058c126371544e11ec1f07f4d524b29824e9e6da175dfb9ddde86f8a7308917b4af2331643601df4976e357ef7be0bdc9f69c315152408a0d9d4bd78a698032902d758683a5b8c3043fcc8df6c2d53aed1dc2dbefe29308f7e566dc9c1b28acd93054224638ca233c712b31f2309f81f938d8136db69028ce0f187ac51cf9b93e169b99dbd22ccb0877f05acffdf21f86ec0e617fc47cef1fe78bd0585a4a35d8b27cb64151b9c91bc76e709875b134890781fdc841a1fcf69d72f50de633b0cc7da00481f9fa5226dd17ce98f7f087923097005087940e5373685169c46c896ac491b31fc40cb6540698d57a6361a71a875d1bc038c47dce744961a4c0a00108c75bcf1e19d9009b3a9f2ce53ecfd88c2c70a2ea87e4c9a70ef339e44cb0f72bbe824eaea966bf01be5e05c377c50254198d3ce05171e44046f32b9aeb3cbecdb17f05507076b6cd79942c6dce347d7f47fc99077b3bbaaa756b2e6a6addea8b78553eb02a77bc7b9e58b9b51291a78ac5fbb28ed4c76dd5bd99eba064cc60babd8a2453a6344f1290ad19b598363e1d903ec15e4416f4c7e8b72b8e3c9627e662cb0e30eea85aab0536c0906c304ecd34031db7e87350f9a1889e2e1a925acd48acddc1ca35bbaf2626d57fc8926dad3308116be4c5e39c552992de637478297ccf7cb20dd09906dd2c8955f77ef419e450fc55aec08effc3f9697c268190e12fa2063315aca294223fbd406bc8ab4124eb8d5cb7865cf6e0d420d0d3bea341ed161745cf668b6a9e776f048c0908615f558ae3c788b0d7f9b3b1b8336e5230d77be2943a22d1475189b31b9b2998b52bcca551936aa2fdeac5b2d9a18b6d06aae6b358987beb005f0a47201eca9430033c1ffcdbb9bd675025a4b7dc4453745c02acfca39a93999997b3f2546d41acb6350d0132b44cb3a51de63d4b8c3d4c0b1b4ee03bfe52f144af7361b808ae7a7ff2e8ba181c2c8627a33fb7ccad49428bcc2da9233ca7e5c4e49d6f077bbecb6773d6f105851447d3b293c91b9b3ea680412f549c93ae3860a336da9632369b950c973fbefc272a9dbce7c32de11aa506b9a1527674d9bdcd249a8521bdddc961158f06fe4c843ce974f63111bfbdd3ccb753503a7b209be0da148be5eb7264991a3eda0c6891364923122b265a2a240e06988f00cda9981f601870137f135f12e0aa4b6c1c97f10af4b26b7bf9a12e6a9eca59e30e238e08053971bf6e0399dbc6ffc1ce55525fe796342d65637bab79d2d31213437e3cd91f0a8dfc0dcecf2ce329982e16a436142fcad62393e3a62c5bf3ea2b88464f43cfca05a53080517bafd8947a48f82ffa669f007481c9d4d9e3bb9dc779e27a17f5433e665463d665e9f9f643ec7c5e38ebc3090076013dd11c959782a20093340d738db8353c6bf0c5ba0f0e64b9c352227d8bea757a7561a65aaac6cbf2ca88ccd609c7b7912bff70047b735249811ea58801ddd9b934c10936339f5cb4724249c17f4304a3373e9289147647c83e03ac1c41c7c3b26916d8006180e9004fb76cddb73468fc364a4140dd103b02a36a0ef0fa2c8b18c0ce4874899df38372e3d636a268d6963f3969e955ec23a3b6aa3582c7c656abae7b06905b030778cb53eae8991c6a0574041242c737a8f2215d24258e885d1a67a10baa1705ed5e8f4fb7f231f7d7204b2f16f8a93bd2188e404b3093e14b9981c6e833bbcccfad00fc525dcafebec0bc9668523075e58de440e4472f73a848b96e6f8a6d4d73fb419639a1f411d333ccb1cb8f86f8839a0cc4d970cb78bbf32f56ade5cb03a6cb2a085394680f81e0d0788f1acc06c40c9556d7553e1d613002b28a3d0e6bd7481e0fb816505d801ef9b3d584cc416c2edcf9a3616d43757596342a83d2c4ba0aefc2526d973a578e5228f9e7ca209217849a416d95eb14b2557b336e99e3608d207bfe0933bff07db548f01d44b1346a6dfb6874cf147116f41a3aad6d9f4f145526c12c1bc8b191d02ed560bbb450d655096a44a08e6f8b85a48e99740803a0bdd2d70e045332aad7eba49adf4c7c7ca0e6b720d9629aaa664245f1c9ad60ea275203cafeb23d8b0622956f056e8381091b14e52617ef62f9336b4498c6c40ac6de9cb030411162f274e0f9118b94021c14869636a9ec3fc12f9a3862b2f0e4bda3fc3136dbc14811c5502c582770101176c7c559981d07e75d53b4f647498cd4b11f466fcc6fc81e282a8ad6641f3d2cb5fbadde0317c1c000c9b4152a3443ef76aa7dda3ec01ac60bca3d32b81c38c4aa3c07a2206f93eae7ab872479ba46892fab3323f481b12d0dd9a740021be548fe739ddf35648e4b371351c4ed67a64d4b7986b8e58aafbf4ceff55b4849138658426d18fa25192e9013fce273d3dd8d935527390c55766d60239c55efdfdc76fb325b014de691967b5821db4c0c6d643129bfbd5e4bf82e83c2c5087fba46fe92fd2c5673f4068c8115fcea4fe162e609f9f7a7e0b884edf31e6f7748ff2e015b22a26c844b17fd56c9ab9f335d7cefe71a8a09602cadc44bc3b044d041aa94e90587a449704fd8e13494eb7180d6c8ad6e23e472b578a6638c0bbdb6fae17f8d64d22b18474eb2c12a0d541a3510b069e306fab106b1d24e663e19bb6071ac0efe5ba41b021c531e2ea64563fbd4f4cacaced7f610b694f26669380437f7e3b885ca12873f946cf6682608a250cfdf5c219e45fbe53dc5d1a7d95506237bd287abb40cdafe2dd442b429834a3e04320960b0ed98a0c8aa1c1bbceb5d89109982b5c2f51eac0b2bc045b6bc9ba22ee9e9723909288499d7320a98ce0f67f87a5f0fe7548d9e3cc92a18dea477808e81dab8f0749a556e9a3df61759effd19c11701c8f8261bbde7c59eb9f302e5207b49be74859a76aad6f121dfcedafbe8e5c246a5173d2b02ed15d14e9b8de09249718547db858c43bd42a8de8245f70125ed06185c37fa9d82e627440f2e60561d7185a19dee052c387031a575d1b029a199d9bac0677338acb9c2d805f4102be15c44eee2daf139b718b62fb34d8508fb33fa8f2617cc8d33fb8a93d905cf043d28437a698298025472558db0021d89e1ef91d4416c611c6a96f3a6c381aa3597412f3e59409ea095b24c55fe07af9c801695f1ffa2a80e6a728f727cbcdfb2e9cc6ea8106eb85e4bbd053891fed5c0ca06a52a12972fa801a3299c06a04f29285750849eb3cd77593dd4c44a342d7877cf5cc93775d68bb0bc9a236a41dc05a93dc0323ed04d98c293aa3ba7d6494c57384a54fbb4549d8c886d427ad0b21a01801c82022b9fd94c29d22a37d50daac6147d98e878b1bd667ef22ffc51ced4d18f79f29013fd6ede416d368f021997b6e0d8f35597518303a747d98d8e4b49b9e6a258e2959cc40e210928d12ca1ebe47498205fc421cc4e4a4fb6b780a265e08cec4541e04375a285c16eaed0485bd77654b3076f20ada8d6725245294a1aa9bb25a1ece083e9f2b12381b05f6f966eba6c875f5583b4c0875b3bde70fcf11d44a0bc2421baa56643b68d1cc93397ce7b358c8117c61f64888fe45ae222b6acc577e35ab47bc902e77164b2e659ea8c82a6776b1279a530c8d2dddedfe0e1000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404100010203040506074954'
      },
      {
        'tcId': '173',
        'comment':
            'invalid: signature with ω+1 hints, encoded so the extra hint overlaps with limits[0]',
        'flags': 'InvalidHintsEncoding',
        'result': 'invalid',
        'msg': '0000000020e10cdb',
        'ctx': '',
        'sig':
            '38adb66177e4321d309d2d3ad9bad8d695140c96ff806d3e043d29c025d8109e32f1584c9cedca656523cd9adb89bd3e5ab7adb4020f2170f184478bb6b35141bce47de69241aa8a5b7c624a550110b232e61d68c2a50d24827d07fe078b97e9eae1349de37f6dcd82a1deef7a6bf54adcce935e94c0a6aa9e00b1b52152ca13255e14fe272df9e1368da0e8629780a37881820b71b24cb8c61fa2865a7b298b0482acc3e83ef57e4fc9d12f399e21440f8a2abbf7f96c7a32555ba0dfff3ef002eea3ce3b3bdabb70dc502ab256d93469d27875a6486457f83482473de00dc47fe7b0c73882d5269f0dfe8a1c64f51910e650890673e1e638dbb29cf2f307e69774d218a8df74509b99a495a62f2c31d4ca7e950ed827eedf959017d572f8d13c75dde821dd061b5482dbab0dd4e159690d291fb5af9c1143f87f7d1db7775d7f7144cb5386133f40f847f1886f8b868567cd26b020481f7c07bb9fd92a278dcc9a5f700f949098e82d8e0e5edd90069713243b7577681ce860b40432a37ca75077a6a89482063ac9743d3b5c3d9211192dbb91f7a7bcc50f56e9448f8303a5e96f8118acca0d0e4427db077d7895f2ef6f353af60228ac87b2893ace23d3d65e7a78c887f9ccfc258676e84c8248b2338bf795af3b0c8d9d0bbedaf4004a1d925fc93f412dd752d0be4ee18497daa4a0aa6ca7f5f08be242fe1cd9fce4dae086c7330461fd5242772d98b9ecedcebeea9e15d7d526be15c8d51a2f8fbc532ddacac7c81f11a7024b4ea6c8f21ce2404457e8099ebca2bb9b07bf812d473abde55b8b15d76b09e5bb6820a0ecd09eb80cf525bcac5b5f2b3cbc6e6cb12e5b028c72c1eff5469bb8e66b9dce876c41ca5d4af653fca83352521ef42fd7291ad516199e92aa126ffed1f75932019970d1a07faea1f458555c068a93e2b7824123f416da1b21bd97d48b33cf21fe42d608c4f355e78698295e0a1190161b8d3e4862a2405e3753a9ba03b9098d5b552cf9e2fbcc2f8df6ec05c0696221af8cb4d9c731e61c862852d72334503f4d1cafa40ff6f09ff36e17187cc5646268f3f4e67591d31f0f5a67617d16d90569b25a23d8dbab2a6c236cf2c0bd313e4ba4651c52ddfb9e03d6a7a6f314f665b2354885801359af37be5c9465aaa6ac7013d185438b08295d6c59b962abbf7bdbc6457b231145d9c7b9aa1a7fa99e5023bc2e5c65597218f470c9525db524574c27330304558684fd837fefc6e0fd06787787986f7c4505e5daa33c73bce3c2fad5ca459b653ac05d85b87f2816423781f4958c9bc591af01628c0b8c7fbd20bffed0dec11fa1e15f9428228aa7f2502c80b68fd5fd7386a75600ec3ef89ef571a4e7c5cde80790467aaf3d5e64c0d76989235e49528708ddf7a828ca12986c3ade7cd5df8928d9f81334cae0edf748bc6a1c1a167d3bdf2469e714fd974500ba4d2667ec0883b84c6a9c20df2d5575309479b5a6ca9e2c07f0385086dfa381d5c24e39e96bdf794edadbfe56b465602110c68af41829ca2be7479f5a545282489ba0fb75530ab03d1b2ecad0339ad76a07be1aac6e07c7e91d3bcdf10c2ce2c5533416e719b2575c9a2687de906ed542c62f088bd8bb4d905b7277acfa22c4211a6d3fd2a34100bdcfff4ee3c4e069175eac966c335b4205c6d8323a3670c5ef89aaf249a22450ab0183ebaffca660bebb62423e97592943a60c62684b06ecc26226aef4962dcc4c2cb097f67af0293fcba63bd9a77ccb1e8493db9b20abd027db0abaeda7b5f35afbee7cfe363375e05f0a7cb626a74705f99b972348391a2ee2b9276b5156ecac15a14c7eb3827676581d2f678361755a9fd11e602bed491d04222fd75c5dd603f00e4c81b1c580d9368b2722956a79442f670dd771c372976dda73a4fdf330e0b22506bc03beec8ef0f456ee9ebdd1b22d05fb719a34925d95c5a89c7b5896543162e37d1f727b66514da006d99184a0220382b8ef4ad929cb36d960be28cd30854394691c400d64ee66047e05093838f8bac089724846c8cf268ac659333a811707ab61d665da60f3517c7aed9a803955215aed52eee6935b4b626366000c3e8f7b48bf52a67c5151aa281145cbde661d430c720fdcd165ee546ede5d339172ff0f1cdbf31086aa698266363e087722b133728482da688bdd3fa7a4e5a0c033059040c14953003907da3c64c0a4b7aa1d977af9434f78f68a16c85b8fea976e11cc3af777d4bbc34c4da61f724df0653586fa75c83f573ea2488483d646ee11bde68a5494545e729c4ebe84797f5a273f3e8ab6515548b8c1f29279aa8c3152936df7d96af79f393b67534b5102c514cc87b2a77e874fa9cefc239ea53c72d62b31b1fab41191d1ea77c1cbef9b735f41b68d4978547413c7d170d633df400e414feafaca783b3975d06034c4a3e21125411e64cb03c767dc6f47382c178acf11224dd494a3366d63b3b56d5bf815d4245a8a94be4baf7aa0946ffe46c979a5882858755fb3af913e7af5f4919735aae789a44b13ba82a72de459430224e4e5e93d4ffbb545ff62cddd698ea4d4490bd1b484d53202894bf0411b66b65d6b10bb5c720cd88c5f33c9326aea9172415702f1707fbb5febe3ec8f6ce301e780b9a823a2e38777ac23910508f6ab78201755d80ee12fff939e4177b25a9722eb4f3a047bd96af0071870b0ef731456615997212ac0c3d4f321a38187d8748e07579c295783242ab7fb024304c03222151fd016a3fab36ecef7029b62d2d5845e0e55bc7c97d22e2625144a9fe2891db4a9f2bf5f9a715042e0a6aaf30c3451a73652a09c264978edd118568d7fd8bc2aa88652043d372420f4151918c133d5dc5b21c6d3dccc02d37203a06eafcd126515a618c93efa9b3e4776beafbcec6a0d3ce4cce6e806d83d991ce467b7d33c2ed35922f29ad4a318ba8dd0b4fc2c6132e2eab6ff1ea411e4c81a43cb4641db7d89e726d40360e0b9a6a1523b2f05872059fcc43272d9fb8eda1ff72817df7d170953c13fca643f020486d35a7bfec4b836f692bf294cd81285c741239085847e7e7a25eee14c454d4cffcfb2bf180fb4c2d6f490495e58b8f1ccd30c8a77e8a2a4d7d8231500275ae1879b7f3b77fc5830a0f2b83fe4f08ee43b863643a51bff6276eb10b6762c5c48787a42d056f7d64068e95f9efcb5850db3f928a95624ff008b592ae9369ec55bd51a5e886db0b8e82aa5da5ea37bdfaeb082532569be0bc2f9ac0861fb850f217ccd2b94ec13e89edd1e0e99d90633faaeb4c1b388f38b3455478f982ab2a6d1c78bc6ffec7c838c7f68357b3996e5d221ac1a7f220c5b9a57af259bfcdef2cb773d4fbd4c1e2d5b868e8766dc5822029f0d3dc89ccbeb7d4ff924e0ddf0704731348042b6248dfbc64cb22f77c65fdf8f2fc7762c793ccb19e2c2b7677ad7e8817f7d2ea9d21465e13ac4f116158d20310fc4c7b94e3668b2421a56056bc8908336a6781ec4df3770162b00ff554ff60ff37d8203b89ca0c2f20f83ad66425e44213d7c83a933d7b73f4b1b8e4a2499f2d4c54eda47edd1f0e56c89959364517aa5b62b90af8de1c1fe384fdc59f35421f3c53fcdf675c29f59b2b18149223236f8cc569ef13ba31f5b26d2e632dc830334ac9626b6a0c39e7801aa082a5cfe9f063348e2c1cbfbd54d7711d6a8a01dd65b0899a22b94c9f2923281c8321ec4d24f029b281a0d9309ce694a419f01a55e478d258c8001cbccf0a842d2bb98eeb2ca992d20863bd95ece67b912da4911969985da2b05e33f10c7b6a002e56fc8b1f83327e6fdded69f0bce1b93e0171e5f2a48fe9bfa12f1c439e8fe4a78080d6b097383b3affb7919bc4ed09b92e03a0e5ed85249eddcd5bac4e52d073310d1b4cc71f359eb0bb553124933e733e5d201517b1eab00b80957a4f46df6fa5618a88dd6cf802cf3b18d315e465d49a0eca6cf657224d321aa6e9aee9db7184401570ad5a693be3f87d9a61335da246401d7e13e0b630e361f406a2cae8b52ceed9078ff11d388ebd7e08455b865ca5c3cd3125d5d012577ab2cd575f40e457a802aa5fdf9eb87c470a69edb64e76b29192274d974909b39a875e23e6b82be951b61be71b6262da61cf820da20aad684753d503d0c89cde7fc22b192e68032cd7a2760fb5955184946cf401af77920cb9a215293f9c6269b76b6ab9c1aaa7bc1d5220b96a415e15da0af3013b67f0bbeff9052b2b5b67766a5785b4dd1d454e970499783b832b9712289fad3423d4f0a93110e4506ebe6374c12a7ec5b612218a4397644ce5771122d0679b8eefc72cd85c7f5ef8d3003a6a7f4ab9c9c03f4edf9a690ee2691ef027fd64ca1c48acc97152f1a59e2be3fbf3a320a71b55db823e517eacf0414387875436a39a06c29e9a085fbf313f54c89d294151dbaf77f395af5559037c54152be2b6b0495114d30841108afded27a3df391b69981bca6c28998516e78d8afdadbb47b986da739de10ea72697054b17e386a22d1b69bac7ea0d9e3991d7a56a0cdcbe5eb09a0bc42ca4ffe6571bc913eca52deb8464f1b233bdda8818970163ff17ac02525218af07fa2c69bc64ca773716e98371dc262c874a910ce595df6ca494e75c436e9b1279a0657d3f1bf737daccd327bfead1323571b1a7e9c70975f335ccd26e8928454b59f9eca6b7c6d398483a06830585aa6c227763a688815b056080d0c2e89649176794392c8f2c7408e3431387a92df672c092ffbc96f2c9ce1cfd0a04d8963697248b3d291f79453f17fde66a39b7a42485c3282cc85bd8599750da22ace6a745ae2f301310123d605f3d3a0ebfc7d66242613465e19119d7155dbbe168fb248832569cc191f97aa9c4719765a096a0914a633ccbf23eb89d24b3a6dfd7250c1103ab03e555ab15de03bb41a33b6405774fe3c7775b985bd6bf9e3cca6b7966415d4feed3331e80d376ea1e60873274351339528e464809e1ece5de04f4bf72cd48f127ecbd9e8d0626d9d79fdc87b300e9ea3fc98010e7d8deed373cb476f3de8f085eb3bb3c89cbff5a1e296731627f6bbdcdc5ae4259ef30bb93deb0c3ea807f0d1adbf454793c418665706baa939bc18df99281dc6c54ac93f8413a725f033ad6eb468299d65afc431ab86fbc1613088981e8279d59e36fc90fa4d0520f28d2639b199bca3fc8641ad234d8db6cfac16f562f4cd2fc257e26a90ff86fbe7b6a34d80faee627f23d12c1e586ab8148e4613a62682428b38285a60180d87ba81477670bef79f881ffcb6e443af08898c6942bc2354599d8fe9afab2bc98889d034a32493902a3941147fa6218088080a75657b7e420e740f4db48ab6b4fdb4ba7ebe82165fba1a6930fb6b53bef1073b0d0811a046496d071abc3d69f5c2c13b08bff4072fb62e770108f7c400017c16d0bf902e20354cff8df540f87bc972f2ff3038cdf60d5e8897f4406776e0b6609589ee6ab6d175159bc5ee569ab546c5df7fcc166340a825d12fe4d9c80f73dc7bf5a22ee2aa2bc6d392aa1729a706c2c234c66a040afa3aab8afa8197910b2faf99bd289e8ebe80671070fb199def92dfc4e30b7aae0cb874263c412dd431fd5b8d10e2bcaa709c3ef44755b5f8691cbd3c47b010a4edda3f3f6861f8fbdb6db2db41ad3530bf801094118eb0aea1cf65329a50dd6d2887682bfcc93ee44a07d3e98d3483643142b6284c79dafaced2a9217ef21a3dda9b27b9a6509703dd066af8153aef0bf6b33481c72643c8eda9c8e5077893e02a5ee2baa6608c7b4c49ceafe5e05b2301d2dda9f0e685832ae04b3ede030499c4ac6fb22e28658bf771840b15da04c8560ee95b06a29a31a2dc164107fe277622a45f1fb78c9eecc7f6f58d7f29c23080cb38c9fdeb64c4e5700f893526ec6be14916fbb1be7102323749d0373d9ff45ef9294e7918dff028ae5c1bf0560b59cc32579e6f71f09fe2cd596edd4a9bdf5d6b51dee4931a1c6938ad9eac120ded40b3499420b57c4a4f543120281dd18f391c0bb1f5019ab5bd0bde43ccd5e18a6bb7bd1f96ce64449911b59e647fbb47ccb21092168809a2b5e89b8c4e4e46439812da0e009a11ddee2eb282449c50d4656ce2050cc20b05a7214b5332afc668e49f0558704968fdfbb626f591e7bd020c28c70714c9cadf38daf92525a8997e303905cdf21609ba3b3264c1a9287cd8ecc5d7dff4edf101f1cfa718a544a47021d3747314e341694523c7b77c47ccd2570eebd610a6a9a116658bc7ea23809d4448744482ed339f2f5de46f9d222473e2e7cd91af9692f621d434af824f5204208da04ebe4d785ab940f72c2f4c6a74a2f499746915db63c55206cb735a6c6f75e3c80e72a875acfcbd8bba924a01342d867f88011b8b263422c3d2a8080b2739526c769ad1d5121355578f91c2c9f70002142b5f606366777e91b0b60a263680a7afbad2e1eeeff714414b59728cc8cccfd90210292c4160d6f818556175848c99b9bbd7e6f1fa0a13202c363e4b4c'
      }
    ]
  },
  {
    'set': '87',
    'publicKey':
        '2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000',
    'tests': [
      {
        'tcId': '174',
        'comment': 'signature that calls use_hint(1, 0)',
        'flags': 'ValidSignature BoundaryCondition ZeroPublicKey',
        'result': 'valid',
        'msg': '48656c6c6f20776f726c64',
        'ctx': '',
        'sig':
            '0e289fe3f906459dd9fb05a5d85c373c96a65ca8cf65a611789209470e39e6c19a7f9334b8125bfe88e373d822a77e648ca95bf6faf4287f7e0317dd0512fdaf000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000101010101010101'
      },
      {
        'tcId': '175',
        'comment': 'invalid signature that calls use_hint(1, 0)',
        'flags': 'InvalidSignature BoundaryCondition ZeroPublicKey',
        'result': 'invalid',
        'msg': '48656c6c6f20776f726c64',
        'ctx': '',
        'sig':
            '810d7375205b237093291fb6314bcc252a2f12da79b14613afe6d9a9d8ba5bf12212e8e58b53a125470e833c385c34f87e0373072fd0e73f100bf9fefac3a91f000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000101010101010101'
      },
      {
        'tcId': '176',
        'comment': 'signature where the 0-th byte of c_tilde is invalid',
        'flags': 'InvalidSignature BoundaryCondition ZeroPublicKey',
        'result': 'invalid',
        'msg': '48656c6c6f20776f726c64',
        'ctx': '',
        'sig':
            '0f289fe3f906459dd9fb05a5d85c373c96a65ca8cf65a611789209470e39e6c19a7f9334b8125bfe88e373d822a77e648ca95bf6faf4287f7e0317dd0512fdaf000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000101010101010101'
      }
    ]
  },
  {
    'set': '87',
    'publicKey':
        'f5491b44ab33be49cd905b586c45b4efa9dc444d23e53ad37c51876d05d25d37ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
    'tests': [
      {
        'tcId': '240',
        'comment':
            'valid signature wrongly rejected by a verifier that omits a reduction in the verification NTT path',
        'flags': 'MissingReduction',
        'result': 'valid',
        'msg': '482c32b703000000',
        'ctx': '',
        'sig':
            '9ce71caf860b8d45c14694c2b1ebcabd7498b7d582523c675b2ea8e921ba4f690526e34b9430a7a364b3eb13af66f72fc49c0daf3ee1495e92eb48bafa3ee44a000008008000000800800000080080000008008087ff0f008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000098070000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008087ff0f0080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800807900000080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000009807000000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800807900000080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000980700000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008087ff0f00800000080080000008008000000800800000080080000008008000009807000000080080000078f8ff000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000078f8ff0000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008087ff0f0080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000009807000000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800807900000080000078f8ff00000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000078f8ff0000080080000008008087ff0f00800000080080000008008000000800800000080080000008008087ff0f00800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008087ff0f008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000078f8ff000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008087ff0f0080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000078f8ff0000080080000008008000000800800000080080000008008087ff0f00807900000080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800807900000080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800807900000080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080790000008000000800800000080080000098070079000000800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000009807000000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000098070000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800807900000080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000980700000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000078f8ff0000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080790000008000000800800000080080000008008000000800800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000'
      },
      {
        'tcId': '241',
        'comment':
            'forgery wrongly accepted by a verifier that omits a reduction in the verification NTT path',
        'flags': 'MissingReduction',
        'result': 'invalid',
        'msg': '482c32b703000000',
        'ctx': '',
        'sig':
            '9ce71caf860b8d45c14694c2b1ebcabd7498b7d582523c675b2ea8e921ba4f690526e34b9430a7a364b3eb13af66f72fc49c0daf3ee1495e92eb48bafa3ee44a000008008000000800800000080080000008008087ff0f008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000098070000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008087ff0f0080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800807900000080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000009807000000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800807900000080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000980700000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008087ff0f00800000080080000008008000000800800000080080000008008000009807000000080080000078f8ff000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000078f8ff0000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008087ff0f0080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000009807000000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800807900000080000078f8ff00000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000078f8ff0000080080000008008087ff0f00800000080080000008008000000800800000080080000008008087ff0f00800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008087ff0f008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000078f8ff000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008087ff0f0080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000078f8ff0000080080000008008000000800800000080080000008008087ff0f00807900000080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800807900000080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800807900000080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080790000008000000800800000080080000098070079000000800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000009807000000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000098070000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800807900000080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000980700000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080000078f8ff0000080080000008008000000800800000080080000008008000000800800000080080000008008000000800800000080080790000008000000800800000080080000008008000000800800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000101'
      }
    ]
  }
];
