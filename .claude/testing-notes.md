# Testing: notes for cipherlib

Read with the shared `testing` skill
(<https://github.com/bitanon/agent-skills/blob/main/skills/testing/SKILL.md>,
or `../agent-skills/skills/testing/SKILL.md`). These notes add only what it
cannot know, and win where the two disagree.

- **References:** spec KATs (NIST SP 800-38*, RFC 8439, FIPS 197 and 203,
  the reference repositories), fixtures in `test/fixtures/`; the dev
  dependencies `pointycastle`, `cryptography` and `pqcrypto`.
- **Where tests live:** KATs in the algorithm's test file; differential in
  `test/compare_test.dart`, `compare_pc4_test.dart` and
  `compare_pqc_test.dart`; every cipher's agreement in
  `test/correctness_test.dart`; counters in `counter_boundary_test.dart`;
  out-of-range values in `list_values_test.dart`.
- **No KAT, no claim:** a keystream, counter, state layout, tag or padding
  path without a spec KAT is unproven (`AGENTS.md` §0, Stop-1).
- **Error types and messages** are asserted exactly (`AGENTS.md` §3.5).
- **Traps that still round-trip:** `AGENTS.md` §4 B1-B7.
