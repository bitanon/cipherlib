---
name: preflight
description: Run every cipherlib CI gate locally (format, analyze, vm/node/wasm, KAT check, integration parity, example, coverage) and report one table. Use after any change, "verify", "is this ready?", or a release.
argument-hint: "[release]"
---

# Preflight: mirror CI locally

Run from the repo root. **Run every gate that applies, even after a failure**,
so the report shows everything at once; then fix and re-run until green. Each
`scripts/*.sh` has a `.bat` twin; on Windows use the `.bat` or Git Bash.

| # | Gate | Command | When |
|---|---|---|---|
| 0 | deps | `dart pub get` | `pubspec.yaml` changed, or first run |
| 1 | format | `dart format --output=none --set-exit-if-changed .` | always |
| 2 | analyze | `dart analyze --fatal-infos` | always |
| 3 | vm | `dart test -p vm` | always (the full suite, never just the touched file) |
| 4 | node | `dart test -p node` | always (CI runs it on every push) |
| 5 | wasm | `dart test -P wasm` | always if Chrome is installed; else SKIPPED with reason |
| 6 | KATs | known-answer coverage check (below) | keystream, counter, state, tag or padding code changed |
| 7 | integration | `cd test_integration && dart pub get && dart run main.dart` | always |
| 8 | example | `dart run example/cipherlib_example.dart` | always |
| 9 | coverage | `sh scripts/coverage.sh`, then `dart run tool/check_coverage.dart` | `lib/` changed |
| 10 | publish | `dart pub publish --dry-run` | `release` argument |

- The cross-cutting tests (`cipher_test`, `compare_test`, `correctness_test`,
  `nonce_test`, `padding_test`) exercise shared paths; that is why gate 3 is
  the full suite.
- Run gate 5 as its **own command**, never chained after others: chained, it
  has hung. The AES-GCM counter bug of 0.7.2 showed up only on wasm.
- **pana is not a local gate.** CI's release matrix runs
  `pana --exit-code-threshold 0`; don't install or run it here.
- First coverage run on a machine: `sh scripts/globals.sh` once.

## KAT gate

A round-trip proves nothing about a keystream (AGENTS.md §0). Name the
spec-sourced test vector that exercises each changed path, by test name and
source (RFC section, NIST file, libsodium test). If none does, stop: AGENTS.md
§6 Stop-1. If the change alters runtime behavior, also drive the changed path
from a short scratch program (in the session scratchpad, not the repo) and
compare against a spec vector or the previous version's output.

## On failure

- **format:** run `dart format .` and re-check; this is the one failure you fix
  automatically.
- **vm passes, node or wasm fails:** suspect JS int semantics (53-bit ints,
  32-bit bitwise ops) or a store through a typed-data view on wasm, which
  does not truncate (the 0.7.2 AES-GCM counter bug; see CHANGELOG 0.7.2).
- **coverage:** `lib/` must stay at **100%** line coverage (CI doesn't enforce
  it). `tool/check_coverage.dart` lists every uncovered line; add tests until
  it exits 0.
- **A tool is missing** (Node.js, Chrome, a global package): report the gate as
  SKIPPED with the reason and how to install it; never report it as passed.
- A failure that also happens on a clean `main` (check by re-running in a
  separate `git worktree add ../cipherlib-baseline HEAD`, never `git stash`)
  is pre-existing: say so and leave it (AGENTS.md §6 Flag-2).

## Report

One table: gate, PASS / FAIL / SKIPPED (with reason), and a one-line detail on
failures, plus the KAT sources from gate 6. Never report "done" with a failing
row or a skip without a reason. Preflight never commits, tags or pushes.
