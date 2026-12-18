# Preflight: notes for cipherlib

Read with the shared `preflight` skill
(<https://github.com/bitanon/agent-skills/blob/main/plugins/dart/skills/preflight/SKILL.md>,
or `../agent-skills/plugins/dart/skills/preflight/SKILL.md`). These notes win
where the two disagree.

## Commands

| Gate | Command | When |
|---|---|---|
| KATs | known-answer coverage check (below) | keystream, counter, state, tag or padding code changed |
| integration | `cd test_integration && dart pub get && dart run main.dart`, then `dart run tool/check_integration_api.dart` | always |
| example | `dart run example/cipherlib_example.dart` | always |
| API docs | `dart doc --output build/doc`: 0 warnings, and the 5 category pages in `build/doc/topics/` | a doc comment, `{@category}` line, guide or `dartdoc_options.yaml` changed |

The cross-cutting tests (`test/core/`, `test/compare/`, `test/regression/`
and `padding_test`) exercise shared paths; that is why the full suite
runs. The AES-GCM counter bug of 0.7.2 showed up only on wasm (a store
through a typed-data view that did not truncate; see CHANGELOG 0.7.2).

## KAT gate

A round-trip proves nothing about a keystream (AGENTS.md §0). Name the
spec-sourced test vector that exercises each changed path, by test name and
source (RFC section, NIST file, libsodium test). If none does, stop: AGENTS.md
§6 Stop-1. If the change alters runtime behavior, also drive the changed path
from a short scratch program (in the session scratchpad, not the repo) and
compare against a spec vector or the previous version's output.

## Report

Add the KAT sources from the KAT gate. A pre-existing failure is AGENTS.md
§6 Flag-2.
