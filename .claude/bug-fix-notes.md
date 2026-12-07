# Bug fix: notes for cipherlib

Read with the shared `bug-fix` skill
(<https://github.com/bitanon/agent-skills/blob/main/skills/bug-fix/SKILL.md>,
or `../agent-skills/skills/bug-fix/SKILL.md`). These notes add only what it
cannot know, and win where the two disagree.

- **Regression tests** go in the algorithm's own test file. A keystream,
  counter, tag or padding fix needs a known-answer test from the spec
  first: round trips cannot catch it.
- **Upstream:** a bug in a hash, MAC, KDF, random or codec belongs to
  hashlib or convertlib.
- **An existing test that looks wrong** (such as E1's `isNot(equals(...))`):
  ask before changing it.
- **Traps:** the per-algorithm notes in `AGENTS.md` §4 (B1-B7, E1).
