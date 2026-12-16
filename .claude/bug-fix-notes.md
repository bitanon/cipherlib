# Bug fix: notes for cipherlib

Read with the shared `bug-fix` skill
(<https://github.com/bitanon/agent-skills/blob/main/plugins/dart/skills/bug-fix/SKILL.md>,
or `../agent-skills/plugins/dart/skills/bug-fix/SKILL.md`). These notes add only
what it cannot know, and win where the two disagree.

- **Regression tests** go in the algorithm's own test file. A keystream,
  counter, tag or padding fix needs a spec KAT first
  (`.claude/testing-notes.md`).
- **Upstream:** a bug in a hash, MAC, KDF, random or codec belongs to
  hashlib or convertlib.
- **An existing test that looks wrong** (such as an `isNot(equals(...))`
  that seems backwards): ask before changing it.
