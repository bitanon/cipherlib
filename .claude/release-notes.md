# Release: notes for cipherlib

Read with the shared `release` skill
(<https://github.com/bitanon/agent-skills/blob/main/plugins/dart/skills/release/SKILL.md>,
or `../agent-skills/plugins/dart/skills/release/SKILL.md`). These notes win
where the two disagree.

- **Branch:** `main`. **Package:** `cipherlib`.
- **Upstream:** hosted `hashlib`, which depends on hosted `convertlib`.
  Check both (`../hashlib`, `../convertlib`); the chain ships in order
  convertlib → hashlib → cipherlib. Otherwise leave the `hashlib:`
  constraint alone unless asked.
- **Version:** pre-1.0. A breaking change or new API bumps the minor
  (0.7.x → 0.8.0); fixes, docs and perf bump the patch.
- **CHANGELOG style:** the `commit-and-changelog` skill.
- **Downstream:** none; cipherlib is the top of the family.
