# Commit and CHANGELOG: notes for cipherlib

Read with the shared `commit-and-changelog` skill
(<https://github.com/bitanon/agent-skills/blob/main/plugins/dart/skills/commit-and-changelog/SKILL.md>,
or `../agent-skills/plugins/dart/skills/commit-and-changelog/SKILL.md`), which
sets the CHANGELOG shape for every repository. These notes add only what it
cannot know.

- **Breaking:** changed cipher output or tag, or a removed or renamed
  public member.
- **A `hashlib` bump** always gets a 📦 **Dependencies** bullet: its
  re-exports (`hashlib.dart`, `codecs.dart`, `random.dart`) carry its
  breaking changes to users.
