---
name: release
description: Release cipherlib: upstream check, version, CHANGELOG, Version X.Y.Z commit, tag, CI watch, pub.dev check. Use ONLY when the maintainer explicitly asks to release, publish, ship, cut a version, or tag.
argument-hint: "[X.Y.Z | patch | minor]"
---

# Release: tag-driven publish to pub.dev

Pushing tag `vX.Y.Z` runs `.github/workflows/release.yml`:

1. checks that the tag equals `pubspec.yaml`'s version;
2. runs `test.yml` with `release: true` (adds the beta SDK and
   `pana --exit-code-threshold 0` to the usual matrix);
3. publishes to pub.dev via OIDC (irreversible: pub.dev versions are
   immutable);
4. creates a GitHub release whose notes are the **top CHANGELOG section**.

Your job: make tag, pubspec and CHANGELOG agree, and push nothing CI will
reject.

## Hard rules

- **The maintainer picks the version.** Propose one with a reason and wait.
- **Tag, `version:` and the top `# X.Y.Z` heading are identical, on one
  commit.** CI hard-fails on a mismatch.
- **Never move, reuse or delete a tag.** A botched release gets a new patch
  version.
- **Never run `dart pub publish`** (only `--dry-run`); CI publishes.
- **Commit, push and tag only on the maintainer's go-ahead in the current
  message.** Ask once, covering commit + push + tag together.
- Release only from a clean `main` that is in sync with `origin/main`.

## Steps

0. **Upstream check.** cipherlib depends on hosted `hashlib`, which depends on
   hosted `convertlib`. Locate both checkouts (usually `../hashlib`,
   `../convertlib`) and list their commits since their last tag:
   ```sh
   git -C ../hashlib log --oneline "$(git -C ../hashlib describe --tags --abbrev=0)..HEAD"
   ```
   If this release needs an unreleased upstream change, the chain ships first
   (convertlib → hashlib → cipherlib, each with its own `release` skill), then
   bump `hashlib: ^A.B.C` here and `dart pub get`. Confirm with the maintainer
   before touching a sibling repo. Otherwise leave the `hashlib:` constraint
   alone unless asked.
1. **Preflight** (`preflight` skill with the `release` argument). Everything
   green.
2. **Propose the version.** Read what changed since the last tag:
   ```sh
   last=$(git describe --tags --abbrev=0)
   git log --oneline $last..HEAD
   git diff --stat $last..HEAD -- lib/
   ```
   Pre-1.0 semver as practiced here: a breaking change or new API bumps the
   **minor** (0.7.x → 0.8.0); fixes, docs and perf bump the **patch**.
3. **CHANGELOG:** rename `# _next_` to `# X.Y.Z`. If there is no `# _next_`,
   write the section from the log above. House style: **H1** `# X.Y.Z`, short
   emoji-prefixed bullets summarizing themes (🌊 🔐 🛠️ ✅ 🐛), not one bullet
   per commit; match the previous two entries' voice. It becomes the release
   notes verbatim.
4. **`pubspec.yaml`:** `version: X.Y.Z`. Update the README install snippet.
5. **Verify and commit:**
   ```sh
   grep '^version:' pubspec.yaml; head -1 CHANGELOG.md   # both say X.Y.Z
   git add CHANGELOG.md pubspec.yaml README.md
   git commit -m "Version X.Y.Z"
   ```
6. **Push and wait for green** before tagging, so a CI failure costs a fix
   commit instead of a burned version:
   ```sh
   git push origin main
   gh run watch "$(gh run list --workflow=test.yml --branch main --limit 1 --json databaseId -q '.[0].databaseId')" --exit-status
   ```
7. **Tag and watch the release:**
   ```sh
   git tag vX.Y.Z && git push origin vX.Y.Z
   gh run watch "$(gh run list --workflow=release.yml --limit 1 --json databaseId -q '.[0].databaseId')" --exit-status
   ```
   - Fails **before** publish → fix on `main` and release a new patch version.
     Don't re-tag.
   - Fails **after** publish → the release is live; fix the leftover (e.g. the
     GitHub release) and say so.
8. **Verify pub.dev** (can take a few minutes):
   ```sh
   curl -s https://pub.dev/api/packages/cipherlib | python -c "import json,sys; print(json.load(sys.stdin)['latest']['version'])"
   ```

cipherlib is the top of the family: nothing downstream needs a bump.

## Report

Released version, both workflow run URLs and statuses, the pub.dev latest
version, and which upstream releases (if any) preceded it.
