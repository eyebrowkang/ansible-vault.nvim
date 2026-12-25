# Releasing

The GitHub Release body comes from the reviewed section of `CHANGELOG.md`
on the tagged commit. [git-cliff](https://git-cliff.org) drafts that section
locally. The Release workflow never commits or pushes changes.

## Prepare the notes

Start with a clean, up-to-date `main` and fetch tags from `origin`. Choose a
new `v`-prefixed SemVer tag. For example, replace `v1.2.3` below with your tag.

```sh
VERSION=v1.2.3
make check-version VERSION="$VERSION"
git tag -l "$VERSION"
```

Stop if the tag exists. Never reuse or move a release tag. The Python 3
validator accepts prereleases and build metadata such as `v1.2.3-rc.1+build.07`.
Numeric version and prerelease components cannot have leading zeroes.

```sh
make changelog VERSION="$VERSION"
```

This prepends a draft and refuses duplicate versions. Review the diff and
curate the entry. Group related changes, remove superseded work and describe
what users need to do. Keep the generated `##` heading, including the version
without `v` and the tag URL with `v`.

Follow [the compatibility policy](DESIGN.md#compatibility). Document breaking
changes even during 0.x. Include deprecation warnings, minimum Neovim changes
and the impact of any security fixes.

## Verify before tagging

```sh
make release-notes VERSION="$VERSION"
make check
```

The preview prints the exact body without the version heading. It requires
one matching heading and a nonempty body. Fix any errors before tagging.

`make check` runs lint (including help tags), command tests, real Ansible
tests and the crash leak test. Lint needs [StyLua](https://github.com/JohnnyMorganz/StyLua)
and [luacheck](https://github.com/lunarmodules/luacheck) on PATH. CI pins the
StyLua version in [ci.yml](.github/workflows/ci.yml).

Run `make helptags` after changing help tags and commit `doc/tags`.

The real and leak suites use `uv`, the Python version in `.python-version`
and `tests/requirements.txt`. The suites use private home and XDG directories
and clear inherited `ANSIBLE_*` settings. If an ancestor of the test directory
contains an Ansible config, set `TMPDIR` outside that tree. Use a host without
`/etc/ansible/ansible.cfg`.

Commit the reviewed changelog and get it onto `main`. Wait for **CI** to
pass on the exact commit you intend to tag.

## CI and automatic retries

[CI](.github/workflows/ci.yml) runs on pushes and pull requests to `main`
and on manual dispatch. A newer run for the same ref cancels the previous
one. Pull requests also have a title check.

After lint on Ubuntu, Ubuntu and macOS run command tests, real Ansible tests
and the crash leak test on stable Neovim. Ubuntu also runs command tests
on nightly and on the oldest supported version. When `MIN_NVIM_VERSION`
changes, change that version in the workflow too. A nightly failure alone
does not block CI.

[Rerun CI](.github/workflows/rerun-ci.yml) checks **failed CI runs** on
attempts 1 through 3. It ignores successful, skipped and nightly jobs.
If at least one job remains and **every** remaining job has an annotation
containing `was not acquired by Runner`, it requests `gh run rerun --failed`
for that run. This can happen when no macOS runner is available. There are
at most three automatic retries (four attempts including the original).

Cancelled runs, other failures and the Release workflow get no automatic
retry. Inspect the jobs and annotations. For a transient failure, use
`gh run rerun RUN_ID --failed` with the numeric run ID.

## Tag and publish

Check that HEAD is the verified `main` commit. Create an annotated tag and
push that tag to `origin`.

```sh
git tag -a "$VERSION" -m "$VERSION"
git push origin "$VERSION"
```

A push matching `v[0-9]+.[0-9]+.[0-9]+*` triggers
[Release](.github/workflows/release.yml) on Ubuntu. The verify job checks
the tag and notes, then runs `make check` on stable Neovim. The release job
validates the tag again, extracts the body to a temporary file, checks that
it is nonempty and publishes with the tag as the title. A tag with a prerelease
part, such as `v1.2.3-rc.1`, is published as a prerelease and does not become
the latest release.

Inspect the published tag and Markdown. Investigate failures before deciding
whether another release is needed.

## Pull request titles and the draft

Use a Conventional Commit title such as `fix: keep the vault label on save`.
CI accepts these types, an optional scope (`[a-z0-9._/-]+` in parentheses),
an optional `!`, then a colon, a space and a subject.

```text
feat fix perf refactor docs test ci build chore style revert
```

Use `!` or a `BREAKING CHANGE:` footer for incompatible changes.
[cliff.toml](cliff.toml) keeps breaking changes and filters most internal
`style`, `refactor`, `test`, `ci`, `build` and `chore` commits. Review omissions
as well as the generated entries.

Squash a pull request into one release-note entry using its title as the
subject. Rebase when individual commits make useful entries. Avoid generic
merge subjects.
