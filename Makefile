.PHONY: all check helptags check-helptags test test-env test-real test-leak lint format changelog release-notes check-version

all: lint test

check: lint test test-real test-leak

test test-real: SHELL := /bin/bash

test:
	source tests/test_env.sh && nvim --headless -u NONE -l tests/run.lua

# Reuse the environment, but apply the same test baseline on every machine.
test-env: .python-version tests/requirements.txt
	@if [ ! -e .venv ]; then uv venv --python "$$(tr -d '\r\n' < .python-version)" .venv; fi
	@test -x .venv/bin/python || { printf '%s\n' '.venv is not a usable Python environment; move it aside and retry.' >&2; exit 1; }
	@.venv/bin/python -c 'import pathlib, platform, sys; expected = pathlib.Path(".python-version").read_text().strip(); sys.exit(0 if platform.python_version() == expected else "Test Python must be " + expected + "; move .venv aside and rerun make test-env.")'
	uv pip install --python .venv/bin/python -r tests/requirements.txt

test-real: test-env
	source tests/test_env.sh && nvim --headless -u NONE -l tests/real_smoke.lua

# Kills Neovim with decrypted content and checks for unintended disk copies.
test-leak: test-env
	ANSIBLE_VAULT_NVIM_REAL_BIN="$(CURDIR)/.venv/bin/ansible-vault" tests/crash_leak.sh

lint: check-helptags
	stylua --check .
	luacheck lua/ plugin/ tests/

# `doc/tags` is generated, but it is committed: without it `:help ansible-vault`
# fails outright, and a plugin manager is the only thing that would otherwise
# build it. Anyone who clones into 'packpath' has no manager to do that.
HELPTAGS = nvim --headless -u NONE -i NONE -c 'helptags .' -c 'if v:errmsg != "" | cquit | endif' -c q

helptags:
	cd doc && $(HELPTAGS)

# Regenerate into a scratch copy and compare, so an edit that adds or removes a
# help tag cannot leave the committed file behind.
check-helptags:
	@set -e; tmp=$$(mktemp -d); \
	  trap 'rm -rf "$$tmp"' EXIT; \
	  cp doc/*.txt "$$tmp/"; \
	  (cd "$$tmp" && $(HELPTAGS)); \
	  if ! diff -q "$$tmp/tags" doc/tags; then \
	    printf '%s\n' 'doc/tags is missing or out of date; run: make helptags' >&2; exit 1; \
	  fi

format:
	stylua .

# Keep a supplied tag literal, including any Make syntax, until validation.
override VERSION := $(value VERSION)
export VERSION
VERSION_NAME = $(VERSION:v%=%)

check-version:
	@python3 tools/check-version.py

# git-cliff creates a draft. Curate, review and commit it before creating the tag.
changelog: check-version
	@if grep -Fq '## [$(VERSION_NAME)]' CHANGELOG.md; then printf '%s\n' 'This version is already in CHANGELOG.md; review its existing entry.' >&2; exit 1; fi
	git-cliff --config cliff.toml --unreleased --tag "$(VERSION)" --prepend CHANGELOG.md

# Print the curated body for one release. GitHub supplies the release title.
release-notes: check-version
	@awk -v heading="## [$(VERSION_NAME)](https://github.com/eyebrowkang/ansible-vault.nvim/releases/tag/$(VERSION)) - " -f tools/release-notes.awk CHANGELOG.md
