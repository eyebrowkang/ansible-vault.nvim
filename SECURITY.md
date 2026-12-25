# Security policy

## Report a vulnerability

Please report it privately with
[Report a vulnerability](https://github.com/eyebrowkang/ansible-vault.nvim/security/advisories/new)
on GitHub. Do not open a public issue or pull request for it.

Include the following.

- The plugin version or commit, and the versions of Neovim, Ansible and the
  operating system
- What you did, what you expected and what happened
- The effect, for example which text reaches which file

Make up the passwords and vault files in your report. Never send real ones.

## Supported versions

Fixes go into the latest release. There are no updates for older releases.

## What to report

Report anything that exposes decrypted text or a password, runs a command or
weakens a vault in a way the help does not describe. Examples are plaintext left
in a swap, undo or temporary file, and a password shown in a message.

`:help ansible-vault-security` lists the known limits, and
`:help ansible-vault-trust` explains why a project can run its password scripts.
If one of these limits is worse than described, report that too.

Report problems in `ansible-vault` itself to the
[Ansible project](https://github.com/ansible/ansible/security/policy).
