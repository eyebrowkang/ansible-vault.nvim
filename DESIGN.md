# Design notes

This file records decisions for people **changing** the plugin. `RELEASING.md`
covers release mechanics. `README.md`, `README.zh-CN.md` and
`doc/ansible-vault.txt` are written for people **using** the plugin: they describe
behaviour and never justify it. Keep that split — reasoning belongs in this file
or in a comment next to the code it explains.

The code already says what the plugin does, and this file does not repeat it.
What it records is what the code cannot: the order in which goals win, what is
deliberately absent, and the rules that have to survive a refactor.

## The priority order

1. **Privacy.** No plaintext copy the user did not ask for.
2. **The core `ansible-vault` capabilities**, for whole files and for inline
   YAML `!vault` values alike.
3. **Keep the scope to those two lifecycles.**

Privacy wins when these goals conflict. Stop if the buffer cannot be
hardened or an interactive password cannot reach the child safely. A refused
operation is recoverable. A leaked secret may be impossible to recall.

## What privacy means here

The threat is a copy **nobody asked for** — a swap file, a persistent undo
file, a backup, an editor temporary file, crash residue, a password on disk.

It is **not** a plaintext file the user deliberately wrote. `:VaultDecrypt`
followed by `:w` saves plaintext on purpose. An earlier design had that write
silently re-encrypt, and it was rejected: it made a command mean something
other than its name. A verb that lies is worse for security than an honest
plaintext save, because the user can reason about the second and not about the
first.

So the question when hardening anything is not "could plaintext reach the disk
here?" but "did the user ask for this copy?". Never answer the first question
by overriding a save that answers the second.

### Rules that must survive a refactor

How each of these works is explained where it is implemented, mostly in
`secure.lua` and `plaintext.lua`. What those comments cannot tell you is that
every rule below is standing on a bug that already happened. They are
invariants, not preferences.

- Global options are **warned about, never changed**. `'shada'`, `'backup'`,
  `'patchmode'`, `'writebackup'`, `'autowrite'` and `'autowriteall'` are the
  user's; `:checkhealth` reports the risk. Do not "fix" this by mutating globals.
- Never write a **collected password** to a file. The helper script contains
  no secret. If installing it fails, that source is unavailable. A file
  "removed on exit" would still survive a crash.
- Ciphertext is written **only with the chosen credential**. Reading may fall
  back to the project's other identities, because a wrong password simply fails
  to open the vault. A write that falls back succeeds, and leaves the user with
  a file the password they named does not open. Never fall back after
  `--ask-vault-password` or when Edit asks under `ask_vault_pass`. Fallback
  would hide a typo.
- Encrypt and Create settle **the label first, then its password**: the
  identity carrying that label, wherever the label came from. A command naming
  a source restricts the search to that selection. Otherwise look in the plugin
  settings before the project. Put a label on a source without one only when no
  identity carries it, and never when the project asked for the label. A label
  on another password locks out everyone who has the right one. Try a
  remembered label before the project default for the same reason. A prompt can
  ask for any label explicitly.
- Encrypt after Decrypt **keeps the password that opened the vault**, once the
  label is settled and is the one it had, or nothing names one. Two sources can
  carry the same label or none, and the user's own would lock out the project.
  Remember only the name of the source, in memory. If it is gone from the
  configuration or cannot be read, the rule above decides and the message says
  so.
- Keep project password scripts out of the `ansible-vault` child. It passes
  its environment, including typed passwords, to programs it starts. Run
  external password scripts separately and give Ansible only password files
  and the plugin's own helpers. Use an empty config for the child, forward
  the supported settings and reject malformed or duplicate config entries
  instead of guessing which credentials apply.
- Diagnostics may identify paths, keys and labels. Never log plaintext,
  passwords, script output or Ansible stdout. Report at most one line of
  Ansible stderr. Drop it if it contains a password passed through the
  environment. Even the gaps left by redaction could reveal a short secret.
- Edit **keeps the key and label** the vault had. Changing a value is no request
  to change who can read it, so defaults do not apply; only an argument on that
  command does.
- No history tracking, sidecar metadata or database remembering that a file
  used to be a vault. A plaintext file the user saved and reopens later is
  just a file, and treating it as anything else re-introduces the copy this
  plugin exists to avoid.
- Keep inline labels, and the source of the password, **in memory only**.
  Follow the value by its lines and check its key. Reuse them, or the fact that
  it had no label, only for a value that is certainly the same one.
  Otherwise name the label to the user and do not apply it. Identical keys and
  keyless values give us no way to detect a swap of text in place.
- Write-to-shell commands and filters bypass the file write guards. They
  are explicit instructions from the user, like yanking with `'shada'` on.
  Document this limit.
- `make test-leak` is the regression guard, and a leak test that has never
  failed is not known to work. If you change it, first confirm it still fails
  against a deliberately broken build, and keep it distinguishing the
  plaintext the user asked for from copies they did not.

## Scope: capability, not CLI parity

The native `ansible-vault` subcommands define the **capabilities** that must
work. They do not define the command surface; this plugin is not a front-end
for the binary.

Implement `create`, `edit` and `view` in Neovim. This keeps plaintext in
editor buffers without handing it to a pager or a temporary editing file.

Both lifecycles are first class. A change that works for whole files but not
for inline values, or the reverse, is half a change.

### Path expansion and working directories

A path can come from a project's `ansible.cfg`, so expansion must not execute
commands. Support home and environment expansion and the documented
filename and config placeholders. Resolve relative paths in `ansible.cfg`
from its directory and other relative paths from Neovim's working directory.
An unresolved path can silently name another file in the child process.

### Argument completion reads, it never resolves

Completing a vault id label means reading the labels a project has already
named: the header on the buffer's own ciphertext, `setup()`, and Ansible's own
configuration. The v0.2.0 cut-down dropped this and it is deliberately back —
an `--encrypt-vault-id` typo can be silent, because a password file has no label
of its own and the vault simply records the misspelt one.

What completion must never do is *resolve*: no child process, no password, no
prompt, nothing that reaches a secret. It runs on a keystroke, and a label is a
name the user already wrote down somewhere. The same rule is why the source
half of a `label@source` offers paths and prompt names without checking
whether a source opens anything.

Suggestions are not a vocabulary. A label nobody has used yet completes to
nothing and is still valid to type.

### Deliberate exclusions

These features remain out of scope across releases. Reconsider one only if
it becomes necessary to complete a whole-file or inline operation.

- A statusline integration, or any buffer variable published to support one.
- A public Lua API beyond `setup()`. `require("ansible-vault")` exports
  `setup` and nothing else; the six commands are the interface. An API that
  lets other code decrypt without the user asking for it is surface this
  plugin cannot stand behind.
- An event protocol announcing which secret was operated on.
- File pickers, vault-file scanners, and git or diff integration.
- Batch operations across multiple files.

## Compatibility

During 0.x, document current behaviour without migration guarantees or
compatibility shims. Report unknown options as errors.

From 1.0.0, follow Semantic Versioning. The stable interface covers the six
command names, ranges, `!` semantics and arguments, what each command and its
`:write` save and where, `setup()` options and defaults, credential and label
selection order, and the Ansible Vault file format we write.

Exact messages, buffer name formats, `b:` variables, anything other than
`setup` in `require("ansible-vault")`, autocommand group names and completion
order are internal.

- Warn about an option or argument removal or rename in a minor release.
  Keep the old spelling until the next major release.
- Raise the minimum Neovim version in a minor release. Announce it in the
  release notes so users on older Neovim can pin the preceding release.
- Security fixes may change behaviour outside these rules. Describe the
  change and its impact in the release notes.

Support Neovim from `MIN_NVIM_VERSION` in `config.lua` (currently 0.12).
Use APIs available at that minimum. Keep platform guards where needed.

## Tests

What the suites are and how they differ is described in their own headers.
Two conventions are not visible there:

- Assert what a user would notice — a write refused, a file left alone, an
  operation that still works afterwards — rather than internal fields, session
  objects or autocmd counts. A test bound to internals blocks refactors it was
  never about, and it can keep passing while the behaviour it was meant to
  protect breaks.
- Cover ordinary use and the mistakes that come with it. Exhaustive
  combinations of injected failures cost more to maintain than they ever find.
