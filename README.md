# ansible-vault.nvim

Encrypt, decrypt, view, edit and rekey Ansible Vault files and inline YAML
`!vault` values in Neovim. Create new encrypted files without leaving the editor.

中文文档: [README.zh-CN.md](README.zh-CN.md)

## Installation

- **Neovim 0.12**. Other versions are not guaranteed to work.
- **Ansible**, with `ansible-vault` on `PATH`. See the
  [official installation guide](https://docs.ansible.com/ansible/latest/installation_guide/intro_installation.html).
  If needed, set `ansible_vault_path` below.

With [lazy.nvim](https://github.com/folke/lazy.nvim):

```lua
{ "eyebrowkang/ansible-vault.nvim" }
```

With packer.nvim:

```lua
use { "eyebrowkang/ansible-vault.nvim" }
```

`setup()` is optional. All six commands are available once the plugin is loaded;
you do not need a password file to get started.

Before v1.0.0, commands, configuration and behaviour may change without
compatibility or migration guarantees.

## Quick start

Open an encrypted file and run:

```vim
:VaultEdit
```

With no credentials configured, enter the vault password when prompted. Edit in
the separate buffer, then `:w` to encrypt and save to the original file. A
successful write ends the protected editing session and returns to the refreshed
ciphertext buffer; run `:VaultEdit` again for another plaintext edit. Passwords
are not cached, so type the same password again to save. If it does not open the
original file, nothing is written and you can retry. `:wq` and `:x` wait for
the real save result and close only after success.

**Want plaintext on disk instead?** Use `:VaultDecrypt`, then `:w`.
That write saves **plaintext**, without re-encryption, another password prompt
or an extra confirmation.

## Commands and saving

| Command | Whole file | Inline YAML value |
|---------|------------|-------------------|
| `:VaultCreate[!] {file}` | Open an empty protected buffer; a successful `:w` encrypts to the chosen file, disposes it, and shows ciphertext | Not applicable |
| `:VaultEncrypt` | Encrypt the entire buffer; after the success message, `:w` to save | With `[range]`, encrypt one value; after the success message, save the source YAML |
| `:VaultDecrypt` | Replace ciphertext with plaintext; `:w` saves plaintext | Replace one `!vault` block with plaintext; `:w` saves the YAML as shown |
| `:VaultView` | Read-only floating view; writing is refused | Read-only view of one value; writing is refused |
| `:VaultEdit` | Separate protected buffer; a successful `:w` encrypts to the original file, disposes it, and returns to refreshed ciphertext | Separate protected buffer; a successful `:w` encrypts back into the source buffer **only**, disposes it, and returns there |
| `:VaultRekey` | Change credentials and save new ciphertext to the file | Change credentials for one block; then save the source YAML |

Create and Edit buffers are **unlisted**: they are named `ansible-vault://…` and
would otherwise show up beside the file they came from under the same name. They
last until the save that ends the session, or until you close their last window
without unsaved changes. A buffer with unsaved changes is kept: run the same
command again to return to it, or use `<C-^>` or `:ls!`.

Create and whole-file Edit save to a **fixed target**. They do not allow
`:w other-file` or `:saveas` to choose a different file. Inline Edit opens the
value in a split and never saves the source file: its successful protected save
closes that split and returns to the source buffer, where you run a separate
normal `:w` yourself. View refuses all writes. Close it with `q`, `<Esc>`, `:q`
or `:close`.

A successful Create or Edit save ends its protected editing session. Failed
saves keep the protected buffer open and retain your changes for retry.
Whole-file Edit and Rekey require an encrypted file with no unsaved buffer
changes; `:wq` and `:x` wait for the save to finish. With unsaved changes in an
inline Edit, `:wqa` and `:xa` are refused: use `:w` there first, then `:wqa`.

If another program changed the file after you opened it, for example `git pull`:

- After Decrypt, `:w` is refused, whether the change came before or after the
  decryption. Review it, then use `:w!` only to overwrite it.
- Whole-file Edit does not open; reload the file with `:edit` first.
- After inline Edit, saving the source YAML is an ordinary Neovim `:w`: it asks
  first if the file's modification time has changed.

### Choosing the target

- Create takes one filename. Use `:VaultCreate %:h/new.yml` to create a vault
  beside the current file.
- **Without a range, Encrypt always encrypts the entire buffer**, even after
  decrypting an inline value.
- For Decrypt, View, Edit and Rekey, select one complete inline block.
  A partial selection reports the lines to select.
  Without a range, a vault header on line 1 selects the whole file. If there is no
  header there, the command uses the `!vault` block under the cursor.
- A previous visual selection is not reused by a later normal-mode command.

To encrypt a plain file, run `:VaultEncrypt`, then `:w`. Encryption runs in the
background, and writes are refused until it has finished. To create a new vault:

```vim
:VaultCreate group_vars/prod/vault.yml
```

The file is not created until the first successful `:w`, which closes the Create
scratch and opens the new ciphertext file. `:VaultCreate!` allows replacing an
existing file, but not a path already open in another buffer.

### Inline YAML

Encrypt the current line or a visual selection:

```vim
:.VaultEncrypt
:'<,'>VaultEncrypt
```

For example, `password: secret` becomes:

```yaml
password: !vault |
  $ANSIBLE_VAULT;1.1;AES256
  3132333435...
```

Select exactly one complete scalar. Leave out its parent and neighbouring
entries. If the value starts on the line below `key:`, start your selection
there. An anchor after `key:` is fine. Remove any tag such as `!!str` there
before encrypting. For values inside `{...}` or `[...]`, rewrite the collection
in block style first.

For multiline plaintext, use a literal `|` block and select the line with `|`
and the entire block body.

```yaml
service:
  "private key": |-
    first line
    second line
```

Here, select `"private key"` and the two lines below it. In a `|+` block, select
the blank lines at the end too. If you start inside a value, even on a line
that looks like `key: value`, VaultEncrypt reports where the value begins and
leaves the buffer unchanged.

Quoted keys, indentation, list items and value content are preserved, including
meaningful whitespace and newlines. Use `key: ""` for an empty string.
Decrypt normally keeps multiline values in a literal block, including before
a blank line. It uses double quotes when a block would change the value.

Trailing comments stay on the encrypted header through Encrypt, Edit and
Rekey, as in `key: !vault | # note`. Decrypt puts the comment after the value
or the literal block indicator.

To View, Decrypt, Edit or Rekey a value, put the cursor anywhere inside its
`!vault` block, or select the complete block. Keyless blocks, including list
items, also support all four commands.

After inline Decrypt, `:w` saves the plaintext value alongside any still-encrypted
values. To encrypt just that value again, select its complete scalar and use
`[range]VaultEncrypt` — not a range-less `:VaultEncrypt`.

While a value is open in inline Edit, you can save the source YAML, change other
parts of it and edit more values. If the value's own ciphertext was changed or
replaced, for example by `:edit!`, write-back is refused, and `:w!` cannot
override this. Your edit is kept; see `:help ansible-vault-troubleshooting` for
recovery steps.

### Rotate a password

Supply one new credential; the old credential comes from the usual sources:

```vim
:VaultRekey --new-vault-password-file ~/.ansible/new-pass
:VaultRekey --new-vault-id prod@~/.ansible/new-pass
:VaultRekey --new-vault-id prod@prompt
```

These two new-credential flags are mutually exclusive. A new password file keeps
the existing vault label by default; `--new-vault-id` can choose a new label. With
`prompt` as the source you type the new password, twice, after the old one if that
is typed too. Rekey does not accept `--encrypt-vault-id`. Whole-file Rekey saves
the file immediately, and needs `:VaultRekey!` if it is read-only; inline Rekey
changes only the source buffer and leaves you to save it.

## Passwords and configuration

Choose whichever of these three paths fits your setup.

### 1. Enter a password when prompted

No `setup()` or password file is needed. With no credential source available,
the plugin prompts for a password. To request a prompt for a particular command:

```vim
:VaultDecrypt --ask-vault-password
```

Only the typed password is then used: a wrong one fails, even if the project has
one that works.

Passwords are not cached. A new password, as for Encrypt or Create, is typed
twice. One that opens a vault is typed once, and Edit asks for it again on each
save. Saving after Encrypt or Decrypt does not need a password. See
`:help ansible-vault-typed-passwords`.

### 2. Use existing password files or vault IDs

```lua
require("ansible-vault").setup({
  password_files = "~/.ansible/vault-pass",
})
```

Or, for multiple identities:

```lua
require("ansible-vault").setup({
  vault_ids = { "dev@~/.ansible/dev-pass", "prod@~/.ansible/prod-pass" },
  encrypt_vault_id = "prod",
})
```

Both `password_files` and `vault_ids` accept a string or a list. If both are set,
`password_files` takes precedence. On the command line, `--vault-id` and
`--vault-password-file` cannot be combined. Executable password scripts are
supported, but cannot ask for input. A vault ID whose source is `prompt` or
`prompt_ask_vault_pass`, including one inherited from your Ansible configuration,
is typed in Neovim in the same way, separately for each identity. Encryption asks
only for the identity it encrypts with.

These are the four available settings, all optional:

| Setting | Value | Default |
|---------|-------|---------|
| `ansible_vault_path` | Executable path, e.g. `<env>/bin/ansible-vault` | `nil`: use `PATH` |
| `password_files` | Password file or list of files | `nil` |
| `vault_ids` | `label@source`, or `source` alone, or a list of them | `nil` |
| `encrypt_vault_id` | Identity label to encrypt with | `nil`: see below |

Without `encrypt_vault_id`, the label comes from the header that the file or
inline value had before Decrypt, from Ansible's `vault_encrypt_identity`, or from
the only identity available. If none of these decides between several labels,
encryption is an error. The password is that of the identity with the label, first
from `setup()`, then from your Ansible configuration. If the project asks for a
label that has no password, encryption is an error. See
`:help ansible-vault-vault-id-label`.

`encrypt_vault_id` applies to Encrypt and Create, and labels a vault rekeyed with
`--new-vault-password-file`. **Edit keeps the password and label the vault
already has**; only `:VaultEdit --encrypt-vault-id {label}` changes them. Calling
`setup()` again does not affect Create and Edit buffers that are already open.

Use ASCII labels without `@`, commas or semicolons, and do not start them with
`-`. Encrypting with a non-ASCII label is refused, because Ansible cannot decrypt
the result. Unknown settings, wrong value types and empty credential strings are
errors and leave the current configuration unchanged.

### 3. Use your existing Ansible configuration

You can leave `setup()` out and use `ANSIBLE_*` variables or `ansible.cfg`.
Configuration discovery checks:

1. `$ANSIBLE_CONFIG`: a file, or a directory containing `ansible.cfg` or `.ansible.cfg`.
2. `ansible.cfg` or `.ansible.cfg`, searching upward from the current file
   (the working directory if there is no usable file directory). A file in a
   directory that every user can write to is skipped with a warning.
3. `~/.ansible.cfg`.
4. `/etc/ansible/ansible.cfg`.

Relative paths in the config file start at that file's directory. In command
arguments, `setup()` and `ANSIBLE_*` variables they start at Neovim's working
directory, so prefer absolute or `~` paths there. Environment variables override
the corresponding Ansible settings.

Password scripts named in a project's `ansible.cfg` are run, so use the plugin only
in projects you trust. See `:help ansible-vault-trust`.

Normal credential priority is **command arguments → `setup()` password files →
`setup()` vault IDs → Ansible environment/configuration → interactive prompt**.
Command credentials replace the plugin's configured selection for that operation;
they do not change `setup()`. Without `--ask-vault-password`, decryption can still
fall back to the project's own Ansible credentials. Encryption first chooses a label
and uses only the password for it, as described under `encrypt_vault_id` above. It
stops without writing if that password is unavailable.

**Prompting exception:** `--ask-vault-password` requests interactive input.
An effective `ask_vault_pass = true` / `ANSIBLE_ASK_VAULT_PASS=true` also takes
priority over password files and vault IDs, even those supplied on the command
line, except when encrypting with a label that has its own identity. Disable that
setting if you want to use a file instead.

`<Tab>` completes flags, paths and both halves of a vault ID. It offers the
current vault or inline block's label first, then other project labels.
Press `<Tab>` at the end of the argument or just before its closing quote.
Any following arguments stay in place.
Quote paths with spaces or escape the spaces with backslashes. Only
`--vault-password-file` and `--vault-id` can be repeated.

For the six supported argument types, quoting, label selection and full
precedence details, see `:help ansible-vault-command-args` and
`:help ansible-vault-passwords`.

## Keymaps

No keymaps are set by default. For example:

```lua
vim.keymap.set("n", "<leader>vE", "<cmd>VaultEdit<cr>", { desc = "Vault Edit" })
vim.keymap.set("n", "<leader>vv", "<cmd>VaultView<cr>", { desc = "Vault View" })
-- Use `:` in visual mode to pass the selection as a range.
vim.keymap.set("x", "<leader>ve", ":VaultEncrypt<cr>", { silent = true })
```

More examples: `:help ansible-vault-keymaps`.

## Protection and limits

The plugin protects against **unintended plaintext copies**, not a plaintext
save you request with Decrypt.

- Managed plaintext buffers disable swap files and persistent undo, and their
  saves do not create Neovim backup copies. View/Edit/Create do not create
  plaintext editing files. The plugin does not write interactive passwords to
  files.
- Text you yank, **delete or change** goes into registers, and Neovim saves those
  to its ShaDa file on exit. That includes an old password you replace, and a
  password typed at a prompt while recording a macro. Run `:set shada=` before
  working with secrets to prevent this. See `:help ansible-vault-shada`.
- Plaintext saved after Decrypt keeps the permissions of the encrypted file, for
  example `0644`, where `ansible-vault decrypt` would leave `0600`. If other users
  have access to the machine, run `:!chmod 600 %:S` before decrypting.
- Close Create and Edit windows before saving a session. Restoring one opens an
  empty `ansible-vault://` buffer without protection. See
  `:help ansible-vault-mksession`.
- Protection remains on the current buffer after a plaintext save. A saved
  plaintext file reopened later is an ordinary file, not a protected vault.
- With `'autowrite'` or `'autowriteall'` on, commands such as `:make` and `:!cmd`
  can save the plaintext after Decrypt without a `:w`. To keep the file encrypted,
  use Edit or View instead.
- With `'backup'` on or `'patchmode'` set, the first `:w` after Encrypt can keep
  a copy of the plaintext file it replaces. Encrypt warns about it; run
  `:set nobackup patchmode=` before saving. See `:help ansible-vault-backup`.
- Encrypting a range turns off persistent undo and the swap file, but `:undo`
  still works in memory. After saving, `:edit` restores both and clears the undo
  history. Encrypting the whole buffer clears it at once. See
  `:help ansible-vault-security`.
- Partial writes such as `:1w file` and append writes such as `:w >> file` are
  refused in protected buffers. Edit/Create have fixed targets and View refuses
  writing entirely. After Decrypt, `:w file` saves a plaintext copy.
  `:noautocmd w file` gets around these restrictions and writes plaintext from
  any of these buffers. See `:help ansible-vault-write-restrictions`.
- If Neovim is killed during a save after Decrypt, a plaintext file named
  `.ansible-vault.nvim.*` can stay next to the original. See
  `:help ansible-vault-temporary-files`.
- A save after Decrypt fires `BufWritePre`/`BufWritePost`, so your statusline and
  save hooks see it like any other write. If a `BufWritePre` hook fails, nothing
  is saved. A Create or Edit save does not fire them: it
  writes ciphertext to a different path, and those events would hand the
  decrypted buffer to every formatter and linter listening for them.
- Registers, ShaDa, the clipboard, other plugins (including language servers and
  AI completion), shell commands and terminal recording are outside this
  protection. Global `'shada'`, `'backup'` and `'writebackup'` settings are not
  changed. Neither process memory nor OS swap,
  core dumps or other system-level copies are protected.

## Troubleshooting

Run `:checkhealth ansible-vault` from the file you want to check. The report
names the file or working directory and shows the active credential sources.
It checks Neovim, the executable and password file permissions, and reports
privacy settings and warnings. It does not ask for a password.

- Command missing? Check that your plugin manager has loaded the plugin.
- Executable missing? Install Ansible or set `ansible_vault_path`.
- Wrong password source? Check the health report, `ANSIBLE_CONFIG` and the
  prompting exception above.
- Save refused? Keep the editing buffer open and check for source changes or a
  redirected/partial write. Do not discard edits just to retry.

Full reference and recovery steps: `:help ansible-vault.nvim` and
`:help ansible-vault-troubleshooting`.

## License

MIT
