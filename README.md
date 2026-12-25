# ansible-vault.nvim

Create, view, edit, encrypt, decrypt and rekey Ansible Vault files in Neovim.
You can also work on one YAML `!vault` value at a time.

[简体中文](README.zh-CN.md) · [Full help](doc/ansible-vault.txt)

## Install

Use **Neovim 0.12 or newer** and [install Ansible](https://docs.ansible.com/ansible/latest/installation_guide/intro_installation.html)
with `ansible-vault` on PATH. For another executable see
`:help ansible-vault-config-ansible_vault_path`.

If [lazy.nvim](https://github.com/folke/lazy.nvim) imports `plugins`, put
this in `lua/plugins/ansible-vault.lua` under your Neovim config directory.

```lua
return { "eyebrowkang/ansible-vault.nvim", lazy = false }
```

Add `version = "*"` to follow tagged releases instead of the development branch.
Restart Neovim. All six commands work without `setup()`.
Run `:checkhealth ansible-vault` from the target file to check the executable,
configuration and password sources. This check runs no password scripts.

**Working in someone else's project?** Vault commands can run password
scripts from a project or parent directory with your permissions, even
when you supply your own password file. Check `:help ansible-vault-trust`
before using them.

## Edit a vault without saving plaintext

1. Open an encrypted file with no unsaved changes and run `:VaultEdit`.
2. Edit in the separate buffer. Run `:w` to encrypt and save to the original
   file. If you typed a password to open it, type it again to save.
3. A successful save returns you to the ciphertext. Run `:VaultEdit` again
   to make more changes. If saving fails, keep the edit open and see
   `:help ansible-vault-troubleshooting`.

For **one YAML value**, put the cursor inside its `!vault` block and run
`:VaultEdit`. **Write twice.** The first `:w` in the split encrypts the value
back into the source buffer. The second `:w` saves the YAML file.

| To… | Run |
| --- | --- |
| Read a file or value | `:VaultView`, then `q` to close |
| Create an encrypted file | `:VaultCreate vault.yml`, enter text, then `:w` |
| Encrypt the whole buffer | `:VaultEncrypt`, wait for success, then `:w` |
| Encrypt one value | `:.VaultEncrypt` on `password: secret`, or select the complete scalar and run `:'<,'>VaultEncrypt`. Wait for success, then `:w` |
| Save plaintext | `:VaultDecrypt`, then `:w` **writes plaintext** |
| Rotate a password | `:VaultRekey --new-vault-id prod@prompt` sets the label to `prod`. It saves a whole file immediately. For one value, save the source YAML yourself |

**Without a range, `:VaultEncrypt` always encrypts the whole buffer.**
See `:help ansible-vault-scope` for targeting, `:help ansible-vault-yaml`
for selections and `:help ansible-vault-command-args` for flags.

## Passwords

With no credential source the plugin prompts you. Passwords are never cached.
To request a prompt for one read, use `:VaultView --ask-vault-password`.
To use an existing password file with lazy.nvim, add `opts` to the plugin's
table.

```lua
return {
  "eyebrowkang/ansible-vault.nvim",
  lazy = false,
  opts = { password_files = "~/.ansible/vault-pass" },
}
```

lazy.nvim passes `opts` to `setup()`. Without lazy.nvim, call
`require("ansible-vault").setup({ … })` with the same options.

The plugin also reads Ansible environment variables and `ansible.cfg`.
See `:help ansible-vault-passwords` for precedence and
`:help ansible-vault-config-vault_ids` for multiple identities.

## Optional keymaps

No global mappings are installed. More examples are in `:help ansible-vault-keymaps`.

```lua
vim.keymap.set("n", "<leader>vE", "<cmd>VaultEdit<cr>")
vim.keymap.set("n", "<leader>vv", "<cmd>VaultView<cr>")
vim.keymap.set("x", "<leader>ve", ":VaultEncrypt<cr>", { silent = true })
```

## Before handling secrets

- After Decrypt, saving keeps the file's existing permissions, so other users
  may be able to read the plaintext. Automatic writes can save it too. Use Edit
  or View to keep the file encrypted. See `:help ansible-vault-permissions`.
- After Encrypt, backups can retain the old plaintext. Check
  `:help ansible-vault-backup` before saving.
- Protected buffers disable swap and persistent undo. Registers, ShaDa,
  the clipboard and other plugins can still keep secrets. Stop recording
  macros and start with `nvim -i NONE` to keep history and registers out of
  ShaDa. See `:help ansible-vault-shada`.
- Keep write autocommands enabled. `:noautocmd w other-file` can export
  plaintext even from View. See `:help ansible-vault-security` for limits.

Commands, configuration and behaviour may change during 0.x. From 1.0.0
the plugin follows [Semantic Versioning](DESIGN.md#compatibility).

[Report a vulnerability](SECURITY.md) · [MIT license](LICENSE)
