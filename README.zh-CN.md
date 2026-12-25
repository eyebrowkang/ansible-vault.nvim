# ansible-vault.nvim

在 Neovim 中新建、查看、编辑、加密和解密 Ansible Vault 文件，或更换密码。
也可以单独处理 YAML 中的一个 `!vault` 值。

[English](README.md) · [完整帮助](doc/ansible-vault.txt)

## 安装

需要 **Neovim 0.12 或更高版本**。请[安装 Ansible](https://docs.ansible.com/ansible/latest/installation_guide/intro_installation.html)，
确保能在 PATH 中找到 `ansible-vault`。指定其他可执行文件的方法见
`:help ansible-vault-config-ansible_vault_path`。

如果 [lazy.nvim](https://github.com/folke/lazy.nvim) 导入了 `plugins` 模块，
在 Neovim 配置目录的 `lua/plugins/ansible-vault.lua` 中写入以下内容。

```lua
return { "eyebrowkang/ansible-vault.nvim", lazy = false }
```

加上 `version = "*"` 则只安装发布版本，不跟随开发分支。
重启 Neovim 即可使用全部六个命令，无需调用 `setup()`。
在目标文件中运行 `:checkhealth ansible-vault` 可检查可执行文件、配置和密码来源。
检查不会运行密码脚本。

**在别人的项目里使用前**，请先看 `:help ansible-vault-trust`。即使指定了自己的
密码文件，插件命令也可能以你的权限运行项目目录或上级目录的配置里指定的密码脚本。

## 编辑时保持文件加密

1. 打开加密文件，确认没有未保存的改动，执行 `:VaultEdit`。
2. 在独立缓冲区中编辑，用 `:w` 加密并保存到原文件。如果打开时手动输入了密码，
   保存时要再输入一次相同的密码。
3. 保存成功后会回到密文。继续编辑请再次执行 `:VaultEdit`。如果保存失败，
   保留编辑缓冲区，查看 `:help ansible-vault-troubleshooting`。

只改**一个 YAML 值**时，把光标移到对应的 `!vault` 块内，执行 `:VaultEdit`。
**要保存两次。** 在分屏中第一次执行 `:w`，将值加密后写回源缓冲区。
回到源缓冲区再执行一次 `:w`，才会保存 YAML 文件。

| 目标 | 操作 |
| --- | --- |
| 查看文件或单个值 | 执行 `:VaultView`，按 `q` 关闭 |
| 新建加密文件 | 执行 `:VaultCreate vault.yml`，输入内容后用 `:w` 保存 |
| 加密整个缓冲区 | 执行 `:VaultEncrypt`，等成功提示出现后用 `:w` 保存 |
| 加密一个值 | 在 `password: secret` 上执行 `:.VaultEncrypt`，或选中一个完整标量，执行 `:'<,'>VaultEncrypt`。等成功提示出现后用 `:w` 保存 |
| 保存明文 | 执行 `:VaultDecrypt`，再用 `:w` **写入明文** |
| 更换密码 | `:VaultRekey --new-vault-id prod@prompt` 会把标签设为 `prod`。整文件操作立即保存，单个值则需要自行保存源 YAML |

**不带范围的 `:VaultEncrypt` 总是加密整个缓冲区。** 目标选择见
`:help ansible-vault-scope`，选区写法见 `:help ansible-vault-yaml`，
命令参数见 `:help ansible-vault-command-args`。

## 密码

没有配置凭据来源时，插件会提示输入密码。密码不会缓存。
想在本次查看时只用手动输入的密码，可执行 `:VaultView --ask-vault-password`。
用 lazy.nvim 时，要使用已有的密码文件，在插件的配置表里加上 `opts`。

```lua
return {
  "eyebrowkang/ansible-vault.nvim",
  lazy = false,
  opts = { password_files = "~/.ansible/vault-pass" },
}
```

lazy.nvim 会把 `opts` 传给 `setup()`。不用 lazy.nvim 时，用同样的选项调用
`require("ansible-vault").setup({ … })`。

插件也读取 Ansible 环境变量和 `ansible.cfg`。优先级见
`:help ansible-vault-passwords`，多个身份的配置见
`:help ansible-vault-config-vault_ids`。

## 可选快捷键

插件不设置全局快捷键。更多示例见 `:help ansible-vault-keymaps`。

```lua
vim.keymap.set("n", "<leader>vE", "<cmd>VaultEdit<cr>")
vim.keymap.set("n", "<leader>vv", "<cmd>VaultView<cr>")
vim.keymap.set("x", "<leader>ve", ":VaultEncrypt<cr>", { silent = true })
```

## 处理机密内容前

- 解密后保存会沿用文件原有权限，其他用户可能因此读到明文；自动写入也会触发保存。
  需要保持文件加密时用 Edit 或 View。详见 `:help ansible-vault-permissions`。
- 加密后，备份可能保留原来的明文。保存前请看 `:help ansible-vault-backup`。
- 受保护的缓冲区禁用交换文件和持久撤销。寄存器、ShaDa、剪贴板和其他插件仍可能留下
  机密内容。请停止录制宏，用 `nvim -i NONE` 启动以免把历史和寄存器写入 ShaDa。
  详见 `:help ansible-vault-shada`。
- 请保持写入相关的自动命令启用。即使在 View 中，`:noautocmd w other-file` 也可能
  导出明文。保护范围见 `:help ansible-vault-security`。

0.x 阶段命令、配置和行为仍可能变化。从 1.0.0 起遵循[语义化版本约定](DESIGN.md#compatibility)。

[报告安全漏洞](SECURITY.md) · [MIT 许可](LICENSE)
