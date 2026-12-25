# ansible-vault.nvim

在 Neovim 中加密、解密、查看、编辑和轮换 Ansible Vault 文件及 YAML inline
`!vault` 值的密码，也可以直接新建加密文件。

English documentation: [README.md](README.md)

## 安装

- **Neovim 0.12**，其他版本不保证可用。
- **Ansible**，并确保 `ansible-vault` 在 `PATH` 中。安装方法见
  [官方安装指南](https://docs.ansible.com/ansible/latest/installation_guide/intro_installation.html)。
  如有需要，可设置下文的 `ansible_vault_path`。

使用 [lazy.nvim](https://github.com/folke/lazy.nvim)：

```lua
{ "eyebrowkang/ansible-vault.nvim" }
```

使用 packer.nvim：

```lua
use { "eyebrowkang/ansible-vault.nvim" }
```

`setup()` 可选。插件加载后六个命令就可用，不需要先准备密码文件。

在 v1.0.0 之前，命令、配置和行为可能变化，不保证兼容性或提供迁移支持。

## 快速上手

打开一个加密文件，执行：

```vim
:VaultEdit
```

没有配置凭据时，按提示输入 vault 密码。在独立 buffer 中编辑，再用 `:w` 加密保存
到原文件。成功写入会结束受保护的编辑会话，并返回刷新后的密文 buffer；如需再次编辑
明文，请重新执行 `:VaultEdit`。密码不会被缓存，保存时要再输入一次相同的密码；如果它
解不开原文件，就不会写入，可以重试。`:wq` 和 `:x` 会等待实际保存结果，并且只在
成功后关闭。

**想把明文保存到磁盘？** 使用 `:VaultDecrypt`，再 `:w`。
这次写入保存的就是**明文**，不会重新加密、再次询问密码或额外要求确认。

## 命令与保存

| 命令 | 整个文件 | inline YAML 值 |
|------|----------|----------------|
| `:VaultCreate[!] {file}` | 打开空的受保护 buffer；成功 `:w` 加密写入指定文件、销毁该 buffer 并显示密文 | 不适用 |
| `:VaultEncrypt` | 加密整个 buffer，看到成功提示后用 `:w` 保存 | 带 `[range]` 时加密一个值，看到成功提示后保存源 YAML |
| `:VaultDecrypt` | 把密文替换成明文；`:w` 保存明文 | 把一个 `!vault` block 替换成明文；`:w` 按当前所见保存 YAML |
| `:VaultView` | 只读浮窗，禁止写入 | 单个值的只读浮窗，禁止写入 |
| `:VaultEdit` | 独立受保护 buffer；成功 `:w` 加密写回原文件、销毁该 buffer 并返回刷新后的密文 | 独立受保护 buffer；成功 `:w` **只**加密回填到源 buffer、销毁该 buffer 并返回源 buffer |
| `:VaultRekey` | 更换凭据，并把新密文保存到文件 | 更换一个 block 的凭据，然后保存源 YAML |

Create 和 Edit 的 buffer 是 **unlisted** 的：它们名为 `ansible-vault://…`，若列出
就会与来源文件同名并排出现。成功保存会结束会话并销毁 buffer；没有未保存的修改时，
关闭最后一个窗口也会销毁它。有未保存的修改时 buffer 会保留，再次执行同一命令就能
回到它，也可以用 `<C-^>` 或 `:ls!`。

Create 和整文件 Edit 的保存目标**固定**，不能用 `:w other-file` 或 `:saveas`
改写到其他文件。inline Edit 在分屏窗口中打开该值，且不保存源文件：其受保护写入成功后
会关闭该分屏并返回源 buffer，再由你执行普通 `:w`。View 拒绝所有写入。
按 `q`、`<Esc>` 或执行 `:q`、`:close` 即可关闭。

Create 或 Edit 成功保存会结束受保护的编辑会话；失败时 buffer 保持打开并保留修改，
可供重试。整文件 Edit 和 Rekey 要求文件已加密，且 buffer 没有未保存修改；`:wq` 和
`:x` 会等待保存完成。inline Edit 有未保存的修改时，`:wqa` 和 `:xa` 会被拒绝：
先在其中 `:w`，再 `:wqa`。

如果打开文件之后，别的程序改了它（例如 `git pull`）：

- Decrypt 之后，不论改动发生在解密之前还是之后，`:w` 都会被拒绝。请先查看改动，
  确定要覆盖时才用 `:w!`。
- 整文件 Edit 不会打开；请先用 `:edit` 重新载入文件。
- inline Edit 之后，保存源 YAML 用的是 Neovim 普通的 `:w`：文件的修改时间变了，
  它会先询问是否覆盖。

### 选择作用目标

- Create 接受一个文件名。用 `:VaultCreate %:h/new.yml` 在当前文件所在目录新建 vault。
- **不带 range 的 Encrypt 永远加密整个 buffer**，即使刚解密过一个 inline 值。
- Decrypt、View、Edit、Rekey 的 range 应选中一个完整的 inline block，漏选时会提示
  应选的行号。不带 range 时，若第一行有 vault header，就处理整个文件，否则处理
  光标所在的 `!vault` block。
- 之前的视觉选区不会被之后的普通模式命令复用。

加密普通文件，执行 `:VaultEncrypt`，再 `:w`。加密在后台进行，完成之前会拒绝写入。
新建 vault：

```vim
:VaultCreate group_vars/prod/vault.yml
```

第一次成功 `:w` 之前不会创建文件；这次写入会关闭 Create scratch，并打开新的密文
文件。`:VaultCreate!` 允许替换已有文件，但不能使用已在其他 buffer 中打开的路径。

### inline YAML

加密当前行或视觉选区：

```vim
:.VaultEncrypt
:'<,'>VaultEncrypt
```

例如，`password: secret` 会变成：

```yaml
password: !vault |
  $ANSIBLE_VAULT;1.1;AES256
  3132333435...
```

选区必须正好包含一个完整标量，不要选中父级或相邻条目。如果值从 `key:` 的下一行
开始，就从那一行选起。`key:` 后可以有锚点，加密前请移除这里的 `!!str` 等标签。
要加密 `{...}` 或 `[...]` 中的值，先把集合改写成用缩进表示层级的块式写法。

多行明文请用 `|` 字面量块，选中 `|` 所在行和全部正文。

```yaml
service:
  "private key": |-
    first line
    second line
```

这里应选中 `"private key"` 及其下两行。`|+` 块末尾的空行也属于值，要一起选中。
如果从值的中间选起，即使那一行看起来像 `key: value`，VaultEncrypt 也会拒绝加密，
提示这个值从哪一行开始，并保持 buffer 不变。

带引号的 key、缩进、列表项和值的内容会保留，包括有意义的空白和换行。空字符串
请写成 `key: ""`。多行值解密后通常写成字面量块，即使下方有空行也是如此。
如果字面量块会改变内容，解密时会改用双引号。

Encrypt、Edit 和 Rekey 会把行尾注释保留在密文块头上，例如 `key: !vault | # note`。
解密时，注释放回值的末尾或字面量块的 `|` 标记之后。

要 View、Decrypt、Edit 或 Rekey 一个值，把光标放在 `!vault` block 内任意位置，
或选中完整 block。没有 key 的 block（包括列表项）也支持这四个命令。

inline Decrypt 之后，`:w` 会把明文值与仍加密的其他值一起保存。想再次只加密那个
值，请选中它的完整标量并执行 `[range]VaultEncrypt`，不要用不带 range 的
`:VaultEncrypt`。

inline Edit 打开一个值期间，可以保存源 YAML、修改其他位置，也可以同时编辑其他值。
如果这个值本身的密文被改动或替换（例如执行了 `:edit!`），回填会被拒绝，`:w!`
也不能越过。编辑内容会保留，恢复步骤见 `:help ansible-vault-troubleshooting`。

### 轮换密码

指定一种新凭据；旧凭据来自常规来源：

```vim
:VaultRekey --new-vault-password-file ~/.ansible/new-pass
:VaultRekey --new-vault-id prod@~/.ansible/new-pass
:VaultRekey --new-vault-id prod@prompt
```

这两个新凭据参数互斥。使用新密码文件默认保留原有 vault 标签；`--new-vault-id`
可选择新标签。来源写 `prompt` 时手动输入新密码，要输入两遍；如果旧密码也需要输入，
会先问旧密码。Rekey 不接受 `--encrypt-vault-id`。整文件 Rekey 立即保存文件，文件只读时
需要用 `:VaultRekey!`；inline Rekey 只修改源 buffer，由你自行保存。

## 密码与配置

以下三种方式，按需选择。

### 1. 按提示输入密码

不需要 `setup()` 或密码文件。没有可用凭据来源时，插件会提示输入密码。也可以
为某次命令明确要求输入：

```vim
:VaultDecrypt --ask-vault-password
```

这时只使用输入的密码：输错就会失败，即使项目里有可用的密码。

密码不会缓存。新密码（如 Encrypt、Create 所用的）要输入两遍；用来打开 vault 的密码
输入一遍，Edit 每次保存时会再问一遍。Encrypt 或 Decrypt 之后的保存不需要密码。
详见 `:help ansible-vault-typed-passwords`。

### 2. 使用现有密码文件或 vault ID

```lua
require("ansible-vault").setup({
  password_files = "~/.ansible/vault-pass",
})
```

或使用多个身份：

```lua
require("ansible-vault").setup({
  vault_ids = { "dev@~/.ansible/dev-pass", "prod@~/.ansible/prod-pass" },
  encrypt_vault_id = "prod",
})
```

`password_files` 和 `vault_ids` 都接受字符串或列表。同时设置时，
`password_files` 优先。在同一条命令里，`--vault-id` 和 `--vault-password-file` 不能
同时使用。也支持可执行的密码脚本，但脚本不能要求输入。源为
`prompt` 或 `prompt_ask_vault_pass` 的 vault ID（包括从 Ansible 配置继承的）也按
上面的方式在 Neovim 中输入，每个身份分别询问。加密时只询问所用的身份。

可用配置共四项，均可省略：

| 配置 | 取值 | 默认值 |
|------|------|--------|
| `ansible_vault_path` | 可执行文件路径，如 `<env>/bin/ansible-vault` | `nil`：使用 `PATH` |
| `password_files` | 密码文件或文件列表 | `nil` |
| `vault_ids` | `label@source`、单独的 `source`，或它们的列表 | `nil` |
| `encrypt_vault_id` | 用于加密的身份标签 | `nil`：见下文 |

未设置 `encrypt_vault_id` 时，标签依次取自文件或 inline 值在 Decrypt 之前的 header、Ansible 的
`vault_encrypt_identity`，或唯一可用的身份。有多个标签而这些都不能确定用哪个时，加密会
报错。密码用带这个标签的身份的，先找 `setup()`，再找 Ansible 配置。项目要求的标签
没有对应的密码时，加密会报错。详见 `:help ansible-vault-vault-id-label`。

`encrypt_vault_id` 用于 Encrypt 和 Create，Rekey 使用 `--new-vault-password-file` 时
也以它为标签。**Edit 沿用原来的密码和标签**，只有
`:VaultEdit --encrypt-vault-id {label}` 才会更换。再次执行 `setup()` 不影响已经打开
的 Create 和 Edit buffer。

标签请只用 ASCII 字符，不能包含 `@`、逗号或分号，也不能以 `-` 开头。用非 ASCII
标签加密会被拒绝，因为 Ansible 解不开这样的文件。未知配置项、错误的值类型和空的
凭据字符串会报错，且不改变当前配置。

### 3. 使用已有 Ansible 配置

可以省略 `setup()`，使用 `ANSIBLE_*` 环境变量或 `ansible.cfg`。配置文件按以下
顺序查找：

1. `$ANSIBLE_CONFIG`：文件，或包含 `ansible.cfg` / `.ansible.cfg` 的目录。
2. 从当前文件向上查找 `ansible.cfg` 或 `.ansible.cfg`；没有可用的文件目录时，
   从工作目录开始。如果所在目录允许所有用户写入，会跳过该文件并给出警告。
3. `~/.ansible.cfg`。
4. `/etc/ansible/ansible.cfg`。

配置文件中的相对路径以该文件所在目录为准。命令参数、`setup()` 和 `ANSIBLE_*`
环境变量中的相对路径以 Neovim 的工作目录为准，建议写绝对路径或以 `~` 开头的路径。
环境变量覆盖对应的 Ansible 配置项。

项目的 `ansible.cfg` 里指定的密码脚本会被运行，所以请只在信任的项目里使用本插件。
详见 `:help ansible-vault-trust`。

通常的凭据优先级为：**命令参数 → `setup()` 密码文件 → `setup()` vault ID →
Ansible 环境变量/配置 → 交互输入**。命令凭据替换本次操作所用的插件配置选择，
不会修改 `setup()`。没有使用 `--ask-vault-password` 时，解密仍可能用到项目自己的
Ansible 凭据。加密时先确定标签，只用这个标签对应的密码（见上文 `encrypt_vault_id`
的说明）；密码不可用时会停止，不写入任何内容。

**提示输入的例外：** `--ask-vault-password` 要求交互输入。生效的
`ask_vault_pass = true` / `ANSIBLE_ASK_VAULT_PASS=true` 也优先于密码文件和
vault ID，包括命令行指定的凭据；但加密所用的标签已有对应的身份时，直接用它的密码。
如果希望改用文件，请关闭该设置。

`<Tab>` 会补全选项、路径、vault ID 的标签和 `@` 后的来源。补全标签时，当前文件
或 inline block 的标签排在项目其他标签之前。在参数末尾或右引号前按 `<Tab>`，
后面的参数会保留。
路径含空格时，用配对的引号包住路径，或用反斜杠转义空格。
只有 `--vault-password-file` 和 `--vault-id` 可以重复指定。

六类命令参数、引号用法、标签选择和完整优先级，见
`:help ansible-vault-command-args` 与 `:help ansible-vault-passwords`。

## 快捷键

插件不设置默认快捷键。例如：

```lua
vim.keymap.set("n", "<leader>vE", "<cmd>VaultEdit<cr>", { desc = "Vault Edit" })
vim.keymap.set("n", "<leader>vv", "<cmd>VaultView<cr>", { desc = "Vault View" })
-- 视觉模式下用 `:` 把选区作为 range 传入。
vim.keymap.set("x", "<leader>ve", ":VaultEncrypt<cr>", { silent = true })
```

更多示例：`:help ansible-vault-keymaps`。

## 保护与限制

插件防止的是**非预期的明文副本**，不阻止你通过 Decrypt 主动保存明文。

- 受管理的明文 buffer 禁用 swap 文件和持久 undo，保存时不产生 Neovim 备份
  副本。View/Edit/Create 不创建明文编辑文件，插件也不会把交互输入的密码写入文件。
- 复制、**删除或修改**的文字都会进入寄存器，Neovim 退出时会把寄存器写入 ShaDa
  文件，其中包括被你改掉的旧密码，以及录制宏时在提示中输入的密码。处理机密内容前
  执行 `:set shada=` 可以避免。详见 `:help ansible-vault-shada`。
- Decrypt 之后保存的明文沿用密文文件的权限，例如 `0644`，而 `ansible-vault decrypt`
  会改成 `0600`。如果还有其他人能登录这台机器，请在解密前执行 `:!chmod 600 %:S`。
- 保存会话前，请先关闭 Create 和 Edit 窗口。恢复这样的会话会打开一个没有保护的空
  `ansible-vault://` buffer。详见 `:help ansible-vault-mksession`。
- 保存明文后，当前 buffer 仍受保护。已保存的明文文件以后重新打开就是普通文件，
  不再作为受保护 vault 对待。
- 开启 `'autowrite'` 或 `'autowriteall'` 后，Decrypt 得到的明文可能不经 `:w` 就被
  `:make`、`:!cmd` 等命令保存。想保持文件加密，请改用 Edit 或 View。
- 开启 `'backup'` 或设置了 `'patchmode'` 时，Encrypt 之后的第一次 `:w` 可能留下
  被替换的明文文件副本。Encrypt 会提醒；请在保存前执行
  `:set nobackup patchmode=`。详见 `:help ansible-vault-backup`。
- range 加密会关闭持久 undo 和 swap 文件，但仍能在内存中撤销。保存后执行 `:edit`
  就会恢复两者，同时清空 undo 历史。加密整个 buffer 会立即清空 undo 历史。详见
  `:help ansible-vault-security`。
- 受保护 buffer 拒绝 `:1w file` 这样的部分写入和 `:w >> file` 这样的追加写入。
  Edit/Create 的目标固定，View 完全禁止写入。Decrypt 之后，`:w file` 会另存一份明文。
  `:noautocmd w file` 会绕过这些限制，从上述任何 buffer 写出明文。详见
  `:help ansible-vault-write-restrictions`。
- Decrypt 之后保存时，如果 Neovim 被强行终止，原文件旁边可能留下名为
  `.ansible-vault.nvim.*` 的明文文件。详见 `:help ansible-vault-temporary-files`。
- Decrypt 之后的保存会触发 `BufWritePre`/`BufWritePost`，状态栏和保存钩子能像
  对待普通写入一样看到它。`BufWritePre` 钩子失败时不会保存。Create 和 Edit 的保存
  不会触发这两个事件：它们把密文写到另一个
  路径，而这两个事件会把解密后的 buffer 交给所有监听它们的格式化器和 linter。
- 寄存器、ShaDa、剪贴板、其他插件（包括语言服务器和 AI 补全）、shell 命令和终端
  录制不在保护范围内。
  全局 `'shada'`、`'backup'`、`'writebackup'` 不会被修改。进程内存、操作系统
  swap、core dump 和其他系统级副本也不受保护。

## 排错

在要排查的文件中运行 `:checkhealth ansible-vault`。报告会标明检查的文件或工作目录，
检查 Neovim、可执行文件、凭据来源和文件权限，并列出隐私相关设置及警告。检查不会询问密码。

- 找不到命令？确认插件管理器已经加载插件。
- 找不到可执行文件？安装 Ansible，或设置 `ansible_vault_path`。
- 密码来源不对？查看健康报告、`ANSIBLE_CONFIG` 和上文的提示输入例外。
- 保存被拒绝？保留编辑 buffer，检查源是否变化，以及是否使用了重定向或部分写入。
  不要为了重试就丢弃修改。

完整参考与恢复步骤：`:help ansible-vault.nvim` 和
`:help ansible-vault-troubleshooting`。

## License

MIT
