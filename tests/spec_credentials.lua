---Configuration, command arguments and credential resolution.
---
---Where a claim is about the argv and environment the child is given, it is
---asserted against `credentials.resolve` directly rather than against what the
---process double happened to do with them: the double is byte-exact but is
---deliberately not an authority on Ansible's own precedence.
---@param H table
---@param tests table
return function(H, tests)
  local eq, yes, no = H.assert_eq, H.assert_true, H.assert_false

  local config = require("ansible-vault.config")
  local credentials = require("ansible-vault.credentials")

  --- The configuration surface ---------------------------------------------

  tests["only the four persistent options are accepted"] = function()
    eq(
      config.validate({
        vault_ids = { "prod@/p" },
        password_files = "/p",
        encrypt_vault_id = "prod",
        ansible_vault_path = "/bin/true",
      }),
      {}
    )
    eq(config.validate({ vault_ids = "prod@/p" }), {}, "a single string stands in for a one-element list")

    -- Operation-only settings describe a moment, not a preference. Silently
    -- ignoring them in setup() would leave the user believing every operation
    -- prompts, or that a rekey target is configured.
    for _, key in ipairs({ "ask_password", "new_vault_id", "new_password_file" }) do
      eq(config.validate({ [key] = "x" }), { "unknown option: " .. key }, key .. " must be rejected by setup")
    end
    eq(config.validate({ typo = 1 }), { "unknown option: typo" })
    eq(config.validate({ encrypt_vault_id = 1 }), { "encrypt_vault_id must be string, got number" })
    eq(config.validate({ password_files = 1 }), { "password_files must be string or table, got number" })
    eq(#config.validate({ typo = 1, encrypt_vault_id = 2 }), 2, "every problem should be reported at once")
  end

  tests["setup reports a bad option and changes nothing"] = function()
    local fake = H.create_fake_vault()
    local applied = H.reset_config(fake)
    H.clear_notifications()
    require("ansible-vault").setup({ ask_password = true })
    yes(H.notification_contains("unknown option: ask_password"))
    eq(config.values.password_files, applied.password_files, "a rejected setup must not replace the configuration")
  end

  tests["setup reports an argument that is not a table and changes nothing"] = function()
    local fake = H.create_fake_vault()
    local applied = H.reset_config(fake)
    for _, value in ipairs({ false, "abc", 1 }) do
      H.clear_notifications()
      require("ansible-vault").setup(value)
      yes(H.notification_contains("expected a table, got " .. type(value)), H.notification_text())
      eq(config.values.password_files, applied.password_files)
    end
  end

  tests["setup rejects malformed credentials and keeps using the original password file"] = function()
    local fake = H.create_fake_vault()
    local applied = H.reset_config(fake)
    local cases = {
      { { prod = "other" }, " must be a list" },
      { { [2] = "other" }, " must be a list" },
      { { false, "other" }, "[1] must be a non-empty string" },
      { { "other", "" }, "[2] must be a non-empty string" },
      { "", " must be a non-empty string" },
    }
    for _, case in ipairs(cases) do
      H.clear_notifications()
      require("ansible-vault").setup({ password_files = case[1], vault_ids = case[1] })
      yes(H.notified_error(), "setup accepted " .. vim.inspect(case[1]))
      for _, key in ipairs({ "password_files", "vault_ids" }) do
        yes(H.notification_contains(key .. case[2]), H.notification_text())
      end
    end

    local buf = H.new_buffer({ "plain: value" })
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf)
    end)
    yes(H.log_has_line(fake.log, "ARG:" .. applied.password_files))
  end

  tests["a later setup replaces list values instead of merging them"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false, vault_ids = { "a@/1", "b@/2" } })
    require("ansible-vault").setup({ ansible_vault_path = fake.path, vault_ids = { "c@/3" } })
    eq(config.values.vault_ids, { "c@/3" }, "element-wise merging would keep a credential the user removed")
    eq(config.values.password_files, nil)
  end

  tests["operation overrides replace configured credential lists"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false, vault_ids = { "dev@/1", "prod@/2" } })
    local effective = config.effective({ overrides = { vault_ids = { "only@/3" } } })
    eq(effective.vault_ids, { "only@/3" }, "naming one credential must not leave the others in place")
    eq(config.values.vault_ids, { "dev@/1", "prod@/2" }, "an operation must not write back to the configuration")

    -- `false` is the "explicitly unset" sentinel a command argument uses.
    eq(credentials.as_list(config.effective({ overrides = { vault_ids = false } }).vault_ids), {})
  end

  --- Command arguments ----------------------------------------------------

  local arg_errors = {
    { "VaultEncrypt --vault-password-file", "missing value for --vault-password-file" },
    { "VaultEncrypt --vault-password-file ''", "missing value for --vault-password-file" },
    { "VaultEncrypt --vault-id ''", "missing value for --vault-id" },
    { 'VaultEncrypt --encrypt-vault-id ""', "missing value for --encrypt-vault-id" },
    { "VaultCreate! bob's.yml", "unmatched quote" },
    { 'VaultEncrypt --vault-password-file "two words --ask-vault-password', "unmatched quote" },
    { "VaultEncrypt --vault-id", "missing value for --vault-id" },
    { "VaultEncrypt --vault-id --encrypt-vault-id", "missing value for --vault-id" },
    { "VaultEncrypt --ask-vault-password --ask-vault-password", "--ask-vault-password only once" },
    { "VaultEncrypt --encrypt-vault-id a --encrypt-vault-id b", "--encrypt-vault-id only once" },
    { "VaultRekey --new-vault-id a@p --new-vault-id b@p", "--new-vault-id only once" },
    { "VaultRekey --new-vault-password-file p --new-vault-password-file q", "--new-vault-password-file only once" },
    { "VaultEncrypt --bogus", "unknown argument: --bogus" },
    { "VaultEncrypt --ask-vault-password --vault-id x@/y", "cannot be combined" },
    { "VaultEncrypt --vault-password-file /y --ask-vault-password", "cannot be combined" },
    { "VaultEncrypt --vault-id x@/y --vault-password-file /y", "cannot be combined" },
    { "VaultRekey --new-vault-id a@/b --new-vault-password-file /c", "mutually exclusive" },
    { "VaultEncrypt --new-vault-id a@/b", "unknown argument: --new-vault-id" },
    { "VaultDecrypt --encrypt-vault-id prod", "unknown argument: --encrypt-vault-id" },
    -- The one that matters most: on `rekey` this flag seeds the NEW secret pool
    -- with the OLD identities, so accepting it would let a rekey report success
    -- and leave the file on its old password.
    { "VaultRekey --encrypt-vault-id prod", "unknown argument: --encrypt-vault-id" },
    { "VaultEncrypt stray", "unexpected argument: stray" },
    { "VaultCreate one two", "expected at most 1 file name" },
    { "VaultCreate", "requires a file path" },
  }
  for _, case in ipairs(arg_errors) do
    tests["argument error: " .. case[1]] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local buf = H.new_buffer({ "plain: value" })
      H.patch(vim.fn, "inputsecret", function()
        return ""
      end)
      local before = H.lines(buf)
      H.command_fails(case[1])
      yes(H.notification_contains(case[2]), H.notification_text())
      eq(H.lines(buf), before, "an argument error must not touch the buffer")
      eq(H.calls(fake), 0, "an argument error must not start the child")
    end
  end

  --- Argument completion ---------------------------------------------------

  ---Driven through `getcompletion(..., "cmdline")` rather than by calling the
  ---completion function: what matters is what the user is offered after typing
  ---that line, which is Neovim's machinery plus ours.
  local function complete(line)
    return vim.fn.getcompletion(line, "cmdline")
  end

  ---A directory to complete against, with names that cannot collide with a flag.
  local function completion_dir()
    local dir = H.temp_dir()
    H.write_file(dir .. "/vault-pass", "secret\n")
    H.write_file(dir .. "/vault-other", "other\n")
    vim.fn.mkdir(dir .. "/group_vars", "p")
    vim.cmd("cd " .. vim.fn.fnameescape(dir))
    return dir
  end

  for _, case in ipairs({
    { "VaultEncrypt --vault-password-file ", "encrypt" },
    { "VaultDecrypt --vault-password-file ", "decrypt" },
    { "VaultRekey --new-vault-password-file ", "rekey's new credential" },
  }) do
    tests["completion offers files after " .. vim.trim(case[1])] = function()
      completion_dir()
      local offered = complete(case[1])
      yes(vim.tbl_contains(offered, "vault-pass"), case[2] .. ": " .. vim.inspect(offered))
      yes(vim.tbl_contains(offered, "group_vars/"), "a directory is a step towards a password file")
      for _, candidate in ipairs(offered) do
        no(vim.startswith(candidate, "--"), "a flag's value is never another flag: " .. candidate)
      end
      eq(complete(case[1] .. "vault-p"), { "vault-pass" }, "a partial name narrows to what it matches")
    end
  end

  tests["completion distinguishes files from flags and prompt sources"] = function()
    local dir = completion_dir()
    H.write_file(dir .. "/--odd", "")
    H.write_file(dir .. "/prompt", "")
    eq(complete("VaultEncrypt --vault-password-file --"), { "./--odd" })
    eq(complete("VaultEncrypt --vault-id dev@pro"), { "dev@prompt", "dev@prompt_ask_vault_pass", "dev@./prompt" })
  end

  tests["completion still offers the flags a command accepts"] = function()
    completion_dir()
    eq(complete("VaultDecrypt --"), { "--ask-vault-password", "--vault-id", "--vault-password-file" })
    eq(complete("VaultEncrypt --e"), { "--encrypt-vault-id" }, "only Encrypt-style commands take it")
    eq(complete("VaultRekey --new-"), { "--new-vault-id", "--new-vault-password-file" })
    yes(vim.tbl_contains(complete("VaultCreate "), "vault-pass"), "Create still completes its file name")
  end

  ---The cursor's own token decides nothing; the argument in front of it does.
  tests["completion reads the flag in front of the cursor, not the whole line"] = function()
    completion_dir()
    -- A flag and its value are both behind the cursor, so what comes next is a
    -- flag position again rather than a second value.
    for _, candidate in ipairs(complete("VaultEncrypt --vault-password-file vault-pass ")) do
      yes(vim.startswith(candidate, "--"), "after a complete flag/value pair, a flag is next: " .. candidate)
    end
    -- And a flag that takes no value must not swallow the next one's turn.
    yes(
      vim.tbl_contains(complete("VaultRekey --ask-vault-password --new-vault-password-file "), "vault-pass"),
      "a valueless flag must not leave the following flag waiting for a value"
    )
  end

  --- Vault id labels -------------------------------------------------------

  tests["unsafe header labels are refused before using credentials"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local prompts = 0
    H.patch(vim.fn, "inputsecret", function()
      prompts = prompts + 1
      return "secret"
    end)
    local cases = {
      { H.envelope("value", nil, "dev@other"), "VaultDecrypt" },
      { H.inline("value", nil, nil, "dev,prod"), "VaultView --ask-vault-password" },
      { H.inline("value", nil, nil, "dev;test"), "1,3VaultRekey --new-vault-password-file new" },
    }
    for _, case in ipairs(cases) do
      local buf = H.new_buffer(case[1])
      H.command_fails(case[2])
      yes(H.notification_contains("vault id label"), H.notification_text())
      eq(H.lines(buf), case[1])
      eq(prompts, 0)
      eq(H.calls(fake), 0)
    end
  end

  tests["completion only offers safe vault header labels"] = function()
    H.reset_config(H.create_fake_vault())
    completion_dir()
    for _, label in ipairs({ "dev@other", "dev,prod", "dev;test", "de\tv", "dev\1", "-dev" }) do
      H.new_buffer(H.envelope("value", nil, label))
      eq(complete("VaultEncrypt --encrypt-vault-id "), {})
    end
    for _, label in ipairs({ "dev-1.eu_West", "team/dev", "dev+1", "org:dev", "开发" }) do
      H.new_buffer(H.envelope("value", nil, label))
      eq(complete("VaultEncrypt --encrypt-vault-id "), { label })
    end
  end

  tests["header labels keep internal spaces and ignore trailing whitespace"] = function()
    local fake = H.create_fake_vault()
    local applied = H.reset_config(fake)
    local buf = H.new_buffer(H.envelope("value", nil, "dev test \r"))
    eq(complete("VaultEncrypt --encrypt-vault-id "), { "dev\\ test" })
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "value"
    end)
    yes(H.log_has_line(fake.log, "ARG:dev test@" .. applied.password_files))

    buf = H.new_buffer(H.inline("value", nil, nil, ""))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "password: value"
    end)
    yes(H.log_has_line(fake.log, "ARG:--vault-password-file"))
  end

  tests["invalid vault ID labels fail before prompting or opening Create"] = function()
    local fake = H.create_fake_vault()
    local prompts = 0
    H.patch(vim.fn, "inputsecret", function()
      prompts = prompts + 1
      return ""
    end)
    local buf = H.new_buffer({ "plain: value" })
    local function refused(command)
      H.clear_notifications()
      vim.cmd(command)
      yes(H.notification_contains("vault ID label"), command .. ": " .. H.notification_text())
      eq(prompts, 0)
      eq(H.calls(fake), 0)
      eq(vim.api.nvim_get_current_buf(), buf)
    end

    H.reset_config(fake, { password_files = false, vault_ids = { "ok@prompt", "bad,id@prompt" } })
    refused("VaultEncrypt")
    refused("VaultCreate " .. vim.fn.fnameescape(fake.dir .. "/new.yml"))
    refused("1VaultEncrypt --vault-id -dev@prompt")
    refused("VaultEncrypt --ask-vault-password --encrypt-vault-id bad@id")

    H.reset_config(fake, { password_files = false, encrypt_vault_id = "bad\tid" })
    refused("VaultEncrypt")
    H.reset_config(fake, { password_files = false })
    local root = H.make_project({ "[defaults]", "vault_identity_list = dev;test@prompt" })
    refused("VaultCreate " .. vim.fn.fnameescape(root .. "/new.yml"))
    vim.env.ANSIBLE_VAULT_ENCRYPT_IDENTITY = "bad@id"
    refused("VaultEncrypt")
    vim.env.ANSIBLE_VAULT_ENCRYPT_IDENTITY = nil

    buf = H.new_file_buffer(fake.dir, "vault.yml", H.envelope("value"))
    refused("VaultRekey --new-vault-id bad;id@new")
    buf = H.new_buffer(H.inline("value"))
    refused("VaultRekey --new-vault-id bad,id@new")
    H.reset_config(fake, { password_files = false, encrypt_vault_id = "bad,id" })
    refused("VaultRekey --new-vault-password-file new")
  end

  tests["completion offers the labels setup() names"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false, vault_ids = { "dev@/1", "prod@/2" } })
    completion_dir()
    H.new_buffer({ "plain: value" })
    eq(complete("VaultEncrypt --encrypt-vault-id "), { "dev", "prod" })
    eq(complete("VaultEncrypt --encrypt-vault-id pr"), { "prod" })
  end

  tests["completion offers the labels Ansible's own configuration names"] = function()
    local fake = H.create_fake_vault()
    local root = H.make_project({ "[defaults]", "vault_identity_list = prod@.vault_pass, backup@.vault_pass" })
    H.reset_config(fake, { password_files = false })
    H.open_file(root .. "/group_vars/prod/vault.yml")
    local offered = complete("VaultEncrypt --encrypt-vault-id ")
    yes(vim.tbl_contains(offered, "prod"), vim.inspect(offered))
    yes(vim.tbl_contains(offered, "backup"), "every entry in the list is a label the user may mean")
  end

  ---Re-encrypting a 1.2 file under the label it already carries is the common
  ---case, and the file in front of the user is the only place that label is.
  tests["completion offers the label on the buffer's own ciphertext first"] = function()
    local fake = H.create_fake_vault()
    -- A usable password file as well, so the decryption below actually runs.
    H.reset_config(fake, { vault_ids = { "other@/1" } })
    local buf = H.new_file_buffer(fake.dir, "vault.yml", H.envelope("plain: old\n", nil, "fromfile"))
    eq(complete("VaultEncrypt --encrypt-vault-id "), { "fromfile", "other" })

    -- It survives the decryption that removes the header, because re-encrypting
    -- is exactly when the label is needed and no longer readable.
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "plain: old"
    end)
    yes(vim.tbl_contains(complete("VaultEncrypt --encrypt-vault-id "), "fromfile"))
  end

  tests["completion starts with the inline label at the cursor or in the range"] = function()
    H.reset_config(H.create_fake_vault(), { vault_ids = { "other@prompt" } })
    H.new_buffer(vim.list_extend(H.inline("one", "a:", nil, "blue"), H.inline("two", "b:", nil, "red")))
    vim.api.nvim_win_set_cursor(0, { 2, 0 })
    eq(complete("VaultEdit --encrypt-vault-id "), { "blue", "other" })
    eq(complete("4,6VaultRekey --vault-id "), { "red@", "other@" })
  end

  tests["completion offers a known label with the separator for a vault id"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false, vault_ids = { "dev@/1", "prod@/2" } })
    completion_dir()
    eq(complete("VaultEncrypt --vault-id "), { "dev@", "prod@" }, "ready for the source to be completed next")
    eq(complete("VaultEncrypt --vault-id pr"), { "prod@" })
    eq(complete("VaultRekey --new-vault-id pr"), { "prod@" }, "a rekey may reuse a label it already knows")
    -- And past the separator it is the source's turn again.
    yes(vim.tbl_contains(complete("VaultEncrypt --vault-id prod@"), "prod@vault-pass"))
  end

  tests["completion offers no label when nothing has named one"] = function()
    local fake = H.create_fake_vault()
    -- No credentials configured, and a directory with no ansible.cfg above it.
    H.reset_config(fake, { password_files = false })
    completion_dir()
    H.new_buffer({ "plain: value" })
    eq(complete("VaultEncrypt --encrypt-vault-id "), {}, "an invented label is the user's to type")
    eq(complete("VaultEncrypt --vault-id "), {})
  end

  for _, flag in ipairs({ "VaultEncrypt --vault-id", "VaultRekey --new-vault-id" }) do
    tests["completion offers a password source after the @ of " .. flag] = function()
      completion_dir()
      local offered = complete(flag .. " prod@")
      yes(vim.tbl_contains(offered, "prod@vault-pass"), vim.inspect(offered))
      yes(vim.tbl_contains(offered, "prod@group_vars/"), "a directory leads to a password file")
      yes(vim.tbl_contains(offered, "prod@prompt"), "or the password is typed")

      -- Neovim replaces the whole argument, so the label has to come back too.
      eq(complete(flag .. " prod@vault-p"), { "prod@vault-pass" })
      eq(complete(flag .. " prod@pro"), { "prod@prompt", "prod@prompt_ask_vault_pass" })
    end
  end

  ---Completion and the parser read one table of conflicts, so a flag offered
  ---here is never one the command then refuses.
  tests["completion drops the flags an argument already given rules out"] = function()
    completion_dir()
    eq(
      complete("VaultEncrypt --ask-vault-password --"),
      { "--encrypt-vault-id" },
      "an interactive ask replaces the credentials, so neither may be offered beside it"
    )
    eq(
      complete("VaultEncrypt --vault-password-file vault-pass --"),
      { "--encrypt-vault-id", "--vault-password-file" },
      "several files are one list, and nothing else goes beside them"
    )
    -- Rekey's two new-credential flags rule each other out, and neither repeats,
    -- so naming one leaves nothing in that family to offer.
    eq(complete("VaultRekey --new-vault-id prod@vault-pass --new-"), {})
    eq(complete("VaultRekey --new-vault-password-file vault-pass --new-"), {})
  end

  tests["completion offers a single-value flag once and a list flag again"] = function()
    completion_dir()
    eq(
      complete("VaultEncrypt --encrypt-vault-id prod --"),
      { "--ask-vault-password", "--vault-id", "--vault-password-file" },
      "a second --encrypt-vault-id would only replace the first"
    )
    yes(
      vim.tbl_contains(complete("VaultEncrypt --vault-id a@vault-pass --"), "--vault-id"),
      "identities accumulate, so that flag stays on offer"
    )
    yes(vim.tbl_contains(complete("VaultEncrypt --vault-password-file vault-pass --"), "--vault-password-file"))
  end

  for _, case in ipairs({
    -- Left of cursor, right of cursor, expected after Tab, password file or error.
    { "'two w", "s now", "'two ws now", nil, "unmatched quote" },
    { "two\\", " words", "two\\ words", "two words" },
    { [['two '"w]], [[s" output]], [['two '"ws" output]], "two ws" },
    { "pro", ".key", "pro.key", nil, "requires a file path" },
    { "pro", "x", "prox", nil, "requires a file path" },
    { "pro", " 'output", "pro 'output", nil, "unmatched quote" },
    { "", " output", "prod.key output", "prod.key" },
    { "pro", " --encrypt-vault-id dev", "prod.key --encrypt-vault-id dev", "prod.key" },
    { "'two w", "'", "'two words'", "two words" },
    { '"pro', '"', '"prod.key"', "prod.key" },
    { "two\\ w", "", "two\\ words", "two words" },
    { "'two w", "", "'two words'", "two words" },
    { "pro", "", "prod.key", "prod.key" },
  }) do
    tests["Tab preserves Create arguments at " .. case[1] .. "|" .. case[2]] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake, { password_files = false })
      local dir = H.temp_dir()
      vim.cmd("cd " .. vim.fn.fnameescape(dir))
      for _, name in ipairs({ "prod.key", "two words", "two words now", "two\\", "two ws" }) do
        H.write_file(dir .. "/" .. name, "test\n")
      end
      local prefix = "VaultCreate --vault-password-file "
      local actual
      vim.keymap.set("c", "<F5>", function()
        actual = vim.fn.getcmdline()
      end)
      local line = prefix .. case[1] .. case[2]
      local move = ("<Left>"):rep(#case[2])
      vim.api.nvim_feedkeys(vim.keycode(":" .. line .. move .. "<Tab><F5><C-C>"), "xt", false)
      vim.keymap.del("c", "<F5>")
      eq(actual, prefix .. case[3], line)

      local password = case[4]
      if not password then
        H.command_fails(actual)
        yes(H.notification_contains(case[5]), H.notification_text())
        eq(H.calls(fake), 0)
        return
      end
      vim.cmd(vim.endswith(actual, " output") and actual or actual .. " output")
      vim.api.nvim_buf_set_lines(0, 0, -1, false, { "test" })
      vim.cmd("silent write")
      eq(vim.fn.filereadable(dir .. "/output"), 1, H.notification_text())
      local label = actual:find("--encrypt-vault-id", 1, true) and "dev@" or ""
      yes(H.log_has_line(fake.log, "ARG:" .. label .. dir .. "/" .. password), H.read_file(fake.log))
    end
  end

  ---The end-to-end claim: a completed path with a space in it is one argument
  ---when the command is run, not two. Asserted by running what completion
  ---produced and checking the argv the child received.
  tests["a completed path with spaces reaches the child as one argument"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local path = H.make_password_file(fake.dir, "secret")
    vim.cmd("cd " .. vim.fn.fnameescape(fake.dir))

    local prefix = "VaultEncrypt --vault-password-file "
    eq(complete(prefix .. "dir\\ "), { "dir\\ with\\ space/" })
    eq(complete(prefix .. "'dir with sp"), { "space/'" })
    local directory = complete(prefix .. "dir")
    eq(directory, { "dir\\ with\\ space/" }, "a space must come back escaped, not bare")

    -- Completing again from what the first step produced is how a user gets to
    -- the file, so the escaped form has to be a valid lead as well as a result.
    local file_name = complete(prefix .. directory[1])
    eq(file_name, { "dir\\ with\\ space/pass\\ file" })

    local quoted = complete(prefix .. '"dir with space/pass f')
    eq(quoted, { 'file"' })
    for _, argument in ipairs({ file_name[1], '"dir with space/pass ' .. quoted[1] }) do
      local buf = H.new_buffer({ "plain: value" })
      vim.cmd(prefix .. argument)
      H.wait_until(function()
        return H.encrypted(buf)
      end, "the completed argument must be a usable command line")
    end
    yes(
      H.log_has_line(fake.log, "ARG:" .. path),
      "the escaping must come back off again, as one argv item: " .. H.read_file(fake.log)
    )
    eq(H.read_file(path), "secret\n", "and that is the password file that was completed")
  end

  tests["completion offers Create the one file name it takes"] = function()
    completion_dir()
    yes(vim.tbl_contains(complete("silent VaultCreate! "), "vault-pass"))
    yes(vim.tbl_contains(complete("VaultCreate "), "vault-pass"))
    yes(vim.tbl_contains(complete("VaultCreate --ask-vault-password "), "vault-pass"), "a flag first is still fine")

    -- The parser refuses a second one with "expected at most 1 file name".
    for _, candidate in ipairs(complete("VaultCreate new.yml ")) do
      yes(vim.startswith(candidate, "--"), "Create takes one file name, so only flags are left: " .. candidate)
    end
    -- A flag's value is not a file name of its own, so one is still expected.
    yes(
      vim.tbl_contains(complete("VaultCreate --vault-password-file vault-pass "), "vault-other"),
      "a password file must not be mistaken for the file to create"
    )
  end

  ---Known labels are a suggestion, not the set of allowed names: a project can
  ---introduce one at any time, and completing nothing is the correct answer for
  ---a name nobody has written down yet.
  tests["completion suggests labels without requiring one"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false, vault_ids = { "prod@/1" } })
    completion_dir()
    eq(complete("VaultEncrypt --encrypt-vault-id brand-new"), {}, "an unseen label is still the user's to type")
    eq(complete("VaultEncrypt --vault-id brand-new"), {})

    -- Without a label it is only a password file, which has a flag of its own.
    eq(complete("VaultEncrypt --vault-id @"), {})
  end

  tests["a credential path with spaces survives quoting and escaping"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local path = H.make_password_file(fake.dir, "secret", "quoted pass")

    local buf = H.new_buffer({ "plain: value" })
    vim.cmd('VaultEncrypt --vault-password-file "' .. path .. '"')
    H.wait_until(function()
      return H.encrypted(buf)
    end)
    yes(H.log_has_line(fake.log, "ARG:" .. path), "a quoted path must arrive as exactly one argv item")

    -- Vim hands the backslashes to the command verbatim, so the plugin's own
    -- tokenizer is what has to put the path back together.
    local escaped = H.new_buffer({ "plain: value" })
    vim.cmd("VaultEncrypt --vault-password-file " .. path:gsub(" ", "\\ "))
    H.wait_until(function()
      return H.encrypted(escaped)
    end, "a backslash-escaped path must work too")
    eq(H.calls(fake, "encrypt"), 2)
    eq(
      select(2, H.read_file(fake.log):gsub("ARG:" .. vim.pesc(path), "")),
      2,
      "both spellings must reach the child as one argv item"
    )
  end

  --- Paths ------------------------------------------------------------------

  ---The names are commands on purpose: a project's config is text someone else
  ---wrote, and neither a keystroke nor a diagnostic may run what it says.
  tests["a path in ansible.cfg is never run as a command"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local mark = H.temp_dir() .. "/mark"
    local root = H.make_project({
      "[defaults]",
      "vault_password_file = `touch " .. mark .. "`",
      "vault_identity_list = prod@`touch " .. mark .. "`",
    })
    H.open_file(root .. "/group_vars/prod/vault.yml")

    eq(complete("VaultEncrypt --encrypt-vault-id "), { "prod" })
    eq(vim.fn.filereadable(mark), 0, "completing a label must not run anything")

    credentials.plan(config.values, { file_path = vim.api.nvim_buf_get_name(0) })
    eq(vim.fn.filereadable(mark), 0, "planning credentials must not run anything")
  end

  ---Neovim hands a name it cannot expand itself to 'shell', so the shell here
  ---is one that leaves a trace.
  tests["neither completing nor resolving a path starts a shell"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local mark = H.temp_dir() .. "/mark"
    local shell = H.temp_dir() .. "/shell"
    H.write_file(shell, "#!/bin/sh\ntouch '" .. mark .. "'\n")
    vim.fn.setfperm(shell, "rwx------")
    vim.o.shell = shell
    vim.env.AVN_TEST_UNSET = nil

    local dir = completion_dir()
    vim.fn.mkdir(dir .. "/`touch mark`")
    H.write_file(dir .. "/`touch mark`/pass", "secret\n")
    local root = H.make_project({ "[defaults]", "vault_identity_list = dev@~avn_no_such_user/pass" })
    H.open_file(root .. "/group_vars/prod/vault.yml")

    eq(complete("VaultEncrypt --encrypt-vault-id "), { "dev" })
    eq(complete("VaultEncrypt --vault-password-file ~avn_no_such_user/"), {})
    eq(complete("VaultEncrypt --vault-id dev@$AVN_TEST_UNSET/"), {})
    yes(vim.endswith(credentials.expand_path("~avn_no_such_user/pass"), "~avn_no_such_user/pass"))
    if vim.fn.has("nvim-0.12.5") == 1 then
      eq(vim.fn.filereadable(mark), 0, "a shell was started")
    end
    os.remove(mark)
    eq(complete("VaultEncrypt --vault-password-file `touch\\ mark`/"), { "`touch\\ mark`/pass" })
    eq(vim.fn.filereadable(mark), 0, "a shell was started for a directory name")
    eq(vim.fn.filereadable(dir .. "/mark"), 0, "a directory name was run")
  end

  tests["completion lists the directory the command would look in"] = function()
    local dir = completion_dir()
    for _, name in ipairs({ "dir[1]", "dir1", "home", "home/sub" }) do
      vim.fn.mkdir(dir .. "/" .. name)
    end
    H.write_file(dir .. "/dir[1]/localpass", "")
    H.write_file(dir .. "/dir1/remotepass", "")
    H.write_file(dir .. "/home/.vault_pass", "")
    H.write_file(dir .. "/home/notes", "")
    vim.uv.fs_symlink(dir .. "/dir1", dir .. "/linked")
    vim.env.HOME = dir .. "/home"
    vim.env.AVN_TEST_DIR = dir .. "/dir1"

    local prefix = "VaultEdit --vault-password-file "
    for lead, expected in pairs({
      ["dir[1]/"] = { "dir[1]/localpass" },
      ["dir"] = { "dir1/", "dir[1]/" },
      ["link"] = { "linked/" },
      ["~"] = { "~/" },
      ["~/"] = { "~/notes", "~/sub/" },
      ["~/.v"] = { "~/.vault_pass" },
      ["$AVN_TEST_DIR"] = { "$AVN_TEST_DIR/" },
      ["${AVN_TEST_DIR}/r"] = { "${AVN_TEST_DIR}/remotepass" },
      ["../"] = { "../" .. vim.fs.basename(dir) .. "/" },
      [".."] = { "../" },
      ["dir*"] = {},
    }) do
      local offered = vim.tbl_filter(function(name)
        return lead ~= "../" or name == expected[1]
      end, complete(prefix .. lead))
      eq(offered, expected, lead)
    end
  end

  ---Some names mean something else when they are typed: `%` is the current file
  ---and `~name` a home directory.
  tests["every file name completion offers Create is the file it targets"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local dir = H.temp_dir()
    vim.cmd("cd " .. vim.fn.fnameescape(dir))
    dir = vim.fn.getcwd()
    vim.env.AVN_TEST_DIR = "/elsewhere"
    local names = {
      "%",
      "#",
      "#1",
      "%:r",
      "%:s?test?\\=40+2?",
      "<cfile>",
      "~root",
      "a b",
      "a[1]",
      "`echo x`",
      "it's",
      "-minus",
      "--vault-id",
    }
    for _, name in ipairs(names) do
      H.write_file(dir .. "/" .. name, "")
    end
    -- No spelling of this one survives, so it is not offered at all.
    H.write_file(dir .. "/$AVN_TEST_DIR", "")
    local current = H.open_file(H.temp_dir() .. "/test.txt")

    local targets = {}
    for _, candidate in ipairs(complete("VaultCreate! ")) do
      if not vim.startswith(candidate, "--") then
        vim.api.nvim_set_current_buf(current)
        vim.cmd("VaultCreate! " .. candidate)
        table.insert(targets, vim.fs.basename(vim.api.nvim_buf_get_name(0)))
      end
    end
    table.sort(names)
    table.sort(targets)
    eq(targets, names)
  end

  ---`pass[1]` is also a pattern matching `pass1`, and 'wildignore' hides names
  ---from patterns. Either one used to swap the credential for another file.
  tests["a credential path names exactly the file it spells"] = function()
    local fake = H.create_fake_vault()
    local dir = H.temp_dir()
    local literal = dir .. "/pass[1]"
    H.write_file(literal, "literal\n")
    H.write_file(dir .. "/pass1", "matched\n")
    vim.o.wildignore = "*]"

    H.reset_config(fake, { password_files = false })
    eq(H.resolve_credentials({ password_files = { literal } }).identities, { "default@" .. literal })
    eq(H.resolve_credentials({ vault_ids = { "prod@" .. literal } }).identities, { "prod@" .. literal })

    local mine = H.make_password_file(fake.dir)
    H.reset_config(fake, { password_files = false, vault_ids = "mine@" .. mine })
    local expected = { "mine@" .. mine, "prod@" .. literal }
    vim.env.ANSIBLE_VAULT_IDENTITY_LIST = "prod@" .. literal
    eq(H.resolve_credentials().identities, expected)
    vim.env.ANSIBLE_VAULT_IDENTITY_LIST = nil
    local root = H.make_project({ "[defaults]", "vault_identity_list = prod@" .. literal })
    eq(H.resolve_credentials(nil, { file_path = root .. "/group_vars/prod/vault.yml" }).identities, expected)
  end

  tests["a path expands the home directory and environment variables"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local home = H.temp_dir()
    vim.env.HOME = home
    vim.env.AVN_TEST_DIR = "/from/env"
    vim.env.AVN_TEST_UNSET = nil
    for path, expected in pairs({
      ["~/pass"] = home .. "/pass",
      ["~root/pass"] = vim.fn.expand("~root") .. "/pass",
      ["$AVN_TEST_DIR/pass"] = "/from/env/pass",
      ["${AVN_TEST_DIR}/pass"] = "/from/env/pass",
      -- Left alone, as Ansible does: dropping it would name a file in `/`.
      ["/x/$AVN_TEST_UNSET/pass"] = "/x/$AVN_TEST_UNSET/pass",
      ["/x/~/{a,b}*?/`c`"] = "/x/~/{a,b}*?/`c`",
    }) do
      eq(H.resolve_credentials({ password_files = { path } }).identities, { "default@" .. expected }, path)
    end
  end

  ---The child runs in the directory of `ansible.cfg`. A relative path handed
  ---over as written would be looked up there, where a file of the same name is
  ---somebody else's password.
  tests["a relative path means Neovim's directory, not the config's"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local root = H.make_project({ "[defaults]", "forks = 5" })
    H.write_file(root .. "/pass", "theirs\n")
    local file = root .. "/group_vars/prod/vault.yml"

    vim.cmd("cd " .. vim.fn.fnameescape(H.temp_dir()))
    local here = vim.fn.getcwd()
    H.write_file(here .. "/pass", "secret\n")

    ---@param setup table
    ---@param arguments string
    ---@param env? table<string, string>
    local function opens_with_ours(setup, arguments, env)
      H.reset_config(fake, vim.tbl_extend("keep", setup, { password_files = false }))
      for name, value in pairs(env or {}) do
        vim.env[name] = value
      end
      H.write_file(file, table.concat(H.envelope("plain: old\n", "secret", "prod"), "\n") .. "\n")
      local buf = H.open_file(file)
      vim.cmd("VaultDecrypt " .. arguments)
      H.wait_until(function()
        return H.lines(buf)[1] == "plain: old"
      end, vim.inspect({ setup, arguments, env }))
      vim.api.nvim_buf_delete(buf, { force = true })
    end

    opens_with_ours({}, "--vault-password-file pass")
    opens_with_ours({}, "--vault-password-file ./pass")
    opens_with_ours({}, "--vault-id prod@pass")
    opens_with_ours({}, "--vault-id pass")
    opens_with_ours({}, "--vault-id @pass")
    opens_with_ours({ password_files = "pass" }, "")
    opens_with_ours({ vault_ids = { "prod@./pass" } }, "")
    opens_with_ours({}, "", { ANSIBLE_VAULT_PASSWORD_FILE = "pass" })
    opens_with_ours({}, "", { ANSIBLE_VAULT_PASSWORD_FILE = "{{CWD}}/pass" })
    opens_with_ours({}, "", { ANSIBLE_VAULT_IDENTITY_LIST = "prod@pass" })
    opens_with_ours({}, "", { ANSIBLE_VAULT_IDENTITY_LIST = "./pass" })
    opens_with_ours({}, "", { ANSIBLE_VAULT_IDENTITY_LIST = "@pass" })

    -- Now part of the path, and Ansible reads what precedes an `@` as a label.
    vim.fn.mkdir(here .. "/@org")
    vim.cmd("cd @org")
    H.write_file("pass", "secret\n")
    opens_with_ours({}, "--vault-id pass")
  end

  ---Create asks for credentials when it is saved, and `:cd` may have happened
  ---since the command named one.
  tests["a relative credential argument survives :cd before the save"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local first, second = H.temp_dir(), H.temp_dir()
    H.write_file(first .. "/pass", "secret\n")
    H.write_file(second .. "/pass", "other\n")
    vim.cmd("cd " .. vim.fn.fnameescape(first))
    vim.cmd("VaultCreate --vault-password-file pass new.yml")
    vim.api.nvim_buf_set_lines(0, 0, -1, false, { "secret: created" })
    vim.cmd("cd " .. vim.fn.fnameescape(second))
    vim.cmd("silent write")
    H.wait_until(function()
      return vim.fn.filereadable(first .. "/new.yml") == 1
    end)
    yes(H.log_has_line(fake.log, "ARG:" .. first .. "/pass"), H.read_file(fake.log))
  end

  tests["a relative ansible_vault_path is Neovim's, and a bare name is found on PATH"] = function()
    local fake = H.create_fake_vault()
    local root = H.make_project({ "[defaults]", "vault_password_file = .vault_pass" })
    vim.cmd("cd " .. vim.fn.fnameescape(fake.dir))
    vim.env.PATH = fake.dir .. ":" .. vim.env.PATH
    vim.fn.mkdir(root .. "/bin", "p")
    for _, path in ipairs({ "./fake vault", "../" .. vim.fs.basename(fake.dir) .. "/fake vault", "fake vault" }) do
      H.reset_config(fake, { password_files = false, ansible_vault_path = path })
      local buf = H.new_file_buffer(root .. "/group_vars/prod", "vault.yml", { "plain: value" })
      vim.cmd("VaultEncrypt")
      H.wait_until(function()
        return H.encrypted(buf)
      end, path)
      vim.api.nvim_buf_delete(buf, { force = true })
    end
  end

  tests["a relative path in a deleted directory does not become one in the root"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local gone = H.temp_dir()
    vim.cmd("cd " .. vim.fn.fnameescape(gone))
    vim.fn.delete(gone, "d")
    eq(credentials.expand_path("pass"), "pass")
    H.command_fails("VaultCreate new.yml")
    yes(H.notification_contains("Directory does not exist"), H.notification_text())
  end

  tests["an ansible_vault_path that expands to nothing can be corrected and retried"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { ansible_vault_path = "$AVN_TEST_BIN" })
    vim.env.AVN_TEST_BIN = ""
    local buf = H.new_buffer({ "plain: value" })
    H.command_fails("VaultEncrypt")
    yes(H.notification_contains("executable not found: $AVN_TEST_BIN"), H.notification_text())

    vim.env.AVN_TEST_BIN = fake.path
    H.clear_notifications()
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf) or H.notified_error()
    end)
    yes(H.encrypted(buf), H.notification_text())
  end

  ---The child runs in the config's directory, and would look a relative entry of
  ---PATH up there: a project could then supply the program that gets the secret.
  tests["the program is the one Neovim finds on PATH, or none"] = function()
    local fake = H.create_fake_vault()
    local root = H.make_project({ "[defaults]", "vault_password_file = .vault_pass" })
    vim.fn.mkdir(root .. "/bin")
    H.write_file(root .. "/bin/fake vault", "#!/bin/sh\ntouch '" .. root .. "/started'\nexit 1\n")
    vim.fn.setfperm(root .. "/bin/fake vault", "rwx------")

    vim.cmd("cd " .. vim.fn.fnameescape(H.temp_dir()))
    vim.fn.mkdir("bin")
    vim.uv.fs_symlink(fake.path, "bin/fake vault")
    vim.env.PATH = "bin:" .. vim.env.PATH
    H.reset_config(fake, { password_files = false, ansible_vault_path = "fake vault" })

    local buf = H.new_file_buffer(root .. "/group_vars/prod", "vault.yml", { "plain: value" })
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf) or H.notified_error()
    end)
    yes(H.encrypted(buf), H.notification_text())

    vim.fn.delete("bin/fake vault")
    vim.api.nvim_buf_set_lines(buf, 0, -1, false, H.inline("old", nil, "cfgsecret"))
    for _, command in ipairs({ "VaultEncrypt", "VaultRekey --new-vault-password-file " .. root .. "/.vault_pass" }) do
      H.command_fails(command)
      yes(H.notification_contains("executable not found: fake vault"), H.notification_text())
    end
    eq(vim.fn.filereadable(root .. "/started"), 0, "the project's own program was run")
  end

  --- Asking for a password -------------------------------------------------

  for _, command in ipairs({ "VaultEncrypt", "1VaultEncrypt --vault-id prod@prompt", "VaultCreate" }) do
    tests[command .. " refuses a mismatched password confirmation"] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake, { password_files = false })
      local prompts = 0
      H.patch(vim.fn, "inputsecret", function()
        prompts = prompts + 1
        return prompts == 1 and "secret" or "typo"
      end)
      local before = { "token: original" }
      if command == "VaultCreate" then
        local path = fake.dir .. "/new.yml"
        vim.cmd("VaultCreate " .. vim.fn.fnameescape(path))
        vim.api.nvim_buf_set_lines(0, 0, -1, false, before)
        H.write_fails()
        yes(vim.bo.modified)
        eq(vim.fn.filereadable(path), 0)
      else
        H.new_buffer(before)
        vim.cmd(command)
      end
      eq(prompts, 2)
      yes(H.notification_contains("do not match"))
      eq(H.lines(0), before)
      eq(H.calls(fake), 0)
    end
  end

  tests["an explicit ask outranks a configured password file"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local prompts = 0
    H.patch(vim.fn, "inputsecret", function()
      prompts = prompts + 1
      return "secret"
    end)
    local buf = H.new_buffer({ "plain: value" })
    vim.cmd("VaultEncrypt --ask-vault-password")
    H.wait_until(function()
      return H.encrypted(buf)
    end)
    eq(prompts, 2, "the typed password must be confirmed")
    yes(H.log_has_line(fake.log, "ENVPW:set"))
  end

  tests["a project prompt takes precedence over the configured password for encryption"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local root = H.make_project({ "[defaults]", "ask_vault_pass = true", "vault_identity_list = prod@prompt" })
    local buf = H.new_file_buffer(root, "vars.yml", { "token: value" })
    local asked = 0
    H.patch(vim.fn, "inputsecret", function()
      asked = asked + 1
      return "typed"
    end)
    vim.cmd("VaultEncrypt")
    eq(asked, 2)
    H.wait_until(function()
      return H.encrypted(buf)
    end)
    vim.fn.delete(root .. "/ansible.cfg")
    local typed = H.make_password_file(fake.dir, "typed", "typed-pass")
    vim.cmd("VaultDecrypt --vault-password-file " .. vim.fn.fnameescape(typed))
    H.wait_until(function()
      return H.lines(buf)[1] == "token: value"
    end)
  end

  tests["a cancelled prompt runs nothing"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    H.patch(vim.fn, "inputsecret", function()
      return ""
    end)
    local buf = H.new_buffer({ "plain: value" })
    H.command_fails("VaultEncrypt")
    yes(H.notification_contains("Password is required"))
    no(H.encrypted(buf))
    eq(H.calls(fake), 0)
  end

  ---Ansible does this to what is typed at its own prompt and to a password file.
  tests["whitespace around a typed password is not part of it"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local answers = {}
    H.patch(vim.fn, "inputsecret", function()
      return table.remove(answers, 1)
    end)
    local buf = H.new_buffer({ "plain: value" })
    answers = { " \ttwo words ", "two words\r" }
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf)
    end)
    vim.cmd("VaultDecrypt --vault-password-file " .. vim.fn.fnameescape(H.make_password_file(fake.dir, "two words")))
    H.wait_until(function()
      return not H.encrypted(buf)
    end)

    answers = { " \t " }
    H.command_fails("VaultEncrypt")
    yes(H.notification_contains("Password is required"), H.notification_text())
  end

  ---A project's `ansible.cfg` can name any script, and that script must not learn
  ---what was typed for another identity.
  for _, command in ipairs({ "VaultDecrypt", "VaultView", "VaultRekey", "1,3VaultRekey" }) do
    tests[command .. " runs a password script once and without the typed password"] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake, { password_files = false })
      local record, script = fake.dir .. "/record", fake.dir .. "/script"
      H.write_file(script, ("#!/bin/sh\necho RUN >> '%s'\nenv >> '%s'\necho other\n"):format(record, record))
      vim.fn.setfperm(script, "rwx------")
      -- Named twice, the second time under a label of its own.
      local root = H.make_project({
        "[defaults]",
        "ask_vault_pass = true",
        "vault_identity_list = dev@" .. script .. ", prod@" .. script,
      })
      local inline = command == "1,3VaultRekey"
      -- Decrypt stops at the source that works, so it needs the one the script has.
      local password = command == "VaultDecrypt" and "other" or "TYPED-7f3a"
      local content = inline and H.inline("value", nil, password) or H.envelope("value\n", password)
      H.new_file_buffer(root, "vault.yml", content)
      H.patch(vim.fn, "inputsecret", function()
        return "TYPED-7f3a"
      end)

      local windows = #vim.api.nvim_list_wins()
      vim.cmd(command .. (command:find("Rekey") and " --new-vault-id new@" .. script or ""))
      H.wait_until(function()
        return H.notification_contains("success") or #vim.api.nvim_list_wins() > windows
      end)
      local recorded = H.read_file(record)
      no(recorded:find("TYPED-7f3a", 1, true), "the script was given the typed password")
      eq(select(2, recorded:gsub("RUN\n", "")), command:find("Rekey") and 2 or 1, "once for each side of a rekey")
    end
  end

  --- Identities that ask for a password ------------------------------------

  ---`ansible-vault` collects a `prompt` source itself, from a terminal the child
  ---does not have — and its stdin is already carrying the content, so the literal
  ---source either makes the child read that content as the password or wait for a
  ---terminal that never arrives. The plugin has to ask in Neovim instead.
  tests["a vault id that asks is answered in Neovim, not by the child"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local asked = {}
    H.patch(vim.fn, "inputsecret", function(question)
      table.insert(asked, tostring(question))
      return "typed-prod"
    end)

    local buf = H.new_buffer({ "plain: value" })
    vim.cmd("VaultEncrypt --vault-id prod@prompt")
    H.wait_until(function()
      return H.encrypted(buf)
    end, "an asking vault id must work without a controlling terminal")

    eq(#asked, 2, "the plugin asks for confirmation")
    yes(asked[1]:find("prod", 1, true) ~= nil, "the question must name the identity: " .. asked[1])
    no(H.log_has_line(fake.log, "ARG:prod@prompt"), "the child must never be handed the literal prompt source")
    yes(H.log_has_line(fake.log, "ENVPW:set"), "the answer travels in the environment")
    eq(H.lines(buf)[1], "$ANSIBLE_VAULT;1.2;AES256;prod", "the identity's own label must be the one written")

    -- Per operation, like every other typed password.
    vim.cmd("VaultDecrypt --vault-id prod@prompt")
    H.wait_until(function()
      return H.lines(buf)[1] == "plain: value"
    end, "the same identity must open what it sealed")
    eq(#asked, 3, "each operation must ask again rather than cache the password")
  end

  tests["two asking identities never share one password"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, {
      password_files = false,
      vault_ids = { "prod@prompt", "dev@prompt_ask_vault_pass" },
      encrypt_vault_id = "dev",
    })
    local asked = {}
    H.patch(vim.fn, "inputsecret", function(question)
      local label = tostring(question):find("prod", 1, true) and "prod" or "dev"
      table.insert(asked, label)
      return label .. "-secret"
    end)

    local buf = H.new_buffer({ "plain: value" })
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf)
    end, "encryption with the selected identity did not finish")
    eq(asked, { "dev", "dev" }, "only the selected password is needed for encryption")
    eq(H.lines(buf)[1], "$ANSIBLE_VAULT;1.2;AES256;dev", "the named identity is the one encrypted with")

    asked = {}
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "plain: value"
    end, "the file must be sealed with the answer given for its own label")
    eq(asked, { "prod", "dev" }, "reads still ask each identity in order")
  end

  tests["an asking identity inherited from ansible.cfg is answered too"] = function()
    local fake = H.create_fake_vault()
    local root = H.make_project({ "[defaults]", "vault_identity_list = prod@prompt, backup@.vault_pass" })
    H.reset_config(fake, { password_files = false })
    local asked = 0
    H.patch(vim.fn, "inputsecret", function()
      asked = asked + 1
      return "cfg-typed"
    end)

    local buf = H.new_file_buffer(root, "vault.yml", H.envelope("plain: value", "cfgsecret", "prod"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.text(buf) == "plain: value"
    end)
    eq(asked, 1, "only the entry that asks is asked about")
    no(H.log_contains(fake.log, "prompt"), "no source handed to Ansible may ask for itself")
    yes(H.log_has_line(fake.log, "ARG:backup@" .. root .. "/.vault_pass"), "the entries that do not ask must be kept")
  end

  tests["an asking entry is answered alongside an explicit password file"] = function()
    local fake = H.create_fake_vault()
    local root = H.make_project({ "[defaults]", "vault_identity_list = prod@prompt" })
    H.reset_config(fake, { password_files = H.make_password_file(fake.dir, "my-secret", "mine") })
    H.patch(vim.fn, "inputsecret", function()
      return "cfg-typed"
    end)

    local buf = H.new_file_buffer(root, "vault.yml", H.envelope("plain: value", "cfg-typed", "prod"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.text(buf) == "plain: value"
    end, "the configured entry must still be reachable")
  end

  tests["cancelling an asking vault id runs nothing"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false, vault_ids = { "prod@prompt" } })
    H.patch(vim.fn, "inputsecret", function()
      return ""
    end)
    local buf = H.new_buffer({ "plain: value" })
    local before = H.lines(buf)
    H.command_fails("VaultEncrypt")
    yes(H.notification_contains("Password is required"))
    eq(H.lines(buf), before, "a cancelled prompt must not touch the buffer")
    eq(H.calls(fake), 0, "nor start the child")
  end

  tests["an asking vault id fails closed when the helper cannot be installed"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false, vault_ids = { "prod@prompt" } })
    local helper, helper_dir = H.askpass_path()
    -- Installed helpers are cached, so the fail-closed path is only reached
    -- again once the script is gone.
    vim.fn.mkdir(helper_dir, "p", 448)
    vim.fn.delete(helper)
    local stdpath = vim.fn.stdpath
    H.patch(vim.fn, "stdpath", function(what)
      return what == "run" and "" or stdpath(what)
    end)
    local typed = "NEVER-ON-DISK-3c1a"
    H.patch(vim.fn, "inputsecret", function()
      return typed
    end)

    local buf = H.new_buffer({ "plain: value" })
    H.command_fails("VaultEncrypt")
    yes(H.notification_contains("without writing it to disk"), H.notification_text())
    no(H.encrypted(buf), "nothing may be encrypted with a password that could not be passed safely")
    eq(H.calls(fake), 0, "the child must not be started at all")
    eq(H.grep_under(helper_dir, typed), {}, "no password file fallback may be written")
  end

  tests["a command vault-id replaces both configured lists"] = function()
    local fake = H.create_fake_vault()
    local dev = H.make_password_file(fake.dir, "secret", "dev pass")
    local prod = H.make_password_file(fake.dir, "other", "prod pass")
    local configured = H.reset_config(fake, { vault_ids = { "dev@" .. dev, "prod@" .. prod } })

    local buf = H.new_buffer({ "plain: value" })
    vim.cmd("VaultEncrypt --vault-id only@" .. vim.fn.fnameescape(dev))
    H.wait_until(function()
      return H.encrypted(buf)
    end)
    yes(H.log_has_line(fake.log, "ARG:only@" .. dev), "the override should be the credential used")
    no(H.log_has_line(fake.log, "ARG:prod@" .. prod), "configured vault_ids must not survive the override")
    no(H.log_has_line(fake.log, "ARG:" .. configured.password_files), "nor must the configured password file")
  end

  tests["password_files outranks vault_ids"] = function()
    local fake = H.create_fake_vault()
    local pass = H.make_password_file(fake.dir)
    local ids = H.make_password_file(fake.dir, "secret", "id pass")
    H.reset_config(fake, { password_files = pass, vault_ids = { "prod@" .. ids } })
    local buf = H.new_buffer({ "plain: value" })
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf)
    end)
    yes(H.log_has_line(fake.log, "ARG:" .. pass))
    no(H.log_has_line(fake.log, "ARG:prod@" .. ids))
  end

  ---One rule wherever the label comes from: the command, `setup()`, the project, the
  ---header the text had before. The password is that of the identity carrying it,
  ---and only a label that nobody carries can go on a source without one.
  for name, case in pairs({
    ["the command, for setup"] = { flags = "--encrypt-vault-id dev", want = { "dev", "ids" } },
    ["the command, for the project"] = { flags = "--encrypt-vault-id prod", want = { "prod", "cfgsecret" } },
    ["the command, for both"] = { flags = "--encrypt-vault-id both", want = { "both", "ids" } },
    ["the command, for nobody"] = { flags = "--encrypt-vault-id new", want = { "new", "mine" } },
    ["the command, for the password file"] = { flags = "--encrypt-vault-id default", want = { nil, "mine" } },
    ["setup"] = {
      setup = { encrypt_vault_id = "prod" },
      demand = "both",
      header = "both",
      want = { "prod", "cfgsecret" },
    },
    ["setup, for nobody"] = { setup = { encrypt_vault_id = "new" }, want = { "new", "mine" } },
    ["the command before setup"] = {
      setup = { encrypt_vault_id = "prod" },
      flags = "--encrypt-vault-id dev",
      want = { "dev", "ids" },
    },
    ["ansible.cfg"] = { demand = "prod", want = { "prod", "cfgsecret" } },
    ["ansible.cfg, for setup"] = { demand = "both", want = { "both", "ids" } },
    ["the header before ansible.cfg"] = { demand = "prod", header = "dev", want = { "dev", "ids" } },
    ["the header before ansible.cfg, for the project"] = {
      demand = "both",
      header = "prod",
      want = { "prod", "cfgsecret" },
    },
    ["the header before ansible.cfg, for nobody"] = { demand = "prod", header = "old", want = { "old", "mine" } },
    ["the header before ansible.cfg, typed"] = {
      demand = "prod",
      header = "old",
      flags = "--ask-vault-password",
      want = { "old", "typed" },
    },
    -- Nothing can carry the old label, so it cannot be kept.
    ["ansible.cfg, for a lost header"] = {
      demand = "prod",
      header = "old",
      files = false,
      want = { "prod", "cfgsecret" },
    },
    ["ansible.cfg, for a lost header without setup"] = {
      demand = "prod",
      header = "old",
      files = false,
      ids = false,
      want = { "prod", "cfgsecret" },
    },
    ["the environment"] = { demand = "dev", env = "prod", want = { "prod", "cfgsecret" } },
    ["the header, for setup"] = { header = "dev", want = { "dev", "ids" } },
    ["the header, for the project"] = { header = "prod", want = { "prod", "cfgsecret" } },
    ["the header, for nobody"] = { header = "old", want = { "old", "mine" } },
    ["the header, with vault_ids only"] = { header = "old", files = false, want = { "dev", "ids" } },
    -- A source given in the command is the one to use.
    ["the command, with a file"] = {
      flags = "--encrypt-vault-id prod --vault-password-file OTHER",
      want = { "prod", "other" },
    },
    ["ansible.cfg, with a file"] = { demand = "prod", flags = "--vault-password-file OTHER", want = { nil, "other" } },
    ["ansible.cfg, with an identity"] = { demand = "prod", flags = "--vault-id x@OTHER", want = { "x", "other" } },
    ["ansible.cfg, with two identities"] = {
      demand = "prod",
      flags = "--vault-id x@OTHER --vault-id prod@OTHER",
      want = { "prod", "other" },
    },
    ["the header, with a file"] = {
      header = "prod",
      flags = "--vault-password-file OTHER",
      want = { "prod", "other" },
    },
    -- `ask_vault_pass` asks only for what no identity supplies.
    ["the command, with ask_vault_pass"] = {
      ask = true,
      flags = "--encrypt-vault-id prod",
      want = { "prod", "cfgsecret" },
    },
    ["the command, for nobody, with ask_vault_pass"] = {
      ask = true,
      flags = "--encrypt-vault-id new",
      want = { "new", "typed" },
    },
    ["ansible.cfg, with ask_vault_pass"] = { ask = true, demand = "prod", want = { "prod", "cfgsecret" } },
    ["ansible.cfg, with --ask-vault-password"] = {
      demand = "prod",
      flags = "--ask-vault-password",
      want = { "prod", "typed" },
    },
    ["nothing, with ask_vault_pass"] = { ask = true, want = { nil, "typed" } },
  }) do
    tests["the password belongs to the label chosen by " .. name] = function()
      local fake = H.create_fake_vault()
      local mine = H.make_password_file(fake.dir, "mine", "mine")
      local ids = H.make_password_file(fake.dir, "ids", "ids")
      local cfg = { "[defaults]", "vault_identity_list = prod@.vault_pass, both@.vault_pass" }
      if case.demand then
        table.insert(cfg, "vault_encrypt_identity = " .. case.demand)
      end
      if case.ask then
        table.insert(cfg, "ask_vault_pass = true")
      end
      local root = H.make_project(cfg)
      H.write_file(root .. "/other", "other\n")
      local vault_ids = case.files == false and { "dev@" .. ids } or { "dev@" .. ids, "both@" .. ids }
      if case.ids == false then
        vault_ids = nil
      end
      H.reset_config(
        fake,
        vim.tbl_extend(
          "force",
          { password_files = case.files ~= false and mine, vault_ids = vault_ids },
          case.setup or {}
        )
      )
      vim.env.ANSIBLE_VAULT_ENCRYPT_IDENTITY = case.env
      local questions = {}
      H.patch(vim.fn, "inputsecret", function(question)
        table.insert(questions, question)
        return "typed"
      end)

      local label, secret = case.want[1], case.want[2]
      local function check(header, body)
        eq(header, label and "$ANSIBLE_VAULT;1.2;AES256;" .. label or "$ANSIBLE_VAULT;1.1;AES256")
        yes(body:find(H.hex(vim.fn.sha256(secret)), 1, true), "encrypted with another password than " .. secret)
        local question = label and ("Vault password (%s): "):format(label) or "Ansible Vault Password: "
        eq(questions, secret == "typed" and { question, "Confirm " .. question } or {})
        questions = {}
      end
      local flags = case.flags and " " .. case.flags:gsub("OTHER", vim.fn.fnameescape(root .. "/other")) or ""
      local buf = H.new_file_buffer(root, "vars.yml", { "plain: value" })
      vim.b[buf].ansible_vault_label = case.header
      vim.cmd("VaultEncrypt" .. flags)
      H.wait_until(function()
        return H.encrypted(buf)
      end)
      check(unpack(H.lines(buf)))
      local note = (label or "default") ~= (case.header or "default")
      eq(H.notification_contains("encrypted successfully with vault ID '" .. (label or "default") .. "'"), note)

      if not case.header then
        local path = root .. "/new.yml"
        vim.cmd("VaultCreate" .. flags .. " " .. vim.fn.fnameescape(path))
        vim.api.nvim_buf_set_lines(0, 0, -1, false, { "created" })
        vim.cmd("silent write")
        check(unpack(vim.split(H.read_file(path), "\n")))
      end
    end
  end

  ---A file can still be opened by the same people after Decrypt and Encrypt. The names
  ---are files with a password of the same name: TEAM is the project's, the others are
  ---the user's.
  for name, case in pairs({
    ["the project's password file"] = { files = { "mine" }, project = { "vault_password_file = TEAM" }, by = "team" },
    ["the project's, with vault IDs in setup()"] = {
      ids = { "me@MINE" },
      project = { "vault_password_file = TEAM" },
      by = "team",
    },
    ["the project's, with the same label as one in setup()"] = {
      ids = { "prod@MINE" },
      project = { "vault_identity_list = prod@TEAM" },
      header = "prod",
      by = "team",
    },
    ["a password file, for a label that a vault ID has"] = {
      files = { "mine" },
      ids = { "prod@OTHER" },
      header = "prod",
      by = "mine",
    },
    ["a label that no vault ID has"] = {
      ids = { "dev@MINE", "ops@OTHER" },
      header = "prod",
      by = "other",
      want = { "ops", "other" },
    },
    ["the project's password file, for a label nothing has"] = {
      files = false,
      project = { "vault_password_file = TEAM" },
      header = "prod",
      by = "team",
    },
    ["the project's vault ID, for another label"] = {
      files = false,
      project = { "vault_identity_list = dev@TEAM" },
      header = "prod",
      by = "team",
    },
    ["the project's password file, for the label the project wants"] = {
      files = false,
      project = { "vault_password_file = TEAM", "vault_encrypt_identity = prod" },
      header = "prod",
      by = "team",
    },
    ["one of several vault IDs, without a label"] = {
      ids = { "dev@MINE", "ops@OTHER" },
      by = "other",
      want = { "ops", "other" },
    },
    ["the second password file"] = { files = { "mine", "other" }, by = "other" },
    ["the label the project wants comes first"] = {
      files = { "mine" },
      project = { "vault_identity_list = prod@TEAM", "vault_encrypt_identity = prod" },
      by = "mine",
      want = { "prod", "team" },
    },
    ["the label in the command comes first"] = {
      ids = { "dev@MINE", "prod@OTHER" },
      header = "dev",
      by = "mine",
      flags = "--encrypt-vault-id prod",
      want = { "prod", "other" },
    },
    ["a source of the command comes first"] = {
      files = { "mine" },
      by = "mine",
      flags = "--vault-password-file OTHER",
      want = { nil, "other" },
      note = "OTHER. Decrypt used MINE",
    },
    ["a file that is gone"] = {
      files = { "mine" },
      project = { "vault_password_file = TEAM" },
      by = "team",
      gone = "team",
      want = { nil, "mine" },
      note = "MINE. Decrypt used TEAM",
    },
    ["a source only the Decrypt command named"] = {
      files = { "mine" },
      by = "other",
      with = "--vault-password-file OTHER",
      want = { nil, "mine" },
      note = "MINE. Decrypt used OTHER",
    },
    ["a typed password"] = {
      files = { "mine" },
      by = "typed",
      with = "--ask-vault-password",
      want = { nil, "mine" },
      note = "MINE. Decrypt used a typed password",
    },
    ["a typed password that is asked for again"] = { files = false, by = "typed", asks = 3 },
  }) do
    for _, scope in ipairs({ "whole", "inline" }) do
      tests["Encrypt uses the password that Decrypt used: " .. name .. " (" .. scope .. ")"] = function()
        local fake = H.create_fake_vault()
        local path = {}
        for _, who in ipairs({ "mine", "other", "team" }) do
          path[who] = H.make_password_file(fake.dir, who, who)
        end
        local function fill(text)
          return (text:gsub("%u%u%u%u+", function(who)
            return path[who:lower()]
          end))
        end
        local cfg = vim.list_extend({ "[defaults]" }, vim.tbl_map(fill, case.project or {}))
        local root = H.make_project(cfg)
        H.reset_config(fake, {
          password_files = case.files and vim.tbl_map(function(who)
            return path[who]
          end, case.files) or false,
          vault_ids = case.ids and vim.tbl_map(fill, case.ids),
        })
        local asked = 0
        H.patch(vim.fn, "inputsecret", function()
          asked = asked + 1
          return "typed"
        end)
        local function command(text)
          return text
              and " " .. (text:gsub("%u%u%u%u+", function(who)
                return vim.fn.fnameescape(path[who:lower()])
              end))
            or ""
        end

        local content = scope == "whole" and H.envelope("a: old\n", case.by, case.header)
          or H.inline("old", "a:", case.by, case.header)
        local buf = H.new_file_buffer(root, "vars.yml", content)
        vim.cmd("VaultDecrypt" .. command(case.with))
        H.wait_until(function()
          return H.lines(buf)[1] == "a: old"
        end)
        vim.fn.setline(1, "a: new")
        if case.gone then
          vim.fn.delete(path[case.gone])
        end
        H.clear_notifications()
        vim.cmd((scope == "whole" and "VaultEncrypt" or "1VaultEncrypt") .. command(case.flags))
        H.wait_until(function()
          return H.text(buf):find("$ANSIBLE_VAULT;", 1, true) ~= nil
        end)

        local label, password = unpack(case.want or { case.header, case.by }, 1, 2)
        local header = "$ANSIBLE_VAULT;" .. (label and "1.2;AES256;" .. label or "1.1;AES256")
        yes(H.text(buf):find(header .. "\n", 1, true), H.text(buf))
        yes(
          H.text(buf):gsub("[ \n]", ""):find(H.hex(vim.fn.sha256(password)), 1, true),
          "not encrypted with " .. password
        )
        eq(asked, case.asks or case.with == "--ask-vault-password" and 1 or 0)
        local text = H.notification_text()
        eq(text:find("Decrypt used", 1, true) ~= nil, case.note ~= nil, text)
        if case.note then
          yes(text:find("with the password from " .. fill(case.note), 1, true), text)
        end
      end
    end
  end

  tests["Decrypt with a single password starts ansible-vault once"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local buf = H.new_file_buffer(fake.dir, "vars.yml", H.envelope("a: old\n"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "a: old"
    end)
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf)
    end)
    eq({ H.calls(fake, "decrypt"), H.calls(fake, "encrypt") }, { 1, 1 })
  end

  tests["a label the project asks for and nobody has is an error that says what to do"] = function()
    local fake = H.create_fake_vault()
    local pass = H.make_password_file(fake.dir)
    local root = H.make_project({ "[defaults]", "vault_encrypt_identity = prod" })
    local cfg = "vault_encrypt_identity in " .. root .. "/ansible.cfg"
    local content = { "plain: value" }
    for _, case in ipairs({
      {
        { password_files = false, vault_ids = { "dev@" .. pass, "test@" .. pass } },
        cfg,
        "(dev, test)",
        header = "old",
      },
      { { password_files = pass }, cfg, "(default)" },
      { { password_files = pass }, "ANSIBLE_VAULT_ENCRYPT_IDENTITY", "(default)" },
    }) do
      H.reset_config(fake, case[1])
      vim.env.ANSIBLE_VAULT_ENCRYPT_IDENTITY = case[2] ~= cfg and "prod" or nil
      local buf = H.new_file_buffer(root, "vars.yml", content)
      vim.b[buf].ansible_vault_label = case.header
      for _, command in ipairs({ "VaultEncrypt", "1VaultEncrypt", "VaultCreate " .. root .. "/new.yml" }) do
        H.command_fails(command)
        for _, text in ipairs({
          case[2] .. " asks for vault ID 'prod'",
          case[3],
          "--encrypt-vault-id",
          "encrypt_vault_id",
        }) do
          yes(H.notification_contains(text), H.notification_text())
        end
      end
      eq(H.lines(buf), content)
      eq(H.calls(fake), 0)

      -- Following the advice has to work.
      vim.cmd("VaultEncrypt --encrypt-vault-id " .. case[3]:match("%w+"))
      H.wait_until(function()
        return H.encrypted(buf)
      end)
      vim.fn.delete(fake.log)
      vim.api.nvim_buf_delete(buf, { force = true })
    end
  end

  for _, command in ipairs({ "VaultDecrypt", "1,3VaultDecrypt", "VaultRekey", "1,3VaultRekey" }) do
    tests[command .. " holds the buffer while a password script runs"] = function()
      local fake = H.create_fake_vault()
      local record, script = fake.dir .. "/record", fake.dir .. "/script"
      H.write_file(script, ("#!/bin/sh\necho RUN >> '%s'\nsleep 0.3\necho secret\n"):format(record))
      vim.fn.setfperm(script, "rwx------")
      H.reset_config(fake, { password_files = script })
      local inline = command:find("1,3", 1, true)
      local buf = H.new_file_buffer(fake.dir, "vault.yml", inline and H.inline("value") or H.envelope("value\n"))
      local rekey = command:find("Rekey") and " --new-vault-password-file " or nil
      local full = command
        .. (rekey and rekey .. vim.fn.fnameescape(H.make_password_file(fake.dir, "new", "new")) or "")

      -- One that could not start does not hold it.
      H.command_fails(command .. (rekey and " --new-vault-id new@/no/such" or " --vault-id x@/no/such"))
      H.clear_notifications()
      H.write_file(record, "")
      local before = H.text(buf)
      vim.cmd(full)
      vim.cmd(full)
      yes(H.notification_contains("already running"), H.notification_text())
      H.wait_until(function()
        return H.text(buf) ~= before
      end)
      eq(H.read_file(record), "RUN\n")
    end
  end

  ---The content is settled before the password is, which can take as long as the user
  ---does. What the buffer holds by then may be plaintext, and is not theirs to quote.
  for _, command in ipairs({ "VaultDecrypt", "VaultView", "VaultEdit", "VaultRekey" }) do
    for _, range in ipairs({ "", "1,3" }) do
      for _, change in ipairs({ "typed", "reloaded", "closed", "typed during the question" }) do
        tests[range .. command .. " works on the vault it was started on, not on text " .. change] = function()
          local fake = H.create_fake_vault()
          local script = fake.dir .. "/script"
          H.write_file(script, "#!/bin/sh\nsleep 0.2\necho secret\n")
          vim.fn.setfperm(script, "rwx------")
          H.reset_config(fake, { password_files = script })
          local content = range == "" and H.envelope("value\n") or H.inline("value")
          local buf, path = H.new_file_buffer(fake.dir, "vault.yml", content)
          local flags = command == "VaultRekey" and " --new-vault-id new@" .. script or ""

          local function disturb()
            if change == "closed" then
              vim.cmd("bdelete!")
            elseif change == "reloaded" then
              H.write_file(path, "password: hunter2\n")
              vim.cmd("edit!")
            else
              vim.api.nvim_buf_set_lines(buf, 0, -1, false, { "password: hunter2" })
            end
          end
          local asking = change == "typed during the question"
          if asking then
            flags = flags .. " --ask-vault-password"
            H.patch(vim.fn, "inputsecret", function()
              disturb()
              return "secret"
            end)
          end

          local windows = #vim.api.nvim_list_wins()
          vim.cmd(range .. command .. flags)
          if not asking then
            disturb()
          end
          H.wait_until(function()
            return H.notification_text() ~= "" or #vim.api.nvim_list_wins() > windows
          end)
          for _, leak in ipairs({ "hunter2", "not vault encrypted" }) do
            no(H.notification_contains(leak), H.notification_text())
          end
          if change ~= "closed" then
            eq(H.lines(buf), { "password: hunter2" })
          end
          if command == "VaultView" then
            eq(H.lines(0), { "value" })
          end
        end
      end
    end
  end

  --- What the child is actually given ------------------------------------

  tests["the plugin identity is put ahead of the ansible.cfg list, which is kept"] = function()
    local fake = H.create_fake_vault()
    local root = H.make_project({ "[defaults]", "vault_identity_list = prod@.vault_pass" })
    local mine = H.make_password_file(fake.dir, "my-secret", "mine")
    H.reset_config(fake, { password_files = false, vault_ids = { "prod@" .. mine } })

    local creds = H.resolve_credentials(nil, { file_path = root .. "/group_vars/prod/vault.yml" })
    eq(
      creds.identities,
      { "prod@" .. mine, "prod@" .. root .. "/.vault_pass" },
      "ours first, and the configured entry still there so its content still opens"
    )
    eq(creds.cwd, root, "the child runs where the config was found, as Ansible does for a relative path")
    eq(creds.env.ANSIBLE_ASK_VAULT_PASS, "False", "the child must never try to prompt on a pipe")
  end

  tests["a vault id source can contain a comma beside a project's list"] = function()
    local fake = H.create_fake_vault()
    local root = H.make_project({ "[defaults]", "vault_identity_list = prod@.vault_pass" })
    H.reset_config(
      fake,
      { password_files = false, vault_ids = "dev@" .. H.make_password_file(fake.dir, "secret", "a,b") }
    )
    local buf = H.new_file_buffer(root, "vault.yml", H.envelope("plain: value"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.text(buf) == "plain: value"
    end)
  end

  tests["ansible.cfg alone supplies credentials"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local root = H.make_project({ "[defaults]", "vault_password_file = .vault_pass" })
    local buf = H.new_file_buffer(root .. "/group_vars/prod", "vault.yml", H.envelope("plain: value", "cfgsecret"))

    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.text(buf) == "plain: value"
    end)
    yes(H.log_has_line(fake.log, "CWD:" .. root), "the child must run where the config was found")

    local plan = credentials.plan(config.values, { file_path = root .. "/group_vars/prod/vault.yml" })
    eq(plan.cfg.cfg_path, root .. "/ansible.cfg")
    eq(plan.source, "ansible.cfg")
  end

  tests["a project .ansible.cfg supplies credentials too"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local root = H.make_project({ "[defaults]", "vault_password_file = .vault_pass" }, ".ansible.cfg")
    local buf = H.new_file_buffer(root .. "/group_vars/prod", "vault.yml", { "plain: value" })

    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf)
    end, "a project .ansible.cfg must be enough to encrypt with, as the health report claims")
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.text(buf) == "plain: value"
    end)
  end

  tests["a relative ANSIBLE_CONFIG is settled before the child changes directory"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local root = H.make_project({ "[defaults]", "vault_password_file = .vault_pass" })
    vim.fn.mkdir(root .. "/nested", "p")
    H.write_file(root .. "/nested/ansible.cfg", "[defaults]\nvault_password_file = .vault_pass\n")
    H.write_file(root .. "/nested/.vault_pass", "nestedsecret\n")

    local cfg = require("ansible-vault.ansible_cfg")
    vim.cmd("cd " .. vim.fn.fnameescape(root))
    local here = vim.fn.getcwd()
    -- A directory, which is the harder half of what ANSIBLE_CONFIG accepts.
    vim.env.ANSIBLE_CONFIG = "nested"

    local resolved = cfg.resolve(here .. "/group_vars/prod/vault.yml")
    eq(resolved.cfg_path, here .. "/nested/ansible.cfg", "the child runs elsewhere, so a relative path cannot survive")
    eq(resolved.settings.vault_password_file, here .. "/nested/.vault_pass")
    eq(cfg.config_env(resolved).ANSIBLE_CONFIG, here .. "/nested/ansible.cfg", "a password script reads the same file")
    eq(vim.env.ANSIBLE_CONFIG, "nested", "the user's own environment must be left as it is")
  end

  tests["ANSIBLE_VAULT_PASSWORD_FILE outranks ansible.cfg"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local root = H.make_project({ "[defaults]", "vault_password_file = .vault_pass" })
    vim.env.ANSIBLE_VAULT_PASSWORD_FILE = H.make_password_file(fake.dir)
    local plan = credentials.plan(config.values, { file_path = root .. "/group_vars/prod/vault.yml" })
    yes(plan.source:find("ANSIBLE_* environment", 1, true) ~= nil, plan.source)
  end

  tests["a symlinked TMPDIR keeps test paths outside the project that owns the link"] = function()
    local root = H.make_project({ "[defaults]", "vault_password_file = .vault_pass" })
    local physical = H.temp_dir()
    assert(vim.uv.fs_symlink(physical, root .. "/tmp"))
    local script = [[source tests/test_env.sh && printf '%s\n' "$TMPDIR" "$HOME" "$XDG_RUNTIME_DIR"]]
    local result = vim.system({ "bash", "-c", script }, { cwd = H.root, env = { TMPDIR = root .. "/tmp" } }):wait()
    eq(result.code, 0, result.stderr)
    for _, path in ipairs(vim.split(vim.trim(result.stdout), "\n")) do
      yes(vim.startswith(path, physical .. "/"), "config search could reach the project from " .. path)
    end
  end

  for _, command in ipairs({ "VaultEncrypt", "VaultDecrypt", "VaultEdit", "VaultRekey" }) do
    tests[command .. " names the password source it cannot read"] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake, { password_files = false })
      vim.env.AVN_TEST_DIR = "other"
      local empty = H.make_password_file(fake.dir, "", "empty")
      -- Ansible would expand the name of the directory and read another file.
      local expandable = fake.dir .. "/$AVN_TEST_DIR"
      for _, dir in ipairs({ expandable, fake.dir .. "/other" }) do
        vim.fn.mkdir(dir)
        H.write_file(dir .. "/pass", "secret\n")
      end
      -- :cd would expand the name; this is like starting Neovim there.
      assert(vim.uv.chdir(expandable))
      local content = command == "VaultEncrypt" and { "plain: value" } or H.envelope("plain: value")
      local buf = H.new_file_buffer(fake.dir, "vault.yml", content)
      for argument, path in pairs({
        ["prod@/no/such-file"] = "/no/such-file",
        ["prod@" .. vim.fn.fnameescape(empty)] = empty,
        ["prod@pass"] = expandable .. "/pass",
      }) do
        local flag = " --vault-id "
        if command == "VaultRekey" then
          flag = " --vault-password-file ../other/pass --new-vault-id "
        end
        H.command_fails(command .. flag .. argument)
        yes(H.notification_contains(path .. " (vault ID 'prod')"), H.notification_text())
        eq(H.lines(buf), content)
      end
      eq(H.calls(fake), 0)
    end
  end

  ---Set but empty still outranks the file, as `ansible-config dump` shows.
  tests["an empty ANSIBLE_* variable switches the ansible.cfg setting off"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false, vault_ids = "mine@/mine" })
    H.patch(vim.fn, "inputsecret", function()
      return ""
    end)
    local root = H.make_project({
      "[defaults]",
      "ask_vault_pass = true",
      "vault_password_file = .vault_pass",
      "vault_identity_list = prod@old",
      "vault_encrypt_identity = prod",
      "vault_identity = team",
    })
    for _, name in ipairs({ "PASSWORD_FILE", "IDENTITY_LIST", "ENCRYPT_IDENTITY", "IDENTITY" }) do
      vim.env["ANSIBLE_VAULT_" .. name] = ""
    end
    vim.env.ANSIBLE_ASK_VAULT_PASS = ""
    local context = { file_path = root .. "/group_vars/prod/vault.yml" }
    eq(H.resolve_credentials(nil, context).identities, { "mine@/mine" })

    H.reset_config(fake, { password_files = H.make_password_file(fake.dir) })
    vim.env.ANSIBLE_VAULT_IDENTITY = ""
    vim.env.ANSIBLE_ASK_VAULT_PASS = ""
    vim.env.ANSIBLE_VAULT_ENCRYPT_IDENTITY = ""
    local buf = H.new_file_buffer(root, "vars.yml", { "plain: value" })
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf)
    end)
    eq(H.lines(buf)[1], "$ANSIBLE_VAULT;1.1;AES256", "Ansible takes an empty default label for none")
  end

  tests["a symlinked ansible.cfg is discovered upward and its relative paths resolve against it"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local root = H.make_project({ "[defaults]", "vault_password_file = .vault_pass" }, "inner.cfg")
    assert(vim.uv.fs_symlink("inner.cfg", root .. "/ansible.cfg"))
    local cfg = require("ansible-vault.ansible_cfg")
    local resolved = cfg.resolve(root .. "/group_vars/prod/vault.yml")
    eq(resolved.settings.vault_password_file, root .. "/.vault_pass")
    eq(resolved.cwd, root)
    yes(resolved.has_credentials)
  end

  ---Anyone could have put that file there, and it can name a script to run.
  ---Ansible skips it too, but not once the plugin has named it in ANSIBLE_CONFIG.
  tests["an ansible.cfg anyone could have written is ignored, and said to be"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local outer = H.make_project({ "[defaults]", "vault_identity_list = outer@.vault_pass" })
    local shared = outer .. "/shared"
    vim.fn.mkdir(shared .. "/sub", "p")
    H.write_file(shared .. "/ansible.cfg", "[defaults]\nvault_identity_list = shared@/planted\n")
    vim.fn.setfperm(shared, "rwxrwxrwx")
    local buf = H.new_file_buffer(shared .. "/sub", "vault.yml", { "plain: value" })

    eq(complete("VaultEncrypt --encrypt-vault-id "), { "outer" }, "the search goes on above that directory")
    eq(H.notification_text(), "", "completion must not interrupt with a message")

    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf)
    end)
    yes(H.log_has_line(fake.log, "CWD:" .. outer), H.read_file(fake.log))
    no(H.log_has_line(fake.log, "ENV:ANSIBLE_CONFIG=" .. shared .. "/ansible.cfg"))
    yes(H.notification_contains("Ignoring " .. shared .. "/ansible.cfg"), H.notification_text())

    -- A directory is checked as it is named on disk, whatever its name expands to.
    vim.env.AVN_TEST_DIR = "other"
    local odd = outer .. "/$AVN_TEST_DIR"
    for _, dir in ipairs({ odd, outer .. "/other" }) do
      vim.fn.mkdir(dir .. "/sub", "p")
      H.write_file(dir .. "/ansible.cfg", "[defaults]\nvault_identity_list = planted@/planted\n")
    end
    vim.fn.setfperm(odd, "rwxrwxrwx")
    local plan = credentials.plan(config.values, { file_path = odd .. "/sub/vault.yml" })
    eq(plan.cfg.cfg_path, outer .. "/ansible.cfg")
    yes(plan.cfg.ignored:find(odd .. "/ansible.cfg", 1, true) ~= nil, plan.cfg.ignored)

    -- Naming the file is how the user vouches for it, here as in Ansible.
    H.clear_notifications()
    vim.env.ANSIBLE_CONFIG = shared .. "/ansible.cfg"
    eq(complete("VaultEncrypt --encrypt-vault-id "), { "shared" })
    eq(H.resolve_credentials(nil, { file_path = shared .. "/sub/vault.yml" }).cwd, shared)
    no(H.notification_contains("Ignoring"), H.notification_text())

    -- So is the one in the home directory, which Ansible reads whatever its mode.
    vim.env.ANSIBLE_CONFIG = nil
    vim.env.HOME = shared
    vim.fn.rename(shared .. "/ansible.cfg", shared .. "/.ansible.cfg")
    vim.fn.rename(outer .. "/ansible.cfg", outer .. "/unused.cfg")
    local resolved = credentials.plan(config.values, { file_path = shared .. "/sub/vault.yml" }).cfg
    eq(resolved.cfg_path, shared .. "/.ansible.cfg")
    eq(resolved.ignored, nil)
  end

  ---Ansible looks further when it cannot read a config, so the password would
  ---silently come from somewhere else.
  tests["an ansible.cfg that cannot be read is ignored, and said to be"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local outer = H.make_project({ "[defaults]", "vault_identity_list = outer@.vault_pass" })
    local inner = outer .. "/group_vars/prod"
    local function resolved()
      return credentials.plan(config.values, { file_path = inner .. "/vault.yml" }).cfg
    end

    H.write_file(inner .. "/ansible.cfg", "[defaults]\nvault_identity_list = inner@/pass\n")
    vim.fn.setfperm(inner .. "/ansible.cfg", "---------")
    for _, from in ipairs({ "the search", inner, inner .. "/ansible.cfg" }) do
      vim.env.ANSIBLE_CONFIG = from ~= "the search" and from or nil
      eq(resolved().cfg_path, outer .. "/ansible.cfg", from)
      yes(resolved().ignored:find("Ignoring " .. inner .. "/ansible.cfg: it cannot be read", 1, true), from)
    end

    vim.fn.delete(inner .. "/ansible.cfg")
    vim.fn.mkdir(inner .. "/ansible.cfg")
    vim.env.ANSIBLE_CONFIG = inner
    eq(resolved().cfg_path, outer .. "/ansible.cfg", "a directory of that name is no config")
  end

  ---In a Neovim of its own, because what this guards against is a search that
  ---never ends.
  tests["the search for ansible.cfg ends when the working directory is gone"] = function()
    local gone = H.temp_dir()
    local script = H.temp_dir() .. "/gone.lua"
    H.write_file(
      script,
      string.format(
        [[
vim.opt.runtimepath:prepend(%q)
require("ansible-vault").setup({ vault_ids = "prod@/pass" })
vim.cmd("cd " .. vim.fn.fnameescape(%q))
vim.fn.delete(%q, "d")
assert(vim.fn.getcwd() == "", "precondition: there is no working directory")
for _, command in ipairs({ "enew", "edit relative.yml" }) do
  vim.cmd("silent " .. command)
  assert(vim.deep_equal(vim.fn.getcompletion("VaultEncrypt --encrypt-vault-id ", "cmdline"), { "prod" }))
end
io.stdout:write("SEARCH_OK\n")
]],
        H.root,
        gone,
        gone
      )
    )
    local result = vim.system({ vim.v.progpath, "--headless", "-u", "NONE", "-l", script }):wait(10000)
    eq(result.code, 0, "timed out or failed: " .. result.stdout .. result.stderr)
    yes(result.stdout:find("SEARCH_OK", 1, true))
  end

  ---Every spelling here is one Ansible reads.
  for name, lines in pairs({
    ["on one line"] = { "[defaults]", "vault_identity_list = dev@d, prod@p" },
    ["starting on the next line"] = { "[defaults]", "vault_identity_list =", "  dev@d,", "  prod@p" },
    ["continued with a comment in between"] = { "[defaults]", "vault_identity_list = dev@d,", "# old", "\tprod@p" },
    ["with a trailing comment"] = { "[defaults]", "vault_identity_list = dev@d, prod@p ; the usual" },
    ["with quotes"] = { "[defaults]", "vault_identity_list = \"dev@d\", 'prod@p'" },
    ["under a commented section"] = { "[defaults] ; main", "vault_identity_list: dev@d,prod@p" },
    -- What a config copied from a web page is indented with.
    ["with no-break spaces"] = {
      "[defaults]",
      "vault_identity_list =",
      "\194\160\194\160dev@d,",
      "\194\160 prod@p\194\160; the usual",
    },
    -- And what a Chinese or Japanese input method types for a space.
    ["with ideographic spaces"] = {
      "[defaults]",
      "vault_identity_list =",
      "\227\128\128dev@d,",
      "\227\128\128prod@p\227\128\128; the usual",
    },
    ["with CRLF line endings"] = { "[defaults]\r", "vault_identity_list = dev@d,\r", "  prod@p\r" },
  }) do
    tests["ansible.cfg identity list " .. name .. " is read"] = function()
      local fake = H.create_fake_vault()
      local mine = H.make_password_file(fake.dir)
      H.reset_config(fake, { password_files = false, vault_ids = "prod@" .. mine })
      local root = H.make_project(lines)
      local creds = H.resolve_credentials(nil, { file_path = root .. "/group_vars/prod/vault.yml" })
      eq(creds.identities, { "prod@" .. mine, "dev@" .. root .. "/d", "prod@" .. root .. "/p" })
    end
  end

  ---direnv and its like change the environment of a running Neovim.
  tests["a variable in ansible.cfg has the value of the moment"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false, vault_ids = "mine@/mine" })
    local root = H.make_project({ "[defaults]", "vault_identity_list = prod@$AVN_TEST_DIR/pass" })
    H.open_file(root .. "/group_vars/prod/vault.yml")
    for _, dir in ipairs({ "/first", "/second" }) do
      vim.env.AVN_TEST_DIR = dir
      complete("VaultEncrypt --encrypt-vault-id ")
      local creds = H.resolve_credentials(nil, { file_path = vim.api.nvim_buf_get_name(0) })
      eq(creds.identities, { "mine@/mine", "prod@" .. dir .. "/pass" })
    end
  end

  tests["ansible.cfg is read again when it changes within a second"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local root = H.make_project({ "[defaults]" })
    H.open_file(root .. "/group_vars/prod/vault.yml")
    for index, label in ipairs({ "old", "new" }) do
      H.write_file(root .. "/ansible.cfg", "[defaults]\nvault_encrypt_identity = " .. label .. "\n")
      local time = 1700000000 + index / 4
      vim.uv.fs_utime(root .. "/ansible.cfg", time, time)
      eq(complete("VaultEncrypt --encrypt-vault-id "), { label })
    end
  end

  ---Ansible fills it in for a setting that is a path, which an identity is not.
  ---What an unfinished merge leaves behind. Taking either password would be a guess.
  tests["an ansible.cfg that Ansible rejects stops the operation before asking"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local root = H.make_project({
      "[defaults]",
      "vault_password_file = .vault_pass",
      "vault_password_file = other",
    })
    local buf = H.new_file_buffer(root, "vault.yml", { "plain: value" })
    H.command_fails("VaultEncrypt")
    yes(H.notification_contains(root .. "/ansible.cfg: line 3"), H.notification_text())
    eq(H.lines(buf), { "plain: value" })
    eq(H.calls(fake), 0)
  end

  tests["{{CWD}} in a vault id is part of the name"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    vim.cmd("cd " .. vim.fn.fnameescape(fake.dir))
    local expected = { "prod@" .. fake.dir .. "/{{CWD}}/pass" }
    eq(H.resolve_credentials({ vault_ids = "prod@{{CWD}}/pass" }).identities, expected)
    vim.env.ANSIBLE_VAULT_IDENTITY_LIST = "prod@{{CWD}}/pass"
    eq(H.resolve_credentials().identities, expected)
  end

  tests["ask_vault_pass is read the way Ansible spells true"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local function source(value)
      local root = H.make_project({ "[defaults]", "ask_vault_pass = " .. value })
      return credentials.plan(config.values, { file_path = root .. "/group_vars/prod/vault.yml" }).source
    end
    local spellings = { "y", "T", "yes ; always", "on", "1", "True" }
    vim.list_extend(spellings, { "y\194\160; always", "y\227\128\128; always" })
    for _, value in ipairs(spellings) do
      eq(source(value), "ansible.cfg ask_vault_pass", value)
    end
    for _, value in ipairs({ "no", "n", "2", '"yes"' }) do
      eq(source(value), "password_files", value)
    end
  end

  tests["several password files are one identity and are named explicitly"] = function()
    local fake = H.create_fake_vault()
    local first = H.make_password_file(fake.dir, "secret", "first pass")
    local second = H.make_password_file(fake.dir, "secret", "second pass")
    H.reset_config(fake, { password_files = { first, second } })

    local buf = H.new_buffer({ "plain: value" })
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf)
    end, "several configured password files must not make encryption unavailable")
    yes(H.log_has_line(fake.log, "ARG:" .. first))
    no(H.log_has_line(fake.log, "ARG:" .. second), "the child must not be able to fall back to a second file")
    -- A project encryption default must not change the chosen label.
    yes(H.log_has_line(fake.log, "ARG:--encrypt-vault-id"))
    yes(H.log_has_line(fake.log, "ARG:default"))
  end

  tests["a 1.2 label survives re-encryption with only password_files configured"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local buf = H.new_file_buffer(H.temp_dir(), "vault.yml", H.envelope("plain: old\n", nil, "prod"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "plain: old"
    end)
    eq(vim.b[buf].ansible_vault_label, "prod", "the label must be read while the ciphertext is still there")
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf)
    end)
    eq(
      H.lines(buf)[1],
      "$ANSIBLE_VAULT;1.2;AES256;prod",
      "a password file has no label of its own, so it has to be given the file's"
    )
  end

  tests["rekey isolates the inherited encrypt identity and encrypt does not"] = function()
    eq(credentials.action_env("rekey"), { ANSIBLE_VAULT_ENCRYPT_IDENTITY = "" })
    eq(credentials.action_env("encrypt"), nil)
    eq(credentials.action_env("decrypt"), nil)

    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local buf = H.new_buffer({ "plain: value" })
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf)
    end)
    no(
      H.log_has_line(fake.log, "ENV:ANSIBLE_VAULT_ENCRYPT_IDENTITY="),
      "encrypt must keep honouring a configured encrypt identity"
    )
  end

  --- Rekey argv ----------------------------------------------------------

  for _, kind in ipairs({ "file", "inline" }) do
    ---@return integer buf
    ---@return table fake
    ---@return string[] before
    local function rekey_fixture()
      local fake = H.create_fake_vault()
      H.reset_config(fake, { password_files = false })
      local before = kind == "file" and H.envelope("value\n", "old", "prod") or H.inline("value", nil, "old", "prod")
      return H.new_file_buffer(fake.dir, "vault.yml", before), fake, before
    end

    ---@param replies table<string, string> Question -> answer
    ---@return string[] asked
    local function answer(replies)
      local asked = {}
      H.patch(vim.fn, "inputsecret", function(question)
        table.insert(asked, question)
        return replies[question] or ""
      end)
      return asked
    end

    ---@param buf integer
    ---@param password string
    ---@param header string
    local function assert_sealed(buf, password, header)
      H.wait_until(function()
        return H.notification_contains("rekeyed successfully")
      end)
      local text = H.text(buf):gsub("%s", "")
      yes(text:find(H.hex(vim.fn.sha256(password)), 1, true), "sealed with another password")
      yes(text:find(header .. H.hex("{"), 1, true), text)
    end

    tests[kind .. " Rekey asks for the old password, then twice for the new one"] = function()
      for source, label in pairs({ ["dev@prompt"] = "dev", ["prod@prompt_ask_vault_pass"] = "prod" }) do
        local buf = rekey_fixture()
        local new = "New vault password (" .. label .. "): "
        local asked =
          answer({ ["Current vault password (prod): "] = "old", [new] = " new", ["Confirm " .. new] = "new" })
        vim.cmd("VaultRekey --vault-id prod@prompt --new-vault-id " .. source)
        assert_sealed(buf, "new", "$ANSIBLE_VAULT;1.2;AES256;" .. label)
        eq(asked, { "Current vault password (prod): ", new, "Confirm " .. new })
      end
    end

    ---As for --vault-id, a prompt without a label belongs to the default identity.
    tests[kind .. " Rekey takes a prompt without a label"] = function()
      for _, source in ipairs({ "prompt", "@prompt", "prompt_ask_vault_pass" }) do
        local buf = rekey_fixture()
        local asked = answer({
          ["Current vault password: "] = "old",
          ["New vault password: "] = "new",
          ["Confirm New vault password: "] = "new",
        })
        vim.cmd("VaultRekey --new-vault-id " .. source)
        assert_sealed(buf, "new", "$ANSIBLE_VAULT;1.1;AES256")
        eq(#asked, 3)
      end
    end

    tests[kind .. " Rekey changes nothing when a password is not given"] = function()
      local buf, fake, before = rekey_fixture()
      local path = vim.api.nvim_buf_get_name(buf)
      local current, new = "Current vault password: ", "New vault password (prod): "
      for count, replies in ipairs({
        {},
        { [current] = "old" },
        { [current] = "old", [new] = "new" },
        { [current] = "old", [new] = "new", ["Confirm " .. new] = "typo" },
      }) do
        local asked = answer(replies)
        H.command_fails("VaultRekey --new-vault-id prod@prompt")
        eq(#asked, math.min(count, 3))
        eq(H.lines(buf), before)
        eq(H.read_file(path), table.concat(before, "\n") .. "\n")
      end
      eq(H.calls(fake), 0)
    end

    ---Without a label on the new identity Ansible writes a 1.1 envelope.
    tests[kind .. " Rekey to a password file keeps the label"] = function()
      local buf, fake = rekey_fixture()
      local old = vim.fn.fnameescape(H.make_password_file(fake.dir, "old", "old"))
      H.make_password_file(fake.dir, "new", "new")
      vim.cmd("cd " .. vim.fn.fnameescape(fake.dir .. "/dir with space"))
      vim.cmd("VaultRekey --vault-password-file " .. old .. " --new-vault-password-file new")
      assert_sealed(buf, "new", "$ANSIBLE_VAULT;1.2;AES256;prod")
    end
  end

  tests["inline rekey re-encrypts under the new identity alone"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local root = H.make_project({ "[defaults]", "vault_password_file = .vault_pass" }, ".ansible.cfg")
    local buf = H.new_file_buffer(root, "inline.yml", H.inline("value", nil, "cfgsecret", "prod"))
    local new = root .. "/new"
    H.write_file(new, "#!/bin/sh\ncat ./new-pass\n")
    vim.fn.setfperm(new, "rwx------")
    H.write_file(root .. "/new-pass", "new-secret\n")
    vim.cmd("VaultRekey --new-vault-password-file " .. vim.fn.fnameescape(new))
    H.wait_until(function()
      return H.notification_contains("rekeyed successfully")
    end)
    eq(vim.trim(H.lines(buf)[2]), "$ANSIBLE_VAULT;1.2;AES256;prod")
    vim.fn.delete(root .. "/.ansible.cfg")
    H.command_fails("VaultDecrypt --vault-password-file " .. vim.fn.fnameescape(root .. "/.vault_pass"))
    vim.cmd("VaultDecrypt --vault-password-file " .. vim.fn.fnameescape(root .. "/new-pass"))
    H.wait_until(function()
      return H.lines(buf)[1] == "password: value"
    end)
  end
end
