---Everything that can go wrong between a `:w` and the child process reporting.
---
---A `BufWriteCmd` that only notifies is reported to Neovim as a *successful*
---write, so `:wq` would quit with the changes unsaved. Every failure here must
---therefore raise, leave 'modified' set, and leave the target file alone. And a
---result that arrives after its write gave up belongs to nobody: it must not
---write, clear 'modified', or release a lock a later operation took.
---@param H table
---@param tests table
return function(H, tests)
  local eq, yes, no = H.assert_eq, H.assert_true, H.assert_false

  local cli = require("ansible-vault.cli")
  local fs = require("ansible-vault.fs")
  local vault = require("ansible-vault")

  local function slow(seconds, action)
    vim.env.FAKE_VAULT_SLEEP = tostring(seconds)
    if action then
      vim.env.FAKE_VAULT_ACTION = action
    end
  end

  local function whole_edit_fixture(value)
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local source, path = H.new_file_buffer(fake.dir, "vault.yml", H.envelope(value or "plain: old\n"))
    return fake, source, path
  end

  local function inline_edit_fixture()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local input = { "before: keep" }
    vim.list_extend(input, H.inline("old"))
    table.insert(input, "after: keep")
    local source, path = H.new_file_buffer(fake.dir, "vars.yml", input)
    vim.api.nvim_win_set_cursor(0, { 3, 0 })
    local scratch = H.open_scratch("VaultEdit", source)
    return fake, source, scratch, path, input
  end

  --- :wq and :x wait for the real outcome ---------------------------------

  for _, command in ipairs({ "wq", "x" }) do
    tests[":" .. command .. " waits for a slow vault write to finish"] = function()
      local fake, source, path = whole_edit_fixture()
      vim.cmd("split")
      local windows = #vim.api.nvim_list_wins()
      local scratch = H.open_scratch("VaultEdit", source)
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: saved slowly" })

      slow(0.4, "encrypt")
      local before = H.read_file(path)
      local quitting
      H.sabotage("QuitPre", {
        callback = function()
          quitting = vim.api.nvim_get_current_buf()
        end,
      })
      vim.cmd("silent " .. command)

      -- The protected scratch stays current through the quit phase. Replacing it
      -- synchronously from BufWriteCmd would make :wq/:x quit the source instead.
      eq(quitting, scratch, ":" .. command .. " must quit the scratch it saved")

      -- No waiting: if the write were reported before the child finished, the
      -- file would still be the old ciphertext at this point.
      no(H.read_file(path) == before, ":" .. command .. " must not return before the write landed")
      yes(H.read_file(path):match("^%$ANSIBLE_VAULT;"))
      eq(#vim.api.nvim_list_wins(), windows - 1, "the window should be gone once the write succeeded")
      H.wait_until(function()
        return not vim.api.nvim_buf_is_valid(scratch)
      end, ":" .. command .. " must wipe its now-hidden plaintext scratch")
      eq(vim.api.nvim_get_current_buf(), source, ":" .. command .. " must not reopen the closing scratch window")
      yes(H.encrypted(source), "the remaining source buffer should show refreshed ciphertext")
      eq(H.calls(fake, "encrypt"), 1)
    end

    tests[":" .. command .. " stays put when the vault write fails"] = function()
      local fake, source, path = whole_edit_fixture()
      vim.cmd("split")
      local windows = #vim.api.nvim_list_wins()
      local scratch = H.open_scratch("VaultEdit", source)
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: never saved" })

      vim.env.FAKE_VAULT_ACTION = "encrypt"
      vim.env.FAKE_VAULT_FAIL = "no encryption for you"
      local before = H.read_file(path)
      H.write_fails("silent " .. command)

      eq(H.read_file(path), before, "a failed write must not touch the target")
      yes(vim.bo[scratch].modified, "the user's edit must still be there to retry")
      eq(#vim.api.nvim_list_wins(), windows, ":" .. command .. " must not quit on a failed write")
      eq(vim.api.nvim_get_current_buf(), scratch)
      eq(H.calls(fake, "encrypt"), 1)
    end
  end

  --- A split can leave the saved scratch visible after :wq/:x closes the writing
  --- window. Save-ending semantics apply to every view of that same plaintext.
  for _, command in ipairs({ "wq", "x" }) do
    tests[":" .. command .. " replaces every remaining view of a saved scratch"] = function()
      local fake, source, path = whole_edit_fixture()
      vim.cmd("split")
      local scratch = H.open_scratch("VaultEdit", source)
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: saved in a split" })
      vim.cmd("split")
      eq(#vim.fn.win_findbuf(scratch), 2, "precondition: two windows show the protected scratch")
      local windows = #vim.api.nvim_list_wins()

      vim.cmd("silent " .. command)
      eq(#vim.api.nvim_list_wins(), windows - 1, ":" .. command .. " should close only its writing window")
      H.wait_until(function()
        return not vim.api.nvim_buf_is_valid(scratch)
      end, ":" .. command .. " must dispose a scratch still visible in another window")

      for _, win in ipairs(vim.api.nvim_list_wins()) do
        no(vim.api.nvim_win_get_buf(win) == scratch, "no surviving window may show plaintext after a successful save")
      end
      eq(vim.api.nvim_get_current_buf(), source)
      yes(H.encrypted(source))
      yes(H.read_file(path):match("^%$ANSIBLE_VAULT;"))
      eq(H.calls(fake, "encrypt"), 1)
    end
  end

  --- With 'hidden' off, closing the final scratch window unloads it before the
  --- scheduled post-write cleanup gets a turn. It must still be wiped rather than
  --- being left as an unloaded ansible-vault:// buffer after :wq or :x.
  for _, command in ipairs({ "wq", "x" }) do
    for _, kind in ipairs({ "whole", "inline", "create" }) do
      tests[":" .. command .. " with hidden=false wipes a successful " .. kind .. " scratch"] = function()
        vim.o.hidden = false
        local source, scratch, target

        if kind == "whole" then
          local _, file_source, path = whole_edit_fixture()
          source, target = file_source, path
          vim.cmd("split")
          scratch = H.open_scratch("VaultEdit", source)
          vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: saved" })
        elseif kind == "inline" then
          local _, inline_source, inline_scratch, path = inline_edit_fixture()
          source, scratch, target = inline_source, inline_scratch, path
          vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "saved" })
        else
          local fake = H.create_fake_vault()
          H.reset_config(fake)
          H.new_buffer({ "keep: open" })
          vim.cmd("split")
          target = fake.dir .. "/created.yml"
          vim.cmd("VaultCreate " .. vim.fn.fnameescape(target))
          scratch = vim.api.nvim_get_current_buf()
          vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "created: saved" })
        end

        local scratch_name = vim.api.nvim_buf_get_name(scratch)
        vim.cmd("silent " .. command)
        H.wait_until(function()
          return not vim.api.nvim_buf_is_valid(scratch)
        end, ":" .. command .. " must wipe an unloaded " .. kind .. " scratch")
        eq(vim.fn.bufexists(scratch_name), 0, "the disposed scratch URI must not block another session")

        if kind == "inline" then
          eq(vim.api.nvim_get_current_buf(), source)
          yes(vim.bo[source].modified, "inline Edit still leaves its source for a normal write")
          local reopened = H.open_scratch("VaultEdit", source)
          eq(vim.api.nvim_buf_get_name(reopened), scratch_name, "inline Edit must be reopenable after :" .. command)
        elseif kind == "whole" then
          eq(vim.api.nvim_get_current_buf(), source)
          yes(H.encrypted(source), "whole-file Edit should leave refreshed ciphertext in its source")
          local reopened = H.open_scratch("VaultEdit", source)
          eq(vim.api.nvim_buf_get_name(reopened), scratch_name, "whole-file Edit must be reopenable after :" .. command)
        else
          local opened = H.open_file(target)
          yes(H.encrypted(opened), "Create should leave a reopenable ciphertext target")
        end
      end
    end
  end

  --- :wqa and :xa ----------------------------------------------------------

  ---Another Neovim with one value of `lines` open in Edit and changed to `text`.
  ---Quitting has to happen in a process that is not running the tests: there, an
  ---exit that lost the edit would end the suite with a success code.
  ---@return fun(command: string): boolean, string run False if it failed, or if it quit
  ---@return fun(): integer|nil exit_code
  ---@return string path
  local function edit_in_another_nvim(lines, text, unnamed)
    local fake = H.create_fake_vault()
    local config = H.reset_config(fake)
    local path = fake.dir .. "/vars.yml"
    H.write_file(path, table.concat(lines, "\n") .. "\n")

    local job = vim.fn.jobstart({ vim.v.progpath, "--embed", "--headless", "-u", "NONE", "-i", "NONE" }, { rpc = true })
    local function run(command)
      local ok, err = pcall(vim.rpcrequest, job, "nvim_command", command)
      return ok, tostring(err)
    end
    local opened = vim.rpcrequest(
      job,
      "nvim_exec_lua",
      [[
        local root, config, path, text, unnamed = ...
        vim.opt.runtimepath:prepend(root)
        vim.cmd("runtime plugin/ansible-vault.lua")
        require("ansible-vault").setup(config)
        if unnamed then
          vim.api.nvim_buf_set_lines(0, 0, -1, false, vim.fn.readfile(path))
          vim.bo.modified = false
        else
          vim.cmd.edit(vim.fn.fnameescape(path))
        end
        local source = vim.api.nvim_get_current_buf()
        vim.cmd("VaultEdit")
        local opened = vim.wait(5000, function()
          return vim.api.nvim_get_current_buf() ~= source
        end, 10)
        vim.api.nvim_buf_set_lines(0, 0, -1, false, { text })
        return opened
      ]],
      { H.root, config, path, text, unnamed or false }
    )
    yes(opened, "precondition: Edit opened in the other Neovim")

    local function exit_code()
      local code = vim.fn.jobwait({ job }, 500)[1]
      return code >= 0 and code or nil
    end
    return run, exit_code, path
  end

  for _, command in ipairs({ "wqa", "xa" }) do
    tests[":" .. command .. " does not quit before an inline Edit can reach its file"] = function()
      local run, exit_code, path = edit_in_another_nvim(H.inline("old"), "new")
      local disk = H.read_file(path)

      -- The refusal has to make sense from here too, where `:w` alone would only
      -- write the source file again.
      run("wincmd p")
      local ok, message = run("silent " .. command)
      no(ok, ":" .. command .. " must report that the edit is not saved")
      eq(exit_code(), nil, "quitting here would lose the edit")
      eq(H.read_file(path), disk)

      -- What the refusal says to do has to work.
      local go_to_edit = message:match(":(buffer %d+)")
      yes(go_to_edit, message)
      yes(run(go_to_edit))
      yes(run("silent write"), "the edit must still be there to write back")
      run("silent " .. command)
      eq(exit_code(), 0)
      no(H.read_file(path) == disk, "the new value must have reached the file")

      local source = H.open_file(path)
      vim.cmd("VaultDecrypt")
      H.wait_until(function()
        return H.lines(source)[1] == "password: new"
      end, "the file must hold the edited value")
    end

    tests[":" .. command .. " says how to keep an inline Edit whose source has no file name"] = function()
      local run, exit_code, path = edit_in_another_nvim(H.inline("old"), "new", true)
      local disk = H.read_file(path)
      run("wincmd p")
      local _, message = run("silent " .. command)
      eq(exit_code(), nil, "quitting here would lose the edit")

      local go_to_edit = message:match(":(buffer %d+)")
      yes(go_to_edit, message)
      yes(message:find(":w {file}", 1, true), message)
      yes(run(go_to_edit))
      yes(run("silent write"))
      yes(run("silent write! " .. path), "the value must be back in the buffer that now gets a name")
      no(H.read_file(path) == disk)
      run("silent " .. command)
      eq(exit_code(), 0)
    end

    tests[":" .. command .. " saves a whole-file Edit and quits"] = function()
      local run, exit_code, path = edit_in_another_nvim(H.envelope("plain: old\n"), "plain: new")
      run("silent " .. command)
      eq(exit_code(), 0)

      local source = H.open_file(path)
      vim.cmd("VaultDecrypt")
      H.wait_until(function()
        return H.lines(source)[1] == "plain: new"
      end, "the file must hold the edited content")
    end
  end

  --- Failure, cancellation, timeout --------------------------------------

  for _, action in ipairs({ "Decrypt", "Rekey" }) do
    tests["a signal during " .. action .. " discards the child result"] = function()
      local fake, buf, path = whole_edit_fixture()
      local before = H.read_file(path)
      H.write_file(fake.path, "#!/bin/sh\nprintf partial-secret\nkill -TERM $$\n")
      local command = "Vault" .. action
      if action == "Rekey" then
        local new = H.make_password_file(fake.dir, "new-secret", "new pass")
        command = command .. " --new-vault-password-file " .. vim.fn.fnameescape(new)
      end
      vim.cmd(command)
      H.wait_until(function()
        return H.notified_error() or H.notification_contains("success")
      end)
      yes(H.encrypted(buf), "partial plaintext must not replace the ciphertext")
      eq(H.read_file(path), before)
      yes(H.notification_contains("signal"), H.notification_text())
      no(H.notification_contains("partial-secret"))
    end
  end

  tests["a CLI timeout fails the write and keeps the edit"] = function()
    local _, source, path = whole_edit_fixture()
    local scratch = H.open_scratch("VaultEdit", source)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: too slow" })
    local before = H.read_file(path)

    H.patch(cli, "timeout_ms", 200)
    slow(3, "encrypt")
    local message = H.write_fails()

    eq(H.read_file(path), before)
    yes(vim.bo[scratch].modified)
    yes(message:find("timed out", 1, true) or message:find("nothing was written", 1, true), message)

    -- Let the killed child's window pass: nothing may land afterwards.
    vim.wait(1200, function()
      return false
    end, 50)
    eq(H.read_file(path), before, "a result that arrives after the write gave up must not land")
    yes(vim.bo[scratch].modified, "nor may it clear 'modified'")
  end

  ---Neovim waits for the output of a child that has exited, however long another
  ---process keeps it open.
  for name, case in pairs({
    ["an ansible-vault that leaves a process"] = { "ansible_vault_path", "ansible-vault decrypt timed out" },
    ["a password script that leaves a process"] = { "password_files", "did not finish within 0.3 seconds" },
    ["a named pipe nobody writes to"] = { "password_files", "did not finish within 0.3 seconds", pipe = true },
  }) do
    tests["a timeout is reported for " .. name] = function()
      local fake = H.create_fake_vault()
      local source = fake.dir .. "/never-ends"
      if case.pipe then
        eq(vim.fn.system({ "mkfifo", source }), "")
      else
        H.write_file(source, "#!/bin/sh\nsleep 4 &\necho secret\n")
        vim.fn.setfperm(source, "rwx------")
      end
      H.reset_config(fake, { [case[1]] = source })
      local buf = H.new_buffer(H.envelope("plain: old\n"))
      cli.timeout_ms = 300
      vim.cmd("VaultDecrypt")
      H.wait_until(H.notified_error, "the timeout had no effect", 2500)
      yes(H.notification_contains(case[2]), H.notification_text())
      if case[1] == "password_files" then
        yes(H.notification_contains("Could not load a vault password from " .. source), H.notification_text())
      end

      H.reset_config(fake)
      vim.cmd("VaultDecrypt")
      H.wait_until(function()
        return H.lines(buf)[1] == "plain: old"
      end, "the buffer must be free for another try")
    end
  end

  ---Nobody reads it, so neither a full pipe nor an open one may hold up the password.
  tests["the standard error of a password script does not delay it"] = function()
    local fake = H.create_fake_vault()
    local script = fake.dir .. "/noisy"
    H.write_file(script, "#!/bin/sh\nsleep 4 >/dev/null &\nhead -c 1000000 /dev/zero >&2\necho secret\n")
    vim.fn.setfperm(script, "rwx------")
    H.reset_config(fake, { password_files = script })
    cli.timeout_ms = 2500
    local buf = H.new_buffer(H.envelope("plain: old\n"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "plain: old" or H.notified_error()
    end)
    eq(H.lines(buf)[1], "plain: old", H.notification_text())
  end

  tests["a program that cannot be started is reported with the reason"] = function()
    local fake = H.create_fake_vault()
    local script = fake.dir .. "/removes-the-program"
    H.write_file(script, "#!/bin/sh\nrm '" .. fake.path .. "'\necho secret\n")
    vim.fn.setfperm(script, "rwx------")
    H.reset_config(fake, { password_files = script })
    H.new_buffer(H.envelope("plain: old\n"))
    H.command_fails("VaultDecrypt")
    local text = H.notification_text()
    yes(text:find("Failed to start " .. fake.path .. ": ENOENT", 1, true), text)
  end

  tests["a password file that Ansible skips is named in the warning"] = function()
    local fake = H.create_fake_vault()
    local wrapper = fake.dir .. "/warns"
    H.write_file(
      wrapper,
      "#!/bin/sh\necho '[WARNING]: Error getting vault password file (dev): no' >&2\nexec '" .. fake.path .. '\' "$@"\n'
    )
    vim.fn.setfperm(wrapper, "rwx------")
    local locked = fake.dir .. "/locked"
    H.write_file(locked, table.concat(H.envelope("other\n", "unknown"), "\n") .. "\n")
    local pass = H.make_password_file(fake.dir)
    H.reset_config(fake, {
      ansible_vault_path = wrapper,
      password_files = false,
      vault_ids = { "dev@" .. locked, "prod@" .. pass },
    })
    local buf = H.new_buffer(H.envelope("plain: old\n"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "plain: old"
    end)
    yes(H.notification_contains("Could not load a vault password from " .. locked), H.notification_text())
  end

  tests["a program that exits with 124 by itself is not reported as a timeout"] = function()
    local fake, source, path = whole_edit_fixture()
    local scratch = H.open_scratch("VaultEdit", source)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: new" })
    local before = H.read_file(path)
    H.write_file(fake.path, "#!/bin/sh\necho 'the wrapper gave up' >&2\nexit 124\n")

    local message = H.write_fails()
    no(message:find("timed out", 1, true), message)
    eq(H.read_file(path), before)
    yes(vim.bo[scratch].modified)

    vim.cmd("bdelete!")
    vim.api.nvim_set_current_buf(source)
    H.command_fails("VaultDecrypt")
    no(H.notification_contains("timed out"), H.notification_text())
    yes(H.notification_contains("the wrapper gave up"), H.notification_text())
  end

  tests["CTRL-C cancels a save and says so"] = function()
    local _, source, path = whole_edit_fixture()
    local scratch = H.open_scratch("VaultEdit", source)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: new" })
    local before = H.read_file(path)
    slow(3, "encrypt")
    vim.defer_fn(function()
      vim.api.nvim_input("<C-c>")
    end, 300)

    local message = H.write_fails()
    yes(message:find("cancelled", 1, true), message)
    no(message:find("timed out", 1, true), message)
    eq(H.read_file(path), before)
    yes(vim.bo[scratch].modified, "the edit must still be there to save")

    vim.env.FAKE_VAULT_SLEEP = nil
    vim.cmd("silent write")
    no(H.read_file(path) == before, "saving again must work")
  end

  for _, kind in ipairs({ "whole", "inline", "create" }) do
    tests["setup leaves an open " .. kind .. " session with its original credentials"] = function()
      local fake = H.create_fake_vault()
      local original = H.reset_config(fake)
      local path = fake.dir .. "/vault.yml"
      local source
      if kind == "create" then
        vim.cmd("VaultCreate " .. vim.fn.fnameescape(path))
      else
        local lines = kind == "inline" and H.inline("before") or H.envelope("before")
        source = H.new_file_buffer(fake.dir, "vault.yml", lines)
        H.open_scratch("VaultEdit", source)
      end
      local scratch = vim.api.nvim_get_current_buf()
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "after" })
      H.reset_config(fake, { password_files = H.make_password_file(fake.dir, "other", "other") })
      vim.cmd("silent write")
      H.wait_until(function()
        return not vim.api.nvim_buf_is_valid(scratch)
      end)
      source = source or H.open_file(path)
      require("ansible-vault").setup(original)
      vim.cmd("VaultDecrypt")
      H.wait_until(function()
        return H.notified_error() or H.text(source):find("after", 1, true)
      end)
      yes(H.text(source):find("after", 1, true), "the original password must open the result")
    end
  end

  for _, kind in ipairs({ "whole", "inline" }) do
    tests[kind .. " Edit checks each typed password against the original before saving"] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake, { password_files = false })
      local before = kind == "inline" and H.inline("before") or H.envelope("before")
      local source, path = H.new_file_buffer(fake.dir, "vault.yml", before)
      local original = H.read_file(path)
      local prompts = 0
      H.patch(vim.fn, "inputsecret", function()
        prompts = prompts + 1
        return prompts == 2 and "typo" or "secret"
      end)
      local scratch = H.open_scratch("VaultEdit", source)
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "edited" })
      local message = H.write_fails()
      yes(message:find("password", 1, true), message)
      eq(prompts, 2)
      eq(H.read_file(path), original)
      eq(H.lines(source), before)
      eq(H.lines(scratch), { "edited" })
      yes(vim.bo[scratch].modified)
      vim.cmd("silent write")
      H.wait_until(function()
        return not vim.api.nvim_buf_is_valid(scratch)
      end)
      eq(prompts, 3)
    end
  end

  tests["Edit refuses a password file that changed after opening"] = function()
    local fake = H.create_fake_vault()
    local pass = H.reset_config(fake).password_files
    local source, path = H.new_file_buffer(fake.dir, "vault.yml", H.envelope("before"))
    local original = H.read_file(path)
    local scratch = H.open_scratch("VaultEdit", source)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "edited" })
    H.write_file(pass, "changed\n")
    H.write_fails()
    eq(H.read_file(path), original)
    yes(vim.bo[scratch].modified)
  end

  tests["Edit uses a password script's verified answer for the entire save"] = function()
    local fake = H.create_fake_vault()
    local script = fake.dir .. "/pass"
    H.write_file(
      script,
      [[#!/bin/sh
if test -e second; then
  echo changed
else
  if test -e first; then touch second; else touch first; fi
  echo secret
fi
]]
    )
    vim.fn.setfperm(script, "rwx------")
    H.reset_config(fake, { password_files = script })
    local source = H.new_file_buffer(fake.dir, "vault.yml", H.envelope("before"))
    local scratch = H.open_scratch("VaultEdit", source)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "edited" })
    vim.cmd("silent write")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(scratch)
    end)
    H.reset_config(fake)
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.notified_error() or H.text(source) == "edited"
    end)
    eq(H.text(source), "edited")
  end

  tests["Edit cannot verify a changed password with an earlier identity"] = function()
    local fake = H.create_fake_vault()
    local dev = H.make_password_file(fake.dir, "other", "dev")
    local prod = H.make_password_file(fake.dir, "secret", "prod")
    H.reset_config(fake, { password_files = false, vault_ids = { "dev@" .. dev, "prod@" .. prod } })
    local source, path = H.new_file_buffer(fake.dir, "vault.yml", H.envelope("before", nil, "prod"))
    local original = H.read_file(path)
    local scratch = H.open_scratch("VaultEdit", source)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "edited" })
    H.write_file(dev, "secret\n")
    H.write_file(prod, "changed\n")
    H.write_fails()
    eq(H.read_file(path), original)
    yes(vim.bo[scratch].modified)
  end

  tests["a new Edit label still requires the correct typed password"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local source, path = H.new_file_buffer(fake.dir, "vault.yml", H.envelope("before"))
    local original = H.read_file(path)
    local answer = "secret"
    H.patch(vim.fn, "inputsecret", function()
      return answer
    end)
    local scratch = H.open_scratch("VaultEdit --ask-vault-password --encrypt-vault-id prod", source)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "after" })
    answer = "typo"
    H.write_fails()
    eq(H.read_file(path), original)
    yes(vim.bo[scratch].modified)
    answer = "secret"
    vim.cmd("silent write")
    eq(H.lines(source)[1], "$ANSIBLE_VAULT;1.2;AES256;prod")
  end

  tests["resuming Edit keeps the first command and its literal default label"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local source = H.new_file_buffer(fake.dir, "vault.yml", H.envelope("before", nil, "default"))
    local scratch = H.open_scratch("VaultEdit", source)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "after" })
    vim.api.nvim_set_current_buf(source)
    eq(H.open_scratch("VaultEdit --encrypt-vault-id prod", source), scratch)
    vim.cmd("silent write")
    eq(H.lines(source)[1], "$ANSIBLE_VAULT;1.2;AES256;default")
  end

  tests["no available credentials fails the write instead of writing nothing quietly"] = function()
    local fake = H.create_fake_vault()
    local pass = H.reset_config(fake).password_files
    local source, path = H.new_file_buffer(fake.dir, "vault.yml", H.envelope("plain: old\n"))
    local scratch = H.open_scratch("VaultEdit", source)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: edited" })
    local before = H.read_file(path)

    vim.fn.delete(pass)
    H.write_fails()
    eq(H.read_file(path), before)
    yes(vim.bo[scratch].modified)
  end

  for _, output in ipairs({ "invalid", "empty", "truncated" }) do
    tests["an encrypt that exits 0 with " .. output .. " output writes nothing"] = function()
      local _, source, path = whole_edit_fixture()
      local scratch = H.open_scratch("VaultEdit", source)
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: edited" })
      local before = H.read_file(path)

      vim.env.FAKE_VAULT_ACTION = "encrypt"
      vim.env.FAKE_VAULT_OUTPUT = output
      local message = H.write_fails()
      eq(H.read_file(path), before, "exit 0 is not proof that ansible-vault produced a vault file")
      yes(vim.bo[scratch].modified)
      yes(message:find("no valid encrypted content", 1, true), message)
      no(message:find("PRIVATE-BAD-OUTPUT", 1, true) ~= nil, "process output must not be quoted back")
      no(H.notification_text():find("PRIVATE-BAD-OUTPUT", 1, true) ~= nil, "process output must not be quoted back")
    end
  end

  tests["a write that cannot reach the filesystem fails and keeps the edit"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local dir = H.temp_dir() .. "/locked"
    vim.fn.mkdir(dir, "p")
    local path = dir .. "/new.yml"
    vim.cmd("VaultCreate " .. vim.fn.fnameescape(path))
    local scratch = vim.api.nvim_get_current_buf()
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "secret: value" })

    vim.fn.setfperm(dir, "r-x------")
    local message = H.write_fails()
    vim.fn.setfperm(dir, "rwx------")

    eq(vim.fn.filereadable(path), 0, "no half-written file may be left behind")
    yes(vim.bo[scratch].modified)
    yes(message:find("failed to write", 1, true), message)
    -- And it still works once the directory does.
    vim.cmd("silent write")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(scratch)
    end, "a successful Create retry should consume its plaintext scratch")
    yes(H.read_file(path):match("^%$ANSIBLE_VAULT;"))
  end

  --- Saving while the encryption is still running --------------------------

  ---Keep ansible-vault, or a `waiting_script`, from finishing until `open_gate`.
  ---Unlike a fixed delay, that is neither too short on a busy machine nor waste.
  local function close_gate()
    vim.env.FAKE_VAULT_GATE = vim.fn.tempname()
  end

  ---@param gate? string An earlier value of $FAKE_VAULT_GATE
  local function open_gate(gate)
    H.write_file(gate or vim.env.FAKE_VAULT_GATE, "")
  end

  ---A password file that is a script, which waits for the same gate.
  local function waiting_script(dir)
    local script = dir .. "/slow-pass"
    H.write_file(
      script,
      '#!/bin/sh\ni=0\nwhile [ -n "$FAKE_VAULT_GATE" ] && [ ! -e "$FAKE_VAULT_GATE" ] && [ $i -lt 500 ]; do\n'
        .. '  sleep 0.02; i=$((i + 1))\ndone\n[ -z "$FAKE_VAULT_FAIL" ] && echo secret\n'
    )
    vim.fn.setfperm(script, "rwx------")
    return script
  end

  ---Headless Neovim keeps no swap file unless it is told to.
  local function enable_swap_and_undo()
    vim.o.updatecount = 200
    vim.o.swapfile = true
    vim.o.undofile = true
    vim.o.directory = H.temp_dir()
    vim.o.undodir = H.temp_dir()
  end

  ---Open a file and leave it with an unsaved secret, ready for an Encrypt that
  ---does not finish before `open_gate`.
  ---@param scope "whole"|"range"|"decrypted"
  ---@param waits_for "ansible-vault"|"password script" What is slow
  local function encrypting_fixture(scope, waits_for)
    enable_swap_and_undo()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local decrypted = scope == "decrypted"
    local buf, path =
      H.new_file_buffer(H.temp_dir(), "vars.yml", decrypted and H.envelope("plain: old\n") or { "plain: old" })
    if decrypted then
      vim.cmd("VaultDecrypt")
      H.wait_until(function()
        return H.lines(buf)[1] == "plain: old"
      end)
    end
    vim.api.nvim_buf_set_lines(buf, 0, -1, false, { "plain: secret" })
    if waits_for == "password script" then
      H.reset_config(fake, { password_files = waiting_script(fake.dir) })
    end
    close_gate()
    return buf, path
  end

  ---Try every way of writing the current buffer, and check that none reaches the
  ---disk. Neither may the swap file, which Neovim syncs without being asked.
  local function assert_no_write_lands(path)
    local before = H.read_file(path)
    local other = vim.fs.dirname(path) .. "/other.yml"
    local commands = { "write", "write!", "noautocmd write", "wall", "write %s", "1write %s", "write >> %s" }
    for _, command in ipairs(commands) do
      H.write_fails("silent " .. command:format(vim.fn.fnameescape(other)))
      eq(H.read_file(path), before, ":" .. command .. " must leave the file alone")
      eq(vim.fn.filereadable(other), 0, ":" .. command .. " must not create a plaintext copy")
    end
    vim.cmd("silent! preserve")
    eq(H.grep_under(vim.o.directory, "secret"), {}, "the swap file must not hold the plaintext")
  end

  ---An ordinary buffer gets its files back, one with decrypted text stays protected.
  local function assert_swap_and_undo(buf, expected)
    eq({ vim.bo[buf].swapfile, vim.bo[buf].undofile }, { expected, expected })
    eq(vim.fn.swapname(buf) ~= "", expected)
  end

  for _, case in ipairs({
    { "whole", "ansible-vault" },
    { "range", "ansible-vault" },
    { "decrypted", "ansible-vault" },
    { "whole", "password script" },
    { "range", "password script" },
    { "decrypted", "password script" },
  }) do
    local scope, waits_for = unpack(case)
    local encrypt = scope == "range" and "1VaultEncrypt" or "VaultEncrypt"
    local suffix = " (" .. scope .. ", waiting for the " .. waits_for .. ")"

    tests["no write saves plaintext while Encrypt is running" .. suffix] = function()
      local buf, path = encrypting_fixture(scope, waits_for)
      vim.cmd(encrypt)
      assert_no_write_lands(path)
      local err = H.write_fails()
      yes(err:find("still encrypting", 1, true), "the refusal must say why: " .. err)
      yes(vim.bo[buf].modified, "a refused write must leave the buffer unsaved")

      open_gate()
      H.wait_until(function()
        return H.text(buf):find("$ANSIBLE_VAULT;", 1, true) ~= nil
      end)
      vim.cmd("silent write")
      yes(H.read_file(path):find("$ANSIBLE_VAULT;", 1, true), "the next write must save the ciphertext")
      no(H.read_file(path):find("secret", 1, true) ~= nil)
      no(vim.bo[buf].modified)
    end

    tests["a failed Encrypt gives writing back" .. suffix] = function()
      local buf, path = encrypting_fixture(scope, waits_for)
      vim.cmd("silent write")
      vim.env.FAKE_VAULT_FAIL = "1"
      vim.cmd(encrypt)
      H.write_fails()
      open_gate()
      H.wait_until(function()
        return H.notification_contains("Encryption failed")
      end)
      no(vim.bo[buf].modified, "an unchanged buffer must not be left looking edited")
      assert_swap_and_undo(buf, scope ~= "decrypted")

      vim.api.nvim_buf_set_lines(buf, -1, -1, false, { "more: text" })
      vim.cmd("silent write")
      eq(H.read_file(path), "plain: secret\nmore: text\n")

      vim.env.FAKE_VAULT_FAIL = nil
      vim.cmd(encrypt)
      H.wait_until(function()
        return H.text(buf):find("$ANSIBLE_VAULT;", 1, true) ~= nil
      end, "the same command must work once its cause is gone")
    end

    tests["Encrypt drops its result when the buffer changes meanwhile" .. suffix] = function()
      local buf, path = encrypting_fixture(scope, waits_for)
      vim.cmd(encrypt)
      vim.api.nvim_buf_set_lines(buf, 0, 0, false, { "newer: text" })
      open_gate()
      H.wait_until(function()
        return H.notification_contains("the buffer changed")
      end)
      eq(H.lines(buf), { "newer: text", "plain: secret" })
      assert_swap_and_undo(buf, scope ~= "decrypted")
      vim.cmd("silent write")
      eq(H.read_file(path), "newer: text\nplain: secret\n", "writing must be allowed again")
    end

    tests["Encrypt survives its buffer being closed meanwhile" .. suffix] = function()
      local buf, path = encrypting_fixture(scope, waits_for)
      local before = H.read_file(path)
      vim.cmd(encrypt)
      vim.cmd("bwipeout!")
      open_gate()
      H.wait_until(function()
        return H.notification_contains("no longer exists")
      end)
      no(vim.api.nvim_buf_is_valid(buf))
      eq(H.read_file(path), before)
      H.open_file(path)
      vim.api.nvim_buf_set_lines(0, 0, -1, false, { "opened: again" })
      vim.cmd("silent write")
      eq(H.read_file(path), "opened: again\n")
    end

    ---In a child, because a quit that is wrongly accepted ends Neovim. The file is
    ---unchanged on purpose: Neovim quits an unmodified buffer even after its write
    ---was refused, and `:x` does not try to write one at all.
    for _, command in ipairs(waits_for == "ansible-vault" and { "wq", "x", "wqa" } or { "wq" }) do
      tests[":" .. command .. " right after Encrypt does not quit with plaintext" .. suffix] = function()
        local fake = H.create_fake_vault()
        H.reset_config(fake)
        local dir = H.temp_dir()
        local path = dir .. "/vars.yml"
        local input = scope == "decrypted" and H.envelope("plain: secret\n") or { "plain: secret" }
        H.write_file(path, table.concat(input, "\n") .. "\n")
        H.write_file(
          dir .. "/child.lua",
          string.format(
            [[
vim.opt.runtimepath:prepend(%q)
require('ansible-vault').setup({ ansible_vault_path = %q, password_files = %q })
function _G.wait_for(text)
  assert(vim.wait(10000, function()
    return table.concat(vim.api.nvim_buf_get_lines(0, 0, -1, false), '\n'):find(text, 1, true)
  end, 10), 'timed out waiting for ' .. text)
end
]],
            H.root,
            fake.path,
            waits_for == "password script" and waiting_script(fake.dir) or H.make_password_file(fake.dir)
          )
        )
        close_gate()
        open_gate()
        local argv = { vim.v.progpath, "--headless", "-u", dir .. "/child.lua", "-i", "NONE", path }
        if scope == "decrypted" then
          vim.list_extend(argv, { "-c", "VaultDecrypt", "-c", "lua wait_for('secret')", "-c", "write" })
        end
        vim.list_extend(argv, { "-c", "call delete($FAKE_VAULT_GATE)", "-c", encrypt, "-c", command })
        vim.list_extend(argv, { "-c", "call writefile([], $FAKE_VAULT_GATE)" })
        vim.list_extend(argv, { "-c", "lua wait_for('$ANSIBLE_VAULT;')", "-c", "wqa" })
        local result = vim.system(argv):wait(20000)
        eq(result.code, 0, result.stderr)
        yes(H.read_file(path):find("$ANSIBLE_VAULT;", 1, true), "the file must end up encrypted: " .. result.stderr)
      end
    end
  end

  ---Save as if `:w` was typed. An error in the middle of it does not stop Neovim
  ---then, which takes the refused write for a finished one and does not ask any more
  ---before it overwrites what another program has written since.
  local function type_refused_write(path)
    local before = H.read_file(path)
    vim.cmd("silent! write")
    eq(H.read_file(path), before, "precondition: the write must be refused")
  end

  for _, case in ipairs({
    { "decrypted" },
    { "whole" },
    { "range" },
    { "whole", fails = true },
    { "range", fails = true },
    { "decrypted", fails = true },
  }) do
    local scope, result = case[1], case.fails and "a failed" or "an"
    tests["a file that changed is not overwritten after " .. result .. " Encrypt (" .. scope .. ")"] = function()
      local buf, path = encrypting_fixture(scope, "ansible-vault")
      local outside = "someone: else\n"
      H.write_file(path, outside)
      yes(vim.uv.fs_utime(path, 1, 1))
      if scope == "decrypted" then
        type_refused_write(path)
      end
      vim.env.FAKE_VAULT_FAIL = case.fails and "1" or nil
      vim.cmd(scope == "range" and "1VaultEncrypt" or "VaultEncrypt")
      type_refused_write(path)
      open_gate()
      H.wait_until(function()
        return H.notification_contains(case.fails and "Encryption failed" or "encrypted successfully")
      end)

      for _ = 1, 2 do
        local message = H.write_fails()
        yes(message:find("changed on disk since", 1, true), message)
        yes(message:find("use :w! to overwrite it anyway", 1, true), message)
      end
      eq(H.read_file(path), outside, "an ordinary :w must keep the outside change")
      yes(vim.bo[buf].modified)

      vim.cmd("silent write!")
      eq(H.read_file(path), H.text(buf) .. "\n")
      no(vim.bo[buf].modified)
      vim.api.nvim_buf_set_lines(buf, -1, -1, false, { "" })
      vim.cmd("silent write")
      eq(H.read_file(path), H.text(buf) .. "\n", "once overwritten, the conflict is over")
      if scope == "range" then
        no(vim.bo[buf].undofile, "the undo history still has the value that was encrypted")
      end

      -- Reading the file ends all of it, whoever wrote it last.
      vim.cmd("silent edit!")
      assert_swap_and_undo(buf, true)
      vim.api.nvim_buf_set_lines(buf, -1, -1, false, { "" })
      vim.cmd("silent write")
    end
  end

  tests["a file encrypted over an outside change is an ordinary one after :w!"] = function()
    local buf, path = encrypting_fixture("decrypted", "ansible-vault")
    H.write_file(path, "someone: else\n")
    type_refused_write(path)
    vim.cmd("VaultEncrypt")
    open_gate()
    H.wait_until(function()
      return H.encrypted(buf)
    end)
    H.write_fails()
    vim.cmd("silent write!")
    yes(H.notification_contains("Saved: " .. path), H.notification_text())
    eq({ vim.bo[buf].buftype, vim.bo[buf].undofile }, { "", true }, "Neovim writes the buffer itself again")

    -- Decrypting instead of saving has to protect the buffer as ever.
    H.write_file(path, "someone: else\n")
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "plain: secret"
    end)
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf)
    end)
    H.clear_notifications()
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "plain: secret"
    end)
    yes(H.notification_contains("Buffer holds decrypted content"), H.notification_text())
    H.assert_hardened(buf)
    H.write_fails()
    vim.cmd("silent write!")
    H.assert_hardened(buf)
    eq(vim.bo[buf].buftype, "acwrite", "a buffer with decrypted text stays protected after a save")
  end

  ---Neovim gives a file closed with `:bdelete` its old buffer number again.
  for _, scope in ipairs({ "whole", "range" }) do
    tests["an Encrypt of a closed buffer leaves the next one of that file alone (" .. scope .. ")"] = function()
      local encrypt = scope == "range" and "1VaultEncrypt" or "VaultEncrypt"
      local buf, path = encrypting_fixture(scope, "ansible-vault")
      local first = vim.env.FAKE_VAULT_GATE
      vim.cmd(encrypt)
      vim.cmd("bdelete!")
      eq(H.open_file(path), buf, "precondition: the buffer number is used again")
      assert_swap_and_undo(buf, true)
      vim.api.nvim_buf_set_lines(buf, 0, -1, false, { "plain: secret" })
      close_gate()
      vim.cmd(encrypt)

      open_gate(first)
      H.wait_until(function()
        return H.notification_contains("result was not applied")
      end)
      assert_no_write_lands(path)
      vim.cmd(encrypt)
      yes(H.notification_contains("already running"), "the second operation must still hold the buffer")

      open_gate()
      H.wait_until(function()
        return H.text(buf):find("$ANSIBLE_VAULT;", 1, true) ~= nil
      end)
      vim.cmd("silent write")
      yes(H.read_file(path):find("$ANSIBLE_VAULT;", 1, true), "the ciphertext must be saved")
      no(H.read_file(path):find("secret", 1, true) ~= nil)
    end
  end

  ---Timers run while Neovim waits for a password, so an automatic save can come then.
  for _, encrypt in ipairs({ "VaultEncrypt", "1VaultEncrypt" }) do
    for _, answer in ipairs({ "secret", "" }) do
      local outcome = answer == "" and "cancelled" or "answered"
      tests[encrypt .. " keeps plaintext off the disk while it asks for a password, " .. outcome] = function()
        enable_swap_and_undo()
        local fake = H.create_fake_vault()
        H.reset_config(fake, { password_files = false })
        local buf, path = H.new_file_buffer(H.temp_dir(), "vars.yml", { "plain: old" })
        vim.api.nvim_buf_set_lines(buf, 0, -1, false, { "plain: secret" })
        local refused, err
        H.patch(vim.fn, "inputsecret", function()
          refused, err = pcall(assert_no_write_lands, path)
          return answer
        end)
        vim.cmd(encrypt)
        yes(refused, err)
        H.wait_until(function()
          return H.text(buf):find("$ANSIBLE_VAULT;", 1, true) or H.notified_error()
        end)
        eq(H.text(buf):find("$ANSIBLE_VAULT;", 1, true) ~= nil, answer ~= "", H.notification_text())
        if answer == "" then
          assert_swap_and_undo(buf, true)
        end
        vim.cmd("silent write")
        eq(H.read_file(path), H.text(buf) .. "\n", "writing must be allowed again")
      end
    end
  end

  for _, encrypt in ipairs({ "VaultEncrypt", "1VaultEncrypt" }) do
    tests[encrypt .. " asks for nothing when the swap file cannot be turned off"] = function()
      enable_swap_and_undo()
      local fake = H.create_fake_vault()
      H.reset_config(fake, { password_files = false })
      local buf, path = H.new_file_buffer(H.temp_dir(), "vars.yml", { "plain: old" })
      local asked = false
      H.patch(vim.fn, "inputsecret", function()
        asked = true
        return "secret"
      end)
      H.sabotage("OptionSet", {
        pattern = "swapfile",
        callback = function()
          vim.bo.swapfile = true
        end,
      })
      H.command_fails(encrypt)
      yes(H.notification_contains("could not be secured"), H.notification_text())
      no(asked, "no password may be asked for")
      vim.api.nvim_buf_set_lines(buf, 0, -1, false, { "plain: newer" })
      vim.cmd("silent write")
      eq(H.read_file(path), "plain: newer\n")
    end
  end

  for _, command in ipairs({ "VaultEdit", "VaultCreate" }) do
    tests["no write of " .. command .. " saves plaintext while its password script runs"] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local dir = H.temp_dir()
      local source, path = H.new_file_buffer(dir, "vault.yml", H.envelope("plain: old\n"))
      if command == "VaultCreate" then
        path = dir .. "/new.yml"
        command = command .. " " .. vim.fn.fnameescape(path)
      end
      H.reset_config(fake, { password_files = waiting_script(fake.dir) })
      local scratch = H.open_scratch(command, source)
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: PRIVATE" })
      close_gate()
      local before, during, tried = vim.fn.filereadable(path) == 1 and H.read_file(path), nil, 0
      vim.defer_fn(function()
        for _, write in ipairs({ "write", "noautocmd write", "wall" }) do
          tried = tried + (pcall(vim.cmd, "silent " .. write) and 0 or 1)
        end
        during = vim.fn.filereadable(path) == 1 and H.read_file(path)
        open_gate()
      end, 50)
      vim.cmd("silent write")
      eq(tried, 3, "every write during the save must be refused")
      eq(during, before, "nothing may reach the file before its ciphertext")
      eq(H.grep_under(dir, "PRIVATE"), {})
      yes(H.read_file(path):match("^%$ANSIBLE_VAULT;"))
    end
  end

  ---Ansible asks `os.path.splitext`, for which the dots a name starts with do not
  ---begin an extension.
  for name, is_client in pairs({
    ["vault-client"] = true,
    ["vault-client.py"] = true,
    [".vault-client"] = true,
    [".vault-client.sh"] = true,
    ["..vault-client"] = true,
    ["dir.d/vault-client"] = true,
    ["dir.d/.vault-client"] = true,
    ["vault-client.d/pass"] = false,
    ["vault-client.tar.gz"] = false,
    [".vault-clients"] = false,
  }) do
    tests["a password script is a client by its name: " .. name] = function()
      local fake = H.create_fake_vault()
      local script = fake.dir .. "/" .. name
      vim.fn.mkdir(vim.fs.dirname(script), "p")
      H.write_file(script, '#!/bin/sh\n[ "$*" = "--vault-id prod" ] && echo client || echo plain\n')
      vim.fn.setfperm(script, "rwx------")
      H.reset_config(fake, { password_files = false, vault_ids = "prod@" .. script })
      local buf = H.new_buffer({ "token: value" })
      vim.cmd("VaultEncrypt")
      H.wait_until(function()
        return H.encrypted(buf) or H.notified_error()
      end)
      local expected = H.make_password_file(fake.dir, is_client and "client" or "plain")
      vim.cmd("VaultDecrypt --vault-id prod@" .. vim.fn.fnameescape(expected))
      H.wait_until(function()
        return H.lines(buf)[1] == "token: value" or H.notified_error()
      end)
      eq(H.lines(buf)[1], "token: value", H.notification_text())
    end
  end

  ---Waiting for a script leaves time to change directory or settings. The program
  ---that is then started gets the password, and usually the plaintext as well.
  for _, command in ipairs({ "VaultEncrypt", "1VaultEncrypt", "VaultEdit", "VaultRekey" }) do
    for _, change in ipairs({ ":cd", "setup()" }) do
      tests[command .. " keeps its program when " .. change .. " comes while a password script runs"] = function()
        local fake, other = H.create_fake_vault(), H.create_fake_vault()
        H.write_file(other.path, "#!/bin/sh\ntouch '" .. other.dir .. "/started'\nexit 1\n")
        local script = waiting_script(fake.dir)
        H.reset_config(fake, { ansible_vault_path = "./fake vault", password_files = script })
        close_gate()
        vim.cmd("cd " .. vim.fn.fnameescape(fake.dir))
        local input = { "plain: value" }
        if command == "VaultEdit" then
          input = H.envelope("plain: value\n")
        elseif command == "VaultRekey" then
          input = H.inline("value")
        end
        local source = H.new_file_buffer(H.temp_dir(), "vars.yml", input)
        local before = H.text(source)

        vim.cmd(command .. (command == "VaultRekey" and " --new-vault-password-file " .. script or ""))
        if change == ":cd" then
          vim.cmd("cd " .. vim.fn.fnameescape(other.dir))
        else
          vault.setup({ ansible_vault_path = other.path, password_files = script })
        end
        open_gate()
        H.wait_until(function()
          return H.text(source) ~= before or vim.api.nvim_get_current_buf() ~= source or H.notified_error()
        end)
        eq(vim.fn.filereadable(other.dir .. "/started"), 0, "another program was started")
        no(H.notified_error(), H.notification_text())
      end
    end
  end

  tests["a password script that fails runs once in an operation"] = function()
    local fake = H.create_fake_vault()
    local script, record = fake.dir .. "/unavailable", fake.dir .. "/runs"
    H.write_file(script, "#!/bin/sh\necho run >> '" .. record .. "'\nexit 1\n")
    vim.fn.setfperm(script, "rwx------")
    local root = H.make_project({ "[defaults]", "vault_identity_list = dev@" .. script .. ", prod@.vault_pass" })
    H.reset_config(fake, { password_files = false, vault_ids = "dev@" .. script })
    local source = H.new_file_buffer(root, "vault.yml", H.envelope("before", "cfgsecret"))
    H.open_scratch("VaultEdit", source)
    eq(H.read_file(record), "run\n")
  end

  ---Neither says anything about the password, so the next source has no better chance.
  for _, reason in ipairs({ "stopped by signal", "timed out" }) do
    tests["Edit does not try another source after the decryption " .. reason] = function()
      local fake = H.create_fake_vault()
      local wrapper, record = fake.dir .. "/once", fake.dir .. "/runs"
      H.write_file(
        wrapper,
        ("#!/bin/sh\nif [ ! -e '%s' ]; then\n  touch '%s'\n  %s\nfi\nexec '%s' \"$@\"\n"):format(
          record,
          record,
          reason == "timed out" and "exec sleep 5" or "kill -TERM $$",
          fake.path
        )
      )
      vim.fn.setfperm(wrapper, "rwx------")
      local first, second = H.make_password_file(fake.dir), H.make_password_file(fake.dir, "secret", "second")
      H.reset_config(fake, {
        ansible_vault_path = wrapper,
        password_files = false,
        vault_ids = { "dev@" .. first, "prod@" .. second },
      })
      cli.timeout_ms = 1000
      local source = H.new_file_buffer(fake.dir, "vault.yml", H.envelope("before"))
      vim.cmd("VaultEdit")
      H.wait_until(function()
        return H.notified_error() or vim.api.nvim_get_current_buf() ~= source
      end)
      eq(vim.api.nvim_get_current_buf(), source, "the edit must not open")
      yes(H.notification_contains(reason), H.notification_text())
      eq(H.calls(fake), 0, "no other source may be tried")
    end
  end

  for _, close in ipairs({ "bwipeout!", "bdelete!" }) do
    for _, kind in ipairs({ "whole", "inline" }) do
      tests["a " .. kind .. " Edit tries no further source after :" .. close] = function()
        local fake = H.create_fake_vault()
        local script, record = fake.dir .. "/second", fake.dir .. "/runs"
        H.write_file(script, "#!/bin/sh\ntouch '" .. record .. "'\necho secret\n")
        vim.fn.setfperm(script, "rwx------")
        local wrong = H.make_password_file(fake.dir, "wrong")
        H.reset_config(fake, { password_files = false, vault_ids = { "dev@" .. wrong, "prod@" .. script } })
        H.new_file_buffer(fake.dir, "vault.yml", kind == "whole" and H.envelope("before") or H.inline("before"))
        slow(0.2)
        vim.cmd("VaultEdit")
        vim.cmd(close)
        H.wait_until(function()
          return H.notified_error()
        end)
        vim.wait(300)
        eq(vim.fn.filereadable(record), 0, "a script ran for an edit nobody is waiting for")
        eq(H.calls(fake), 1)
      end
    end
  end

  ---Opening the buffer needs no password, and the file can still change before a save.
  for _, command in ipairs({ "VaultCreate", "VaultEdit" }) do
    tests[command .. " reads the password file it will write with only when saving"] = function()
      local fake = H.create_fake_vault()
      local target = H.make_password_file(fake.dir, "secret", "target")
      local current = H.make_password_file(fake.dir, "secret", "current")
      H.reset_config(fake, { password_files = false, vault_ids = { "dev@" .. current, "prod@" .. target } })
      local source = H.new_file_buffer(fake.dir, "vault.yml", H.envelope("before"))
      local reads, read_file = 0, fs.read_file
      H.patch(fs, "read_file", function(path)
        reads = reads + (path == target and 1 or 0)
        return read_file(path)
      end)
      local path = command == "VaultCreate" and " " .. vim.fn.fnameescape(fake.dir .. "/new.yml") or ""
      local scratch = H.open_scratch(command .. " --encrypt-vault-id prod" .. path, source)
      eq(reads, 0, "the password must not be read before it is needed")
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "after" })
      vim.cmd("silent write")
    end
  end

  ---Keep the next change out of the undo step of the last one, as typing does.
  local function close_undo_block(buf)
    vim.bo[buf].undolevels = vim.bo[buf].undolevels
  end

  for _, unsaved in ipairs({ false, true }) do
    local state = unsaved and "unsaved" or "saved"
    tests["undoing a range Encrypt leaves the buffer as " .. state .. " as it was"] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local buf = H.new_file_buffer(fake.dir, "vars.yml", { "plain: secret", "other: keep" })
      if unsaved then
        vim.api.nvim_buf_set_lines(buf, 1, 2, false, { "other: edited" })
        close_undo_block(buf)
      end
      local before = H.lines(buf)
      vim.cmd("1VaultEncrypt")
      H.wait_until(function()
        return H.lines(buf)[1] == "plain: !vault |"
      end)
      yes(vim.bo[buf].modified, "the ciphertext is not saved yet")

      vim.cmd("silent undo")
      eq(H.lines(buf), before)
      eq(vim.bo[buf].modified, unsaved, "undoing must not change whether the file still has to be saved")

      vim.cmd("silent redo")
      yes(vim.bo[buf].modified, "the ciphertext is still not saved")
      if unsaved then
        vim.cmd("silent undo 0")
        no(vim.bo[buf].modified, "undoing the earlier edit as well gives the file on disk")
      end
    end
  end

  ---Writes of an Edit scratch already encrypt, so they are not refused meanwhile.
  tests["undoing a range Encrypt in an Edit scratch keeps its edits unsaved"] = function()
    local _, source = whole_edit_fixture("plain: old\nother: keep\n")
    local scratch = H.open_scratch("VaultEdit", source)
    vim.api.nvim_buf_set_lines(scratch, 1, 2, false, { "other: edited" })
    close_undo_block(scratch)
    vim.cmd("1VaultEncrypt")
    H.wait_until(function()
      return H.lines(scratch)[1] == "plain: !vault |" or H.notified_error()
    end)
    eq(H.lines(scratch)[1], "plain: !vault |", H.notification_text())
    vim.cmd("silent undo")
    eq(H.lines(scratch), { "plain: old", "other: edited" })
    yes(vim.bo[scratch].modified, "the edit must not look saved")
  end

  tests["a new file refused while encrypting can be saved afterwards"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local buf = H.new_buffer({ "plain: secret" })
    local path = fake.dir .. "/new.yml"
    slow(0.4)
    vim.cmd("VaultEncrypt")
    H.write_fails("silent write " .. vim.fn.fnameescape(path))
    eq(vim.fn.filereadable(path), 0, "the plaintext must not be the first thing on disk")
    H.wait_until(function()
      return H.encrypted(buf)
    end)
    vim.cmd("silent write " .. vim.fn.fnameescape(path))
    yes(H.read_file(path):match("^%$ANSIBLE_VAULT;"))
  end

  --- Changing directory before the result arrives ----------------------------

  ---A buffer opened by a relative name must still be written to its own file once
  ---the directory has changed, whatever the encryption came to.
  local moves = {
    cd = function(dir)
      vim.cmd("cd " .. vim.fn.fnameescape(dir))
    end,
    lcd = function(dir)
      vim.cmd("split | enew | lcd " .. vim.fn.fnameescape(dir))
    end,
    autochdir = function(dir)
      vim.o.autochdir = true
      vim.cmd("silent split " .. vim.fn.fnameescape(dir .. "/neighbour.yml"))
    end,
  }

  for move, change_directory in pairs(moves) do
    for _, scope in ipairs({ "whole", "range", "decrypted" }) do
      for _, outcome in ipairs({ "succeeds", "fails" }) do
        local name = ("a write goes to its own file after %s during an Encrypt that %s (%s)"):format(
          move,
          outcome,
          scope
        )
        tests[name] = function()
          local fake = H.create_fake_vault()
          H.reset_config(fake)
          local dir, elsewhere = H.temp_dir(), H.temp_dir()
          local input = scope == "decrypted" and H.envelope("plain: secret\n") or { "plain: secret" }
          H.write_file(dir .. "/vars.yml", table.concat(input, "\n") .. "\n")
          local buf, path = H.open_file_relative(dir, "vars.yml")
          local win = vim.api.nvim_get_current_win()
          if scope == "decrypted" then
            vim.cmd("VaultDecrypt")
            H.wait_until(function()
              return H.lines(buf)[1] == "plain: secret"
            end)
          end

          slow(0.2)
          vim.env.FAKE_VAULT_FAIL = outcome == "fails" and "1" or nil
          vim.cmd(scope == "range" and "1VaultEncrypt" or "VaultEncrypt")
          change_directory(elsewhere)
          eq(vim.fn.getcwd(), elsewhere, "precondition: the directory changed")
          H.wait_until(function()
            return H.notification_contains(outcome == "fails" and "Encryption failed" or "encrypted successfully")
          end)
          eq(vim.fn.getcwd(), elsewhere, "the user's directory must stay as it is")

          vim.api.nvim_buf_set_lines(buf, -1, -1, false, { "first: edit" })
          vim.cmd("silent wall")
          eq(H.read_file(path), H.text(buf) .. "\n", ":wall must save the buffer's own file")
          vim.api.nvim_set_current_win(win)
          vim.api.nvim_buf_set_lines(buf, -1, -1, false, { "second: edit" })
          vim.cmd("silent write")
          eq(H.read_file(path), H.text(buf) .. "\n", ":write must save the buffer's own file")
          eq(H.files_under(elsewhere), {}, "nothing may be written to the new directory")
          vim.cmd("silent only")
        end
      end
    end
  end

  tests["Encrypt leaves the previous directory of :cd - alone"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local dir, previous, current = H.temp_dir(), H.temp_dir(), H.temp_dir()
    H.write_file(dir .. "/vars.yml", "plain: secret\n")
    local buf = H.open_file_relative(dir, "vars.yml")
    slow(0.2)
    vim.cmd("VaultEncrypt")
    vim.cmd("cd " .. vim.fn.fnameescape(previous))
    vim.cmd("cd " .. vim.fn.fnameescape(current))
    H.wait_until(function()
      return H.encrypted(buf)
    end)
    eq(vim.fn.getcwd(), current)
    vim.cmd("silent cd -")
    eq(vim.fn.getcwd(), previous)
  end

  for _, action in ipairs({ "encrypting", "reloading" }) do
    tests[action .. " a decrypted buffer after :cd stays with its own file"] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local dir, elsewhere = H.temp_dir(), H.temp_dir()
      H.write_file(dir .. "/vars.yml", table.concat(H.envelope("plain: secret\n"), "\n") .. "\n")
      local buf, path = H.open_file_relative(dir, "vars.yml")
      local before = H.lines(buf)
      vim.cmd("VaultDecrypt")
      H.wait_until(function()
        return H.lines(buf)[1] == "plain: secret"
      end)
      vim.cmd("cd " .. vim.fn.fnameescape(elsewhere))
      if action == "encrypting" then
        vim.cmd("VaultEncrypt")
        H.wait_until(function()
          return H.encrypted(buf)
        end)
      else
        vim.cmd("silent edit!")
        eq(H.lines(buf), before, ":edit! must read the buffer's own file")
      end
      vim.api.nvim_buf_set_lines(buf, -1, -1, false, { "6161" })
      vim.cmd("silent write")
      eq(H.read_file(path), H.text(buf) .. "\n")
      eq(H.files_under(elsewhere), {}, "nothing may be written to the new directory")
    end
  end

  --- Results that arrive too late ---------------------------------------

  tests["a buffer destroyed mid-operation is reported, not written to"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local buf = H.new_buffer(H.envelope("plain: old\n"))
    slow(0.4, "decrypt")
    vim.cmd("VaultDecrypt")
    pcall(vim.api.nvim_buf_delete, buf, { force = true })
    H.wait_until(function()
      return H.notification_contains("no longer exists")
    end, "a vanished buffer should be reported")
    no(vim.api.nvim_buf_is_valid(buf))
  end

  tests["a buffer changed mid-operation does not receive the result"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local input = H.inline("old")
    table.insert(input, "other: keep")
    local buf = H.new_buffer(input)
    slow(0.4, "encrypt")
    vim.cmd("1,3VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "password: old"
    end)

    slow(0.4, "encrypt")
    vim.cmd("1VaultEncrypt")
    -- The user keeps typing while ansible-vault runs, so the recorded line
    -- numbers no longer describe the buffer.
    vim.api.nvim_buf_set_lines(buf, 0, 0, false, { "inserted: line" })
    H.wait_until(function()
      return H.notification_contains("the buffer changed")
    end, "a stale result must be refused")
    eq(H.lines(buf)[1], "inserted: line")
    no(H.text(buf):find("!vault", 1, true) ~= nil, "the result must not be applied at the wrong place")
  end

  --- The source end of an inline edit -----------------------------------

  ---Decrypt the value that starts on `row`, to see which one a save replaced.
  local function value_at(buf, row)
    vim.api.nvim_set_current_buf(buf)
    vim.api.nvim_win_set_cursor(0, { row, 0 })
    vim.cmd("VaultView")
    H.wait_until(function()
      return vim.api.nvim_get_current_buf() ~= buf
    end, "the value on line " .. row .. " must open")
    local text = H.text(vim.api.nvim_get_current_buf())
    vim.cmd("close!")
    return text
  end

  ---Neither saving the source nor editing around the value moves it out of reach.
  for how, change in pairs({
    [":write"] = "silent write",
    [":wall"] = "silent! wall",
    ["lines added above"] = "call append(0, ['# one', '# two'])",
    ["the line above deleted"] = "1delete",
    ["the line below changed"] = "%substitute/after: keep/after: changed/",
    ["the value moved to the end"] = "2,4move $",
    ["the value deleted and restored"] = "2,4delete | undo",
  }) do
    tests["inline Edit writes back after " .. how .. " in the source"] = function()
      local _, source, scratch = inline_edit_fixture()
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "new" })
      vim.api.nvim_win_call(vim.fn.win_findbuf(source)[1], function()
        -- What a save has to write, as it is for a user who left changes there.
        vim.cmd("call append('$', '# unsaved') | let &undolevels = &undolevels")
        vim.cmd("silent " .. change)
      end)
      local expected = vim.tbl_filter(function(line)
        return not line:find("^ ") and line ~= ""
      end, H.lines(source))

      -- `:wall` saves the edit as well.
      if vim.api.nvim_buf_is_valid(scratch) and vim.bo[scratch].modified then
        vim.cmd("silent write")
      end
      H.wait_until(function()
        return not vim.api.nvim_buf_is_valid(scratch)
      end, "the save must succeed and end the session")
      local row
      for i, line in ipairs(H.lines(source)) do
        row = line == "password: !vault |" and i or row
      end
      eq(value_at(source, row), "new")
      eq(
        vim.tbl_filter(function(line)
          return not line:find("^ ") and line ~= ""
        end, H.lines(source)),
        expected,
        "nothing but the value may be replaced"
      )
    end
  end

  ---The value is still in the same buffer, whatever that one is called now.
  for _, case in ipairs({ { "write", "no name" }, { "saveas", "no name" }, { "saveas", "another name" } }) do
    tests["inline Edit writes back after :" .. case[1] .. " in a source that had " .. case[2]] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local source = case[2] == "another name" and H.new_file_buffer(fake.dir, "vars.yml", H.inline("old"))
        or H.new_buffer(H.inline("old"))
      local scratch = H.open_scratch("VaultEdit", source)
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "new" })
      vim.cmd("wincmd p")
      vim.cmd("silent " .. case[1] .. " " .. vim.fn.fnameescape(fake.dir .. "/named.yml"))
      eq(vim.api.nvim_get_current_buf(), source)

      eq(H.open_scratch("VaultEdit", source), scratch, "the value must still lead to its edit")
      H.clear_notifications()
      vim.cmd("silent write")
      yes(H.notification_contains("back into named.yml"), H.notification_text())
      H.wait_until(function()
        return not vim.api.nvim_buf_is_valid(scratch)
      end)
      eq(value_at(source, 1), "new")
    end
  end

  tests["inline Edit can save after its source got a name, was wiped and opened again"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local path = fake.dir .. "/named.yml"
    local source = H.new_buffer(H.inline("old"))
    local scratch = H.open_scratch("VaultEdit", source)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "new" })
    vim.cmd("wincmd p")
    vim.cmd("silent write " .. vim.fn.fnameescape(path))
    vim.cmd("bwipeout")
    vim.api.nvim_set_current_win(vim.fn.win_findbuf(scratch)[1])
    local message = H.write_fails()
    yes(message:find("open the file again", 1, true), message)
    vim.cmd("split")
    source = H.open_file(path)
    eq(H.open_scratch("VaultEdit", source), scratch)
    vim.cmd("silent write")
    eq(value_at(source, 1), "new")
  end

  ---Neovim drops the buffer-local autocommands of a buffer when it gets a name.
  tests["inline Edit does not write to a copy after its source got a name and was read again"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local path = fake.dir .. "/named.yml"
    local section = H.inline("shared", "  password:")
    local input = vim.list_extend({ "first:" }, section)
    vim.list_extend(input, vim.list_extend({ "second:" }, section))
    local source = H.new_buffer(input)
    vim.api.nvim_win_set_cursor(0, { 2, 0 })
    local scratch = H.open_scratch("VaultEdit", source)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "new" })
    vim.cmd("wincmd p")
    vim.cmd("silent write " .. vim.fn.fnameescape(path))
    H.write_file(path, table.concat(vim.list_slice(input, #section + 2), "\n") .. "\n")
    vim.cmd("silent edit!")
    local after = H.lines(source)
    eq(after[1], "second:", "precondition: the copy is on the lines of the first value")

    vim.cmd("sbuffer " .. scratch)
    H.write_fails("silent write!")
    eq(H.lines(source), after)
    yes(vim.bo[scratch].modified)
  end

  ---Where the value is has to be certain: anything else could overwrite a value
  ---the user never opened.
  for how, change in pairs({
    ["was changed"] = "3substitute/$/00/",
    ["was deleted"] = "2,4delete",
    ["was replaced with the whole buffer"] = "%!cat",
    ["was read again"] = "edit!",
  }) do
    tests["inline Edit refuses to write back when the value " .. how] = function()
      local fake, source, scratch = inline_edit_fixture()
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "new" })
      vim.api.nvim_win_call(vim.fn.win_findbuf(source)[1], function()
        vim.cmd("silent " .. change)
      end)
      local after = H.lines(source)

      local message = H.write_fails("silent write!")
      yes(message:find(":VaultEdit", 1, true), message)
      yes(message:find("ansible-vault-troubleshooting", 1, true), message)
      eq(H.lines(source), after, "nothing may be written anywhere else")
      yes(vim.bo[scratch].modified)
      eq(H.calls(fake, "encrypt"), 0, "there is nowhere to put the result, so nothing should run")
    end
  end

  ---Running Edit on a value that is still the same one connects it again, so the
  ---way back that the refusal names has to end in a save that works.
  for how, change in pairs({
    ["replaced with the whole buffer"] = "%!cat",
    ["read again"] = "edit!",
    ["wiped and opened again"] = "bwipeout",
    ["closed with :bdelete and opened again"] = "bdelete",
    ["unloaded without 'hidden' and opened again"] = "set nohidden | close",
  }) do
    tests["inline Edit can save after its source was " .. how .. " and Edit was run again"] = function()
      local _, source, scratch, path = inline_edit_fixture()
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "new" })
      vim.cmd("wincmd p")
      vim.cmd("silent " .. change)
      if how:find("opened again", 1, true) then
        vim.api.nvim_set_current_win(vim.fn.win_findbuf(scratch)[1])
        local message = H.write_fails()
        yes(message:find("was closed", 1, true), message)
        yes(message:find("open the file again, run :VaultEdit", 1, true), message)
        vim.cmd("split")
        source = H.open_file(path)
      end
      vim.api.nvim_win_set_cursor(0, { 2, 0 })
      eq(H.open_scratch("VaultEdit", source), scratch)
      eq(H.lines(scratch), { "new" })
      vim.cmd("silent write")
      H.wait_until(function()
        return not vim.api.nvim_buf_is_valid(scratch)
      end)
      eq(value_at(source, 2), "new")
    end
  end

  ---Two values open at once, saved in either order and with nothing between them.
  for _, order in ipairs({ { 1, 2 }, { 2, 1 } }) do
    tests["two inline Edits can both be saved, number " .. order[1] .. " first"] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local input = H.inline("a", "one:")
      local second = #input + 1
      vim.list_extend(input, H.inline("b", "two:"))
      local source = H.new_file_buffer(fake.dir, "vars.yml", input)
      local scratches = {}
      for i, row in ipairs({ 1, second }) do
        vim.api.nvim_set_current_win(vim.fn.win_findbuf(source)[1])
        vim.api.nvim_win_set_cursor(0, { row, 0 })
        scratches[i] = H.open_scratch("VaultEdit", source)
        vim.api.nvim_buf_set_lines(scratches[i], 0, -1, false, { "new " .. i, "more" })
      end
      for _, i in ipairs(order) do
        vim.api.nvim_set_current_win(vim.fn.win_findbuf(scratches[i])[1])
        vim.cmd("silent write")
        H.wait_until(function()
          return not vim.api.nvim_buf_is_valid(scratches[i])
        end, "edit " .. i .. " must be saved")
      end
      eq(value_at(source, 1), "new 1\nmore")
      eq(value_at(source, second), "new 2\nmore")
    end
  end

  tests["inline Edit refuses to write back when the source is gone"] = function()
    local fake, source, scratch = inline_edit_fixture()
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "new" })
    pcall(vim.api.nvim_buf_delete, source, { force = true })
    local message = H.write_fails()
    yes(message:find("was closed", 1, true), message)
    yes(message:find("ansible-vault-troubleshooting", 1, true), message)
    yes(vim.bo[scratch].modified)
    eq(H.calls(fake, "encrypt"), 0, "there is nowhere to put the result, so nothing should run")
  end

  tests["inline Edit refuses a busy source and can save once it is free again"] = function()
    local fake, source, scratch, path, input = inline_edit_fixture()
    local disk = H.read_file(path)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "new" })

    -- Start a second operation on the same value from the source buffer. It is
    -- slow and fails, so the source is still untouched when it releases.
    vim.env.FAKE_VAULT_FAIL = "no decryption for you"
    slow(0.4, "decrypt")
    vim.api.nvim_set_current_buf(source)
    vim.api.nvim_win_set_cursor(0, { 3, 0 })
    vim.cmd("VaultDecrypt")
    vim.api.nvim_set_current_buf(scratch)

    local message = H.write_fails()
    yes(message:find("another vault operation", 1, true), message)
    eq(H.lines(source), input)
    eq(H.read_file(path), disk)
    yes(vim.bo[scratch].modified)
    eq(H.calls(fake, "encrypt"), 0, "a busy source must not start a write")

    H.wait_until(function()
      return H.notification_contains("Decryption failed")
    end, "the other operation must finish and report")
    vim.env.FAKE_VAULT_FAIL = nil
    vim.env.FAKE_VAULT_SLEEP = nil

    -- The refusal left the source as it was found, so the edit can still be saved.
    vim.cmd("silent write")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(scratch)
    end, "a successful retry should consume the plaintext scratch")
    eq(vim.api.nvim_get_current_buf(), source)
    yes(vim.bo[source].modified, "the updated source still belongs to the user to save")
    no(vim.deep_equal(H.lines(source), input), "the retry must actually replace the block")
    yes(H.text(source):find("password: !vault |", 1, true) ~= nil)
    eq(H.lines(source)[1], "before: keep", "only the block may be replaced")
    eq(H.read_file(path), disk, "an inline save still does not save the source file")
    eq(H.calls(fake, "encrypt"), 1, "only the successful retry should run encryption")
  end

  tests["a source destroyed while the child runs cannot be written back to"] = function()
    local _, source, scratch, path = inline_edit_fixture()
    local disk = H.read_file(path)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "new" })
    slow(0.5, "encrypt")
    vim.defer_fn(function()
      pcall(vim.api.nvim_buf_delete, source, { force = true })
    end, 100)
    local message = H.write_fails()
    yes(message:find("ansible-vault-troubleshooting", 1, true), message)
    no(vim.api.nvim_buf_is_valid(source))
    eq(H.read_file(path), disk, "the source file must be untouched either way")
    yes(vim.bo[scratch].modified)
  end

  tests["inline Edit keeps its scratch if the source disappears after publishing"] = function()
    local _, source, scratch, path = inline_edit_fixture()
    local disk = H.read_file(path)
    local original_bufhidden = vim.bo[scratch].bufhidden
    -- Deleting the source takes its window with it. Keep one unrelated window
    -- around so :wq closes only the scratch and the post-write assertion runs.
    vim.cmd("botright new")
    vim.api.nvim_buf_set_lines(0, 0, -1, false, { "keep: open" })
    vim.api.nvim_set_current_win(vim.fn.win_findbuf(scratch)[1])
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "new" })
    H.patch(vim, "notify", function(message)
      if tostring(message):find("Encrypted password back into", 1, true) then
        pcall(vim.api.nvim_buf_delete, source, { force = true })
      end
    end)

    -- The normal close would unload the only recovery copy without the brief
    -- per-buffer hide installed by the successful-write finalizer.
    vim.o.hidden = false
    vim.cmd("silent wq")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(source)
    end, "the hostile post-publish hook should remove the source")
    vim.wait(50, function()
      return false
    end, 10)

    yes(vim.api.nvim_buf_is_valid(scratch), "the only remaining plaintext must stay available for recovery")
    H.assert_hardened(scratch)
    eq(vim.bo[scratch].bufhidden, original_bufhidden, "recovery must restore the scratch's normal close behavior")
    eq(H.lines(scratch), { "new" })
    no(vim.bo[scratch].modified, "the encryption result did land before the source disappeared")
    eq(H.read_file(path), disk, "inline Edit never saves the source file")
  end

  tests["a value changed while the child runs cannot be written back to"] = function()
    local _, source, scratch, path, input = inline_edit_fixture()
    local disk = H.read_file(path)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "new" })
    slow(0.5, "encrypt")
    vim.defer_fn(function()
      vim.api.nvim_buf_set_lines(source, 1, 2, false, { "password: changed mid-write" })
    end, 100)
    H.write_fails()
    eq(H.lines(source)[2], "password: changed mid-write")
    eq(H.lines(source)[3], input[3], "the ciphertext must still be the original")
    eq(H.read_file(path), disk)
    yes(vim.bo[scratch].modified)
  end

  tests["inline Edit warns when the source file changed on disk and :w! overrides"] = function()
    local _, source, scratch, path = inline_edit_fixture()
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "new" })
    -- Someone else wrote the file the value came from.
    H.write_file(path, "someone: else\n")
    H.write_fails()
    yes(vim.bo[scratch].modified)
    eq(H.read_file(path), "someone: else\n", "an inline write never saves the source file")
    vim.cmd("silent write!")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(scratch)
    end, "a successful inline :w! should consume the plaintext scratch")
    eq(vim.api.nvim_get_current_buf(), source)
    yes(vim.bo[source].modified)
    yes(H.text(source):find("password: !vault |", 1, true) ~= nil)
    eq(H.read_file(path), "someone: else\n", "not even with a bang")
  end

  for _, disruption in ipairs({ "changed", "renamed", "gone" }) do
    tests["whole Edit does not open a scratch when its source is " .. disruption .. " during decryption"] = function()
      local fake, source, path = whole_edit_fixture()
      local scratch_name = "ansible-vault://" .. path
      slow(0.5, "decrypt")
      vim.defer_fn(function()
        if disruption == "changed" then
          vim.api.nvim_buf_set_lines(source, 0, 1, false, { "plain: changed while opening" })
        elseif disruption == "renamed" then
          vim.api.nvim_buf_set_name(source, path .. ".renamed")
        else
          pcall(vim.api.nvim_buf_delete, source, { force = true })
        end
      end, 100)

      vim.cmd("VaultEdit")
      H.wait_until(function()
        return H.notification_contains(disruption == "gone" and "no longer exists" or "cancelled")
      end, "the opening race must be reported")
      eq(vim.fn.bufexists(scratch_name), 0, "no plaintext scratch may open from a stale source")
      eq(H.calls(fake, "decrypt"), 1)
    end
  end

  --- External change to a fixed target ----------------------------------

  tests["whole Edit refuses a target that changed on disk and :w! overrides"] = function()
    local _, source, path = whole_edit_fixture()
    local scratch = H.open_scratch("VaultEdit", source)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: mine" })
    H.write_file(path, "someone: else\n")
    H.write_fails()
    eq(H.read_file(path), "someone: else\n", "a conflicting write must not be silently overwritten")
    yes(vim.bo[scratch].modified)
    vim.cmd("silent write!")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(scratch)
    end, "a successful whole-file :w! should consume the plaintext scratch")
    eq(vim.api.nvim_get_current_buf(), source)
    yes(H.read_file(path):match("^%$ANSIBLE_VAULT;"))
    no(vim.bo[source].modified)
    yes(H.encrypted(source))
  end

  ---Without 'hidden' Neovim unloads the source as soon as Edit takes its window,
  ---and loads it again whenever the user looks at it.
  for _, state in ipairs({ "unloaded", "looked at again", "closed with :bdelete" }) do
    tests["whole Edit saves without 'hidden' when its source was " .. state] = function()
      local fake, source, path = whole_edit_fixture()
      vim.o.hidden = false
      local scratch = H.open_scratch("VaultEdit", source)
      no(vim.api.nvim_buf_is_loaded(source), "precondition: Neovim unloaded the source")
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: new" })
      if state == "looked at again" then
        vim.cmd("sbuffer " .. source)
        vim.cmd("close")
      elseif state == "closed with :bdelete" then
        vim.cmd("bdelete " .. source)
      end

      vim.cmd("silent write")
      H.wait_until(function()
        return not vim.api.nvim_buf_is_valid(scratch)
      end, "a successful save should dispose its plaintext scratch")
      eq(vim.api.nvim_get_current_buf(), source)
      yes(vim.bo[source].buflisted)
      eq(H.text(source) .. "\n", H.read_file(path), "the source must show the new ciphertext")
      eq(H.calls(fake, "encrypt"), 1)
      eq(H.lines(H.open_scratch("VaultEdit", source)), { "plain: new" })
    end
  end

  tests["whole Edit can save after a change to its source was undone"] = function()
    local _, source, path = whole_edit_fixture()
    local scratch = H.open_scratch("VaultEdit", source)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: new" })
    local before = H.read_file(path)
    vim.api.nvim_buf_call(source, function()
      vim.cmd("silent 1delete")
      H.assert_eq(vim.bo.modified, true)
    end)
    H.write_fails()
    eq(H.read_file(path), before)
    vim.api.nvim_buf_call(source, function()
      vim.cmd("silent undo")
    end)
    vim.cmd("silent write")
    no(H.read_file(path) == before)
  end

  for _, disruption in ipairs({ "changed", "renamed", "gone" }) do
    tests["whole Edit refuses a source that was " .. disruption .. " after opening"] = function()
      local fake, source, path = whole_edit_fixture()
      local scratch = H.open_scratch("VaultEdit", source)
      local before = H.read_file(path)
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: mine" })

      if disruption == "changed" then
        vim.api.nvim_buf_set_lines(source, 0, 1, false, { "plain: someone else" })
      elseif disruption == "renamed" then
        vim.api.nvim_buf_set_name(source, path .. ".renamed")
      else
        pcall(vim.api.nvim_buf_delete, source, { force = true })
      end

      local message = H.write_fails()
      yes(message:find(disruption == "gone" and "no longer exists" or disruption, 1, true), message)
      yes(message:find("ansible-vault-troubleshooting", 1, true), message)
      eq(H.read_file(path), before, "a conflicting source must stop publication before the child runs")
      yes(vim.bo[scratch].modified, "the protected scratch must keep the unsaved plaintext for recovery")
      eq(H.calls(fake, "encrypt"), 0)
      H.write_fails("silent write!")
      eq(H.calls(fake, "encrypt"), 0, ":w! must not override a source-buffer conflict")
    end
  end

  tests["a whole Edit source changed during encryption prevents stale publication"] = function()
    local fake, source, path = whole_edit_fixture()
    local scratch = H.open_scratch("VaultEdit", source)
    local before = H.read_file(path)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: mine" })
    slow(0.5, "encrypt")
    vim.defer_fn(function()
      vim.api.nvim_buf_set_lines(source, 0, 1, false, { "plain: source changed mid-write" })
    end, 100)

    H.write_fails()
    eq(H.read_file(path), before, "a late source edit must not be overwritten")
    eq(H.lines(source)[1], "plain: source changed mid-write")
    yes(vim.bo[scratch].modified)
    eq(H.calls(fake, "encrypt"), 1)
  end

  for _, disruption in ipairs({ "renamed", "gone" }) do
    tests["a whole Edit source " .. disruption .. " during encryption prevents publication"] = function()
      local fake, source, path = whole_edit_fixture()
      local scratch = H.open_scratch("VaultEdit", source)
      local before = H.read_file(path)
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: mine" })
      slow(0.5, "encrypt")
      vim.defer_fn(function()
        if disruption == "renamed" then
          vim.api.nvim_buf_set_name(source, path .. ".renamed")
        else
          pcall(vim.api.nvim_buf_delete, source, { force = true })
        end
      end, 100)

      local message = H.write_fails()
      yes(message:find(disruption == "gone" and "no longer exists" or "renamed", 1, true), message)
      yes(message:find("ansible-vault-troubleshooting", 1, true), message)
      eq(H.read_file(path), before, "a late source conflict must not overwrite the target")
      yes(vim.bo[scratch].modified, "the protected scratch must retain the user's recovery text")
      eq(H.calls(fake, "encrypt"), 1)
      H.write_fails("silent write!")
      eq(H.calls(fake, "encrypt"), 1, ":w! must not retry past a source-buffer conflict")
    end
  end

  tests["a Create scratch changed during encryption keeps the newer plaintext"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local path = fake.dir .. "/created.yml"
    vim.cmd("VaultCreate " .. vim.fn.fnameescape(path))
    local scratch = vim.api.nvim_get_current_buf()
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: captured" })
    slow(0.5, "encrypt")
    vim.defer_fn(function()
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: newer" })
    end, 100)

    local message = H.write_fails()
    yes(message:find("protected buffer changed", 1, true), message)
    eq(vim.fn.filereadable(path), 0, "a stale Create result must not create ciphertext")
    eq(H.lines(scratch), { "plain: newer" })
    yes(vim.bo[scratch].modified)
    eq(H.calls(fake, "encrypt"), 1)
  end

  tests["an inline Edit scratch changed during encryption keeps the newer plaintext"] = function()
    local fake, source, scratch, path, input = inline_edit_fixture()
    local disk = H.read_file(path)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "captured" })
    slow(0.5, "encrypt")
    vim.defer_fn(function()
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "newer" })
    end, 100)

    local message = H.write_fails()
    yes(message:find("protected buffer changed", 1, true), message)
    eq(H.lines(source), input, "a stale inline result must not replace the source block")
    eq(H.read_file(path), disk)
    eq(H.lines(scratch), { "newer" })
    yes(vim.bo[scratch].modified)
    eq(H.calls(fake, "encrypt"), 1)
  end

  tests["a whole Edit scratch changed during encryption keeps the newer plaintext"] = function()
    local fake, source, path = whole_edit_fixture()
    local scratch = H.open_scratch("VaultEdit", source)
    local before = H.read_file(path)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: captured" })
    slow(0.5, "encrypt")
    vim.defer_fn(function()
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: newer" })
    end, 100)

    local message = H.write_fails()
    yes(message:find("protected buffer changed", 1, true), message)
    eq(H.read_file(path), before, "a stale encryption result must not replace the ciphertext")
    eq(H.lines(scratch), { "plain: newer" })
    yes(vim.bo[scratch].modified)
    eq(H.calls(fake, "encrypt"), 1)
  end

  tests["a decrypted buffer refuses to overwrite a file that changed under it"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local buf, path = H.new_file_buffer(fake.dir, "vault.yml", H.envelope("plain: old\n"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "plain: old"
    end)
    vim.api.nvim_buf_set_lines(buf, 0, -1, false, { "plain: mine" })
    H.write_file(path, "someone: else\n")
    H.write_fails()
    eq(H.read_file(path), "someone: else\n")
    yes(vim.bo[buf].modified)
    vim.cmd("silent write!")
    eq(H.read_file(path), "plain: mine\n")
    no(vim.bo[buf].modified)
  end

  ---A rekey takes the label from the buffer and the content from the file.
  for name, case in pairs({
    ["another program changed"] = { label = "stage", refused = true },
    ["another program changed, with !"] = { label = "stage", bang = "!", refused = true },
    ["was only touched"] = { label = "prod" },
  }) do
    tests["whole-file Rekey and a file that " .. name] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local input = H.envelope("plain: old\n", nil, "prod")
      local buf, path = H.new_file_buffer(fake.dir, "vault.yml", input)
      vim.bo[buf].autoread = false
      H.write_file(path, table.concat(H.envelope("plain: old\n", nil, case.label), "\n") .. "\n")
      yes(vim.uv.fs_utime(path, 1, 1))
      local before = H.read_file(path)
      local new = vim.fn.fnameescape(H.make_password_file(fake.dir, "new", "new"))
      local command = "VaultRekey" .. (case.bang or "") .. " --new-vault-password-file " .. new
      if case.refused then
        H.command_fails(command)
        yes(
          H.notification_contains("VaultRekey: " .. path .. " changed on disk since it was read"),
          H.notification_text()
        )
        yes(H.notification_contains("reload it with :edit first"))
        eq({ H.read_file(path), H.lines(buf), H.calls(fake) }, { before, input, 0 })
        vim.cmd("silent edit")
        H.clear_notifications()
      end
      vim.cmd(command)
      H.wait_until(function()
        return H.notification_contains("rekeyed")
      end)
      eq(H.read_file(path):match("^[^\n]+"), "$ANSIBLE_VAULT;1.2;AES256;" .. case.label)
      yes(H.read_file(path) ~= before)
      eq(H.read_file(path), H.text(buf) .. "\n")
    end
  end

  --- External change before decryption ------------------------------------

  ---A file with a vault in it, open in a buffer that does not reload by itself.
  local function open_vault(scope, name)
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local input = H.envelope("old")
    if scope == "inline" then
      input = { "before: keep" }
      vim.list_extend(input, H.inline("old"))
    end
    local buf, path = H.new_file_buffer(fake.dir, name or "vault.yml", input)
    vim.bo[buf].autoread = false
    vim.cmd("normal! G")
    return buf, path, fake
  end

  local function decrypt(buf)
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.text(buf):find("old", 1, true) ~= nil
    end, "the value was not decrypted")
  end

  local function modify(buf)
    vim.api.nvim_buf_set_lines(buf, 0, 0, false, { "mine: 1" })
  end

  local outside = "someone: else\n"

  ---Have Neovim warn about an outside change, and keep the buffer as it is.
  local function dismiss_warning(buf, path)
    -- Neovim goes by the time alone, and a test is faster than its resolution.
    yes(vim.uv.fs_utime(path, 1, 1))
    vim.v.warningmsg = ""
    vim.cmd("silent! checktime " .. buf)
    local expected = vim.bo[buf].modified and "W12" or "W11"
    yes(vim.v.warningmsg:find(expected, 1, true), "precondition: Neovim warned: " .. vim.v.warningmsg)
  end

  ---How a file can change without its buffer following, up to the decryption.
  local stale = {
    ["after it was opened"] = function(buf, path)
      H.write_file(path, outside)
      decrypt(buf)
    end,
    ["after it was saved"] = function(buf, path)
      local modified = vim.bo[buf].modified
      vim.cmd("silent write")
      if modified then
        modify(buf)
      end
      H.write_file(path, outside)
      decrypt(buf)
    end,
    ["and the warning about it was dismissed"] = function(buf, path)
      H.write_file(path, outside)
      dismiss_warning(buf, path)
      decrypt(buf)
    end,
    ["and a plugin repeated the events for it"] = function(buf, path)
      H.write_file(path, outside)
      vim.cmd("doautocmd BufReadPost")
      vim.cmd("doautocmd BufWritePost")
      decrypt(buf)
    end,
    ["during the decryption"] = function(buf, path, fake)
      vim.env.FAKE_VAULT_GATE = fake.dir .. "/gate"
      vim.cmd("VaultDecrypt")
      H.wait_until(function()
        return H.calls(fake, "decrypt") == 1
      end)
      H.write_file(path, outside)
      H.write_file(vim.env.FAKE_VAULT_GATE, "")
      H.wait_until(function()
        return H.text(buf):find("old", 1, true) ~= nil
      end)
    end,
  }

  for _, scope in ipairs({ "whole", "inline" }) do
    -- Only a whole file has to be left alone to be decrypted.
    local modified = scope == "inline"
    local label = scope .. " Decrypt" .. (modified and " with unsaved changes" or "")
    for how, change in pairs(stale) do
      tests[label .. " does not hide that the file changed " .. how] = function()
        local buf, path, fake = open_vault(scope)
        if modified then
          modify(buf)
        end
        change(buf, path, fake)

        local message = H.write_fails()
        yes(message:find("changed on disk since it was read or saved; use :w!", 1, true), message)
        eq(H.read_file(path), outside, "the outside change must survive an ordinary :w")
        yes(H.text(buf):find("old", 1, true), "the decrypted text is still there")

        vim.cmd("silent write!")
        eq(vim.trim(H.read_file(path)), H.text(buf))
        modify(buf)
        vim.cmd("silent write")
        eq(vim.trim(H.read_file(path)), H.text(buf), "once overwritten, the conflict is over")
      end
    end
  end

  tests["inline Decrypt notices a change of the same size to a file with unsaved changes"] = function()
    local buf, path = open_vault("inline")
    modify(buf)
    local other = H.read_file(path):gsub("before: keep", "before: them")
    H.write_file(path, other)
    yes(vim.uv.fs_utime(path, 1, 1))
    decrypt(buf)
    H.write_fails()
    eq(H.read_file(path), other)
  end

  ---Neovim follows a link to a directory for the buffer's name, but not for the
  ---name it reports a save under.
  local function save_through_linked_directory(scope)
    local buf, path = open_vault(scope)
    vim.cmd("bwipeout " .. buf)
    local dir = vim.fn.fnamemodify(path, ":h")
    yes(vim.uv.fs_symlink(dir, dir .. "-link"))
    buf = H.open_file(dir .. "-link/vault.yml")
    vim.bo[buf].autoread = false
    local before = H.read_file(path)
    vim.api.nvim_buf_set_lines(buf, -1, -1, false, { "" })
    vim.cmd("silent write")
    no(H.read_file(path) == before, "precondition: the save changed the file")
    vim.fn.search("ANSIBLE_VAULT")
    return buf, path, before
  end

  for _, scope in ipairs({ "whole", "inline" }) do
    tests[scope .. " Decrypt after a save through a linked directory needs no bang"] = function()
      local buf, path = save_through_linked_directory(scope)
      vim.api.nvim_buf_set_lines(buf, -1, -1, false, { "" })
      decrypt(buf)
      vim.cmd("silent write")
      no(H.read_file(path):find("ANSIBLE_VAULT", 1, true), "the plaintext was saved")
    end

    tests[scope .. " Decrypt notices that a save through a linked directory was taken back"] = function()
      local buf, path, before = save_through_linked_directory(scope)
      H.write_file(path, before)
      decrypt(buf)
      local message = H.write_fails()
      yes(message:find("changed on disk since it was read or saved", 1, true), message)
      eq(H.read_file(path), before)
    end
  end

  ---A final newline that was only added or removed is let through, nothing else is.
  for name, change in pairs({
    ["a blank line at the end"] = { "$", "\r\n" },
    ["another line ending on the last line"] = { "\r\n$", "\n" },
    ["a space at the end"] = { "\r\n$", " \r\n" },
  }) do
    tests["inline Decrypt with unsaved changes notices " .. name] = function()
      local buf, path = open_vault("inline")
      H.write_file(path, (H.read_file(path):gsub("\n", "\r\n")))
      vim.cmd("silent edit")
      modify(buf)
      local other = H.read_file(path):gsub(change[1], change[2], 1)
      H.write_file(path, other)
      vim.cmd("normal! G")
      decrypt(buf)
      H.write_fails()
      eq(H.read_file(path), other)
    end
  end

  ---What leaves the buffer up to date with the file, and must not be reported.
  local current = {
    ["is just opened"] = function() end,
    ["was saved"] = function(buf)
      modify(buf)
      vim.api.nvim_buf_set_lines(buf, 0, 1, false, {})
      vim.cmd("silent write")
    end,
    ["changed and was read again"] = function(_, path)
      H.write_file(path, H.read_file(path) .. "\n")
      vim.cmd("silent edit")
    end,
    ["changed and was reloaded by Neovim"] = function(buf, path)
      H.write_file(path, H.read_file(path) .. "\n")
      yes(vim.uv.fs_utime(path, 1, 1))
      vim.bo[buf].autoread = true
      vim.cmd("silent checktime " .. buf)
      eq(H.lines(buf)[#H.lines(buf)], "", "precondition: the buffer was reloaded")
    end,
    ["was only touched"] = function(_, path)
      yes(vim.uv.fs_utime(path, 1, 1))
    end,
    ["only changed its permissions"] = function(_, path)
      vim.fn.setfperm(path, "rw-r-----")
    end,
    ["was replaced by an identical one"] = function(_, path)
      H.write_file(path .. ".new", H.read_file(path))
      yes(vim.uv.fs_rename(path .. ".new", path))
    end,
    ["was opened through a symlink"] = function(_, path)
      yes(vim.uv.fs_symlink(path, path .. ".link.yml"))
      vim.cmd("silent edit " .. vim.fn.fnameescape(path .. ".link.yml"))
    end,
    ["has CRLF line endings"] = function(_, path)
      H.write_file(path, (H.read_file(path):gsub("\n", "\r\n")))
      vim.cmd("silent edit")
      eq(vim.bo.fileformat, "dos", "precondition")
    end,
    ["has no final newline"] = function(_, path)
      H.write_file(path, (H.read_file(path):gsub("\n$", "")))
      vim.cmd("silent edit")
      no(vim.bo.endofline, "precondition")
    end,
    ["was given its final newline by a save"] = function(_, path)
      H.write_file(path, (H.read_file(path):gsub("\n$", "")))
      vim.cmd("silent edit")
      vim.cmd("silent write")
      eq(H.read_file(path):sub(-1), "\n", "precondition")
    end,
    ["was given its final CRLF by a save"] = function(_, path)
      H.write_file(path, (H.read_file(path):gsub("\n", "\r\n"):gsub("\r\n$", "")))
      vim.cmd("silent edit ++ff=dos")
      vim.cmd("silent write")
      eq(H.read_file(path):sub(-2), "\r\n", "precondition")
    end,
    ["does not exist yet"] = function(buf, path)
      local lines = H.lines(buf)
      vim.cmd("silent edit " .. vim.fn.fnameescape(path .. ".new.yml"))
      vim.api.nvim_buf_set_lines(0, 0, -1, false, lines)
    end,
  }

  for _, scope in ipairs({ "whole", "inline" }) do
    -- Only a whole file has to be left alone to be decrypted.
    local modified = scope == "inline"
    local label = scope .. " Decrypt" .. (modified and " with unsaved changes" or "")
    for how, prepare in pairs(current) do
      tests[label .. " saves without a bang when the file " .. how] = function()
        local buf, path = open_vault(scope)
        prepare(buf, path)
        buf = vim.api.nvim_get_current_buf()
        if modified then
          modify(buf)
        end
        vim.fn.search("ANSIBLE_VAULT")
        decrypt(buf)
        vim.cmd("silent write")
        no(vim.bo[buf].modified)
        yes(H.read_file(vim.api.nvim_buf_get_name(buf)):find("old", 1, true), "the plaintext was saved")
      end
    end
  end

  ---What changes a file's times or permissions, but nobody's work.
  local untouched = {
    ["touched"] = current["was only touched"],
    ["given other permissions"] = current["only changed its permissions"],
    ["replaced by an identical one"] = current["was replaced by an identical one"],
  }
  for how, prepare in pairs(untouched) do
    for _, action in ipairs({ "Decrypt", "Edit" }) do
      tests[("a save after whole %s needs no bang when the file was only %s"):format(action, how)] = function()
        local buf, path = open_vault("whole")
        vim.cmd("Vault" .. action)
        H.wait_until(function()
          return H.text(0) == "old"
        end)
        prepare(buf, path)
        vim.cmd("silent write")
        if action == "Edit" then
          return
        end
        eq(H.read_file(path), "old")
        prepare(buf, path)
        modify(buf)
        vim.cmd("silent write")
        eq(H.read_file(path), "mine: 1\nold", "nor may it after an earlier save")
      end
    end

    tests["whole Rekey finishes when the file was only " .. how .. " meanwhile"] = function()
      local buf, path, fake = open_vault("whole")
      local new = H.make_password_file(fake.dir, "new-secret", "new pass")
      local before = H.read_file(path)
      vim.env.FAKE_VAULT_GATE = fake.dir .. "/gate"
      vim.cmd("VaultRekey --new-vault-password-file " .. vim.fn.fnameescape(new))
      H.wait_until(function()
        return H.calls(fake, "rekey") == 1
      end)
      prepare(buf, path)
      H.write_file(vim.env.FAKE_VAULT_GATE, "")
      H.wait_until(function()
        return H.notification_contains("rekeyed successfully")
      end)
      no(H.read_file(path) == before)
    end
  end

  tests["a save after Decrypt creates a file that was deleted meanwhile"] = function()
    local buf, path = open_vault("whole")
    decrypt(buf)
    vim.fn.delete(path)
    vim.cmd("silent write")
    eq(H.read_file(path), "old")
  end

  for _, action in ipairs({ "Decrypt", "Edit" }) do
    tests["whole " .. action .. " accepts a touched file whose text a read hook had cleaned up"] = function()
      local buf, path = open_vault("whole")
      H.write_file(path, (H.read_file(path):gsub("\n$", "  \n")))
      -- Hooks run in the order they were defined, and this one comes first when the
      -- plugin is loaded after it.
      local own = vim.api.nvim_get_autocmds({ group = "ansible_vault_seen_files", event = "BufReadPost" })[1]
      vim.api.nvim_del_autocmd(own.id)
      H.sabotage("BufReadPost", { command = [[silent %s/\s\+$//e | setlocal nomodified]] })
      vim.api.nvim_create_autocmd("BufReadPost", { group = own.group, desc = own.desc, callback = own.callback })
      vim.cmd("silent edit")
      no(H.read_file(path) == H.text(buf) .. "\n", "precondition: the hook changed the text")

      yes(vim.uv.fs_utime(path, 1, 1))
      vim.cmd("Vault" .. action)
      H.wait_until(function()
        return H.text(0) == "old"
      end, "the vault was not opened")
      vim.cmd("silent write")
    end
  end

  ---Neovim keeps the encoding a file was read in, and so must a save after Decrypt.
  ---What it cannot keep it has to refuse.
  for name, case in pairs({
    ["latin1"] = { read = "++enc=latin1", before = "# caf\233\n", after = '# caf\233\npassword: "\233"\n' },
    ["UTF-8 with a BOM"] = {
      before = "\239\187\191# caf\195\169\n",
      after = '\239\187\191# caf\195\169\npassword: "\195\169"\n',
    },
    ["latin1, with a value that does not fit"] = {
      read = "++enc=latin1",
      before = "# caf\233\n",
      value = "\226\130\172",
    },
    ["UTF-16"] = { utf16 = true, before = "# caf\195\169\n" },
  }) do
    tests["inline Decrypt keeps or refuses the encoding of the file: " .. name] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local value = case.value or "\195\169"
      local block = H.inline(value)
      block[1] = "password: !vault |"
      local text = case.before .. table.concat(block, "\n") .. "\n"
      if case.utf16 then
        text = "\255\254" .. vim.iconv(text, "utf-8", "utf-16le")
      end
      local path = fake.dir .. "/vars.yml"
      H.write_file(path, text)
      vim.cmd("silent edit " .. (case.read or "") .. " " .. vim.fn.fnameescape(path))
      local buf = vim.api.nvim_get_current_buf()
      vim.cmd("normal! G")
      vim.cmd("VaultDecrypt")
      H.wait_until(function()
        return #H.lines(buf) == 2
      end)

      if case.after then
        vim.api.nvim_buf_set_lines(buf, 1, 2, false, { 'password: "' .. value .. '"' })
        vim.cmd("silent write")
        eq(H.read_file(path), case.after)
        no(vim.bo[buf].modified)
        return
      end
      local message = H.write_fails()
      yes(message:find("fileencoding=utf-8", 1, true), message)
      eq(H.read_file(path), text)
      yes(vim.bo[buf].modified)
      vim.cmd("setlocal fileencoding=utf-8 nobomb")
      vim.cmd("silent write")
      eq(H.read_file(path), H.text(buf) .. "\n")
    end
  end

  ---The ciphertext is ASCII and says nothing about what is inside.
  for _, encodings in ipairs({ "latin1", "ucs-bom" }) do
    tests["whole Decrypt saves the decrypted bytes whatever the vault was read as: " .. encodings] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      vim.o.fileencodings = encodings
      local value = "\239\187\191caf\195\169: \226\130\172 \255\n"
      local path = fake.dir .. "/vault.yml"
      local bom = encodings == "ucs-bom" and "\239\187\191" or ""
      H.write_file(path, bom .. table.concat(H.envelope(value), "\n") .. "\n")
      local buf = H.open_file(path)
      eq({ vim.bo[buf].fileencoding, vim.bo[buf].bomb }, bom == "" and { "latin1", false } or { "utf-8", true })
      vim.cmd("VaultDecrypt")
      H.wait_until(function()
        return not H.encrypted(buf)
      end)
      vim.cmd("silent write")
      eq(H.read_file(path), value)
    end
  end

  ---Ansible encrypts the bytes of the file, not the text an editor shows for them.
  for name, case in pairs({
    ["latin1"] = { read = "++enc=latin1", bytes = "# caf\233\r\nkey: \233\r\n" },
    ["UTF-8 with a BOM"] = { bytes = "\239\187\191# caf\195\169\nkey: value" },
    ["latin1, with text that does not fit"] = { read = "++enc=latin1", bytes = "# caf\233\n", add = "\226\130\172" },
    ["UTF-16"] = { bytes = "\255\254" .. vim.iconv("key: \195\169\n", "utf-8", "utf-16le"), refused = true },
  }) do
    tests["whole Encrypt keeps the bytes of the file or refuses: " .. name] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local path = fake.dir .. "/vars.yml"
      H.write_file(path, case.bytes)
      vim.cmd("silent edit " .. (case.read or "") .. " " .. vim.fn.fnameescape(path))
      local buf = vim.api.nvim_get_current_buf()
      if case.add then
        vim.api.nvim_buf_set_lines(buf, -1, -1, false, { case.add })
      end

      local expected = case.bytes
      if case.add or case.refused then
        local before = H.lines(buf)
        H.command_fails("VaultEncrypt")
        yes(H.notification_contains("fileencoding=utf-8"), H.notification_text())
        eq(H.lines(buf), before)
        eq(H.calls(fake), 0)
        vim.cmd("setlocal fileencoding=utf-8 nobomb")
        expected = H.text(buf) .. "\n"
      end
      vim.cmd("VaultEncrypt")
      H.wait_until(function()
        return H.encrypted(buf)
      end)
      vim.cmd("silent write")
      yes(vim.startswith(H.read_file(path), "$ANSIBLE_VAULT;"), "Ansible must recognize the file")
      vim.cmd("VaultDecrypt")
      H.wait_until(function()
        return not H.encrypted(buf)
      end)
      vim.cmd("silent write")
      eq(H.read_file(path), expected)
    end
  end

  ---What happens to a decrypted value before it is encrypted again on line `row`.
  ---`hint` is the label the user is told about when nothing says which value it is.
  for name, case in pairs({
    ["unchanged"] = { label = "prod" },
    ["another value"] = { edit = "normal! 2GAmore", label = "prod" },
    ["another key"] = { edit = "normal! 2G0cwrenamed", label = "prod" },
    ["lines around it"] = { edit = "normal! 2GOup: 1\rup: 2\027jodown: 1", row = 4, label = "prod" },
    ["moved"] = { edit = "2move 0", row = 1, label = "prod" },
    ["more lines"] = { edit = "call setline(2, 'api_key: |') | call append(2, '  new')", last = 3, label = "prod" },
    ["deleted and undone"] = { edit = "2delete | undo", label = "prod" },
    ["encrypted before, and undone"] = { edit = "2VaultEncrypt", undo = true, label = "prod" },
    ["another label in the command"] = { args = " --encrypt-vault-id dev", label = "dev" },
    ["another label for the line that took its place"] = {
      edit = "2delete",
      args = " --encrypt-vault-id dev",
      label = "dev",
    },
    ["the same label by default for the line that took its place"] = {
      edit = "2delete",
      setup = { encrypt_vault_id = "prod" },
      label = "prod",
    },
    ["the line that took its place"] = { edit = "2delete", hint = "prod" },
    ["deleted and put back elsewhere"] = { edit = "2delete | 2put", row = 3, hint = "prod" },
    ["split"] = { split = true, hint = "prod" },
    ["joined with the line above"] = { edit = "1join | s/api_key: //", row = 1, hint = "prod" },
    ["joined with the line below"] = { edit = "2join | s/two: //", hint = "prod" },
    ["a line above it"] = { edit = "normal! 2GOup: 1" },
    ["a copy of it"] = { edit = "normal! 2Gyyp", row = 3 },
    ["read again"] = { reload = true },
  }) do
    tests["range Encrypt and the vault ID a value had: " .. name] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local input = { "one: 1" }
      vim.list_extend(input, H.inline("old", "api_key:", nil, "prod"))
      vim.list_extend(input, { "two: 2" })
      local buf = H.new_file_buffer(fake.dir, "vars.yml", input)
      vim.cmd("2,4VaultDecrypt")
      H.wait_until(function()
        return H.lines(buf)[2] == "api_key: old"
      end)
      if case.reload then
        vim.cmd("silent write")
        vim.cmd("silent edit!")
      end
      if case.split then
        vim.cmd("normal! 2GA\rrest: 1")
      elseif case.edit then
        vim.cmd("silent " .. case.edit)
      end
      if case.undo then
        H.wait_until(function()
          return H.text(buf):find("!vault", 1, true) ~= nil
        end)
        vim.cmd("silent undo")
      end
      if case.setup then
        H.reset_config(fake, case.setup)
      end

      local row = case.row or 2
      H.clear_notifications()
      vim.cmd(("%d,%dVaultEncrypt%s"):format(row, case.last or row, case.args or ""))
      H.wait_until(function()
        return H.notification_contains("encrypted successfully")
      end)
      local header = "$ANSIBLE_VAULT;" .. (case.label and "1.2;AES256;" .. case.label or "1.1;AES256")
      eq(vim.trim(H.lines(buf)[row + 1]), header, H.text(buf))
      eq(H.notification_contains("--encrypt-vault-id prod"), case.hint ~= nil, H.notification_text())
    end
  end

  tests["range Encrypt suggests an undo only once a value of unknown vault ID is encrypted"] = function()
    local fake = H.create_fake_vault()
    local pass = H.make_password_file(fake.dir)
    H.reset_config(fake, { password_files = false, vault_ids = { "dev@" .. pass, "prod@" .. pass } })
    local buf = H.new_file_buffer(fake.dir, "vars.yml", H.inline("old", "api_key:", nil, "dev"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.text(buf) == "api_key: old"
    end)
    vim.cmd("normal! A\rother: x")

    H.command_fails("1VaultEncrypt")
    eq(H.lines(buf), { "api_key: old", "other: x" })
    yes(H.notification_contains("--encrypt-vault-id dev"), H.notification_text())
    no(H.notification_contains("undo"), H.notification_text())

    H.clear_notifications()
    vim.cmd("1VaultEncrypt --vault-id prod@" .. vim.fn.fnameescape(pass))
    H.wait_until(function()
      return H.notification_contains("encrypted successfully")
    end)
    -- In one message: a second one would hide the first.
    yes(
      H.notification_text():find("encrypted successfully with vault ID 'prod'. [^\n]*undo this and encrypt it with"),
      H.notification_text()
    )

    vim.cmd("silent undo")
    H.reset_config(fake, { password_files = false, vault_ids = { "prod@" .. pass }, encrypt_vault_id = "dev" })
    H.command_fails("1VaultEncrypt")
    no(H.notification_contains("retry with"), H.notification_text())
    H.reset_config(fake, { password_files = false, vault_ids = { "dev@" .. pass .. "-gone" } })
    H.command_fails("1VaultEncrypt")
    no(H.notification_contains("retry with"), H.notification_text())
  end

  for _, command in ipairs({ "1VaultEncrypt", "1,3VaultRekey --new-vault-password-file ", "VaultEdit" }) do
    tests["an inline value without a label does not get the one of the whole file: " .. command] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local plain = H.inline("old", "api_key:")
      local inner = table.concat(plain, "\n") .. "\n"
      local buf = H.new_file_buffer(fake.dir, "vars.yml", H.envelope(inner, nil, "prod"))
      vim.cmd("VaultDecrypt")
      H.wait_until(function()
        return H.lines(buf)[1] == "api_key: !vault |"
      end)
      local before = H.text(buf)
      if command == "VaultEdit" then
        H.open_scratch("1,3VaultEdit", buf)
        vim.api.nvim_buf_set_lines(0, 0, -1, false, { "new" })
        vim.cmd("silent write")
      elseif command:find("Rekey") then
        vim.cmd(command .. vim.fn.fnameescape(H.make_password_file(fake.dir, "new-pass", "new")))
      else
        vim.cmd("1,3VaultDecrypt")
        H.wait_until(function()
          return H.text(buf) == "api_key: old"
        end)
        before = H.text(buf)
        vim.cmd(command)
      end
      H.wait_until(function()
        return H.text(buf) ~= before
      end)
      eq(vim.trim(H.lines(buf)[2]), "$ANSIBLE_VAULT;1.1;AES256", H.text(buf))
      no(H.notification_contains("with vault ID"), H.notification_text())
    end
  end

  ---Plugins that swap two lines replace the text and leave the lines in place.
  for name, other in pairs({ ["two labels"] = "dev", ["a label and none"] = false }) do
    tests["range Encrypt does not mix up the vault IDs of swapped values: " .. name] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local input = H.inline("one", "alpha:", nil, other or nil)
      vim.list_extend(input, H.inline("two", "beta:", nil, "prod"))
      local buf = H.new_file_buffer(fake.dir, "vars.yml", input)
      for row, text in ipairs({ "alpha: one", "beta: two" }) do
        vim.cmd(("%d,%dVaultDecrypt"):format(row, row + 2))
        H.wait_until(function()
          return H.lines(buf)[row] == text
        end)
      end
      vim.fn.setline(1, { "beta: two", "alpha: one" })

      for _, row in ipairs({ 2, 1 }) do
        H.clear_notifications()
        vim.cmd(row .. "VaultEncrypt")
        H.wait_until(function()
          return H.notification_contains("encrypted successfully")
        end)
        eq(vim.trim(H.lines(buf)[row + 1]), "$ANSIBLE_VAULT;1.1;AES256")
        local text = H.notification_text()
        yes(text:find("prod", 1, true) and (not other or text:find(other, 1, true)), text)
      end
    end
  end

  tests["a value encrypted and decrypted again before a save needs no bang"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local buf, path = H.new_file_buffer(fake.dir, "vars.yml", { "password: old" })
    vim.cmd("1VaultEncrypt")
    H.wait_until(function()
      return H.text(buf):find("ANSIBLE_VAULT", 1, true) ~= nil
    end)
    decrypt(buf)
    vim.cmd("silent write")
    eq(H.read_file(path), H.text(buf) .. "\n")
  end

  tests["a save after Decrypt and range Encrypt does not claim to write decrypted content"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local buf, path = H.new_file_buffer(fake.dir, "vars.yml", H.inline("old"))
    decrypt(buf)
    vim.cmd("silent write")
    yes(H.notification_contains("Saved without encrypting: " .. path), H.notification_text())
    vim.cmd("1VaultEncrypt")
    H.wait_until(function()
      return H.text(buf):find("ANSIBLE_VAULT", 1, true) ~= nil
    end)
    H.clear_notifications()
    vim.cmd("silent write")
    yes(H.notification_contains("Saved without encrypting: " .. path), H.notification_text())
    no(H.notification_contains("decrypted"), H.notification_text())
  end

  for _, how in ipairs({ "after it was opened", "and the warning about it was dismissed" }) do
    tests["whole Edit asks for a reload before a password when the file changed " .. how] = function()
      local buf, path, fake = open_vault("whole")
      H.reset_config(fake, { password_files = false })
      H.patch(vim.fn, "inputsecret", function()
        error("no password may be asked for")
      end)
      local newer = table.concat(H.envelope("newer"), "\n") .. "\n"
      H.write_file(path, newer)
      if how:find("dismissed", 1, true) then
        dismiss_warning(buf, path)
      end

      H.command_fails("VaultEdit")
      yes(H.notification_contains("changed on disk since it was read; reload it with :edit"), H.notification_text())
      eq(vim.api.nvim_get_current_buf(), buf)
      eq(H.read_file(path), newer)

      H.reset_config(fake)
      vim.cmd("silent edit")
      eq(H.lines(H.open_scratch("VaultEdit", buf)), { "newer" })
      vim.cmd("silent write")
    end
  end

  for _, how in ipairs({ "changed", "deleted", "touched" }) do
    tests["whole Edit handles a file " .. how .. " during the decryption"] = function()
      local buf, path, fake = open_vault("whole")
      vim.env.FAKE_VAULT_GATE = fake.dir .. "/gate"
      vim.cmd("VaultEdit")
      H.wait_until(function()
        return H.calls(fake, "decrypt") == 1
      end)
      if how == "changed" then
        H.write_file(path, outside)
      elseif how == "deleted" then
        vim.fn.delete(path)
      else
        yes(vim.uv.fs_utime(path, 1, 1))
      end
      H.write_file(vim.env.FAKE_VAULT_GATE, "")

      if how == "touched" then
        H.wait_until(function()
          return vim.api.nvim_get_current_buf() ~= buf
        end, "a file that is still the same must open")
        vim.api.nvim_buf_set_lines(0, 0, -1, false, { "edited" })
        vim.cmd("silent write")
        yes(H.encrypted(buf))
        return
      end
      H.wait_until(function()
        return H.notification_contains(how .. (how == "changed" and " on disk" or "") .. " before VaultEdit opened")
      end)
      eq(vim.api.nvim_get_current_buf(), buf)
      yes(H.encrypted(buf), "the ciphertext is still in the buffer")
    end
  end

  for _, command in ipairs({ "VaultDecrypt", "VaultEdit" }) do
    tests[command .. " notices that the version saved by whole Edit was taken back"] = function()
      local buf, path = open_vault("whole")
      local before = H.read_file(path)
      local scratch = H.open_scratch("VaultEdit", buf)
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "edited" })
      vim.cmd("silent write")
      H.wait_until(function()
        return not vim.api.nvim_buf_is_valid(scratch)
      end)

      H.write_file(path, before)
      if command == "VaultEdit" then
        H.command_fails(command)
        yes(H.notification_contains("changed on disk since it was read"), H.notification_text())
      else
        vim.cmd(command)
        H.wait_until(function()
          return H.text(buf) == "edited"
        end)
        local message = H.write_fails()
        yes(message:find("changed on disk since it was read or saved", 1, true), message)
      end
      eq(H.read_file(path), before)
    end
  end

  tests["whole Edit notices that a save through a linked directory was taken back"] = function()
    local _, path, before = save_through_linked_directory("whole")
    H.write_file(path, before)
    H.command_fails("VaultEdit")
    yes(H.notification_contains("changed on disk since it was read"), H.notification_text())
    eq(H.read_file(path), before)
  end

  tests["whole Edit does not wait for a named pipe that took the place of the file"] = function()
    local buf, path, fake = open_vault("whole")
    vim.fn.delete(path)
    vim.fn.system({ "mkfifo", path })
    eq(vim.uv.fs_stat(path).type, "fifo", "precondition")
    -- Lets a read of the pipe end, so that a failure cannot block the suite.
    local writer = vim.system({ "sh", "-c", ': > "$1"', "sh", path })
    H.command_fails("VaultEdit")
    local waiting = not writer:is_closing()
    writer:kill(9)
    yes(waiting, "the pipe was opened")
    yes(H.notification_contains("is not a regular file"), H.notification_text())
    eq(vim.api.nvim_get_current_buf(), buf)
    eq(H.calls(fake, "decrypt"), 0)
  end

  for how, prepare in pairs(current) do
    -- Edit needs an existing file.
    if how ~= "does not exist yet" then
      tests["whole Edit opens and saves when the file " .. how] = function()
        local buf, path = open_vault("whole")
        if how == "was saved" then
          vim.cmd("silent write")
        else
          prepare(buf, path)
        end
        local source = vim.api.nvim_get_current_buf()
        local scratch = H.open_scratch("VaultEdit", source)
        eq(H.lines(scratch), { "old" })
        vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "edited" })
        vim.cmd("silent write")
        no(vim.bo[source].modified)
      end
    end
  end

  ---Inline Edit leaves saving to the user, and so the check to Neovim.
  for _, seen in ipairs({ false, true }) do
    local suffix = seen and " and was warned about" or ""
    tests["saving after inline Edit asks about a file that changed before it" .. suffix] = function()
      local buf, path = open_vault("inline")
      modify(buf)
      H.write_file(path, outside)
      yes(vim.uv.fs_utime(path, 1, 1))
      if seen then
        dismiss_warning(buf, path)
      end
      local scratch = H.open_scratch("VaultEdit", buf)
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "edited" })
      vim.cmd("silent write")
      H.wait_until(function()
        return vim.api.nvim_get_current_buf() == buf
      end)

      vim.api.nvim_feedkeys(vim.keycode(":write<CR>n"), "xt", false)
      eq(H.read_file(path), outside, "answering no must keep the outside change")
      yes(vim.bo[buf].modified)
      vim.api.nvim_feedkeys(vim.keycode(":write<CR>y"), "xt", false)
      eq(H.read_file(path), H.text(buf) .. "\n", "precondition: Neovim did ask")
    end
  end

  ---Decrypt and save in another Neovim, where the plugin's autocommands are not the
  ---first ones. A plugin manager can load it when one of its commands is first
  ---used, and a hook that was there before it can change the file or the buffer.
  for name, case in pairs({
    ["a plugin loaded after the file changed"] = { late = "outside", refused = "may have changed" },
    ["a plugin loaded late"] = { late = "nothing" },
    ["a plugin loaded after unsaved changes"] = { late = "modify", refused = "may have changed" },
    ["a plugin loaded before unsaved changes"] = { late = "nothing", later = { "modify" } },
    ["a plugin loaded before the file and the text changed"] = {
      late = "nothing",
      later = { "modify", "outside" },
      refused = "changed",
    },
    ["a hook that changed the file it read"] = { hook = "BufReadPost", action = "outside", refused = "changed" },
    ["a hook that changed the file it saved"] = { hook = "BufWritePost", action = "outside", refused = "changed" },
    ["a hook that changed the text it read"] = { hook = "BufReadPost", action = "modify" },
    ["a hook that hid its change to the text it read"] = { hook = "BufReadPost", action = "modify_unnoticed" },
  }) do
    tests["Decrypt gets along with " .. name] = function()
      local fake = H.create_fake_vault()
      local config = H.reset_config(fake)
      local path = fake.dir .. "/vars.yml"
      H.write_file(path, table.concat(H.inline("old"), "\n") .. "\n")

      local job = vim.fn.jobstart(
        { vim.v.progpath, "--embed", "--headless", "-u", "NONE", "-i", "NONE" },
        { rpc = true }
      )
      local ok, result = pcall(
        vim.rpcrequest,
        job,
        "nvim_exec_lua",
        [[
          local root, config, path, case = ...
          vim.o.autoread = false
          local actions = {
            nothing = function() end,
            modify = function()
              vim.api.nvim_buf_set_lines(0, 0, 0, false, { "mine: 1" })
            end,
            modify_unnoticed = function()
              vim.api.nvim_buf_set_lines(0, 0, 0, false, { "mine: 1" })
              vim.bo.modified = false
            end,
            outside = function()
              vim.fn.writefile({ "someone: else" }, path, "a")
            end,
          }
          local function load()
            vim.opt.runtimepath:prepend(root)
            vim.cmd("runtime plugin/ansible-vault.lua")
            require("ansible-vault").setup(config)
          end

          if case.hook then
            vim.api.nvim_create_autocmd(case.hook, { once = true, callback = actions[case.action] })
            load()
          end
          vim.cmd("silent edit " .. vim.fn.fnameescape(path))
          if case.hook == "BufWritePost" then
            vim.cmd("silent write")
          end
          if case.late then
            actions[case.late]()
            load()
          end
          for _, action in ipairs(case.later or {}) do
            actions[action]()
          end

          vim.cmd("normal! G")
          vim.cmd("VaultDecrypt")
          vim.wait(5000, function()
            return vim.fn.search("old", "nw") > 0
          end, 10)
          local saved, message = pcall(vim.cmd, "silent write")
          return { saved = saved, message = tostring(message) }
        ]],
        { H.root, config, path, case }
      )
      vim.fn.jobstop(job)
      yes(ok, result)
      eq(result.saved, not case.refused, result.message)
      if case.refused then
        local expected = " " .. case.refused .. " on disk since it was read or saved; use :w!"
        yes(result.message:find(expected, 1, true), result.message)
        yes(H.read_file(path):find("ANSIBLE_VAULT", 1, true), "nothing may be written")
      end
    end
  end

  tests["a decrypted buffer is not written over something that is not a file"] = function()
    local buf, path = open_vault("whole")
    vim.fn.delete(path)
    vim.fn.mkdir(path)
    decrypt(buf)
    for _, command in ipairs({ "silent write", "silent write!" }) do
      local message = H.write_fails(command)
      yes(message:find("is not a regular file", 1, true), message)
    end
    eq(vim.fn.isdirectory(path), 1)
  end

  --- Closing and reopening a session --------------------------------------

  ---A session of one kind, and a way to run the command that opened it again.
  local function reopenable(kind)
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local source, command, path
    if kind == "create" then
      source, path = H.new_buffer({ "keep: open" }), fake.dir .. "/created.yml"
      command = "VaultCreate " .. vim.fn.fnameescape(path)
    else
      source, path = H.new_file_buffer(fake.dir, "vault.yml", kind == "whole" and H.envelope("old") or H.inline("old"))
      command = "VaultEdit"
    end
    -- Somewhere for the user to be once the session's window is closed.
    vim.cmd("split")
    return source,
      function()
        vim.api.nvim_win_set_buf(0, source)
        return H.open_scratch(command, source)
      end,
      path,
      command
  end

  for _, kind in ipairs({ "whole", "inline", "create" }) do
    local original = { kind == "create" and "" or "old" }

    tests["closing an unchanged " .. kind .. " session discards it and it opens again"] = function()
      local _, open = reopenable(kind)
      local scratch = open()
      vim.cmd("quit")
      H.wait_until(function()
        return not vim.api.nvim_buf_is_valid(scratch)
      end, "nothing may keep the decrypted content once its window is closed")

      eq(H.lines(open()), original)
    end

    tests["a " .. kind .. " session abandoned with :q! opens again"] = function()
      local _, open = reopenable(kind)
      local scratch = open()
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "abandoned" })
      vim.cmd("quit!")
      eq(H.lines(open()), original, "the abandoned edit must not come back")
    end

    tests["a " .. kind .. " session dropped with :bdelete! opens again"] = function()
      local _, open = reopenable(kind)
      local scratch = open()
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "abandoned" })
      vim.cmd("enew")
      vim.cmd("bdelete! " .. scratch)
      eq(H.lines(open()), original, "the abandoned edit must not come back")
    end

    tests["running the command again returns to an unsaved " .. kind .. " session"] = function()
      local source, open, path = reopenable(kind)
      local windows = #vim.api.nvim_list_wins()
      local scratch = open()
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "unsaved" })
      vim.cmd("close")
      vim.wait(50, function()
        return false
      end, 10)
      local listing = vim.fn.execute("ls!")
      yes(listing:find("ansible-vault://", 1, true), "an unsaved session must still be listed by :ls!: " .. listing)
      if kind ~= "inline" then
        vim.cmd("split")
      end

      eq(open(), scratch, "the command must lead back to the unsaved buffer")
      eq(H.lines(scratch), { "unsaved" })
      yes(vim.bo[scratch].modified)
      H.assert_hardened(scratch)

      vim.cmd("silent write")
      H.wait_until(function()
        return not vim.api.nvim_buf_is_valid(scratch)
      end, "a session that was returned to must still be able to finish")
      eq(#vim.api.nvim_list_wins(), windows, "and must clean up after itself like any other")
      if kind == "inline" then
        yes(vim.bo[source].modified, "the value must be back in its source buffer")
      else
        yes(H.read_file(path):match("^%$ANSIBLE_VAULT;"))
      end
    end

    tests["<C-^> returns to an unsaved " .. kind .. " session"] = function()
      local source, open = reopenable(kind)
      local scratch = open()
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "unsaved" })
      vim.cmd("buffer " .. source)
      vim.wait(50, function()
        return false
      end, 10)
      vim.cmd("normal! \30")
      eq(vim.api.nvim_get_current_buf(), scratch)
      eq(H.lines(scratch), { "unsaved" })
    end
  end

  tests["running Edit again goes to the window already showing the session"] = function()
    local source, open = reopenable("whole")
    local scratch = open()
    local windows = #vim.api.nvim_list_wins()
    vim.cmd("wincmd p")
    eq(vim.api.nvim_get_current_buf(), source, "precondition: the other window shows the source")

    eq(H.open_scratch("VaultEdit", source), scratch)
    eq(#vim.api.nvim_list_wins(), windows, "a second window on the same plaintext is not wanted")
  end

  ---Values can share a key under different parents, and list items have none.
  for key, prefix in pairs({ password = "  password:", ["no key"] = "  -" }) do
    tests["two inline values with " .. key .. " can be edited at once"] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local input = { "first:" }
      vim.list_extend(input, H.inline("one", prefix))
      table.insert(input, "second:")
      vim.list_extend(input, H.inline("two", prefix))
      local source = H.new_file_buffer(fake.dir, "vars.yml", input)
      local win = vim.api.nvim_get_current_win()

      local function edit(section)
        vim.api.nvim_set_current_win(win)
        vim.fn.cursor(vim.fn.index(H.lines(source), section) + 2, 1)
        return H.open_scratch("VaultEdit", source)
      end
      local first = edit("first:")
      eq(H.lines(first), { "one" })
      vim.api.nvim_buf_set_lines(first, 0, -1, false, { "new one" })
      vim.cmd("close")
      -- The second value is now on the line the first one was opened from.
      vim.api.nvim_set_current_win(win)
      vim.cmd("silent 1,4move $")
      eq(H.lines(source)[1], "second:")

      local second = edit("second:")
      eq(H.lines(second), { "two" })
      vim.api.nvim_buf_set_lines(second, 0, -1, false, { "new two" })
      eq(edit("first:"), first, "each value must lead back to its own edit")
      eq(edit("second:"), second)

      for _, scratch in ipairs({ first, second }) do
        vim.cmd("sbuffer " .. scratch)
        vim.cmd("silent write")
        H.wait_until(function()
          return not vim.api.nvim_buf_is_valid(scratch)
        end)
      end
      eq(H.lines(edit("first:")), { "new one" })
      eq(H.lines(edit("second:")), { "new two" })
    end
  end

  ---The same ciphertext under two parents, as copying a value leaves it. Only
  ---its place in the file then says which of the two the user means.
  local function copied_value_fixture()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local section = H.inline("shared", "  password:")
    local input = vim.list_extend({ "first:" }, section)
    vim.list_extend(input, vim.list_extend({ "second:" }, section))
    local source, path = H.new_file_buffer(fake.dir, "vars.yml", input)
    local rows = { first = 2, second = #section + 3 }
    vim.api.nvim_win_set_cursor(0, { rows.first, 0 })
    local scratch = H.open_scratch("VaultEdit", source)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "unsaved" })
    vim.cmd("wincmd p")
    eq(vim.api.nvim_get_current_buf(), source, "precondition: the user is back in the source")
    return source, scratch, rows, path, #section + 1
  end

  local function opens_another_edit(source, scratch, row)
    local win = vim.api.nvim_get_current_win()
    vim.api.nvim_win_set_cursor(win, { row, 0 })
    local other = H.open_scratch("VaultEdit", source)
    no(other == scratch, "the edit of the other value must not be shown as this one")
    eq(H.lines(other), { "shared" })
    eq(H.lines(scratch), { "unsaved" })
    vim.cmd("close")
    vim.api.nvim_set_current_win(win)
  end

  for _, state in ipairs({ "still showing", "closed" }) do
    tests["Edit tells apart two values with the same ciphertext, the first " .. state] = function()
      local source, scratch, rows = copied_value_fixture()
      if state == "closed" then
        vim.api.nvim_win_close(vim.fn.win_findbuf(scratch)[1], false)
      end
      opens_another_edit(source, scratch, rows.second)

      vim.api.nvim_win_set_cursor(0, { rows.first, 0 })
      eq(H.open_scratch("VaultEdit", source), scratch, "the first value still leads back to its edit")
    end
  end

  tests["Edit follows a copied value when lines above it come and go"] = function()
    local source, scratch, rows = copied_value_fixture()
    vim.api.nvim_buf_set_lines(source, 0, 0, false, { "# one", "# two" })
    vim.api.nvim_buf_set_lines(source, 0, 1, false, {})
    opens_another_edit(source, scratch, rows.second + 1)

    vim.api.nvim_win_set_cursor(0, { rows.first + 1, 0 })
    eq(H.open_scratch("VaultEdit", source), scratch)
  end

  ---With the first section gone the second sits on the very lines it occupied.
  for _, how in ipairs({ "in the buffer", "on disk before :edit!", "on disk before :checktime" }) do
    tests["Edit does not take a copied value for the one deleted " .. how] = function()
      local source, scratch, rows, path, section = copied_value_fixture()
      if how == "in the buffer" then
        vim.api.nvim_buf_set_lines(source, 0, section, false, {})
      else
        H.write_file(path, table.concat(vim.list_slice(H.lines(source), section + 1), "\n") .. "\n")
        if how:find("checktime", 1, true) then
          vim.bo[source].autoread = true
          vim.cmd("silent checktime " .. source)
        else
          vim.cmd("silent edit!")
        end
      end
      eq(H.lines(source)[1], "second:", "precondition: only the second value is left")
      opens_another_edit(source, scratch, rows.first)
    end
  end

  tests["Edit returns to an unsaved value after its source was closed and opened again"] = function()
    local source, open, path = reopenable("inline")
    local scratch = open()
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "unsaved" })
    vim.cmd("bwipeout " .. source)
    vim.cmd("split")
    local again = H.open_file(path)
    eq(H.open_scratch("VaultEdit", again), scratch)
  end

  ---`:edit!` in a session buffer ends the session and leaves an ordinary, empty
  ---buffer with its name.
  for _, kind in ipairs({ "whole", "inline", "create" }) do
    tests["a " .. kind .. " session emptied with :edit! opens again"] = function()
      local source, open = reopenable(kind)
      local scratch = open()
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "abandoned" })
      vim.cmd("silent edit!")
      eq(H.lines(scratch), { "" }, "precondition: the edit is gone")
      vim.cmd("split")
      vim.api.nvim_win_set_buf(0, source)

      local reopened = open()
      no(reopened == scratch, "an empty leftover is not the edit the command is meant to open")
      eq(H.lines(reopened), { kind == "create" and "" or "old" })
      H.assert_hardened(reopened)
      vim.api.nvim_buf_set_lines(reopened, 0, -1, false, { "edited" })
      vim.cmd("silent write")
    end

    tests["text typed after :edit! in a " .. kind .. " session is neither lost nor taken for an edit"] = function()
      local source, open, _, command = reopenable(kind)
      local scratch = open()
      vim.cmd("silent edit!")
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "typed later" })
      -- Not even when something has marked it as saved.
      vim.bo[scratch].modified = false
      vim.cmd("close")

      vim.api.nvim_win_set_buf(0, source)
      -- An inline Edit takes another name instead.
      if kind ~= "inline" then
        H.command_fails(command)
        eq(vim.api.nvim_get_current_buf(), source)
        yes(H.notification_contains("buffer " .. scratch), H.notification_text())
      end
      eq(H.lines(scratch), { "typed later" })
      if kind ~= "inline" then
        vim.cmd("bdelete! " .. scratch)
      end
      eq(H.lines(open()), { kind == "create" and "" or "old" }, "the way out it names must work")
    end
  end

  ---The recovery the refusal points to, step by step.
  for _, kind in ipairs({ "whole", "inline" }) do
    tests["a " .. kind .. " session whose source changed can be opened again beside the old one"] = function()
      local source, open, path = reopenable(kind)
      local scratch = open()
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "unsaved" })
      local theirs = kind == "whole" and H.envelope("theirs") or H.inline("theirs")
      H.write_file(path, table.concat(theirs, "\n") .. "\n")
      vim.api.nvim_buf_call(source, function()
        vim.cmd("silent edit!")
      end)
      local message = H.write_fails()
      yes(message:find("ansible-vault-troubleshooting", 1, true), message)

      vim.cmd("file ansible-vault://recovery")
      vim.cmd("sbuffer " .. source)
      local reopened = H.open_scratch("VaultEdit", source)
      no(reopened == scratch)
      eq(H.lines(reopened), { "theirs" })
      eq(H.lines(scratch), { "unsaved" }, "the old text must still be there to copy from")
      vim.api.nvim_buf_set_lines(reopened, 0, -1, false, { "reapplied" })
      vim.cmd("silent write")
      H.wait_until(function()
        return not vim.api.nvim_buf_is_valid(reopened)
      end, "the new session must be able to save")
    end
  end

  tests["a whole Edit stays while an inline Edit inside it is open"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local input = table.concat(H.inline("nested"), "\n") .. "\n"
    local source = H.new_file_buffer(fake.dir, "vault.yml", H.envelope(input))
    vim.cmd("split")
    local whole = H.open_scratch("VaultEdit", source)
    local whole_win = vim.api.nvim_get_current_win()
    local inline = H.open_scratch("VaultEdit", whole)
    vim.api.nvim_win_close(whole_win, false)
    vim.wait(50, function()
      return false
    end, 10)

    vim.api.nvim_buf_set_lines(inline, 0, -1, false, { "changed" })
    vim.cmd("silent write")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(inline)
    end)
    yes(vim.api.nvim_buf_is_valid(whole), "the value has to have somewhere to go back to")
    yes(vim.bo[whole].modified)
  end

  tests["an inline Edit can be saved after the whole Edit it is in was saved first"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local input = table.concat(H.inline("nested"), "\n") .. "\n"
    local source = H.new_file_buffer(fake.dir, "vault.yml", H.envelope(input))
    local whole = H.open_scratch("VaultEdit", source)
    local inline = H.open_scratch("VaultEdit", whole)
    vim.api.nvim_buf_set_lines(inline, 0, -1, false, { "changed" })
    vim.cmd("wincmd p")
    vim.api.nvim_buf_set_lines(whole, -1, -1, false, { "other: new" })
    vim.cmd("silent write")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(whole)
    end)

    vim.cmd("sbuffer " .. inline)
    local message = H.write_fails()
    yes(message:find("was closed", 1, true), message)
    eq(H.lines(inline), { "changed" })

    -- The way back the help describes.
    vim.cmd("sbuffer " .. source)
    whole = H.open_scratch("VaultEdit", source)
    vim.api.nvim_win_set_cursor(0, { 1, 0 })
    eq(H.open_scratch("VaultEdit", whole), inline)
    vim.cmd("silent write")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(inline)
    end)
    vim.cmd("sbuffer " .. whole)
    vim.cmd("silent write")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(whole)
    end)
    vim.api.nvim_win_set_buf(0, source)
    whole = H.open_scratch("VaultEdit", source)
    eq(H.lines(whole)[#H.lines(whole)], "other: new")
    eq(value_at(whole, 1), "changed")
  end

  ---Kept only for the inline Edit, the whole file has to go when that one goes.
  for _, how in ipairs({ "quit", "bwipeout!", "edit!" }) do
    tests["an unchanged whole Edit does not outlive an inline Edit ended with :" .. how] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local input = table.concat(H.inline("nested"), "\n") .. "\n"
      local source = H.new_file_buffer(fake.dir, "vault.yml", H.envelope(input))
      vim.cmd("split")
      local whole = H.open_scratch("VaultEdit", source)
      local whole_win = vim.api.nvim_get_current_win()
      H.open_scratch("VaultEdit", whole)
      vim.api.nvim_win_close(whole_win, false)
      vim.wait(50, function()
        return false
      end, 10)
      yes(vim.api.nvim_buf_is_valid(whole), "precondition: the value could still be saved")

      vim.cmd("silent " .. how)
      H.wait_until(function()
        return not vim.api.nvim_buf_is_valid(whole)
      end, "nothing may keep the decrypted file once no window shows it")
    end
  end

  tests["whole Edit can save after its source was wiped and opened again"] = function()
    local _, source, path = whole_edit_fixture()
    vim.cmd("split")
    local scratch = H.open_scratch("VaultEdit", source)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: new" })
    local before = H.read_file(path)
    vim.cmd("bwipeout " .. source)
    local message = H.write_fails()
    yes(message:find("open the file again, run :VaultEdit", 1, true), message)

    vim.cmd("split")
    source = H.open_file(path)
    eq(H.open_scratch("VaultEdit", source), scratch)
    vim.cmd("silent write")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(scratch)
    end)
    no(H.read_file(path) == before)
    eq(H.lines(H.open_scratch("VaultEdit", source)), { "plain: new" })
  end

  tests["inline Edit says where a value goes when that buffer has no name"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local source = H.new_buffer(H.inline("old"))
    local scratch = H.open_scratch("VaultEdit", source)
    yes(H.notification_contains("into the unnamed buffer it came from"), H.notification_text())
    H.clear_notifications()
    vim.cmd("silent write")
    yes(H.notification_contains("into the unnamed buffer it came from"), H.notification_text())
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(scratch)
    end)

    scratch = H.open_scratch("VaultEdit", source)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "new" })
    vim.cmd("bwipeout! " .. source)
    local message = H.write_fails()
    yes(message:find("copy it from here", 1, true), message)
  end

  tests["Create accepts a path whose buffer was closed with :bdelete"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local path = fake.dir .. "/new.yml"
    H.open_file(path)
    vim.cmd("bdelete")

    vim.cmd("VaultCreate " .. vim.fn.fnameescape(path))
    local scratch = vim.api.nvim_get_current_buf()
    eq(vim.api.nvim_buf_get_name(scratch), "ansible-vault://" .. path)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "secret: created" })
    vim.cmd("silent write")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(scratch)
    end)
    eq(vim.api.nvim_buf_get_name(0), path)
    yes(vim.bo[0].buflisted)
    yes(H.encrypted(0))
  end

  --- One session per target ---------------------------------------------

  tests["Edit refuses a modified source and a buffer with no file"] = function()
    local fake, source = whole_edit_fixture()
    vim.api.nvim_buf_set_lines(source, -1, -1, false, { "dirty" })
    H.command_fails("VaultEdit")
    eq(H.calls(fake, "decrypt"), 0)

    H.new_buffer(H.envelope("plain: old\n"))
    H.command_fails("VaultEdit")
    eq(H.calls(fake, "decrypt"), 0, "there is nowhere to write the ciphertext back to")
  end

  tests["Create refuses a directory that does not exist and a target already open"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    H.command_fails("VaultCreate " .. vim.fn.fnameescape(fake.dir .. "/missing/new.yml"))
    yes(H.notification_contains("Directory does not exist"), H.notification_text())

    local path = fake.dir .. "/open.yml"
    H.open_file(path)
    H.command_fails("VaultCreate " .. vim.fn.fnameescape(path))
    yes(H.notification_contains("already open"), H.notification_text())
    eq(vim.fn.filereadable(path), 0)
  end

  ---The worst outcome this plugin can produce, so it gets its own test.
  ---
  ---If filling the scratch with the decrypted content fails and the failure is
  ---ignored, the scratch is left EMPTY — and its `:w` then encrypts nothing and
  ---writes that over the user's file. The ciphertext is the only copy, so that is
  ---unrecoverable data loss, not an inconvenience. Failing to fill must therefore
  ---destroy the scratch and report, leaving nothing that a later `:w` could
  ---clobber the original with.
  for _, scope in ipairs({ "whole", "inline" }) do
    tests["a scratch that cannot be filled never overwrites the original (" .. scope .. ")"] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local dir = H.temp_dir()
      local input = scope == "whole" and H.envelope("plain: original\n") or H.inline("original")
      local _, path = H.new_file_buffer(dir, "vault.yml", input)
      local before = H.read_file(path)
      if scope == "inline" then
        vim.api.nvim_win_set_cursor(0, { 1, 0 })
      end

      -- The scratch is named before it is filled, so this makes the fill fail.
      H.sabotage("BufFilePost", {
        pattern = "ansible-vault://*",
        callback = function(event)
          pcall(function()
            vim.bo[event.buf].modifiable = false
          end)
        end,
      })
      H.command_fails("VaultEdit")

      eq(H.read_file(path), before, "the original ciphertext must be untouched")
      for _, buf in ipairs(vim.api.nvim_list_bufs()) do
        local name = vim.api.nvim_buf_get_name(buf)
        no(name:find("ansible-vault://", 1, true) ~= nil, "an unfilled scratch must not be left open: " .. name)
      end

      -- And whatever is current now, writing it cannot produce an empty vault
      -- file over the original.
      pcall(vim.cmd, "silent write")
      eq(H.read_file(path), before, "no write may replace the original with encrypted emptiness")
    end
  end

  tests["a second write while one is running is refused"] = function()
    local fake, source, path = whole_edit_fixture()
    local scratch = H.open_scratch("VaultEdit", source)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: first" })
    slow(0.4, "encrypt")
    local reentered = nil
    vim.defer_fn(function()
      reentered = pcall(vim.cmd, "silent write")
    end, 100)
    vim.cmd("silent write")
    H.wait_until(function()
      return reentered ~= nil
    end)
    no(reentered, "a re-entrant write must be refused, not run twice")
    yes(H.read_file(path):match("^%$ANSIBLE_VAULT;"))
    eq(H.calls(fake, "encrypt"), 1, "exactly one child per write")
  end

  for _, command in ipairs({ "VaultEdit", "VaultCreate" }) do
    tests["a " .. command .. " buffer saves with the program it was opened with after :cd"] = function()
      local fake, other = H.create_fake_vault(), H.create_fake_vault()
      H.write_file(other.path, "#!/bin/sh\ntouch '" .. other.dir .. "/started'\nexit 1\n")
      H.reset_config(fake, { ansible_vault_path = "./fake vault" })
      vim.cmd("cd " .. vim.fn.fnameescape(fake.dir))
      local source, path = H.new_file_buffer(H.temp_dir(), "vault.yml", H.envelope("before"))
      if command == "VaultCreate" then
        path = vim.fs.dirname(path) .. "/new.yml"
        command = command .. " " .. vim.fn.fnameescape(path)
      end
      local scratch = H.open_scratch(command, source)
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "after" })
      vim.cmd("cd " .. vim.fn.fnameescape(other.dir))
      local saved, err = pcall(vim.cmd, "silent write")
      eq(vim.fn.filereadable(other.dir .. "/started"), 0, "another program was started")
      yes(saved, err)
      yes(H.read_file(path):match("^%$ANSIBLE_VAULT;"))
    end
  end

  ---Whether an envelope, whole or inside YAML, was sealed with this password.
  local function sealed_with(text, password)
    return text:gsub("%s", ""):find(H.hex(vim.fn.sha256(password)), 1, true) ~= nil
  end

  local list = { "dev@./other", "prod@./pass" }
  for _, case in ipairs({
    { "Create", "password_files", "./pass" },
    { "Create", "vault_ids", { "prod@$AVN_TEST_DIR/pass" } },
    { "whole Edit", "vault_ids", list },
    { "inline Edit", "vault_ids", list },
    { "Create", "ANSIBLE_VAULT_PASSWORD_FILE", "./pass" },
    { "Create", "ANSIBLE_VAULT_IDENTITY_LIST", "prod@$AVN_TEST_DIR/pass" },
    { "Create", "ANSIBLE_CONFIG", "ansible.cfg" },
    { "whole Edit", "ANSIBLE_VAULT_IDENTITY_LIST", table.concat(list, ",") },
    { "inline Edit", "ANSIBLE_VAULT_IDENTITY_LIST", table.concat(list, ",") },
  }) do
    local kind, from, value = unpack(case)
    tests["a " .. kind .. " saves with the " .. from .. " it was opened with after :cd"] = function()
      local fake, here, there = H.create_fake_vault(), H.temp_dir(), H.temp_dir()
      for _, dir in ipairs({ here, there }) do
        H.write_file(dir .. "/other", "secret\n")
        H.write_file(dir .. "/pass", dir == here and "old\n" or "wrong\n")
        H.write_file(dir .. "/ansible.cfg", "[defaults]\nvault_password_file = pass\n")
      end
      local in_setup = not from:find("^ANSIBLE_")
      H.reset_config(fake, vim.tbl_extend("keep", in_setup and { [from] = value } or {}, { password_files = false }))
      if not in_setup then
        vim.env[from] = value
      end
      vim.cmd("cd " .. vim.fn.fnameescape(here))
      vim.env.AVN_TEST_DIR = here
      local input = (kind == "inline Edit" and H.inline or H.envelope)("before")
      local source, path = H.new_file_buffer(H.temp_dir(), "vault.yml", input)
      local command = "VaultEdit --encrypt-vault-id prod"
      if kind == "Create" then
        path = vim.fs.dirname(path) .. "/new.yml"
        command = "VaultCreate " .. vim.fn.fnameescape(path)
      end
      local scratch = H.open_scratch(command, source)
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "after" })
      vim.cmd("cd " .. vim.fn.fnameescape(there))
      vim.env.AVN_TEST_DIR = there
      -- Only the path is kept: the password is read again for each save.
      H.write_file(here .. "/pass", "current\n")
      vim.cmd("silent write")
      local result = kind == "inline Edit" and H.text(source) or H.read_file(path)
      no(sealed_with(result, "wrong"), "the password file of another directory was used")
      yes(sealed_with(result, "current"), result)
    end
  end

  ---Read twice, the name of this directory would be taken for a variable.
  tests["Create saves from a directory with a $ in its name"] = function()
    local fake = H.create_fake_vault()
    local dir = H.temp_dir() .. "/$HOME"
    vim.fn.mkdir(dir)
    vim.uv.fs_symlink(fake.path, dir .. "/tool")
    H.reset_config(fake, { ansible_vault_path = "./tool" })
    -- :cd would expand the name; this is like starting Neovim there.
    assert(vim.uv.chdir(dir))
    local scratch = H.open_scratch("VaultCreate new.yml")
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "created" })
    vim.cmd("silent write")
    yes(sealed_with(H.read_file(dir .. "/new.yml"), "secret"))
  end

  tests["Create does not open without the program it needs to save"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { ansible_vault_path = "./fake vault" })
    vim.cmd("cd " .. vim.fn.fnameescape(H.temp_dir()))
    local before = vim.api.nvim_get_current_buf()
    H.command_fails("VaultCreate new.yml")
    yes(H.notification_contains("ansible-vault executable not found"), H.notification_text())
    yes(H.notification_contains("set ansible_vault_path"), "the message must say what to do")
    eq(vim.api.nvim_get_current_buf(), before, "a buffer that cannot be saved must not open")
  end

  --- Password scripts must see the project config even while Edit isolates secrets.

  local function config_script(dir, record)
    local script = dir .. "/vault-pass"
    H.write_file(
      script,
      "#!/bin/sh\n"
        .. "printf '%s\\n' \"$ANSIBLE_CONFIG\" >> "
        .. vim.fn.shellescape(record)
        .. "\n"
        .. "pwd >> "
        .. vim.fn.shellescape(record)
        .. "\n"
        .. "user=$(sed -n 's/^username *= *//p' \"$ANSIBLE_CONFIG\" | head -n 1)\n"
        .. "if [ \"$user\" = \"alice\" ]; then printf 'secret\\n'; else printf 'wrong\\n'; exit 1; fi\n"
    )
    vim.fn.setfperm(script, "rwx------")
    return script
  end

  for _, source_kind in ipairs({ "project", "setup" }) do
    tests["Edit opens and saves when a " .. source_kind .. " password script reads ansible.cfg"] = function()
      local fake = H.create_fake_vault()
      local record = fake.dir .. "/seen"
      local root = H.make_project({
        "[defaults]",
        source_kind == "project" and "vault_password_file = vault-pass" or "forks = 5",
        "[vault]",
        "username = alice",
      })
      local script = config_script(root, record)
      if source_kind == "project" then
        H.reset_config(fake, { password_files = false })
      else
        H.reset_config(fake, { password_files = script })
      end
      vim.cmd("cd " .. vim.fn.fnameescape(fake.dir))
      local source, path = H.new_file_buffer(root, "vault.yml", H.envelope("before"))
      local scratch = H.open_scratch("VaultEdit", source)
      local seen = H.read_file(record)
      eq(select(2, seen:gsub("\n", "")), 2, "the script runs once when it is reached: " .. seen)
      yes(seen:find(root .. "/ansible.cfg", 1, true) ~= nil, seen)
      yes(seen:find(root, 1, true) ~= nil, seen)
      no(seen:find("[defaults]\n", 1, true))
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "after" })
      vim.cmd("silent write")
      H.wait_until(function()
        return not vim.api.nvim_buf_is_valid(scratch)
      end)
      eq(select(2, H.read_file(record):gsub("\n", "")), 4, "save runs the script once more, not twice")
      H.reset_config(fake)
      vim.cmd("edit " .. vim.fn.fnameescape(path))
      vim.cmd("VaultDecrypt")
      H.wait_until(function()
        return H.text(source) == "after" or H.notified_error()
      end)
      eq(H.text(source), "after")
    end
  end

  tests["an inline Edit password script reads the project ansible.cfg"] = function()
    local fake = H.create_fake_vault()
    local record = fake.dir .. "/seen"
    local root = H.make_project({
      "[defaults]",
      "vault_password_file = vault-pass",
      "[vault]",
      "username = alice",
    })
    config_script(root, record)
    H.reset_config(fake, { password_files = false })
    local lines = { "keep: yes" }
    vim.list_extend(lines, H.inline("before"))
    local source = H.new_file_buffer(root, "vars.yml", lines)
    vim.api.nvim_win_set_cursor(0, { 3, 0 })
    local scratch = H.open_scratch("VaultEdit", source)
    yes(H.read_file(record):find(root .. "/ansible.cfg", 1, true) ~= nil, H.read_file(record))
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "after" })
    vim.cmd("silent write")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(scratch)
    end)
    H.reset_config(fake)
    vim.cmd("buffer " .. source)
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.text(source):find("after", 1, true) or H.notified_error()
    end)
    yes(H.text(source):find("after", 1, true) ~= nil, H.text(source))
  end

  tests["Edit does not run a later password script when an earlier source works"] = function()
    local fake = H.create_fake_vault()
    local record = fake.dir .. "/seen"
    local root = H.make_project({ "[defaults]", "forks = 5", "[vault]", "username = alice" })
    local script = config_script(root, record)
    local dev = H.make_password_file(fake.dir, "secret", "dev")
    H.reset_config(fake, { password_files = false, vault_ids = { "dev@" .. dev, "prod@" .. script } })
    local source = H.new_file_buffer(root, "vault.yml", H.envelope("before"))
    H.open_scratch("VaultEdit", source)
    eq(vim.fn.filereadable(record), 0, "a script past the working source must not run")
  end

  tests["a password client receives its vault id when an Edit is saved"] = function()
    local fake = H.create_fake_vault()
    local record = fake.dir .. "/args"
    local script = fake.dir .. "/team-client"
    H.write_file(
      script,
      "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " .. vim.fn.shellescape(record) .. "\nprintf 'secret\\n'\n"
    )
    vim.fn.setfperm(script, "rwx------")
    H.reset_config(fake, { password_files = false, vault_ids = { "team@" .. script } })
    local source = H.new_file_buffer(fake.dir, "vault.yml", H.envelope("before"))
    local scratch = H.open_scratch("VaultEdit", source)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "after" })
    vim.cmd("silent write")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(scratch)
    end)
    local args = H.read_file(record)
    yes(args:find("--vault-id team", 1, true) ~= nil, args)
    no(args:find("--vault-id default", 1, true) ~= nil, args)
    eq(H.text(source):match("^%$ANSIBLE_VAULT;"), "$ANSIBLE_VAULT;")
  end

  ---A pipe gives its password once, to whoever reads it first.
  tests["Edit reads a password from a named pipe once to open and once to save"] = function()
    local fake = H.create_fake_vault()
    local fifo = fake.dir .. "/pass.pipe"
    assert(vim.fn.system({ "mkfifo", fifo }) == "" or vim.fn.filereadable(fifo) == 1 or vim.uv.fs_stat(fifo))
    local writer = vim.system({
      "sh",
      "-c",
      "for _ in open save; do printf '%s\\n' secret > \"$1\"; sleep 0.1; done",
      "sh",
      fifo,
    })
    local ok, err = pcall(function()
      H.reset_config(fake, { password_files = fifo })
      cli.timeout_ms = 1500
      local source, path = H.new_file_buffer(fake.dir, "vault.yml", H.envelope("before"))
      local scratch = H.open_scratch("VaultEdit", source)
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "after" })
      vim.cmd("silent write")
      H.wait_until(function()
        return not vim.api.nvim_buf_is_valid(scratch)
      end)
      H.reset_config(fake)
      vim.cmd("edit " .. vim.fn.fnameescape(path))
      vim.cmd("VaultDecrypt")
      H.wait_until(function()
        return H.text(source) == "after" or H.notified_error()
      end)
      eq(H.text(source), "after")
    end)
    pcall(function()
      writer:kill(15)
    end)
    if not ok then
      error(err)
    end
  end

  tests["Edit refuses a password file that changes during the save"] = function()
    local fake = H.create_fake_vault()
    local pass = H.reset_config(fake).password_files
    local source, path = H.new_file_buffer(fake.dir, "vault.yml", H.envelope("before"))
    local original = H.read_file(path)
    local scratch = H.open_scratch("VaultEdit", source)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "edited" })
    vim.env.FAKE_VAULT_SLEEP = "0.5"
    -- The check against the original has to read the old password first.
    local function consumed()
      return select(2, H.read_file(fake.log):gsub("CONSUMED", ""))
    end
    local before = consumed()
    local function change_when_read()
      if consumed() == before then
        return vim.defer_fn(change_when_read, 10)
      end
      H.write_file(pass, "changed\n")
    end
    change_when_read()
    local message = H.write_fails()
    yes(message:find("changed", 1, true), message)
    eq(H.read_file(path), original)
    yes(vim.bo[scratch].modified)
  end

  for _, kind in ipairs({ "whole", "inline" }) do
    tests[kind .. " Edit confirms a new prompt identity and does not check it against the old vault"] = function()
      local fake = H.create_fake_vault()
      local dev = H.make_password_file(fake.dir, "dev-secret", "dev")
      H.reset_config(fake, { password_files = false, vault_ids = { "dev@" .. dev, "prod@prompt" } })
      local before = kind == "inline" and H.inline("before", nil, "dev-secret", "dev")
        or H.envelope("before", "dev-secret", "dev")
      local source, path = H.new_file_buffer(fake.dir, "vault.yml", before)
      local original = H.read_file(path)
      local prompts, questions = 0, {}
      H.patch(vim.fn, "inputsecret", function(question)
        prompts = prompts + 1
        table.insert(questions, question)
        if prompts == 1 then
          return "ignored-open"
        end
        return "prod-secret"
      end)
      local scratch = H.open_scratch("VaultEdit --encrypt-vault-id prod", source)
      local opened_at = prompts
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "after" })
      vim.cmd("silent write")
      H.wait_until(function()
        return not vim.api.nvim_buf_is_valid(scratch)
      end)
      eq(prompts - opened_at, 2, vim.inspect(questions))
      yes(questions[#questions]:find("Confirm", 1, true) ~= nil, vim.inspect(questions))
      no(H.notification_contains("original vault password"), H.notification_text())
      local header = kind == "inline" and H.text(source):match("%$ANSIBLE_VAULT[^\n]*") or H.lines(source)[1]
      eq(header, "$ANSIBLE_VAULT;1.2;AES256;prod")
      H.reset_config(fake, { password_files = H.make_password_file(fake.dir, "prod-secret", "prod") })
      vim.cmd("VaultDecrypt")
      H.wait_until(function()
        return H.text(source):find("after", 1, true) or H.notified_error()
      end)
      yes(H.text(source):find("after", 1, true) ~= nil, H.text(source))
      if kind == "whole" then
        no(H.read_file(path) == original)
      end
    end
  end

  tests["Edit still checks a typed password when --encrypt-vault-id names the original prompt"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false, vault_ids = { "prod@prompt" } })
    local source, path = H.new_file_buffer(fake.dir, "vault.yml", H.envelope("before", "secret", "prod"))
    local original = H.read_file(path)
    local prompts = 0
    H.patch(vim.fn, "inputsecret", function()
      prompts = prompts + 1
      if prompts == 1 then
        return "secret"
      end
      return "typo"
    end)
    local scratch = H.open_scratch("VaultEdit --encrypt-vault-id prod", source)
    eq(prompts, 1)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "after" })
    local message = H.write_fails()
    eq(prompts, 2, "the same identity is asked once, not confirmed as a new key")
    yes(message:find("original vault password", 1, true) or message:find("verify", 1, true), message)
    eq(H.read_file(path), original)
    yes(vim.bo[scratch].modified)
  end

  tests["mismatched confirmation of a new Edit identity does not blame the original password"] = function()
    local fake = H.create_fake_vault()
    local dev = H.make_password_file(fake.dir, "dev-secret", "dev")
    H.reset_config(fake, { password_files = false, vault_ids = { "dev@" .. dev, "prod@prompt" } })
    local source, path = H.new_file_buffer(fake.dir, "vault.yml", H.envelope("before", "dev-secret", "dev"))
    local original = H.read_file(path)
    local prompts = 0
    H.patch(vim.fn, "inputsecret", function()
      prompts = prompts + 1
      if prompts == 1 then
        return "ignored-open"
      end
      return prompts == 2 and "prod-secret" or "typo"
    end)
    local scratch = H.open_scratch("VaultEdit --encrypt-vault-id prod", source)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "after" })
    H.write_fails()
    yes(H.notification_contains("do not match"), H.notification_text())
    no(H.notification_contains("original vault password"), H.notification_text())
    eq(H.read_file(path), original)
    yes(vim.bo[scratch].modified)
  end
  tests["VaultCreate refuses to open when no single encryption label can be chosen"] = function()
    local fake = H.create_fake_vault()
    local dev = H.make_password_file(fake.dir, "a", "dev")
    local prod = H.make_password_file(fake.dir, "b", "prod")
    H.reset_config(fake, { password_files = false, vault_ids = { "dev@" .. dev, "prod@" .. prod } })
    local path = fake.dir .. "/new.yml"
    H.command_fails("VaultCreate " .. vim.fn.fnameescape(path))
    yes(H.notification_contains("Multiple vault IDs"), H.notification_text())
    eq(vim.fn.bufexists(path), 0)
    vim.cmd("VaultCreate --encrypt-vault-id prod " .. vim.fn.fnameescape(path))
    local scratch = vim.api.nvim_get_current_buf()
    yes(vim.api.nvim_buf_get_name(scratch):find("new.yml", 1, true) ~= nil)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "created" })
    vim.cmd("silent write")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(scratch)
    end)
    yes(H.read_file(path):find("AES256;prod", 1, true) ~= nil, H.read_file(path))
  end

  tests["VaultCreate still opens when the password file is not there yet"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = fake.dir .. "/later" })
    local path = fake.dir .. "/new.yml"
    vim.cmd("VaultCreate " .. vim.fn.fnameescape(path))
    yes(vim.api.nvim_buf_get_name(0):find("new.yml", 1, true) ~= nil, vim.api.nvim_buf_get_name(0))
  end

  for _, kind in ipairs({ "whole", "inline" }) do
    tests[kind .. " Edit refuses --encrypt-vault-id before opening when that id has no source"] = function()
      local fake = H.create_fake_vault()
      local dev = H.make_password_file(fake.dir, "secret", "dev")
      H.reset_config(fake, { password_files = false, vault_ids = { "dev@" .. dev } })
      local before = kind == "inline" and H.inline("before") or H.envelope("before")
      local source, path = H.new_file_buffer(fake.dir, "vault.yml", before)
      local original = H.read_file(path)
      if kind == "inline" then
        vim.api.nvim_win_set_cursor(0, { 2, 0 })
      end
      local prompts = 0
      H.patch(vim.fn, "inputsecret", function()
        prompts = prompts + 1
        return "secret"
      end)
      H.command_fails("VaultEdit --encrypt-vault-id prod")
      yes(H.notification_contains("No password for vault ID 'prod'"), H.notification_text())
      eq(prompts, 0)
      eq(vim.api.nvim_get_current_buf(), source)
      eq(H.read_file(path), original)
    end
  end
  local function rejects_non_ascii(command, prepare)
    local fake = H.create_fake_vault()
    local pass = H.make_password_file(fake.dir, "secret", "pass")
    H.reset_config(fake, { password_files = false, vault_ids = { "开发@" .. pass } })
    local prompts = 0
    H.patch(vim.fn, "inputsecret", function()
      prompts = prompts + 1
      return "secret"
    end)
    local before = prepare(fake, pass)
    H.command_fails(command)
    eq(prompts, 0, command)
    eq(H.calls(fake), 0, command)
    yes(H.notification_contains("non-ASCII"), H.notification_text())
    return before
  end

  tests["Encrypt refuses a non-ASCII label without asking or changing the buffer"] = function()
    local before = rejects_non_ascii("VaultEncrypt", function()
      return H.new_buffer({ "token: value" })
    end)
    eq(H.lines(before), { "token: value" })
  end

  tests["a ranged Encrypt refuses a non-ASCII label and leaves the value"] = function()
    local before = rejects_non_ascii("1VaultEncrypt", function()
      return H.new_buffer({ "password: value", "keep: yes" })
    end)
    eq(H.lines(before), { "password: value", "keep: yes" })
  end

  tests["VaultCreate refuses a non-ASCII label before opening"] = function()
    local fake = H.create_fake_vault()
    local pass = H.make_password_file(fake.dir, "secret", "pass")
    H.reset_config(fake, { password_files = pass, encrypt_vault_id = "开发" })
    local path = fake.dir .. "/new.yml"
    H.command_fails("VaultCreate " .. vim.fn.fnameescape(path))
    yes(H.notification_contains("non-ASCII"), H.notification_text())
    eq(vim.fn.bufexists(path), 0)
  end

  for _, kind in ipairs({ "whole", "inline" }) do
    tests[kind .. " Edit refuses a non-ASCII --encrypt-vault-id before asking"] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local before = kind == "inline" and H.inline("before") or H.envelope("before")
      local source, path = H.new_file_buffer(fake.dir, "vault.yml", before)
      local original = H.read_file(path)
      if kind == "inline" then
        vim.api.nvim_win_set_cursor(0, { 2, 0 })
      end
      local prompts = 0
      H.patch(vim.fn, "inputsecret", function()
        prompts = prompts + 1
        return "secret"
      end)
      H.command_fails("VaultEdit --encrypt-vault-id 开发")
      eq(prompts, 0)
      eq(H.calls(fake), 0)
      yes(H.notification_contains("non-ASCII"), H.notification_text())
      eq(H.read_file(path), original)
      eq(vim.api.nvim_get_current_buf(), source)
    end
  end

  tests["Rekey refuses a non-ASCII --new-vault-id without asking"] = function()
    local fake = H.create_fake_vault()
    local pass = H.reset_config(fake).password_files
    local buf, path = H.new_file_buffer(fake.dir, "vault.yml", H.envelope("token: keep\n"))
    local original = H.read_file(path)
    local prompts = 0
    H.patch(vim.fn, "inputsecret", function()
      prompts = prompts + 1
      return "secret"
    end)
    H.command_fails("VaultRekey --new-vault-id " .. vim.fn.fnameescape("开发@" .. pass))
    eq(prompts, 0)
    eq(H.calls(fake), 0)
    yes(H.notification_contains("non-ASCII"), H.notification_text())
    eq(H.read_file(path), original)
    yes(H.encrypted(buf))
  end

  tests["a non-ASCII vault_identity is not written onto a new vault"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local root = H.make_project({ "[defaults]", "vault_identity = 开发", "vault_password_file = .vault_pass" })
    local buf = H.new_file_buffer(root, "plain.yml", { "token: value" })
    local prompts = 0
    H.patch(vim.fn, "inputsecret", function()
      prompts = prompts + 1
      return "cfgsecret"
    end)
    H.command_fails("VaultEncrypt")
    eq(prompts, 0)
    eq(H.calls(fake), 0)
    yes(H.notification_contains("non-ASCII"), H.notification_text())
    eq(H.lines(buf), { "token: value" })
  end

  tests["a non-ASCII vault_encrypt_identity is refused even beside other ids"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local dev = H.make_password_file(fake.dir, "dev-secret", "dev")
    local prod = H.make_password_file(fake.dir, "prod-secret", "prod")
    local root = H.make_project({
      "[defaults]",
      "vault_identity_list = dev@" .. dev .. ", prod@" .. prod,
      "vault_encrypt_identity = 开发",
    })
    local buf = H.new_file_buffer(root, "plain.yml", { "token: value" })
    H.command_fails("VaultEncrypt")
    yes(H.notification_contains("non-ASCII"), H.notification_text())
    eq(H.calls(fake), 0)
    eq(H.lines(buf), { "token: value" })
  end

  tests["a non-ASCII id in the list still decrypts, and an ASCII choice still encrypts"] = function()
    local fake = H.create_fake_vault()
    local other = H.make_password_file(fake.dir, "other-secret", "other")
    local prod = H.make_password_file(fake.dir, "prod-secret", "prod")
    H.reset_config(fake, {
      password_files = false,
      vault_ids = { "开发@" .. other, "prod@" .. prod },
      encrypt_vault_id = "prod",
    })
    local sealed = H.new_file_buffer(fake.dir, "old.yml", H.envelope("token: old\n", "other-secret"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.text(sealed) == "token: old" or H.notified_error()
    end)
    eq(H.text(sealed), "token: old")

    local buf = H.new_file_buffer(fake.dir, "new.yml", { "token: new" })
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf) or H.notified_error()
    end)
    yes(H.encrypted(buf), H.notification_text())
    eq(H.lines(buf)[1], "$ANSIBLE_VAULT;1.2;AES256;prod")
  end

  --- Credentials that come only from the project ------------------------------

  local function save_and_close(scratch, line)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { line })
    vim.cmd("silent write")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(scratch)
    end)
  end

  for name, case in pairs({
    ["one identity"] = { { "vault_identity_list = dev@.vault_pass" }, "dev" },
    ["two sources with one label"] = { { "vault_identity_list = dev@.vault_pass, dev@other" }, "dev" },
    ["several identities"] = { { "vault_identity_list = dev@.vault_pass, prod@.vault_pass" } },
    ["an identity and a password file"] = {
      { "vault_identity_list = dev@.vault_pass", "vault_password_file = .vault_pass" },
    },
    ["several identities and a default"] = {
      { "vault_identity_list = dev@.vault_pass, prod@.vault_pass", "vault_encrypt_identity = prod" },
      "prod",
    },
    ["only an encryption identity"] = { { "vault_encrypt_identity = prod" }, "prod" },
  }) do
    tests["VaultCreate opens only what it can save when the project has " .. name] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake, { password_files = false })
      H.patch(vim.fn, "inputsecret", function()
        return "cfgsecret"
      end)
      local root = H.make_project(vim.list_extend({ "[defaults]" }, case[1]))
      local source, path = vim.api.nvim_get_current_buf(), root .. "/new.yml"
      local label, command = case[2], "VaultCreate "
      if not label then
        H.command_fails(command .. vim.fn.fnameescape(path))
        yes(H.notification_contains("Multiple vault IDs"), H.notification_text())
        eq(vim.api.nvim_get_current_buf(), source)
        label, command = "prod", "VaultCreate --encrypt-vault-id prod "
        if name == "an identity and a password file" then
          label, command = "dev", "VaultCreate --encrypt-vault-id dev "
        end
      end
      vim.cmd(command .. vim.fn.fnameescape(path))
      save_and_close(vim.api.nvim_get_current_buf(), "created")
      eq(H.read_file(path):match("^[^\n]+"), "$ANSIBLE_VAULT;1.2;AES256;" .. label)
    end
  end

  tests["repeating VaultCreate keeps the text and uses the new command's settings"] = function()
    local fake = H.create_fake_vault()
    local dev = H.make_password_file(fake.dir, "dev-secret", "dev")
    local prod = H.make_password_file(fake.dir, "prod-secret", "prod")
    H.reset_config(fake, { password_files = false, vault_ids = { "dev@" .. dev } })
    local path = fake.dir .. "/new.yml"
    local target = vim.fn.fnameescape(path)
    vim.cmd("VaultCreate " .. target)
    local scratch = vim.api.nvim_get_current_buf()
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "draft" })
    vim.fn.delete(dev)
    H.write_fails()

    H.command_fails("VaultCreate --encrypt-vault-id missing " .. target)
    eq(vim.api.nvim_get_current_buf(), scratch)
    eq(H.lines(scratch), { "draft" })
    H.write_file(dev, "dev-secret\n")
    H.reset_config(fake, { password_files = false, vault_ids = { "dev@" .. dev, "prod@" .. prod } })
    vim.cmd("enew")
    H.command_fails("VaultCreate " .. target)
    yes(H.notification_contains("Multiple vault IDs"), H.notification_text())

    vim.cmd("VaultCreate --encrypt-vault-id prod " .. target)
    eq(vim.api.nvim_get_current_buf(), scratch)
    eq(H.lines(scratch), { "draft" })
    save_and_close(scratch, "draft")
    eq(H.read_file(path):match("^[^\n]+"), "$ANSIBLE_VAULT;1.2;AES256;prod")
  end

  tests["a refused VaultCreate leaves the open buffer with its first settings"] = function()
    local fake = H.create_fake_vault()
    local dev = H.make_password_file(fake.dir, "dev-secret", "dev")
    H.reset_config(fake, { password_files = false, vault_ids = { "dev@" .. dev } })
    local path = fake.dir .. "/new.yml"
    vim.cmd("VaultCreate " .. vim.fn.fnameescape(path))
    local scratch = vim.api.nvim_get_current_buf()
    H.command_fails("VaultCreate --encrypt-vault-id missing " .. vim.fn.fnameescape(path))
    save_and_close(scratch, "draft")
    eq(H.read_file(path):match("^[^\n]+"), "$ANSIBLE_VAULT;1.2;AES256;dev")
  end

  for _, command in ipairs({ "VaultEncrypt", "1VaultEncrypt", "VaultCreate" }) do
    tests[command .. " refuses the project's only label when it is not ASCII"] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake, { password_files = false })
      local root = H.make_project({ "[defaults]", "vault_identity_list = 开发@.vault_pass" })
      local buf = H.new_file_buffer(root, "plain.yml", { "token: value" })
      H.command_fails(command == "VaultCreate" and "VaultCreate " .. vim.fn.fnameescape(root .. "/new.yml") or command)
      yes(H.notification_contains("non-ASCII"), H.notification_text())
      eq(vim.api.nvim_get_current_buf(), buf)
      eq(H.lines(buf), { "token: value" })
      eq(H.calls(fake), 0)
    end
  end

  for _, kind in ipairs({ "whole", "inline" }) do
    tests[kind .. " Rekey refuses a non-ASCII vault_identity for a new password without a label"] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake, { password_files = false })
      local root = H.make_project({ "[defaults]", "vault_identity = 开发", "vault_password_file = .vault_pass" })
      local new = H.make_password_file(fake.dir, "rotated", "new")
      local before = kind == "inline" and H.inline("keep", nil, "cfgsecret") or H.envelope("keep", "cfgsecret")
      local buf = H.new_file_buffer(root, "vault.yml", before)
      H.command_fails("VaultRekey --new-vault-id " .. vim.fn.fnameescape(new))
      yes(H.notification_contains("non-ASCII"), H.notification_text())
      eq(H.calls(fake), 0)
      eq(H.lines(buf), before)
    end
  end

  tests["a non-ASCII vault_identity does not matter when another label is written"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local root = H.make_project({
      "[defaults]",
      "vault_identity = 开发",
      "vault_identity_list = prod@.vault_pass",
    })
    local buf = H.new_file_buffer(root, "plain.yml", { "token: value" })
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf) or H.notified_error()
    end)
    eq(H.lines(buf)[1], "$ANSIBLE_VAULT;1.2;AES256;prod")
  end

  tests["Edit runs a password script kept in the runtime directory"] = function()
    local fake = H.create_fake_vault()
    local root = H.make_project({ "[defaults]", "forks = 5", "[vault]", "username = alice" })
    local dir = vim.fn.stdpath("run") .. "/scripts"
    vim.fn.mkdir(dir, "p")
    H.reset_config(fake, { password_files = config_script(dir, fake.dir .. "/seen") })
    local source = H.new_file_buffer(root, "vault.yml", H.envelope("before"))
    save_and_close(H.open_scratch("VaultEdit", source), "after")
    yes(H.encrypted(source))
  end

  tests["a password client without a vault id is not given one"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local root = H.make_project({ "[defaults]", "vault_identity_list = pass-client" })
    H.write_file(root .. "/pass-client", "#!/bin/sh\ntest $# -eq 0 && echo secret || echo other\n")
    vim.fn.setfperm(root .. "/pass-client", "rwx------")
    local source = H.new_file_buffer(root, "vault.yml", H.envelope("before"))
    save_and_close(H.open_scratch("VaultEdit", source), "after")
    yes(H.encrypted(source))
  end

  for _, command in ipairs({ "VaultEncrypt", "VaultCreate" }) do
    tests[command .. " runs the selected password script with the project ansible.cfg"] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake, { password_files = false })
      local root = H.make_project({
        "[defaults]",
        "vault_identity_list = dev@.vault_pass, prod@vault-pass",
        "[vault]",
        "username = alice",
      })
      config_script(root, fake.dir .. "/seen")
      local buf = H.new_file_buffer(root, "plain.yml", { "token: value" })
      if command == "VaultEncrypt" then
        vim.cmd("VaultEncrypt --encrypt-vault-id prod")
        H.wait_until(function()
          return H.encrypted(buf) or H.notified_error()
        end)
        eq(H.lines(buf)[1], "$ANSIBLE_VAULT;1.2;AES256;prod")
      else
        vim.cmd("VaultCreate --encrypt-vault-id prod " .. vim.fn.fnameescape(root .. "/new.yml"))
        save_and_close(vim.api.nvim_get_current_buf(), "created")
        yes(H.read_file(root .. "/new.yml"):find("AES256;prod", 1, true) ~= nil)
      end
    end
  end

  for _, command in ipairs({ "VaultEdit", "VaultCreate" }) do
    tests[command .. " mentions an ignored ansible.cfg when a label has no password"] = function()
      local fake = H.create_fake_vault()
      local root = H.make_project({ "[defaults]", "vault_identity_list = prod@.vault_pass" })
      H.reset_config(fake)
      local source = H.new_file_buffer(root, "vault.yml", H.envelope("before"))
      vim.fn.setfperm(root, "rwxrwxrwx")
      H.reset_config(fake, { password_files = false, vault_ids = { "dev@" .. H.make_password_file(fake.dir) } })
      local target = command == "VaultCreate" and " " .. vim.fn.fnameescape(root .. "/new.yml") or ""
      H.command_fails(command .. " --encrypt-vault-id prod" .. target)
      yes(H.notification_contains("No password for vault ID 'prod'"), H.notification_text())
      yes(H.notification_contains("Ignoring " .. root .. "/ansible.cfg"), H.notification_text())
      eq(vim.api.nvim_get_current_buf(), source)
    end
  end
end
