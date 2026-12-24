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

  tests["no available credentials fails the write instead of writing nothing quietly"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local source, path = H.new_file_buffer(fake.dir, "vault.yml", H.envelope("plain: old\n"))
    local scratch = H.open_scratch("VaultEdit", source)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: edited" })
    local before = H.read_file(path)

    -- The credential the buffer opened with is resolved again for every save, so
    -- a save can find itself without one.
    H.reset_config(fake, { password_files = false })
    H.patch(vim.fn, "inputsecret", function()
      return ""
    end)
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
    slow(0.4, "encrypt_string")
    vim.cmd("1,3VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "password: old"
    end)

    slow(0.4, "encrypt_string")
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

  tests["inline Edit refuses to write back when the source was renamed"] = function()
    local _, source, scratch, path, input = inline_edit_fixture()
    local disk = H.read_file(path)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "new" })
    vim.api.nvim_buf_set_name(source, path .. ".renamed")
    local message = H.write_fails()
    yes(message:find("renamed", 1, true), message)
    eq(H.lines(source), input, "the block must be left exactly as it was")
    eq(H.read_file(path), disk)
    yes(vim.bo[scratch].modified)
  end

  tests["inline Edit refuses to write back when the source changed after opening"] = function()
    local _, source, scratch, _, input = inline_edit_fixture()
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "new" })
    -- A snapshot guard rather than extmark tracking: getting the position wrong
    -- would overwrite a value the user never opened.
    vim.api.nvim_buf_set_lines(source, 0, 1, false, { "before: moved", "extra: line" })
    H.write_fails()
    eq(H.lines(source)[3], input[2], "the block must not be spliced at a stale position")
    yes(H.text(source):find("$ANSIBLE_VAULT", 1, true) ~= nil)
    yes(vim.bo[scratch].modified)
  end

  tests["inline Edit refuses to write back when the source is gone"] = function()
    local fake, source, scratch = inline_edit_fixture()
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "new" })
    pcall(vim.api.nvim_buf_delete, source, { force = true })
    local message = H.write_fails()
    yes(message:find("no longer exists", 1, true), message)
    yes(vim.bo[scratch].modified)
    eq(H.calls(fake, "encrypt_string"), 0, "there is nowhere to put the result, so nothing should run")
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
    eq(H.calls(fake, "encrypt_string"), 0, "a busy source must not start a write")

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
    eq(H.calls(fake, "encrypt_string"), 1, "only the successful retry should run encryption")
  end

  tests["a source destroyed while the child runs cannot be written back to"] = function()
    local _, source, scratch, path = inline_edit_fixture()
    local disk = H.read_file(path)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "new" })
    slow(0.5, "encrypt_string")
    vim.defer_fn(function()
      pcall(vim.api.nvim_buf_delete, source, { force = true })
    end, 100)
    H.write_fails()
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

  tests["a source edited while the child runs cannot be written back to"] = function()
    local _, source, scratch, path, input = inline_edit_fixture()
    local disk = H.read_file(path)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "new" })
    slow(0.5, "encrypt_string")
    vim.defer_fn(function()
      vim.api.nvim_buf_set_lines(source, 0, 1, false, { "before: changed mid-write" })
    end, 100)
    H.write_fails()
    eq(H.lines(source)[1], "before: changed mid-write")
    eq(H.lines(source)[2], input[2], "the block must still be the original ciphertext")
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
    slow(0.5, "encrypt_string")
    vim.defer_fn(function()
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "newer" })
    end, 100)

    local message = H.write_fails()
    yes(message:find("protected buffer changed", 1, true), message)
    eq(H.lines(source), input, "a stale inline result must not replace the source block")
    eq(H.read_file(path), disk)
    eq(H.lines(scratch), { "newer" })
    yes(vim.bo[scratch].modified)
    eq(H.calls(fake, "encrypt_string"), 1)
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

  --- One session per target ---------------------------------------------

  tests["a second Edit of the same target is refused"] = function()
    local _, source = whole_edit_fixture()
    H.open_scratch("VaultEdit", source)
    vim.api.nvim_set_current_buf(source)
    H.command_fails("VaultEdit")
    yes(H.notification_contains("already open"), H.notification_text())
  end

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
end
