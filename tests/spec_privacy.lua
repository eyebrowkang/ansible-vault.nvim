---What must never happen to decrypted content or to a password.
---
---The rule these tests encode: the plugin prevents *unintended* copies. It does
---not try to defeat a user who ran `:VaultDecrypt` and then saved the file, which
---is what that command is for. So "leak" here means a swap file, an undo file, a
---backup, a temporary file, an undo history, a log line or a notification — never
---the file the user asked for.
---@param H table
---@param tests table
return function(H, tests)
  local eq, yes, no = H.assert_eq, H.assert_true, H.assert_false

  local SECRET = "CANARY-PLAINTEXT-3f91"

  ---Give this test its own swap, undo and backup directories, with swap files
  ---actually enabled: headless Neovim sets 'updatecount' to 0, and every test
  ---here would otherwise pass because Neovim never wrote a swap file at all.
  local function persistence_dirs()
    local base = H.temp_dir()
    local dirs = { swap = base .. "/swap", undo = base .. "/undo", backup = base .. "/backup" }
    for _, dir in pairs(dirs) do
      vim.fn.mkdir(dir, "p")
    end
    vim.o.updatecount = 200
    vim.o.directory = dirs.swap .. "//"
    vim.o.undodir = dirs.undo
    vim.o.backupdir = dirs.backup
    vim.o.undofile = true
    vim.o.swapfile = true
    dirs.base = base
    return dirs
  end

  local function assert_no_persisted_copy(dirs, needle)
    for _, key in ipairs({ "swap", "undo", "backup" }) do
      eq(H.grep_under(dirs[key], needle or SECRET), {}, key .. " directory must hold no decrypted content")
    end
  end

  ---True only if the buffer was already hardened at the moment its lines changed.
  ---Resetting 'swapfile' deletes an existing swap file, so doing it after the
  ---plaintext arrives is too late, and no after-the-fact option check can tell
  ---the two orders apart.
  local function watch_hardening(buf)
    local state = { checked = false, hardened = nil }
    vim.api.nvim_buf_attach(buf, false, {
      on_lines = function()
        if not state.checked then
          state.checked = true
          state.hardened = vim.bo[buf].swapfile == false
            and vim.bo[buf].undofile == false
            and vim.fn.swapname(buf) == ""
        end
      end,
    })
    return state
  end

  --- Hardening ordering ----------------------------------------------------

  for _, scope in ipairs({ "whole", "inline" }) do
    tests[scope .. " Decrypt hardens the buffer before the plaintext arrives"] = function()
      local dirs = persistence_dirs()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      -- Temporary files normally match 'backupskip'. Prove backups work here.
      vim.o.backupskip = ""
      vim.o.backup = true
      H.new_file_buffer(dirs.base, "ordinary.yml", { "before" })
      vim.api.nvim_buf_set_lines(0, 0, -1, false, { "after" })
      vim.cmd("silent write")
      eq(H.read_file(dirs.backup .. "/ordinary.yml~"), "before\n", "precondition: an ordinary save made a backup")

      local input = scope == "whole" and H.envelope("api_key: " .. SECRET .. "\n") or H.inline(SECRET, "api_key:")
      local buf, path = H.new_file_buffer(dirs.base, "vault.yml", input)
      yes(vim.bo[buf].swapfile, "precondition: the ciphertext buffer starts with swap enabled")
      yes(vim.fn.swapname(buf) ~= "", "precondition: a swap file exists before decrypting")
      local swap_before = vim.fn.swapname(buf)

      local watch = watch_hardening(buf)
      vim.cmd("VaultDecrypt")
      H.wait_until(function()
        return H.text(buf):find(SECRET, 1, true) ~= nil
      end)

      yes(watch.checked, "the decrypt should have changed the buffer")
      yes(watch.hardened, "'swapfile'/'undofile' must be off before decrypted lines land")
      eq(vim.fn.filereadable(swap_before), 0, "the pre-existing swap file must be deleted")
      H.assert_hardened(buf)

      -- Force every persistence path Neovim has.
      vim.api.nvim_buf_set_lines(buf, -1, -1, false, { "extra: line" })
      vim.cmd("silent! preserve")
      vim.cmd("silent write")
      eq(H.read_file(path):find(SECRET, 1, true), 1 + #"api_key: ", "the first save put plaintext on disk")
      vim.api.nvim_buf_set_lines(buf, -1, -1, false, { "saved: twice" })
      vim.cmd("silent write")
      eq(H.read_file(path), H.text(buf) .. "\n")
      eq(H.grep_under(dirs.base, SECRET), { path }, "only the file the user saved may hold plaintext")
    end
  end

  for _, command in ipairs({ "VaultEdit", "VaultView" }) do
    tests[command .. " never persists the decrypted buffer it opens"] = function()
      local dirs = persistence_dirs()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local source = H.new_file_buffer(dirs.base, "vault.yml", H.envelope("api_key: " .. SECRET .. "\n"))
      local scratch = H.open_scratch(command, source)
      H.assert_hardened(scratch)
      yes(H.text(scratch):find(SECRET, 1, true), "precondition: the scratch holds the decrypted value")
      vim.cmd("silent! preserve")
      assert_no_persisted_copy(dirs)
      eq(H.grep_under(dirs.base, SECRET), {}, command .. " must not write a plaintext temporary file")
    end
  end

  tests["Create never persists the buffer it opens"] = function()
    local dirs = persistence_dirs()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local path = dirs.base .. "/new.yml"
    vim.cmd("VaultCreate " .. vim.fn.fnameescape(path))
    local scratch = vim.api.nvim_get_current_buf()
    H.assert_hardened(scratch)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "api_key: " .. SECRET })
    vim.cmd("silent! preserve")
    assert_no_persisted_copy(dirs)
    vim.cmd("silent write")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(scratch)
    end, "a successful Create save must wipe the plaintext scratch")
    assert_no_persisted_copy(dirs)
    eq(H.grep_under(dirs.base, SECRET), {}, "not even the created file may hold plaintext")
    yes(H.read_file(path):match("^%$ANSIBLE_VAULT;"))
  end

  ---`vim.lsp.enable()` attaches to any buffer that looks like an ordinary file
  ---when its filetype is set, and then sends the server everything in it.
  for _, kind in ipairs({ "whole", "create" }) do
    tests["a " .. kind .. " session buffer is not offered to a language server"] = function()
      local received = {}
      vim.lsp.config("vault_probe", {
        filetypes = { "yaml" },
        cmd = function()
          local closing = false
          return {
            request = function(method, _, callback)
              callback(nil, method == "initialize" and { capabilities = { textDocumentSync = 1 } } or nil)
              return true, 1
            end,
            notify = function(method, params)
              table.insert(received, method .. ": " .. vim.inspect(params))
              return true
            end,
            is_closing = function()
              return closing
            end,
            terminate = function()
              closing = true
            end,
          }
        end,
      })
      vim.lsp.enable("vault_probe")
      local filetypes = {}
      H.sabotage("FileType", {
        callback = function(event)
          filetypes[event.buf] = event.match
        end,
      })

      local ok, err = pcall(function()
        local fake = H.create_fake_vault()
        H.reset_config(fake)

        local plain = H.new_file_buffer(fake.dir, "plain.yml", { "ordinary: file" })
        vim.bo[plain].filetype = "yaml"
        H.wait_until(function()
          return table.concat(received):find("ordinary: file", 1, true) ~= nil
        end, "precondition: the server attaches to an ordinary file")

        local scratch
        if kind == "create" then
          vim.cmd("VaultCreate " .. vim.fn.fnameescape(fake.dir .. "/created.yml"))
          scratch = vim.api.nvim_get_current_buf()
        else
          local source = H.new_file_buffer(fake.dir, "vault.yml", H.envelope("api_key: " .. SECRET .. "\n"))
          vim.bo[source].filetype = "yaml"
          scratch = H.open_scratch("VaultEdit", source)
        end
        vim.api.nvim_buf_set_lines(scratch, -1, -1, false, { "typed: " .. SECRET })
        -- Attaching and sending changes are both deferred.
        vim.wait(300, function()
          return false
        end, 10)

        no(table.concat(received):find(SECRET, 1, true) ~= nil, "the server must not receive decrypted content")
        eq(vim.lsp.get_clients({ bufnr = scratch }), {})
        eq(vim.bo[scratch].filetype, "yaml", "the filetype still has to be set")
        eq(filetypes[scratch], "yaml", "and announced, because highlighting starts from it")
      end)
      vim.lsp.enable("vault_probe", false)
      if not ok then
        error(err, 0)
      end
    end
  end

  ---A Create or Edit scratch writes ciphertext to a *different* path, under a
  ---`ansible-vault://` name nothing ever writes. Announcing that as a file write
  ---would hand a buffer full of decrypted content to every formatter, linter and
  ---save hook in the user's configuration — and a `*.yml` pattern matches that
  ---URI. Only Decrypt's own-file save announces itself; see spec_core.
  for _, kind in ipairs({ "create", "whole", "inline" }) do
    tests["a " .. kind .. " protected save tells no write autocmd about its plaintext"] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local scratch

      if kind == "create" then
        vim.cmd("VaultCreate " .. vim.fn.fnameescape(fake.dir .. "/created.yml"))
        scratch = vim.api.nvim_get_current_buf()
      else
        local input = kind == "whole" and H.envelope("api_key: old\n") or H.inline("old", "api_key:")
        local source = H.new_file_buffer(fake.dir, "vault.yml", input)
        vim.api.nvim_win_set_cursor(0, { 1, 0 })
        scratch = H.open_scratch("VaultEdit", source)
      end

      local seen = {}
      for _, event in ipairs({ "BufWritePre", "BufWritePost" }) do
        H.sabotage(event, {
          pattern = "*",
          callback = function(e)
            table.insert(seen, event .. ":" .. tostring(e.file))
          end,
        })
      end

      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "api_key: " .. SECRET })
      vim.cmd("silent write")
      H.wait_until(function()
        return not vim.api.nvim_buf_is_valid(scratch)
      end, "the protected save should have succeeded")

      eq(seen, {}, "a protected buffer's plaintext must not be offered to write autocmds")
      eq(H.grep_under(fake.dir, SECRET), {}, "and no plaintext may have reached disk")
    end
  end

  --- Undo history ----------------------------------------------------------

  for _, scope in ipairs({ "whole", "inline" }) do
    tests[scope .. " Decrypt leaves no undo history to recover from"] = function()
      local dirs = persistence_dirs()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local input = scope == "whole" and H.envelope("api_key: " .. SECRET .. "\n") or H.inline(SECRET, "api_key:")
      local buf = H.new_file_buffer(dirs.base, "vault.yml", input)
      local before = H.lines(buf)
      vim.cmd("VaultDecrypt")
      H.wait_until(function()
        return H.text(buf):find(SECRET, 1, true) ~= nil
      end)
      local after = H.lines(buf)
      vim.cmd("silent! undo")
      eq(H.lines(buf), after, "undo must not step back across a decrypt")
      no(vim.deep_equal(H.lines(buf), before))
      -- An undo file written while the buffer holds plaintext records the
      -- *ciphertext* the change replaced, which is not a secret.
      vim.cmd("silent! wundo " .. vim.fn.fnameescape(dirs.undo .. "/manual"))
      assert_no_persisted_copy(dirs)
    end
  end

  tests["whole Encrypt leaves no undo history holding the plaintext"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local buf = H.new_file_buffer(H.temp_dir(), "plain.yml", { "api_key: " .. SECRET })
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf)
    end)
    local after = H.lines(buf)
    vim.cmd("silent! undo")
    eq(H.lines(buf), after, "undo must not bring the plaintext back")
  end

  ---Neovim keeps the line changed last for the `U` command. That copy is separate
  ---from the undo tree, survives clearing it, and is written to the undo file.
  ---
  ---The file from an earlier session matters as well: turning 'undofile' off
  ---would leave it behind, plaintext and all, because nothing replaces it.
  for name, case in pairs({
    ["one line"] = { lines = { "api_key: " .. SECRET } },
    ["edited line"] = { lines = { "a: 1", "api_key: " .. SECRET, "c: 3" }, edit = "normal! 2GA_edited" },
    ["saved before"] = { lines = { "a: 1", "api_key: " .. SECRET }, edit = "normal! 2GA_edited", save = true },
    ["one value encrypted before"] = {
      lines = { "a: 1", "api_key: " .. SECRET },
      edit = "normal! 2GA_edited",
      save = true,
      range = "1VaultEncrypt",
    },
    ["another Encrypt cancelled after it"] = {
      lines = { "a: 1", "api_key: " .. SECRET },
      edit = "normal! 2GA_edited",
      save = true,
      cancel = true,
    },
  }) do
    tests["whole Encrypt leaves no plaintext for U or the undo file (" .. name .. ")"] = function()
      local dirs = persistence_dirs()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local buf, path = H.new_file_buffer(dirs.base, "plain.yml", case.lines)
      if case.edit then
        vim.cmd(case.edit)
      end
      if case.save then
        vim.cmd("silent write")
        yes(#H.grep_under(dirs.undo, SECRET) > 0, "precondition: an ordinary save records the old text")
      end
      if case.range then
        vim.cmd(case.range)
        H.wait_until(function()
          return H.text(buf):find("!vault", 1, true) ~= nil
        end)
      end

      vim.cmd("VaultEncrypt")
      H.wait_until(function()
        return H.encrypted(buf)
      end)
      if case.cancel then
        H.reset_config(fake, { password_files = false })
        local asked = false
        H.patch(vim.fn, "inputsecret", function()
          asked = true
          return ""
        end)
        -- The vault header and payload form one multiline plain scalar.
        -- Give the cancelled Encrypt a complete value of its own.
        local last = vim.api.nvim_buf_line_count(buf)
        vim.api.nvim_buf_set_lines(buf, last, last, false, { "---", "key: value" })
        vim.cmd("$VaultEncrypt")
        yes(asked, "precondition: the command got as far as the prompt")
        vim.api.nvim_buf_set_lines(buf, last, -1, false, {})
      end
      local after = H.lines(buf)
      vim.cmd("silent write")
      yes(H.read_file(path):match("^%$ANSIBLE_VAULT;"))
      eq(H.grep_under(dirs.undo, SECRET), {}, "the undo directory must hold no text from before the encryption")

      for row = 1, #after do
        vim.api.nvim_win_set_cursor(0, { row, 0 })
        vim.cmd("silent! normal! U")
      end
      eq(H.lines(buf), after, "U must not bring the plaintext back")
    end
  end

  ---With 'undofile' off for the buffer, Neovim leaves the undo file of an earlier
  ---save where it is.
  for name, case in pairs({
    ["one value"] = { encrypt = "2VaultEncrypt" },
    ["one value after a whole Encrypt"] = { first = "VaultEncrypt", encrypt = "$VaultEncrypt" },
    ["the whole file, without 'undofile'"] = { encrypt = "VaultEncrypt", off = true },
    ["one value, which is undone"] = { encrypt = "2VaultEncrypt", undo = true, kept = true },
    ["one value, which is undone, beside a NUL byte"] = {
      line = "a: \0",
      encrypt = "2VaultEncrypt",
      undo = true,
      kept = true,
    },
    ["one value, with another file in its place"] = { encrypt = "2VaultEncrypt", other = "mine", kept = true },
  }) do
    tests["saving after Encrypt removes the old undo file: " .. name] = function()
      local dirs = persistence_dirs()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      H.new_file_buffer(dirs.base, "other.yml", { "other: file" })
      vim.cmd("silent normal! A_edited")
      vim.cmd("silent write")

      local buf, path = H.new_file_buffer(dirs.base, "vars.yml", { case.line or "a: 1", "api_key: " .. SECRET })
      vim.cmd("silent normal! 2GA_edited")
      vim.cmd("silent write")
      local undo_file = vim.fn.undofile(path)
      eq(H.grep_under(dirs.undo, SECRET), { undo_file }, "precondition: the save recorded the old text")
      if case.off then
        vim.bo[buf].undofile = false
      end

      local before = H.lines(buf)
      for _, command in ipairs({ case.first or case.encrypt, case.first and case.encrypt or nil }) do
        if command == "$VaultEncrypt" then
          vim.api.nvim_buf_set_lines(buf, -1, -1, false, { "---", "key: value" })
        end
        local tick = vim.b[buf].changedtick
        vim.cmd(command)
        H.wait_until(function()
          return vim.b[buf].changedtick ~= tick and H.text(buf):find("$ANSIBLE_VAULT", 1, true) ~= nil
        end)
        vim.wait(20)
      end
      if case.undo then
        vim.cmd("silent undo")
        eq(H.lines(buf), before)
      end
      vim.cmd("silent write " .. vim.fn.fnameescape(dirs.base .. "/copy.yml"))
      eq(vim.fn.filereadable(undo_file), 1, "saving a copy changes nothing for the file itself")
      if case.other then
        H.write_file(undo_file, case.other)
      end
      vim.cmd("silent write")
      eq(vim.fn.filereadable(undo_file), case.kept and 1 or 0)
      eq(vim.fn.filereadable(vim.fn.undofile(dirs.base .. "/other.yml")), 1, "undo files of others must stay")
    end
  end

  tests["U does not bring plaintext back after a decrypt and encrypt"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local buf = H.new_file_buffer(H.temp_dir(), "vault.yml", H.envelope("a: 1\napi_key: " .. SECRET .. "\n"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.text(buf):find(SECRET, 1, true) ~= nil
    end)
    vim.cmd("normal! 2GA_edited")
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf)
    end)
    local after = H.lines(buf)
    vim.cmd("silent! normal! U")
    eq(H.lines(buf), after)
  end

  ---A decrypt/encrypt round trip on a file that was never plaintext on disk.
  ---
  ---The buffer is an ordinary one again afterwards, persistent undo included, so
  ---the next `:w` writes out whatever undo state the plaintext left behind.
  tests["a decrypt then encrypt round trip must not write plaintext to the undo file"] = function()
    local dirs = persistence_dirs()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local buf, path = H.new_file_buffer(dirs.base, "vault.yml", H.envelope("api_key: " .. SECRET .. "\n"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.text(buf):find(SECRET, 1, true) ~= nil
    end)
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf)
    end)
    vim.cmd("silent write")
    yes(H.read_file(path):match("^%$ANSIBLE_VAULT;"), "precondition: only ciphertext was ever saved")
    assert_no_persisted_copy(dirs)
  end

  ---Abandoning a decrypt by reloading the file is the other way out of a managed
  ---buffer, and the undo state does not become harmless just because a read
  ---happened: `:edit!` records the reload as an undoable change, so the undo tree
  ---still holds the plaintext the reload replaced. Handing persistent undo back
  ---there puts that plaintext in the undo file on the next ordinary write.
  for _, variant in ipairs({ "reloaded", "file deleted" }) do
    local name = "abandoning a decrypt by reloading writes no plaintext to the undo file"
    tests[name .. " (" .. variant .. ")"] = function()
      local dirs = persistence_dirs()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local buf, path = H.new_file_buffer(dirs.base, "only.yml", H.envelope("api_key: " .. SECRET .. "\n"))
      vim.cmd("VaultDecrypt")
      H.wait_until(function()
        return H.text(buf):find(SECRET, 1, true) ~= nil
      end)

      if variant == "file deleted" then
        vim.fn.delete(path)
      end
      vim.cmd("silent! edit!")

      -- Discarding the undo tree must not make a freshly read buffer look edited.
      no(vim.bo[buf].modified, "clearing the undo history must leave 'modified' as the read left it")

      -- Every route back in time, not just `:undo`: 'undofile' is handed back
      -- here, so anything the undo state can still reach is also persistable.
      for _, back in ipairs({ "undo", "earlier 1f", "earlier 100", "normal! 10g-" }) do
        vim.cmd("silent! " .. back)
        no(H.text(buf):find(SECRET, 1, true) ~= nil, ":" .. back .. " must not bring the plaintext back")
      end
      vim.cmd("silent! later 999")
      vim.cmd("silent! redo")

      -- Real edits and real writes, which is when Neovim serialises undo state.
      vim.api.nvim_buf_set_lines(buf, -1, -1, false, { "6161" })
      pcall(vim.cmd, "silent write")
      vim.api.nvim_buf_set_lines(buf, 0, 1, false, { "changed: line" })
      pcall(vim.cmd, "silent write")
      vim.cmd("silent! preserve")
      assert_no_persisted_copy(dirs)
    end
  end

  ---Something that marks files read-only on read, as people do for generated or
  ---vendored trees, must not keep the plaintext one `:undo` away.
  tests["a reload into a 'nomodifiable' buffer leaves no plaintext to undo to"] = function()
    local dirs = persistence_dirs()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local buf = H.new_file_buffer(dirs.base, "nomod.yml", H.envelope("api_key: " .. SECRET .. "\nb: two\n"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.text(buf):find(SECRET, 1, true) ~= nil
    end)

    H.sabotage({ "BufReadPost", "BufNewFile" }, {
      buffer = buf,
      once = true,
      callback = function()
        vim.bo[buf].modifiable = false
      end,
    })
    vim.cmd("silent! edit!")
    no(vim.bo[buf].modifiable, "the setting is the user's and must stay")

    vim.bo[buf].modifiable = true
    vim.cmd("silent! undo")
    no(H.text(buf):find(SECRET, 1, true), ":undo must not bring the plaintext back")

    -- Real edits and real writes, which is when undo state would be serialised.
    vim.api.nvim_buf_set_lines(buf, -1, -1, false, { "6161" })
    vim.cmd("silent write")
    vim.api.nvim_buf_set_lines(buf, 0, 1, false, { "changed: line" })
    vim.cmd("silent write")
    vim.cmd("silent! preserve")
    assert_no_persisted_copy(dirs)
  end

  tests["a reload with automatic formatting on leaves the lines of the file alone"] = function()
    H.reset_config(H.create_fake_vault())
    local input = { "mode: dev", "count: 2" }
    vim.list_extend(input, H.inline(SECRET, "api_key:"))
    local buf = H.new_file_buffer(H.temp_dir(), "vars.yml", input)
    vim.cmd("3,5VaultDecrypt")
    H.wait_until(function()
      return H.text(buf):find(SECRET, 1, true) ~= nil
    end)
    vim.cmd("setlocal formatoptions+=a textwidth=78")
    vim.cmd("silent edit!")
    eq(H.lines(buf), input)
    no(vim.bo[buf].modified)
  end

  ---Plugins repeat read events for buffers that are already open.
  for _, events in ipairs({ { "BufNewFile" }, { "BufReadPre", "BufReadPost" } }) do
    tests["repeating " .. table.concat(events, " and ") .. " does not unprotect a decrypted buffer"] = function()
      H.reset_config(H.create_fake_vault())
      local buf = H.new_file_buffer(H.temp_dir(), "vault.yml", H.envelope("api_key: " .. SECRET .. "\n"))
      -- Twice, because the first reload is what could leave something behind.
      for _ = 1, 2 do
        vim.cmd("silent edit!")
        vim.cmd("VaultDecrypt")
        H.wait_until(function()
          return H.text(buf):find(SECRET, 1, true) ~= nil
        end)
      end
      for _, event in ipairs(events) do
        vim.cmd("silent doautocmd <nomodeline> " .. event)
      end
      H.assert_hardened(buf)
      vim.cmd("silent write")
      no(vim.bo[buf].modified, "the plugin must still own the write")
    end
  end

  --- Hardening that cannot be established at all ----------------------------

  ---Each of these sabotages one hardening step and checks the plugin gives up
  ---rather than continuing half-protected. The levers are deliberately crude —
  ---an `OptionSet` handler that puts an option back, or a buffer made
  ---'nomodifiable' — because the failures they stand in for (a hostile autocmd,
  ---a plugin fighting over buffer options) look exactly like this from inside.

  for option, value in pairs({ buftype = "nofile", swapfile = true }) do
    tests["a View whose guards cannot be installed shows nothing at all (" .. option .. ")"] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local source = H.new_file_buffer(H.temp_dir(), "vault.yml", H.envelope("api_key: " .. SECRET .. "\n"))
      local windows = #vim.api.nvim_list_wins()

      H.sabotage("OptionSet", {
        pattern = option,
        callback = function()
          pcall(function()
            vim.bo[option] = value
          end)
        end,
      })
      H.command_fails("VaultView")

      eq(#vim.api.nvim_list_wins(), windows, "no window may be opened for an unguarded view")
      for _, buf in ipairs(vim.api.nvim_list_bufs()) do
        if buf ~= source and vim.api.nvim_buf_is_loaded(buf) then
          no(H.text(buf):find(SECRET, 1, true) ~= nil, "no buffer may be left holding the viewed plaintext")
        end
      end
      yes(H.encrypted(source), "the source must be untouched")
    end
  end

  ---A buffer whose hardening will not take must not be given the plaintext at
  ---all: `'swapfile'` back on with a secret already in the buffer means Neovim
  ---writes a swap file straight away, without the user asking for anything.
  ---
  ---Both halves need a real swap directory and a non-zero 'updatecount', or
  ---headless Neovim never writes a swap file and the assertions cannot see the
  ---leak they exist for.
  tests["a buffer that cannot be hardened keeps its ciphertext"] = function()
    local dirs = persistence_dirs()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local buf, path = H.new_file_buffer(dirs.base, "vault.yml", H.envelope("api_key: " .. SECRET .. "\n"))
    local before = H.read_file(path)

    -- Hardening cannot be established at all.
    H.sabotage("OptionSet", {
      pattern = "swapfile",
      callback = function()
        pcall(function()
          vim.bo.swapfile = true
        end)
      end,
    })
    H.command_fails("VaultDecrypt")

    yes(H.encrypted(buf), "the decrypted content must not be put in a buffer that cannot hold it safely")
    no(H.text(buf):find(SECRET, 1, true) ~= nil)
    eq(H.read_file(path), before)
    vim.cmd("silent! preserve")
    assert_no_persisted_copy(dirs)
    vim.cmd("doautocmd SafeState")
    yes(vim.fn.swapname(buf) ~= "", "crash recovery must still work for the ciphertext")
  end

  tests["inline Decrypt does not insert plaintext when protection fails"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local input = { "before: keep" }
    vim.list_extend(input, H.inline(SECRET, "api_key:"))
    table.insert(input, "after: keep")
    local buf, path = H.new_file_buffer(fake.dir, "inline.yml", input)
    local disk = H.read_file(path)
    local plaintext_seen = false
    vim.api.nvim_buf_attach(buf, false, {
      on_lines = function()
        plaintext_seen = plaintext_seen or H.text(buf):find(SECRET, 1, true) ~= nil
      end,
    })
    local secure = require("ansible-vault.secure")
    local protect = secure.protect
    H.patch(secure, "protect", function()
      return false
    end)
    H.command_fails("2,4VaultDecrypt")
    no(plaintext_seen, "not even a transient change may expose plaintext after protect returns false")
    eq(H.lines(buf), input)
    eq(H.read_file(path), disk)
    no(vim.bo[buf].modified)

    secure.protect = protect
    vim.cmd("2,4VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[2] == "api_key: " .. SECRET
    end)
    eq(H.lines(buf), { "before: keep", "api_key: " .. SECRET, "after: keep" })
    H.assert_hardened(buf)
    eq(H.read_file(path), disk, "a successful retry still leaves saving to the user")
  end

  tests["a buffer that cannot be secured is not left half managed"] = function()
    local dirs = persistence_dirs()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local buf, path = H.new_file_buffer(dirs.base, "vault.yml", H.envelope("api_key: " .. SECRET .. "\n"))
    local before = H.read_file(path)

    -- Sabotage 'buftype', not 'swapfile': hardening then succeeds and the
    -- plaintext does land, so this exercises the dangerous path where the
    -- *session* is what fails to install.
    H.sabotage("OptionSet", {
      pattern = "buftype",
      callback = function()
        pcall(function()
          vim.bo.buftype = ""
        end)
      end,
    })
    H.command_fails("VaultDecrypt")
    yes(H.notification_contains("could not be secured"), H.notification_text())
    yes(H.text(buf):find(SECRET, 1, true) ~= nil, "precondition: the plaintext did land in the buffer")

    eq(vim.bo[buf].buftype, "", "a failed setup must not leave an unusable managed buffer")

    -- The part that matters: failing to secure a buffer is no reason to unsecure
    -- it. Putting 'swapfile' back here would persist the secret immediately.
    no(vim.bo[buf].swapfile, "'swapfile' must stay off while the buffer holds plaintext")
    no(vim.bo[buf].undofile, "'undofile' must stay off too")
    eq(vim.fn.swapname(buf), "", "no swap file may exist for it")
    vim.cmd("silent! preserve")
    assert_no_persisted_copy(dirs)
    eq(H.read_file(path), before)

    -- A stale write handler would swallow or refuse this intentional save.
    vim.cmd("silent write")
    eq(H.read_file(path), "api_key: " .. SECRET .. "\n")
    no(vim.bo[buf].modified)
    assert_no_persisted_copy(dirs)

    -- Nor may a failed setup strand the buffer for later operations/writers.
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf)
    end)
    local partial = dirs.base .. "/ciphertext-header"
    vim.cmd("silent 1write " .. vim.fn.fnameescape(partial))
    yes(H.read_file(partial):match("^%$ANSIBLE_VAULT;"))
  end

  for _, command in ipairs({ "VaultCreate", "VaultEdit" }) do
    tests[command .. " opens nothing when the buffer cannot be secured"] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local dir = H.temp_dir()
      local source, path = H.new_file_buffer(dir, "vault.yml", H.envelope("api_key: " .. SECRET .. "\n"))
      local before = H.read_file(path)

      H.sabotage("OptionSet", {
        pattern = "swapfile",
        callback = function()
          pcall(function()
            vim.bo.swapfile = true
          end)
        end,
      })
      H.command_fails(command == "VaultCreate" and ("VaultCreate " .. vim.fn.fnameescape(dir .. "/new.yml")) or command)

      for _, buf in ipairs(vim.api.nvim_list_bufs()) do
        if buf ~= source and vim.api.nvim_buf_is_loaded(buf) then
          no(H.text(buf):find(SECRET, 1, true) ~= nil, "no unprotected buffer may hold the plaintext")
        end
      end
      eq(vim.fn.filereadable(dir .. "/new.yml"), 0, "nothing may be created on disk")
      eq(H.read_file(path), before)
    end
  end

  ---Setting the filetype runs the user's own configuration for it.
  for _, command in ipairs({ "VaultCreate", "VaultEdit" }) do
    local function open_with(setting)
      local dirs = persistence_dirs()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local source = H.new_file_buffer(dirs.base, "vault.yml", H.envelope("api_key: " .. SECRET .. "\n"))
      vim.bo[source].filetype = "yaml"
      H.sabotage("FileType", { pattern = "yaml", callback = setting })
      return dirs, source, command == "VaultCreate" and ("VaultCreate " .. dirs.base .. "/new.yml") or command
    end

    tests[command .. " stays protected from a filetype autocmd"] = function()
      local dirs, source, open = open_with(function()
        vim.cmd("setlocal swapfile undofile buftype=")
      end)
      local scratch = H.open_scratch(open, source)
      H.assert_hardened(scratch)
      eq(vim.bo[scratch].buftype, "acwrite")
      eq(vim.bo[scratch].filetype, "yaml")
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "api_key: " .. SECRET })
      vim.cmd("silent! preserve")
      assert_no_persisted_copy(dirs)

      vim.cmd("silent write")
      H.wait_until(function()
        return not vim.api.nvim_buf_is_valid(scratch)
      end, "the session must still be able to save")
      eq(H.grep_under(dirs.base, SECRET), {})
    end

    tests[command .. " opens nothing when a filetype autocmd will not leave it protected"] = function()
      local dirs, source, open = open_with(function()
        vim.cmd("setlocal swapfile")
        H.sabotage("OptionSet", {
          pattern = "swapfile",
          callback = function()
            vim.bo.swapfile = true
          end,
        })
      end)
      H.command_fails(open)
      yes(H.notification_contains("could not be secured"), H.notification_text())
      eq(vim.api.nvim_get_current_buf(), source)
      for _, buf in ipairs(vim.api.nvim_list_bufs()) do
        no(vim.api.nvim_buf_get_name(buf):find("ansible-vault://", 1, true) ~= nil, "nothing may be left open")
      end
      assert_no_persisted_copy(dirs)
    end
  end

  ---Settings that run each time a buffer is shown turn these options on again long
  ---after they were checked. In another Neovim, because one that runs a script
  ---never waits for input, which is when it writes swap files. It can wait at a prompt
  ---as well, right after the command that showed the buffer.
  for name, case in pairs({
    ["a decrypted file"] = { open = "VaultDecrypt" },
    ["a View"] = { open = "VaultView", scratch = true },
    ["an Edit"] = { open = "VaultEdit", scratch = true },
    ["a Create"] = { open = "VaultCreate new.yml", scratch = true, input = { "ordinary: file" } },
    ["a file with a value encrypted"] = { open = "1VaultEncrypt", input = { "api_key: " .. SECRET }, write = true },
  }) do
    tests[name .. " stays out of swap and undo files when settings turn them on"] = function()
      local fake = H.create_fake_vault()
      local config = H.reset_config(fake)
      local dirs = persistence_dirs()
      local text = "api_key: " .. SECRET
      local path = dirs.base .. "/vault.yml"
      H.write_file(path, table.concat(case.input or H.envelope(text .. "\n"), "\n") .. "\n")

      local job = vim.fn.jobstart(
        { vim.v.progpath, "--embed", "--headless", "-u", "NONE", "-i", "NONE" },
        { rpc = true }
      )
      local ok, err = pcall(
        vim.rpcrequest,
        job,
        "nvim_exec_lua",
        [[
          local root, config, dirs, path, case, text = ...
          vim.opt.runtimepath:prepend(root)
          vim.cmd("runtime plugin/ansible-vault.lua")
          require("ansible-vault").setup(config)
          vim.cmd.cd(dirs.base)
          vim.o.hidden, vim.o.updatecount, vim.o.updatetime = true, 200, 50
          vim.o.directory, vim.o.undodir = dirs.swap .. "//", dirs.undo
          vim.cmd("autocmd FileType,BufEnter,WinEnter,BufWinEnter * setlocal swapfile undofile")

          vim.cmd("silent edit " .. path)
          vim.bo.filetype = "yaml"
          local before = vim.b.changedtick
          local source = vim.api.nvim_get_current_buf()
          vim.cmd("silent " .. case.open)
          assert(vim.wait(5000, function()
            if case.scratch then
              return vim.api.nvim_get_current_buf() ~= source
            end
            return vim.b.changedtick ~= before
          end, 10))
          if case.open:find("Create") then
            vim.api.nvim_buf_set_lines(0, 0, -1, false, { text })
          end
          return vim.api.nvim_get_current_buf()
        ]],
        { H.root, config, dirs, path, case, text }
      )
      local secret_buf = err
      -- Neovim writes all swap files at once, so the ordinary one shows that it did.
      local function assert_only_ordinary(needle)
        H.wait_until(function()
          -- A swap file that is removed again can go away while this reads it.
          local read, files = pcall(H.grep_under, dirs.swap, needle)
          return read and #files > 0
        end, "the other Neovim wrote no swap file")
        assert_no_persisted_copy(dirs)
      end
      ok, err = pcall(function()
        yes(ok, err)
        local show = "new ordinary.txt | call setline(1, 'at a prompt') | buffer %d | call getchar()"
        vim.rpcrequest(job, "nvim_input", ":" .. show:format(secret_buf) .. "<CR>")
        assert_only_ordinary("at a prompt")
        vim.rpcrequest(job, "nvim_input", "x")

        vim.rpcrequest(
          job,
          "nvim_exec_lua",
          [[
            vim.cmd("setlocal swapfile undofile")
            assert(vim.bo.swapfile and vim.bo.undofile, "precondition: the options are on")
            vim.api.nvim_buf_set_lines(vim.fn.bufnr("ordinary.txt"), 0, -1, false, { "any time" })
          ]],
          {}
        )
        if case.write then
          vim.rpcrequest(job, "nvim_command", "silent write")
        end
        assert_only_ordinary("any time")
      end)
      vim.fn.jobstop(job)
      yes(ok, err)
    end
  end

  ---Encrypting one value replaces plaintext, so that plaintext becomes undo
  ---history. The buffer's 'undofile' is off until a reload, which is what keeps
  ---it off disk — but the history itself is kept, because `:undo` bringing back
  ---the value you just encrypted is what people expect, and it never leaves
  ---memory.
  tests["range Encrypt keeps its undo in memory and off disk"] = function()
    local dirs = persistence_dirs()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local input = { "api_key: " .. SECRET, "other: keep" }
    local buf, path = H.new_file_buffer(dirs.base, "vars.yml", input)
    yes(vim.bo[buf].undofile, "precondition: an ordinary file buffer has persistent undo on")

    vim.cmd("1VaultEncrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "api_key: !vault |"
    end)

    no(vim.bo[buf].undofile, "the buffer that held the value keeps persistent undo off")
    vim.cmd("silent write")
    yes(H.read_file(path):find("!vault", 1, true) ~= nil)
    assert_no_persisted_copy(dirs)

    -- Undo is deliberately still usable, in memory only.
    vim.cmd("silent! undo")
    eq(H.lines(buf), input, ":undo must still bring the value back for the user")
    vim.cmd("silent! preserve")
    assert_no_persisted_copy(dirs)

    -- Reading the file again is what takes the value out of memory.
    vim.cmd("silent edit!")
    yes(vim.fn.swapname(buf) ~= "" and vim.bo[buf].undofile, "crash recovery and persistent undo must return")
    vim.cmd("silent! undo")
    vim.api.nvim_buf_set_lines(buf, -1, -1, false, { "more: text" })
    vim.cmd("silent write")
    vim.cmd("silent! preserve")
    assert_no_persisted_copy(dirs)
  end

  tests["in-place encryption keeps undo usable for later edits"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local buf = H.new_file_buffer(H.temp_dir(), "vault.yml", H.envelope("api_key: " .. SECRET .. "\n"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.text(buf):find(SECRET, 1, true) ~= nil
    end)
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf)
    end)

    -- Losing cross-session undo for a buffer that held a secret is the accepted
    -- cost; losing undo altogether is not.
    local before = #H.lines(buf)
    vim.api.nvim_buf_set_lines(buf, -1, -1, false, { "6161" })
    vim.cmd("silent! undo")
    eq(#H.lines(buf), before, "undo must still work for edits made after the encryption")
  end

  tests["protecting one buffer does not disable undo files for other buffers"] = function()
    local dirs = persistence_dirs()
    local fake = H.create_fake_vault()
    H.reset_config(fake)

    -- A managed buffer is open and decrypted the whole time.
    local managed = H.new_file_buffer(dirs.base, "vault.yml", H.envelope("api_key: " .. SECRET .. "\n"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.text(managed):find(SECRET, 1, true) ~= nil
    end)

    local path = dirs.base .. "/ordinary.txt"
    H.write_file(path, "line one\nline two\n")
    local other = H.open_file(path)
    yes(vim.bo[other].undofile, "an unrelated buffer must keep its own 'undofile'")
    yes(vim.bo[other].swapfile, "and its own 'swapfile'")
    eq(vim.bo[other].buftype, "")
    vim.api.nvim_buf_set_lines(other, 0, 1, false, { "line one edited" })
    vim.cmd("silent write")

    local wrote_undo = false
    for _, file in ipairs(H.files_under(dirs.undo)) do
      wrote_undo = wrote_undo or file:find("ordinary", 1, true) ~= nil
    end
    yes(wrote_undo, "the fix must not stop ordinary files getting undo files")
    assert_no_persisted_copy(dirs)
  end

  tests["reopening a file in a fresh buffer gets persistent undo back"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local dir = H.temp_dir()
    vim.o.undofile = true
    local buf, path = H.new_file_buffer(dir, "vault.yml", H.envelope("api_key: " .. SECRET .. "\n"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.text(buf):find(SECRET, 1, true) ~= nil
    end)
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf)
    end)

    vim.cmd("silent write")
    pcall(vim.api.nvim_buf_delete, buf, { force = true })
    local reopened = H.open_file(path)
    yes(vim.bo[reopened].undofile, "a fresh buffer on the same file is an ordinary buffer again")
  end

  --- Writes that would go around the plugin's writer --------------------------

  ---`acwrite` routes `:w`, `:w {path}` and `:saveas` through `BufWriteCmd`, but it
  ---does not cover a partial-range write or an append: `:1w {file}` raises
  ---`FileWriteCmd` and `:w >> {file}` raises `FileAppendCmd`. With no handler,
  ---Neovim writes those lines itself — unencrypted, non-atomically, and with the
  ---umask's permissions instead of 0600.
  local escapes = {
    { "partial write", "1write" },
    { "partial range write", "1,2write" },
    { "partial write with bang", "1write!", existing = true },
    { "append", "write >>", existing = true },
    { "partial append", "1write >>", existing = true },
  }

  local function managed_buffer(kind, dir)
    if kind == "Create buffer" then
      vim.cmd("VaultCreate " .. vim.fn.fnameescape(dir .. "/created.yml"))
      local buf = vim.api.nvim_get_current_buf()
      vim.api.nvim_buf_set_lines(buf, 0, -1, false, { "a: " .. SECRET, "b: two", "c: three" })
      return buf
    end
    local source = H.new_file_buffer(dir, "vault.yml", H.envelope("a: " .. SECRET .. "\nb: two\nc: three\n"))
    if kind == "decrypted" then
      vim.cmd("VaultDecrypt")
      H.wait_until(function()
        return H.text(source):find(SECRET, 1, true) ~= nil
      end)
      return source
    end
    return H.open_scratch(kind == "View float" and "VaultView" or "VaultEdit", source)
  end

  for _, kind in ipairs({ "decrypted", "Edit scratch", "Create buffer", "View float" }) do
    for _, escape in ipairs(escapes) do
      tests[("a %s refuses a %s"):format(kind, escape[1])] = function()
        local fake = H.create_fake_vault()
        H.reset_config(fake)
        local dir = H.temp_dir()
        local buf = managed_buffer(kind, dir)
        if kind == "View float" then
          no(vim.bo[buf].modifiable, "precondition: View opened a read-only buffer")
          yes(vim.api.nvim_win_get_config(0).relative ~= "", "precondition: View opened a float")
        end
        yes(H.text(buf):find(SECRET, 1, true) ~= nil, "precondition: the buffer holds the plaintext")

        local target = dir .. "/escaped"
        -- An existing file blocks ordinary partial writes with E13, but
        -- appends need an existing target and :write! can overwrite one.
        if escape.existing then
          H.write_file(target, "pre-existing\n")
        end
        H.write_fails(("silent %s %s"):format(escape[2], vim.fn.fnameescape(target)))
        if escape.existing then
          eq(H.read_file(target), "pre-existing\n", "not one byte of plaintext may reach the target")
        else
          eq(vim.fn.getftype(target), "", "a refused write must not create a file")
        end
      end
    end
  end

  tests["a released buffer is an ordinary buffer for partial writes again"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local dir = H.temp_dir()
    local buf = H.new_file_buffer(dir, "vault.yml", H.envelope("a: " .. SECRET .. "\nb: two\n"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.text(buf):find(SECRET, 1, true) ~= nil
    end)
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf)
    end)

    -- The buffer is ciphertext and no longer managed, so refusing its writes
    -- would be the fix overreaching.
    local target = dir .. "/part"
    vim.cmd("silent 1write " .. vim.fn.fnameescape(target))
    yes(H.read_file(target):match("^%$ANSIBLE_VAULT;"), "a partial write of ciphertext is the user's business")
  end

  tests["partial writes from unrelated buffers keep working"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local dir = H.temp_dir()

    -- Registered per buffer, so a managed buffer being open must not change what
    -- any other buffer can do.
    local managed = H.new_file_buffer(dir, "vault.yml", H.envelope("a: " .. SECRET .. "\nb: two\n"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.text(managed):find(SECRET, 1, true) ~= nil
    end)

    H.new_buffer({ "ordinary: one", "ordinary: two", "ordinary: three" })
    local partial = dir .. "/u_partial"
    vim.cmd("silent 1write " .. vim.fn.fnameescape(partial))
    eq(H.read_file(partial), "ordinary: one\n")

    local appended = dir .. "/u_append"
    H.write_file(appended, "first\n")
    vim.cmd("silent 1write >> " .. vim.fn.fnameescape(appended))
    eq(H.read_file(appended), "first\nordinary: one\n")

    local whole = dir .. "/u_whole"
    vim.cmd("silent write " .. vim.fn.fnameescape(whole))
    eq(H.read_file(whole), "ordinary: one\nordinary: two\nordinary: three\n")
  end

  tests["a whole-buffer save of decrypted content still works and is owner-only"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local dir = H.temp_dir()
    local buf = H.new_file_buffer(dir, "vault.yml", H.envelope("a: " .. SECRET .. "\nb: two\nc: three\n"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.text(buf):find(SECRET, 1, true) ~= nil
    end)

    -- Refusing partial writes must not get in the way of the explicit save the
    -- whole command exists for.
    for _, command in ipairs({ "write", "%write" }) do
      local target = dir .. "/asked-for-" .. command:gsub("%%", "pct")
      vim.cmd(("silent %s %s"):format(command, vim.fn.fnameescape(target)))
      yes(H.read_file(target):find(SECRET, 1, true) ~= nil, command .. " is the explicit save the user asked for")
      eq(vim.fn.getfperm(target), "rw-------", command .. " must go through the plugin's 0600 atomic write")
    end
  end

  local function shared_vault(mode)
    H.reset_config(H.create_fake_vault())
    local buf, path = H.new_file_buffer(H.temp_dir(), "vault.yml", H.envelope("plain: shared\n"))
    assert(vim.uv.fs_chmod(path, mode or 432)) -- 0660 by default
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return not H.encrypted(buf)
    end)
    return buf, path
  end

  tests["saving a shared vault preserves group write access despite the umask"] = function()
    local _, path = shared_vault()
    local before = vim.uv.fs_stat(path)
    vim.cmd("silent write")
    eq(H.read_file(path), "plain: shared\n")
    eq(vim.fn.getfperm(path), "rw-rw----")
    local after = vim.uv.fs_stat(path)
    eq(after.uid, before.uid)
    eq(after.gid, before.gid)
  end

  tests["saving a shared vault never gives a different group access to plaintext"] = function()
    local _, path = shared_vault()
    -- Model a file belonging to a group we cannot join, even on single-group CI hosts.
    local stat = vim.uv.fs_stat
    H.patch(vim.uv, "fs_stat", function(name)
      local info = stat(name)
      if name == path then
        info.gid = info.gid + 1
      end
      return info
    end)
    H.patch(vim.uv, "fs_fchown", function()
      return nil, "EPERM"
    end)
    vim.cmd("silent write")
    eq(H.read_file(path), "plain: shared\n")
    eq(vim.fn.getfperm(path), "rw-------")
  end

  tests["a filesystem without chmod can create a vault and a decrypted copy"] = function()
    H.reset_config(H.create_fake_vault())
    local dir = H.temp_dir()
    local path, copy = dir .. "/vault.yml", dir .. "/plain.yml"
    -- Some mounts report 0777 regardless of the mode requested at creation.
    local stat = vim.uv.fs_fstat
    H.patch(vim.uv, "fs_fstat", function(fd)
      local info = stat(fd)
      info.mode = 511
      return info
    end)
    H.patch(vim.uv, "fs_fchmod", function()
      return nil, "EPERM"
    end)

    local scratch = H.open_scratch("VaultCreate " .. vim.fn.fnameescape(path))
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: created" })
    vim.cmd("silent write")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(scratch)
    end)
    local ciphertext = H.read_file(path)
    yes(ciphertext:match("^%$ANSIBLE_VAULT;"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.text(0) == "plain: created"
    end)
    vim.cmd("silent write " .. vim.fn.fnameescape(copy))
    eq(H.read_file(copy), "plain: created\n")
    eq(H.read_file(path), ciphertext)
  end

  tests["a filesystem without chmod can save when permissions already match"] = function()
    local buf, path = shared_vault(384) -- 0600
    H.patch(vim.uv, "fs_fchmod", function()
      return nil, "EPERM"
    end)
    vim.cmd("silent write")
    eq(H.read_file(path), "plain: shared\n")
    eq(vim.fn.getfperm(path), "rw-------")
    no(vim.bo[buf].modified)
  end

  tests["saving a shared vault fails safely if permissions cannot be set"] = function()
    local buf, path = shared_vault()
    local before = H.read_file(path)
    H.patch(vim.uv, "fs_fchmod", function()
      return nil, "EPERM"
    end)
    local message = H.write_fails()
    yes(message:find("EPERM", 1, true), message)
    eq(H.read_file(path), before)
    eq(vim.fn.readdir(vim.fn.fnamemodify(path, ":h")), { "vault.yml" })
    yes(vim.bo[buf].modified)
  end

  for _, operation in ipairs({ "fs_fsync", "fs_close" }) do
    tests["a late write error from " .. operation .. " keeps the original vault"] = function()
      H.reset_config(H.create_fake_vault())
      local dir = H.temp_dir()
      local buf, path = H.new_file_buffer(dir, "vault.yml", H.envelope("plain: mine\n"))
      local before = H.read_file(path)
      vim.cmd("VaultDecrypt")
      H.wait_until(function()
        return not H.encrypted(buf)
      end)

      local original = vim.uv[operation]
      H.patch(vim.uv, operation, function(fd)
        original(fd)
        return nil, "ENOSPC"
      end)
      local message = H.write_fails()
      yes(message:find("ENOSPC", 1, true), message)
      eq(H.read_file(path), before)
      eq(vim.fn.readdir(dir), { "vault.yml" }, "no temporary plaintext may remain")
      yes(vim.bo[buf].modified)
    end
  end

  for _, code in ipairs({ "ENOTSUP", "EINVAL" }) do
    tests["unsupported fsync (" .. code .. ") still saves without a directory warning"] = function()
      H.reset_config(H.create_fake_vault())
      local buf, path = H.new_file_buffer(H.temp_dir(), "vault.yml", H.envelope("plain: mine\n"))
      vim.cmd("VaultDecrypt")
      H.wait_until(function()
        return not H.encrypted(buf)
      end)
      H.patch(vim.uv, "fs_fsync", function()
        return nil, code .. ": unsupported", code
      end)
      vim.cmd("silent write")
      eq(H.read_file(path), "plain: mine\n")
      no(vim.bo[buf].modified)
      no(H.notified_error(), H.notification_text())
    end
  end

  tests["a late write error syncing the directory warns after the save"] = function()
    H.reset_config(H.create_fake_vault())
    local buf, path = H.new_file_buffer(H.temp_dir(), "vault.yml", H.envelope("plain: mine\n"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return not H.encrypted(buf)
    end)
    local sync = vim.uv.fs_fsync
    H.patch(vim.uv, "fs_fsync", function(fd)
      if vim.uv.fs_fstat(fd).type == "directory" then
        return nil, "EIO"
      end
      return sync(fd)
    end)
    vim.cmd("silent write")
    eq(H.read_file(path), "plain: mine\n")
    no(vim.bo[buf].modified)
    yes(H.notified_error() and H.notification_contains("EIO"), H.notification_text())
  end

  tests["a vault with the longest possible file name can be saved"] = function()
    H.reset_config(H.create_fake_vault())
    local buf, path = H.new_file_buffer(H.temp_dir(), ("x"):rep(255), H.envelope("plain: mine\n"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return not H.encrypted(buf)
    end)
    vim.cmd("silent write")
    eq(H.read_file(path), "plain: mine\n")
  end

  tests["the View float refuses every form of write"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local dir = H.temp_dir()
    local source = H.new_file_buffer(dir, "vault.yml", H.envelope("api_key: " .. SECRET .. "\n"))
    local view = H.open_scratch("VaultView", source)
    yes(H.text(view):find(SECRET, 1, true) ~= nil, "precondition: the float holds the decrypted value")

    local target = dir .. "/viewed"
    for _, command in ipairs({ "write", "write!", "saveas", "saveas!", "%write", "1write", "write >>" }) do
      H.write_fails(("silent %s %s"):format(command, vim.fn.fnameescape(target)))
      eq(vim.fn.filereadable(target), 0, ":" .. command .. " must not put the viewed plaintext on disk")
    end
    -- With no file name of its own there is nothing for a bare `:w` to write to
    -- either.
    H.write_fails("silent write")
    eq(H.files_under(dir), { dir .. "/vault.yml" }, "viewing must create no file at all")
  end

  --- Writes the user did not type --------------------------------------------

  ---Neovim saves the buffer by itself with these options on. That is the user's
  ---setting, so nothing is refused, but `:w` is no longer the only way the
  ---plaintext reaches the file.
  for _, option in ipairs({ "autowrite", "autowriteall" }) do
    for _, scope in ipairs({ "whole", "inline" }) do
      tests[scope .. " Decrypt says that '" .. option .. "' can save the plaintext"] = function()
        local fake = H.create_fake_vault()
        H.reset_config(fake)
        local input = scope == "whole" and H.envelope("api_key: " .. SECRET .. "\n") or H.inline(SECRET, "api_key:")

        local buf = H.new_file_buffer(fake.dir, "quiet.yml", input)
        vim.cmd("VaultDecrypt")
        H.wait_until(function()
          return H.notification_contains(":w saves it as plaintext")
        end)
        no(H.notification_contains("autowrite"), "nothing to warn about while the option is off")
        vim.bo[buf].modified = false

        vim.o[option] = true
        local path
        buf, path = H.new_file_buffer(fake.dir, "vault.yml", input)
        vim.cmd("VaultDecrypt")
        H.wait_until(function()
          return H.notification_contains("'" .. option .. "'")
        end, "the option must be named in the message")

        vim.api.nvim_buf_set_lines(buf, -1, -1, false, { "more: text" })
        vim.cmd("silent !true")
        eq(H.read_file(path), H.text(buf) .. "\n", "the user's own option must keep working")
      end
    end
  end

  ---The save after an encryption is an ordinary one, so Neovim backs up the plaintext
  ---file it replaces. That is the user's setting as well.
  for option, setting in pairs({ backup = "set backup", patchmode = "set patchmode=.orig" }) do
    for _, scope in ipairs({ "whole", "range" }) do
      tests[scope .. " Encrypt says that '" .. option .. "' can keep the plaintext"] = function()
        local dirs = persistence_dirs()
        H.reset_config(H.create_fake_vault())
        vim.o.backupskip = ""
        local encrypt = scope == "whole" and "VaultEncrypt" or "1VaultEncrypt"
        local function encrypt_file(name, lines)
          H.clear_notifications()
          local buf = H.new_file_buffer(dirs.base, name, lines)
          if H.encrypted(buf) then
            vim.cmd("VaultDecrypt")
            H.wait_until(function()
              return not H.encrypted(buf)
            end)
          end
          vim.cmd(encrypt)
          H.wait_until(function()
            return H.notification_contains("encrypted successfully")
          end)
          vim.cmd("silent write")
        end

        encrypt_file("quiet.yml", { "api_key: ordinary" })
        no(H.notified_error(), "nothing to warn about while the option is off")
        vim.cmd(setting)
        encrypt_file("vault.yml", H.envelope("api_key: " .. SECRET .. "\n"))
        no(H.notified_error(), "the file on disk was encrypted already")
        eq(H.grep_under(dirs.backup, SECRET), {})

        encrypt_file("vars.yml", { "api_key: " .. SECRET })
        yes(H.notification_contains("'" .. option .. "'"), H.notification_text())
        eq(#H.grep_under(dirs.base, SECRET), 1, "the user's own option must keep working")
      end
    end
  end

  ---The buffer still holds the user's own unencrypted file then, so losing its
  ---crash recovery and undo file would be a cost with nothing gained.
  for _, scope in ipairs({ "whole", "range" }) do
    tests["an Encrypt that cannot change the buffer keeps its swap and undo files (" .. scope .. ")"] = function()
      local dirs = persistence_dirs()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local buf = H.new_file_buffer(dirs.base, "plain.yml", { "api_key: " .. SECRET })
      vim.bo[buf].modifiable = false
      vim.cmd(scope == "range" and "1VaultEncrypt" or "VaultEncrypt")
      H.wait_until(function()
        return H.notification_contains("Failed to update")
      end)
      eq(H.lines(buf), { "api_key: " .. SECRET })
      yes(vim.fn.swapname(buf) ~= "", "crash recovery must still work")
      yes(vim.bo[buf].undofile, "persistent undo must still work")
    end

    tests["a decrypted buffer stays protected when Encrypt cannot change it (" .. scope .. ")"] = function()
      local dirs = persistence_dirs()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local buf = H.new_file_buffer(dirs.base, "vault.yml", H.envelope("api_key: " .. SECRET .. "\n"))
      vim.cmd("VaultDecrypt")
      H.wait_until(function()
        return H.text(buf):find(SECRET, 1, true) ~= nil
      end)
      vim.bo[buf].modifiable = false
      vim.cmd(scope == "range" and "1VaultEncrypt" or "VaultEncrypt")
      H.wait_until(function()
        return H.notification_contains("Failed to update")
      end)
      H.assert_hardened(buf)
    end
  end

  --- When protection may be dropped ----------------------------------------

  ---Neovim reuses the memory behind a buffer without wiping it, so a swap file
  ---created after the encryption still carries pieces of the text it replaced.
  for name, input in pairs({
    ["plaintext file"] = { lines = 60 },
    ["decrypted file"] = { lines = 500, decrypt = true },
  }) do
    tests["whole Encrypt keeps old plaintext out of the swap file (" .. name .. ")"] = function()
      local dirs = persistence_dirs()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local lines = {}
      for i = 1, input.lines do
        lines[i] = ("key_%03d: %s"):format(i, SECRET)
      end
      local text = table.concat(lines, "\n") .. "\n"
      local buf = H.new_file_buffer(dirs.base, "vault.yml", input.decrypt and H.envelope(text) or lines)
      if input.decrypt then
        vim.cmd("VaultDecrypt")
        H.wait_until(function()
          return H.text(buf):find(SECRET, 1, true) ~= nil
        end)
        vim.api.nvim_buf_set_lines(buf, 0, -1, false, { "short: 1" })
      end

      vim.cmd("VaultEncrypt")
      H.wait_until(function()
        return H.encrypted(buf)
      end)
      -- Lazy-loading plugins replay this event without reading anything.
      vim.cmd("silent doautocmd <nomodeline> BufReadPost")
      vim.cmd("silent! preserve")
      assert_no_persisted_copy(dirs)
      vim.cmd("silent write")
      vim.cmd("silent! preserve")
      assert_no_persisted_copy(dirs)

      vim.cmd("silent edit!")
      yes(vim.fn.swapname(buf) ~= "", "crash recovery must return once the file has been read again")
      vim.api.nvim_buf_set_lines(buf, -1, -1, false, { "6161" })
      vim.cmd("silent! preserve")
      assert_no_persisted_copy(dirs)
    end
  end

  tests["whole Encrypt restores normal write behaviour but range Encrypt does not"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local buf = H.new_file_buffer(H.temp_dir(), "vault.yml", H.envelope("api_key: " .. SECRET .. "\n"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.text(buf):find(SECRET, 1, true) ~= nil
    end)
    eq(vim.bo[buf].buftype, "acwrite")
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf)
    end)
    eq(vim.bo[buf].buftype, "", "the whole buffer is ciphertext again, so writes are ordinary again")
    vim.cmd("silent write")
    vim.cmd("silent edit!")
    yes(vim.bo[buf].swapfile, "'swapfile' comes back once the file has been read again")
  end

  tests["encrypting one value does not release a buffer that still holds plaintext"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local input = H.inline(SECRET, "api_key:")
    table.insert(input, "other: " .. SECRET .. "-two")
    local buf = H.new_file_buffer(H.temp_dir(), "vars.yml", input)
    vim.cmd("1,3VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "api_key: " .. SECRET
    end)
    eq(vim.bo[buf].buftype, "acwrite")

    vim.cmd("1VaultEncrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "api_key: !vault |"
    end)
    eq(vim.bo[buf].buftype, "acwrite", "one value being encrypted proves nothing about the rest of the buffer")
    H.assert_hardened(buf)
  end

  ---A decrypted buffer is released only once a read has replaced the plaintext.
  ---
  ---`BufUnload` fires while the plaintext is still in the buffer, so restoring
  ---'swapfile' there would write the secret out on the way past.
  tests["reloading a decrypted buffer restores protection only after the read"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local dir = H.temp_dir()
    local buf = H.new_file_buffer(dir, "vault.yml", H.envelope("api_key: " .. SECRET .. "\n"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.text(buf):find(SECRET, 1, true) ~= nil
    end)
    eq(vim.bo[buf].buftype, "acwrite")

    vim.cmd("silent! edit!")
    yes(H.encrypted(buf), "the reload should bring the ciphertext back")
    eq(vim.bo[buf].buftype, "", "normal write behaviour returns once the plaintext is gone")
    yes(vim.bo[buf].swapfile)
    eq(H.grep_under(dir, SECRET), {}, "the round trip must leave no plaintext beside the file")
  end

  tests["re-editing a decrypted buffer whose file was deleted still releases it"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local buf, path = H.new_file_buffer(H.temp_dir(), "vault.yml", H.envelope("api_key: " .. SECRET .. "\n"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.text(buf):find(SECRET, 1, true) ~= nil
    end)
    vim.fn.delete(path)
    vim.cmd("silent! edit!")
    -- Only `BufNewFile` fires for a file that is no longer there, and the buffer
    -- is just as empty as after a successful read, so it is released.
    eq(H.lines(buf), { "" }, "the plaintext is gone either way")
    eq(vim.bo[buf].buftype, "")
  end

  tests["a read that truly fails leaves the buffer fail closed"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local buf, path = H.new_file_buffer(H.temp_dir(), "vault.yml", H.envelope("api_key: " .. SECRET .. "\n"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.text(buf):find(SECRET, 1, true) ~= nil
    end)

    -- Neither BufReadPost nor BufNewFile can fire for this, so the hardened
    -- options stay and the write path has no owner left.
    vim.fn.delete(path)
    vim.fn.mkdir(path, "p")
    pcall(vim.cmd, "silent! edit!")
    eq(vim.bo[buf].buftype, "acwrite", "a failed read must leave the buffer protected")
    no(vim.bo[buf].swapfile)
    H.write_fails("silent write")
    H.write_fails("silent write!")
  end

  --- Passwords ------------------------------------------------------------

  tests["an interactive password reaches the child through the environment only"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local typed = "TYPED-SECRET-a41c"
    H.patch(vim.fn, "inputsecret", function()
      return typed
    end)
    local buf = H.new_buffer({ "api_key: value" })
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf)
    end)

    yes(H.log_has_line(fake.log, "ENVPW:set"), "the password must be handed over in the environment")
    for _, line in ipairs(H.log_lines(fake.log)) do
      no(line:find(typed, 1, true) ~= nil, "the password must never appear in argv: " .. line)
    end

    local helper
    for _, line in ipairs(H.log_lines(fake.log)) do
      local candidate = line:match("^ARG:(/.+)$") or line:match("^ARG:[^@]+@(/.+)$")
      if candidate and candidate:find("askpass", 1, true) then
        helper = candidate
      end
    end
    yes(helper ~= nil, "a helper script should stand in for the password file")
    no(H.read_file(helper):find(typed, 1, true) ~= nil, "the helper script must contain no secret")
  end

  ---An identity whose source asks (`prod@prompt`) is answered in Neovim, so its
  ---answer is a typed password like any other and must stay out of everything a
  ---typed password stays out of — for every identity that asked, not just the
  ---first one.
  tests["passwords typed for asking identities stay out of argv, messages and helpers"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, {
      password_files = false,
      vault_ids = { "dev@prompt", "prod@prompt" },
      encrypt_vault_id = "prod",
    })
    local typed = { prod = "PROD-TYPED-11ac", dev = "DEV-TYPED-22bd" }
    H.patch(vim.fn, "inputsecret", function(question)
      return tostring(question):find("prod", 1, true) and typed.prod or typed.dev
    end)

    local buf = H.new_buffer({ "api_key: value" })
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf)
    end)

    -- Only a read can need both passwords. Check both operations for leaks.
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "api_key: value"
    end)

    local _, helper_dir = H.askpass_path()
    local helpers = {}
    for _, line in ipairs(H.log_lines(fake.log)) do
      local source = line:match("^ARG:[^@]+@(/.+)$")
      if source and source:find("askpass", 1, true) then
        helpers[source] = true
      end
      for _, secret in pairs(typed) do
        no(line:find(secret, 1, true) ~= nil, "a password must never appear in argv: " .. line)
      end
    end

    -- One helper per identity: sharing one would mean sharing one password.
    eq(vim.tbl_count(helpers), 2, "each asking identity needs its own helper script")
    for _, secret in pairs(typed) do
      eq(H.grep_under(helper_dir, secret), {}, "no helper script may hold a password")
      no(H.notification_text():find(secret, 1, true) ~= nil, "nor may a message")
    end
  end

  tests["a typed password is never reused by the next operation"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local prompts = 0
    H.patch(vim.fn, "inputsecret", function()
      prompts = prompts + 1
      return "secret"
    end)
    local buf = H.new_buffer({ "api_key: value" })
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf)
    end)
    eq(prompts, 2)
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "api_key: value"
    end)
    eq(prompts, 3, "each operation must ask again rather than cache the password")
  end

  tests["a stale password helper temporary file does not block interactive encryption"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local helper, dir = H.askpass_path()
    vim.fn.delete(helper)
    vim.fn.mkdir(dir, "p", 448)
    H.write_file(helper .. "." .. vim.uv.getpid(), "incomplete")
    H.patch(vim.fn, "inputsecret", function()
      return "test-secret"
    end)
    local buf = H.new_buffer({ "key: value" })
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf) or H.notified_error()
    end)
    yes(H.encrypted(buf), H.notification_text())
    eq(H.calls(fake, "encrypt"), 1)
  end

  tests["a short write of the password helper stops before starting the child"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local helper, dir = H.askpass_path()
    vim.fn.delete(helper)
    vim.fn.mkdir(dir, "p", 448)
    local before = vim.fn.readdir(dir)
    H.patch(vim.fn, "inputsecret", function()
      return "test-secret"
    end)
    local write = vim.uv.fs_write
    H.patch(vim.uv, "fs_write", function(fd, data)
      return write(fd, data:sub(1, 1))
    end)
    H.new_buffer({ "key: value" })
    H.command_fails("VaultEncrypt")
    eq(H.calls(fake), 0)
    eq(vim.fn.readdir(dir), before, "neither the helper nor its temporary file may remain")
  end

  tests["an unavailable password helper fails closed without writing the password"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local helper, helper_dir = H.askpass_path()
    -- The helper is cached once installed, so remove it: without this the patch
    -- below would be bypassed and the test would pass for the wrong reason.
    vim.fn.mkdir(helper_dir, "p", 448)
    vim.fn.delete(helper)
    local stdpath = vim.fn.stdpath
    H.patch(vim.fn, "stdpath", function(what)
      if what == "run" then
        return ""
      end
      return stdpath(what)
    end)
    local typed = "NEVER-ON-DISK-77b2"
    H.patch(vim.fn, "inputsecret", function()
      return typed
    end)

    local buf = H.new_buffer({ "api_key: value" })
    H.command_fails("VaultEncrypt")
    yes(H.notification_contains("without writing it to disk"), H.notification_text())
    no(H.encrypted(buf), "nothing may be encrypted with a password that could not be passed safely")
    eq(H.calls(fake), 0, "the child must not be started at all")
    eq(H.grep_under(helper_dir, typed), {}, "no password file fallback may be written")
    no(H.notification_text():find(typed, 1, true) ~= nil, "the password must not be echoed back")
  end

  tests["a credential file the user supplied still works without the helper"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local stdpath = vim.fn.stdpath
    H.patch(vim.fn, "stdpath", function(what)
      if what == "run" then
        return ""
      end
      return stdpath(what)
    end)
    local buf = H.new_buffer({ "api_key: value" })
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf)
    end, "a configured password file needs no helper script")
  end

  --- Failure messages -----------------------------------------------------

  tests["a failed operation names the password file but never shows stdout"] = function()
    local fake = H.create_fake_vault()
    local config = H.reset_config(fake)
    local buf = H.new_buffer(H.envelope("api_key: " .. SECRET .. "\n"))
    vim.env.FAKE_VAULT_FAIL = config.password_files .. " was not found"
    H.command_fails("VaultDecrypt")

    local text = H.notification_text()
    yes(text:find(config.password_files .. " was not found", 1, true), text)
    no(text:find("PRIVATE-STDOUT-CANARY", 1, true) ~= nil, "stdout can be plaintext and must never be shown")
    no(
      text:find(fake.path, 1, true) ~= nil or text:find("--vault-password-file", 1, true) ~= nil,
      "no argv in messages"
    )
    yes(H.encrypted(buf), "a failed decrypt must leave the ciphertext alone")
  end

  ---What Ansible prints around the error can hide it, or quote the input.
  for name, case in pairs({
    ["after a Python warning"] = {
      "\n/lib/dsa.py:18: CryptographyDeprecationWarning: "
        .. ("DSA is deprecated. "):rep(40)
        .. "\n  from cryptography import dsa\n[ERROR]: the real reason\n",
    },
    ["before the input it quotes"] = {
      "\n[ERROR]: the real reason\n\nFailed.\n\n<<< caused by >>>\n\nOrigin: <stdin>\n\nb'pw: " .. SECRET .. "'\n\n",
    },
    ["of an older Ansible"] = { "\n[WARNING]: something else\nERROR! the real reason\n" },
    ["on the last line of a crash"] = { "\nTraceback (most recent call last):\n  File x\nError: the real reason\n\n" },
  }) do
    tests["a failure message shows the error " .. name] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      H.new_buffer(H.envelope("api_key: value\n"))
      vim.env.FAKE_VAULT_FAIL = case[1]
      H.command_fails("VaultDecrypt")
      local text = H.notification_text()
      yes(text:find("the real reason", 1, true), text)
      for _, noise in ipairs({ SECRET, "Warning", "WARNING", "Traceback", "\n" }) do
        no(text:find(noise, 1, true) ~= nil, text)
      end
    end
  end

  tests["a failed operation does not reveal a typed password"] = function()
    for _, typed in ipairs({ "TYPED-SECRET-9dd0", "7", "False" }) do
      local fake = H.create_fake_vault()
      H.reset_config(fake, { password_files = false })
      H.patch(vim.fn, "inputsecret", function()
        return typed
      end)
      local buf = H.new_buffer(H.envelope("api_key: " .. SECRET .. "\n"))
      vim.env.FAKE_VAULT_FAIL = "rejected " .. typed
      H.command_fails("VaultDecrypt")
      local text = H.notification_text()
      no(text:find(typed, 1, true) ~= nil, "the password must stay out of the message: " .. text)
      yes(text:find("status 1", 1, true), "the failure must still be reported: " .. text)
      yes(H.encrypted(buf))
    end
  end

  tests["a failure message is capped instead of flooding messages"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    H.new_buffer(H.envelope("api_key: " .. SECRET .. "\n"))
    vim.env.FAKE_VAULT_FAIL = string.rep("noise ", 400)
    H.command_fails("VaultDecrypt")
    yes(#H.notification_text() < 1200, "a chatty child must not flood :messages")
  end

  --- Explicit saves -------------------------------------------------------

  tests["saving a decrypted buffer elsewhere keeps the original buffer unsaved"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local dir = H.temp_dir()
    local buf, path = H.new_file_buffer(dir, "vault.yml", H.envelope("api_key: " .. SECRET .. "\n"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.text(buf):find(SECRET, 1, true) ~= nil
    end)
    vim.api.nvim_buf_set_lines(buf, -1, -1, false, { "extra: line" })

    local other = dir .. "/copy.yml"
    vim.cmd("silent write " .. vim.fn.fnameescape(other))
    yes(H.read_file(other):find(SECRET, 1, true) ~= nil, "an explicit :w {file} saves what the user asked for")
    yes(vim.bo[buf].modified, ":w {file} copies the text; it does not save this buffer")
    yes(H.read_file(path):match("^%$ANSIBLE_VAULT;"), "the buffer's own file is still untouched ciphertext")

    H.write_fails("silent write " .. vim.fn.fnameescape(other))
    vim.cmd("silent write! " .. vim.fn.fnameescape(other))
  end

  ---An unnamed buffer has nothing for a write to be "other" than, so `:w {path}`
  ---is that buffer being saved. Anything else makes the first `:w {path}` leave
  ---the buffer looking unsaved and the second one clear it, for no reason the
  ---user can see.
  tests["saving an unnamed decrypted buffer to a path adopts that path"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local dir = H.temp_dir()
    local buf = H.new_buffer(H.envelope("api_key: " .. SECRET .. "\n"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.text(buf):find(SECRET, 1, true) ~= nil
    end)
    eq(vim.api.nvim_buf_get_name(buf), "", "precondition: the buffer has no name")
    eq(vim.bo[buf].buftype, "acwrite", "an unnamed buffer must be managed too")

    local path = dir .. "/saved.yml"
    vim.cmd("silent write " .. vim.fn.fnameescape(path))
    yes(H.read_file(path):find(SECRET, 1, true) ~= nil, "the decrypted bytes are what was asked for")
    eq(vim.api.nvim_buf_get_name(buf), path, "the buffer should now be visiting that file")
    no(vim.bo[buf].modified, "saving an unnamed buffer to a path saves it")

    -- And it keeps saving itself, without needing the path again.
    vim.api.nvim_buf_set_lines(buf, -1, -1, false, { "extra: line" })
    vim.cmd("silent write")
    yes(H.read_file(path):find("extra: line", 1, true) ~= nil)
    no(vim.bo[buf].modified)

    -- Now that it has a name, another path is a copy again.
    local other = dir .. "/copy.yml"
    vim.api.nvim_buf_set_lines(buf, -1, -1, false, { "more: lines" })
    vim.cmd("silent write " .. vim.fn.fnameescape(other))
    yes(vim.bo[buf].modified, ":w {other} on a named buffer is still only a copy")
    eq(vim.api.nvim_buf_get_name(buf), path)
  end
end
