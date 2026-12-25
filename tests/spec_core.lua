---Command semantics: what each of the six commands acts on, and what `:w` then
---saves. Driven entirely through `vim.cmd`, because the commands are the whole
---public interface.
---@param H table
---@param tests table
return function(H, tests)
  local eq, yes, no = H.assert_eq, H.assert_true, H.assert_false

  local function fixture(value, label)
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local buf, path = H.new_file_buffer(fake.dir, "vault.yml", H.envelope(value or "plain: old\n", nil, label))
    return fake, buf, path
  end

  --- Public surface ---------------------------------------------------------

  tests[":help ansible-vault opens the first page"] = function()
    vim.cmd("silent help ansible-vault")
    eq(vim.fn.expand("%:t"), "ansible-vault.txt")
    yes(vim.fn.line(".") < 10, vim.api.nvim_get_current_line())
  end

  tests["public surface is setup only and six commands exist without setup"] = function()
    local script = H.temp_dir() .. "/public.lua"
    H.write_file(
      script,
      string.format(
        [[
vim.opt.runtimepath:prepend(%q)
vim.cmd('runtime plugin/ansible-vault.lua')
local module = require('ansible-vault')
assert(vim.deep_equal(vim.tbl_keys(module), {'setup'}), vim.inspect(vim.tbl_keys(module)))
local names = {'VaultCreate','VaultEncrypt','VaultDecrypt','VaultView','VaultEdit','VaultRekey'}
for _, name in ipairs(names) do assert(vim.fn.exists(':' .. name) == 2, name) end
module.setup({})
module.setup({})
for _, name in ipairs(names) do assert(vim.fn.exists(':' .. name) == 2, name) end
io.stdout:write('PUBLIC_OK\n'); io.stdout:flush()
]],
        H.root
      )
    )
    local result = vim.system({ vim.v.progpath, "--headless", "-u", "NONE", "-l", script }):wait(10000)
    eq(result.code, 0, result.stderr)
    yes(result.stdout:find("PUBLIC_OK", 1, true))
  end

  tests["opening ciphertext has no automatic operation"] = function()
    local fake, buf = fixture()
    eq(vim.bo[buf].buftype, "")
    yes(H.encrypted(buf))
    eq(H.calls(fake), 0)
  end

  --- Scope -----------------------------------------------------------------

  tests["whole Encrypt uses current buffer and leaves saving to user"] = function()
    local fake = H.create_fake_vault()
    local config = H.reset_config(fake)
    local buf, path = H.new_file_buffer(fake.dir, "plain.yml", { "alpha: one", "beta: two" })
    local before = H.read_file(path)
    vim.api.nvim_buf_set_mark(buf, "<", 2, 0, {})
    vim.api.nvim_buf_set_mark(buf, ">", 2, 4, {})
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf)
    end)
    eq(H.read_file(path), before)
    yes(H.log_has_line(fake.log, "ARG:" .. config.password_files), "space-containing path must be one argv item")
    yes(H.log_has_line(fake.log, "CONSUMED"), "fake must consume credentials")
    vim.cmd("silent write")
    yes(H.read_file(path):match("^%$ANSIBLE_VAULT;"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "alpha: one"
    end)
    eq(H.lines(buf), { "alpha: one", "beta: two" })
  end

  tests["whole header wins and stale visual marks do not select inline scope"] = function()
    local _, buf = fixture()
    vim.api.nvim_buf_set_mark(buf, "<", 2, 0, {})
    vim.api.nvim_buf_set_mark(buf, ">", 2, 1, {})
    vim.api.nvim_win_set_cursor(0, { 1, 0 })
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "plain: old"
    end)
    eq(H.lines(buf), { "plain: old" })
  end

  tests["no-range Encrypt after inline Decrypt is whole, never foldback"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local input = H.inline("secret")
    table.insert(input, "other: keep")
    local buf, path = H.new_file_buffer(fake.dir, "inline.yml", input)
    local before = H.read_file(path)
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "password: secret"
    end)
    vim.cmd("VaultEncrypt")
    H.wait_until(function()
      return H.encrypted(buf)
    end)
    eq(H.calls(fake, "encrypt"), 1)
    eq(H.read_file(path), before)
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "password: secret"
    end)
    eq(H.lines(buf), { "password: secret", "other: keep" })
  end

  local refusals = {
    "VaultDecrypt",
    "VaultView",
    "VaultEdit",
    "VaultRekey --new-vault-password-file /none",
  }
  for _, command in ipairs(refusals) do
    tests[command .. " refuses plaintext or cursor outside a block"] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local input = H.inline("secret")
      table.insert(input, "other: untouched")
      local buf = H.new_buffer(input)
      vim.api.nvim_win_set_cursor(0, { 4, 0 })
      H.command_fails(command)
      eq(H.lines(buf), input)
      eq(vim.api.nvim_get_current_buf(), buf)
      eq(H.calls(fake), 0)
    end
  end

  for name, range in pairs({ truncated = "1,2", multiple = "1,6", neighbor = "1,4" }) do
    tests["inline scope rejects " .. name .. " range without modifying neighbors"] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local input = H.inline("one", "first:")
      vim.list_extend(input, name == "multiple" and H.inline("two", "second:") or { "other: keep" })
      local buf = H.new_buffer(input)
      H.command_fails(range .. "VaultDecrypt")
      eq(H.lines(buf), input)
    end
  end

  tests["a partial vault range reports the full block before asking for a password"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local input = { "other: keep", "key: !vault |", "  $ANSIBLE_VAULT;1.1;AES256", "  abab", "  cdcd" }
    local buf = H.new_buffer(input)
    local prompts = 0
    H.patch(vim.fn, "inputsecret", function()
      prompts = prompts + 1
      return ""
    end)
    for _, command in ipairs({
      "2,4VaultView",
      "3,5VaultEdit",
      "2VaultDecrypt",
      "4VaultEncrypt",
      "1,4VaultRekey",
      "1,4VaultEncrypt",
    }) do
      H.command_fails(command)
      eq(prompts, 0, command)
      yes(H.notification_contains("lines 2-5"), H.notification_text())
      eq(H.lines(buf), input)
      eq(H.calls(fake), 0)
    end
  end

  tests["mixed line endings keep the last payload line inside the vault range"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local header, payload = unpack(H.envelope("secret"))
    local input =
      { "other: keep", "key: !vault |", "  " .. header, "  " .. payload:sub(1, 4), "  " .. payload:sub(5) .. "\r" }
    local source = H.new_file_buffer(fake.dir, "mixed.yml", input)
    local prompts = 0
    H.patch(vim.fn, "inputsecret", function()
      prompts = prompts + 1
      return "secret"
    end)
    H.command_fails("2,4VaultView")
    eq(prompts, 0)
    yes(H.notification_contains("lines 2-5"), H.notification_text())
    vim.api.nvim_win_set_cursor(0, { 5, 0 })
    for _, command in ipairs({ "2,5VaultView", "VaultView" }) do
      local view = H.open_scratch(command, source)
      eq(H.lines(view), { "secret" })
      vim.cmd("close")
    end
    eq(H.lines(source), input)
  end

  tests["range Encrypt refuses a selection that cuts a nested value in half"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local input = { "vars:", "  inner: one", "  other: two" }
    local buf = H.new_buffer(input)
    H.command_fails("1VaultEncrypt")
    eq(H.lines(buf), input, "encrypting a parent key would orphan its children")
    eq(H.calls(fake), 0)
  end

  tests["range Encrypt refuses a partial value before asking for a password"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local prompts = 0
    H.patch(vim.fn, "inputsecret", function()
      prompts = prompts + 1
      return "secret"
    end)
    for _, case in ipairs({
      { 3, { "? key", ": {", "a: secret,", "b: keep", "}" }, "flow" },
      { 4, { "? key", ":", "  [", "secret", "]" }, "flow" },
      { 2, { 'vars: {"k":"}",', "a: secret,", "b: keep", "}" }, "flow" },
      { 3, { "a: &k title", "*k : {", "a: secret,", "b: keep", "}" }, "flow" },
      { 2, { "- {a: first,", "b: secret", "}" }, "flow" },
      { 2, { "vars: {", "a: secret,", "b: keep", "}" }, "flow" },
      { 2, { "items: [", "secret,", "keep", "]" }, "flow" },
      { 3, { "list:", "  - {", "  a: secret", "  }" }, "flow" },
      { 3, { "vars: &v [", "  {x: ']', y: [a, b]}, # ]", "secret", "]" }, "flow" },
      { 2, { "{", "    a: secret,", "  b: keep", "}" }, "flow" },
      { 1, { "---", "k: v" }, "document marker" },
      { 1, { "--- secret" }, "document marker" },
      { 2, { "k: v", "..." }, "document marker" },
      { 1, { "- ? item" }, "select one scalar" },
      { 1, { "password:" }, "select one scalar" },
      { 1, { "- # empty" }, "select one scalar" },
      { 1, { "? key", ": value" }, "select one scalar" },
      { 2, { "? key", ": value" }, "select one scalar" },
      { 1, { "? key: value", ": other" }, "select one scalar" },
      { 3, { "? key", ":", "  value" } },
      { 1, { "password: |", " x" }, "literal" },
      { "1,2", { "password: |+", "    " }, "literal" },
      { "1,3", { "password: |", "    ", "  # outside" }, "literal" },
      { 3, { "password: |-", "  first", "  second" } },
      { 3, { "password: |+", "  first", "" } },
      { 2, { "conf: |", "  password: secret", "  more" } },
      { 2, { "--- |", "  password: secret" } },
      { 4, { "conf: >2- # note", "  vars:", "", "    - item" } },
      { 3, { "- |", "  first", "  # still text" } },
      { "3,4", { "vars:", "  conf: |", "    password: |", "      secret" } },
      { "2,4", { "conf: |", "  key: !vault |", "    $ANSIBLE_VAULT;1.1;AES256", "    6162" } },
      { 3, { "motd: hello", "", "  world" } },
      { 3, { "motd:", "    hello", "  world" } },
      { 2, { "- key: 'first", "    last'" } },
      { 2, { 'password: "first', 'last"' } },
      { 3, { 'password: "first', "  second", 'key: last"' } },
      { 3, H.inline("secret") },
      { 4, { "a:", "  b: 1", "&x c: |", "  password: secret", "  other: s2" } },
      { 4, { "a:", "  b: 1", "!!str c: >", "  password: secret" } },
      { 2, { "password: !!str", "  secret" } },
      { 3, { "password: &key !!str", "  # note", "  secret" } },
      { 3, { "password: !!str", "  &key", "  secret" } },
      { 1, { "first", "second" }, "stops in the middle" },
      { 2, { "---", "  first", "second" }, "stops in the middle" },
      { 2, { "password:", "  first", "  second" }, "stops in the middle" },
      { 2, { "-", "    first", "", "  second" }, "stops in the middle" },
      { 2, { "- password:", "      first", "    second" }, "stops in the middle" },
      { 1, { "-", "  # note", "  secret" }, "select one scalar" },
    }) do
      local input = case[2]
      local buf = H.new_buffer(input)
      H.clear_notifications()
      vim.cmd(case[1] .. "VaultEncrypt")
      eq(prompts, 0, vim.inspect(input))
      yes(H.notified_error(), vim.inspect(input))
      yes(H.notification_contains(case[3] or "select the entire value"), H.notification_text())
      eq(H.lines(buf), input)
      no(vim.bo[buf].modified)
      eq(H.calls(fake), 0)
    end
  end

  tests["range Encrypt accepts a complete value below other YAML lines"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    for _, case in ipairs({
      { { "secret", "...", "---", "next" }, "!vault |", 1 },
      { { "vars: # group", "  other: keep", "", "  # note", "  password: secret" }, "  password: !vault |" },
      { { 'vars: {"k":"{"}', "password: secret" }, "password: !vault |" },
      { { "a: &k title", "*k : {x: keep}", "password: secret" }, "password: !vault |" },
      { { "vars: [", "  {x: ']', y: [a, b]}, # ]", "  don't", "]", "password: secret" }, "password: !vault |" },
      { { "note: |", "  {", "password: secret" }, "password: !vault |" },
      { { "? key", ": value", "password: secret" }, "password: !vault |" },
      { { "items:", "  - first", "  - secret" }, "  - !vault |" },
      { { "items: &defaults", "  - - first", "    - secret" }, "    - !vault |" },
      { { "- name: one", "  password: secret" }, "  password: !vault |" },
      { { "- &web name: nginx", "  password: secret" }, "  password: !vault |" },
      { { "&x vars:", "  password: secret" }, "  password: !vault |" },
      { { "- !!str name: one", "  password: secret" }, "  password: !vault |" },
      { { "- note: |", "    text", "  password: secret" }, "  password: !vault |" },
      { { "note: 'first", "  last'", "password: secret" }, "password: !vault |" },
      { { "password:", "  # note", "  secret" }, "  !vault |" },
      { { "password: &key", "  secret" }, "  !vault |" },
      { { "vars: !!map", "  password: secret" }, "  password: !vault |" },
      { { "vars: !!map", "  a:", "    secret" }, "    !vault |" },
      { { "password:", "  secret", "  # note", "other: keep" }, "  !vault |", 2 },
      { { "-", "  secret", "", "- keep" }, "  !vault |", 2 },
      { { "- password:", "    secret", "  other: keep" }, "    !vault |", 2 },
    }) do
      local input, expected = case[1], case[2]
      local row = case[3] or #input
      local buf = H.new_buffer(input)
      vim.cmd(row .. "VaultEncrypt")
      H.wait_until(function()
        return H.lines(buf)[row] == expected
      end, vim.inspect(input))
      local lines = H.lines(buf)
      eq(vim.list_slice(lines, 1, row - 1), vim.list_slice(input, 1, row - 1))
      local tail = vim.list_slice(input, row + 1)
      eq(vim.list_slice(lines, #lines - #tail + 1), tail)
    end
  end

  tests["range Encrypt still refuses a parent key or a literal cut before a hash line"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    for _, case in ipairs({
      { "1VaultEncrypt", { "vars:", "  # note", "  inner: value" } },
      { "1,2VaultEncrypt", { "password: |", "  first", "  # part of the value" } },
    }) do
      local buf = H.new_buffer(case[2])
      H.command_fails(case[1])
      eq(H.lines(buf), case[2])
      eq(H.calls(fake), 0)
    end
  end

  tests["range Encrypt refuses to drop trailing blank lines from a keep scalar"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local input = { "password: |+", "  first", "", "", "other: keep" }
    local buf = H.new_buffer(input)
    H.command_fails("1,2VaultEncrypt")
    yes(H.notification_contains("blank lines"), H.notification_text())
    eq(H.lines(buf), input)
    eq(H.calls(fake), 0)

    local stdin = fake.dir .. "/stdin"
    vim.env.FAKE_VAULT_STDIN_LOG = stdin
    vim.cmd("1,4VaultEncrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "password: !vault |"
    end)
    eq(H.read_file(stdin), "first\n\n\n")
    eq(H.lines(buf)[#H.lines(buf)], "other: keep")
  end

  tests["range Encrypt rejects multiple plaintext keys before mutation"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local input = { "first: one", "second: two" }
    local buf = H.new_buffer(input)
    H.command_fails("1,2VaultEncrypt")
    eq(H.lines(buf), input)
    eq(H.calls(fake), 0)
  end

  --- Decrypt saves plaintext ------------------------------------------------

  for _, scope in ipairs({ "whole", "inline" }) do
    tests[scope .. " Decrypt write saves plaintext without a second prompt"] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake, { password_files = false })
      local prompts = 0
      H.patch(vim.fn, "inputsecret", function()
        prompts = prompts + 1
        return "secret"
      end)
      local input = scope == "whole" and H.envelope("plain: old\n") or H.inline("old", "plain:")
      local buf, path = H.new_file_buffer(fake.dir, scope .. ".yml", input)
      vim.cmd("VaultDecrypt")
      H.wait_until(function()
        return H.lines(buf)[1] == "plain: old"
      end)
      H.assert_hardened(buf)
      eq(vim.bo[buf].buftype, "acwrite")
      vim.api.nvim_buf_set_lines(buf, 0, -1, false, { "plain: intentionally saved" })
      vim.cmd("silent write")
      eq(H.read_file(path), "plain: intentionally saved\n")
      eq(prompts, 1)
      eq(H.calls(fake, "encrypt"), 0)
      H.assert_hardened(buf)
      no(vim.bo[buf].modified)
    end
  end

  ---A `BufWriteCmd` suppresses Neovim's own write events, so a buffer saved
  ---through one looks unsaved to everything that listens for them — a statusline
  ---keeps its `[+]` until some unrelated event redraws it. Decrypt saves the
  ---buffer's own contents to its own file, so it says so.
  tests["a save after Decrypt announces itself like any other write"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local buf, path = H.new_file_buffer(fake.dir, "vault.yml", H.envelope("plain: old\n"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "plain: old"
    end)

    local seen = {}
    for _, event in ipairs({ "BufWritePre", "BufWritePost" }) do
      H.sabotage(event, {
        buffer = buf,
        callback = function()
          table.insert(seen, event .. ":" .. tostring(vim.bo[buf].modified))
        end,
      })
    end

    vim.api.nvim_buf_set_lines(buf, 0, -1, false, { "plain: saved" })
    vim.cmd("silent write")
    eq(H.read_file(path), "plain: saved\n")
    -- 'modified' is cleared between the two, as it is for an ordinary write, so
    -- a statusline drawn from BufWritePost sees a saved buffer.
    eq(seen, { "BufWritePre:true", "BufWritePost:false" })

    -- A copy elsewhere is not this buffer being saved, and must not claim to be.
    seen = {}
    vim.api.nvim_buf_set_lines(buf, 0, -1, false, { "plain: copied" })
    vim.cmd("silent write " .. vim.fn.fnameescape(fake.dir .. "/copy.yml"))
    eq(seen, {}, "a :w {other} copy leaves this buffer unsaved and must not announce one")
    yes(vim.bo[buf].modified)
  end

  ---Formatters and checks hook BufWritePre. One that fails has not finished with
  ---the text, so nothing may be saved until it is fixed.
  for name, hook in pairs({
    ["Lua error"] = "lua vim.api.nvim_buf_set_lines(0, 0, 1, false, { 'plain: half' }) error('not allowed')",
    ["Vim exception"] = "throw 'not allowed'",
  }) do
    tests["a save after Decrypt stops when a write hook fails (" .. name .. ")"] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local buf, path = H.new_file_buffer(fake.dir, "vault.yml", H.envelope("plain: old\n"))
      local before = H.read_file(path)
      vim.cmd("VaultDecrypt")
      H.wait_until(function()
        return H.lines(buf)[1] == "plain: old"
      end)
      vim.api.nvim_buf_set_lines(buf, 0, -1, false, { "plain: new" })

      local id = H.sabotage("BufWritePre", { buffer = buf, command = hook })
      H.clear_notifications()
      local err = H.write_fails()
      yes(err:find("not allowed", 1, true), "the message must give the hook's reason: " .. err)
      eq(H.read_file(path), before, "the file must be left alone")
      yes(vim.bo[buf].modified, "the buffer must still count as unsaved")
      no(H.notification_contains("Saved"), H.notification_text())

      vim.api.nvim_del_autocmd(id)
      vim.cmd("silent write")
      eq(H.read_file(path), H.text(buf) .. "\n", "the buffer must be saveable once the hook is out of the way")
    end
  end

  tests["a save after Decrypt notices a change made while its write hooks ran"] = function()
    H.reset_config(H.create_fake_vault())
    local buf, path = H.new_file_buffer(H.temp_dir(), "vault.yml", H.envelope("plain: old\n"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "plain: old"
    end)
    local outside = "someone: else\n"
    H.sabotage("BufWritePre", {
      buffer = buf,
      callback = function()
        outside = outside .. "again: 1\n"
        H.write_file(path, outside)
      end,
    })
    local message = H.write_fails()
    yes(message:find("changed on disk since it was read or saved; use :w!", 1, true), message)
    eq(H.read_file(path), outside)
    vim.cmd("silent write!")
    eq(H.read_file(path), "plain: old\n")
  end

  tests["a decrypted file reopened later is an ordinary plaintext file"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local buf, path = H.new_file_buffer(fake.dir, "vault.yml", H.envelope("plain: old\n"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "plain: old"
    end)
    vim.cmd("silent write")
    pcall(vim.api.nvim_buf_delete, buf, { force = true })
    local reopened = H.open_file(path)
    eq(H.lines(reopened), { "plain: old" })
    eq(vim.bo[reopened].buftype, "", "a plain file must not be adopted on open")
    yes(vim.bo[reopened].swapfile, "no leftover hardening on an ordinary file")
    eq(H.calls(fake, "decrypt"), 1, "reopening must not run ansible-vault")
  end

  tests["a relative decrypted buffer keeps its own target across :cd"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local source_dir = H.temp_dir()
    local path = source_dir .. "/vault.yml"
    H.write_file(path, table.concat(H.envelope("plain: old\n"), "\n") .. "\n")
    local buf, full_name = H.open_file_relative(source_dir, "vault.yml")
    eq(full_name, path)
    eq(vim.fn.bufname(buf), "vault.yml", "precondition: Neovim retained the short buffer name")

    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "plain: old"
    end)

    vim.api.nvim_buf_set_lines(buf, 0, -1, false, { "plain: first" })
    vim.cmd("silent write")
    eq(H.read_file(path), "plain: first\n", "a bare :w must save the file that was decrypted")

    local other_dir = H.temp_dir()
    vim.cmd("cd " .. vim.fn.fnameescape(other_dir))
    vim.api.nvim_buf_set_lines(buf, 0, -1, false, { "plain: after-cd" })
    vim.cmd("silent write")
    eq(H.read_file(path), "plain: after-cd\n", ":cd must not retarget a stale short buffer name")
    eq(vim.fn.filereadable(other_dir .. "/vault.yml"), 0, "a bare :w must not spill plaintext into the new cwd")

    -- An explicitly different spelling remains the deliberate plaintext copy the
    -- user asked for; only a self-save gets the stale-short-name protection.
    vim.api.nvim_buf_set_lines(buf, 0, -1, false, { "plain: copied" })
    vim.cmd("silent write ./copy.yml")
    eq(H.read_file(other_dir .. "/copy.yml"), "plain: copied\n")
    yes(vim.bo[buf].modified, ":w {other} is a copy, not a save of this buffer")
    eq(vim.api.nvim_buf_get_name(buf), path)

    vim.cmd("silent write")
    eq(H.read_file(path), "plain: copied\n")
    no(vim.bo[buf].modified)
  end

  for _, name in ipairs({ "vault.yml", "./vault.yml" }) do
    for _, change in ipairs({ "cd", "split | lcd" }) do
      local title = ":write %s copies a decrypted buffer opened by that name into a new directory (%s)"
      tests[title:format(name, change)] = function()
        H.reset_config(H.create_fake_vault())
        local source_dir, other_dir = H.temp_dir(), H.temp_dir()
        local path = source_dir .. "/vault.yml"
        H.write_file(path, table.concat(H.envelope("plain: old\n"), "\n") .. "\n")
        local before = H.read_file(path)
        vim.cmd("cd " .. vim.fn.fnameescape(source_dir))
        vim.cmd("silent edit " .. name)
        local buf = vim.api.nvim_get_current_buf()
        vim.cmd("VaultDecrypt")
        H.wait_until(function()
          return H.lines(buf)[1] == "plain: old"
        end)

        vim.cmd(change .. " " .. vim.fn.fnameescape(other_dir))
        eq(vim.fn.getcwd(), other_dir)
        vim.cmd("silent write " .. name)
        eq(H.read_file(other_dir .. "/vault.yml"), "plain: old\n")
        eq(H.read_file(path), before, "the encrypted file must be left alone")
        yes(vim.bo[buf].modified, "a copy does not save the buffer")

        vim.cmd("silent write")
        eq(H.read_file(path), "plain: old\n", "a bare :w still saves the buffer's own file")
        vim.cmd(change:match("%a+$") .. " -")
        eq(vim.fn.getcwd(), source_dir, ":cd - must still go to the directory the user came from")
        eq(vim.fn.bufname(buf), "vault.yml")
      end
    end
  end

  tests["reloading a decrypted buffer in a directory that became inaccessible does not leave it"] = function()
    H.reset_config(H.create_fake_vault())
    local dir = H.temp_dir()
    H.write_file(dir .. "/vault.yml", table.concat(H.envelope("plain: old\n"), "\n") .. "\n")
    vim.cmd("cd " .. vim.fn.fnameescape(dir))
    vim.cmd("silent edit ./vault.yml")
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.lines(0)[1] == "plain: old"
    end)
    vim.fn.setfperm(dir, "---------")
    -- Permissions do not stop root.
    local denied = not vim.uv.fs_access(dir, "X")
    pcall(vim.cmd, "silent! edit!")
    vim.fn.setfperm(dir, "rwx------")
    if denied then
      eq(vim.fn.getcwd(), dir)
    end
  end

  tests["a reload that failed can be repeated after :cd and reads the same file"] = function()
    H.reset_config(H.create_fake_vault())
    local dir, other = H.temp_dir(), H.temp_dir()
    H.write_file(dir .. "/vault.yml", table.concat(H.envelope("plain: old\n"), "\n") .. "\n")
    H.write_file(other .. "/vault.yml", "other: file\n")
    local buf, path = H.open_file_relative(dir, "vault.yml")
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "plain: old"
    end)
    -- A directory in its place makes the read fail for root as well.
    assert(vim.uv.fs_rename(path, path .. ".away"))
    vim.fn.mkdir(path)
    pcall(vim.cmd, "silent! edit!")
    eq(vim.bo[buf].buftype, "acwrite", "precondition: the read failed")
    vim.cmd("cd " .. vim.fn.fnameescape(other))
    vim.fn.delete(path, "d")
    assert(vim.uv.fs_rename(path .. ".away", path))

    vim.cmd("silent edit!")
    yes(H.encrypted(buf), H.text(buf))
    vim.cmd("silent write")
    eq(H.read_file(other .. "/vault.yml"), "other: file\n")
  end

  tests["a decrypted buffer is saved only under the name it has now"] = function()
    H.reset_config(H.create_fake_vault())
    local dir = H.temp_dir()
    local buf, path = H.new_file_buffer(dir, "vault.yml", H.envelope("plain: old\n"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "plain: old"
    end)

    vim.cmd("silent file " .. vim.fn.fnameescape(dir .. "/moved.yml"))
    vim.cmd("silent write! " .. vim.fn.fnameescape(path))
    yes(vim.bo[buf].modified, "the file the buffer is named after now is not written yet")
    vim.cmd("silent write")
    eq(H.read_file(dir .. "/moved.yml"), "plain: old\n")
    no(vim.bo[buf].modified)

    vim.cmd("silent 0file")
    vim.cmd("silent write " .. vim.fn.fnameescape(dir .. "/named.yml"))
    eq(vim.api.nvim_buf_get_name(buf), dir .. "/named.yml", "a buffer without a name takes the one it is saved under")
    vim.cmd("silent write")
  end

  for _, command in ipairs({ "VaultDecrypt", "VaultEdit" }) do
    tests["a save after " .. command .. " refuses ++opt arguments it would ignore"] = function()
      H.reset_config(H.create_fake_vault())
      local dir = H.temp_dir()
      local source, path = H.new_file_buffer(dir, "vault.yml", H.envelope("plain: old\n"))
      local before = H.read_file(path)
      vim.cmd(command)
      H.wait_until(function()
        return H.lines(0)[1] == "plain: old"
      end)
      for _, argument in ipairs({ "++ff=dos", "++enc=latin1", "++p ++ff=dos" }) do
        local message = H.write_fails("silent write " .. argument)
        yes(message:find(argument:match("%S+$"), 1, true), message)
        eq(H.read_file(path), before)
      end

      if command == "VaultDecrypt" then
        -- Neovim creates the directory itself.
        vim.cmd("silent write ++p " .. vim.fn.fnameescape(dir .. "/new/copy.yml"))
        eq(H.read_file(dir .. "/new/copy.yml"), "plain: old\n")
      end
      vim.cmd("silent write")
      no(H.read_file(path) == before)
      no(vim.bo[source].modified)
    end
  end

  tests["a relative :saveas after VaultDecrypt adopts the named target"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local source_dir = H.temp_dir()
    local original = source_dir .. "/vault.yml"
    H.write_file(original, table.concat(H.envelope("plain: old\n"), "\n") .. "\n")
    local buf = H.open_file_relative(source_dir, "vault.yml")
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "plain: old"
    end)

    local saved_dir = H.temp_dir()
    vim.cmd("cd " .. vim.fn.fnameescape(saved_dir))
    vim.api.nvim_buf_set_lines(buf, 0, -1, false, { "plain: saved-as" })
    vim.cmd("silent saveas renamed.yml")
    local renamed = saved_dir .. "/renamed.yml"
    eq(vim.api.nvim_buf_get_name(buf), renamed)
    eq(H.read_file(renamed), "plain: saved-as\n")
    no(vim.bo[buf].modified)

    local third_dir = H.temp_dir()
    vim.cmd("cd " .. vim.fn.fnameescape(third_dir))
    vim.api.nvim_buf_set_lines(buf, -1, -1, false, { "extra: line" })
    vim.cmd("silent write")
    eq(H.read_file(renamed), "plain: saved-as\nextra: line\n")
    eq(vim.fn.filereadable(third_dir .. "/renamed.yml"), 0, "the adopted target must not move after :cd")
  end

  --- Byte fidelity ---------------------------------------------------------

  -- Expected values are literals written here, never computed by the code under
  -- test: a round trip through the implementation's own parse/format pair would
  -- agree with itself no matter how wrong it was.
  local byte_values = {
    { "an empty string", "" },
    { "no trailing newline", "single" },
    { "one trailing newline", "single\n" },
    { "three trailing newlines", "one\ntwo\n\n\n" },
    { "embedded blank line", "a\n\nb\n" },
    { "leading spaces", "  indented\nnext\n" },
    { "crlf bytes", "a\r\nb\r\n" },
    { "tab and control bytes", "tab\there\n" },
    { "multiline without trailing newline", "one\ntwo" },
    { "colon and hash", "a: b # not a comment" },
    { "yaml keyword", "true" },
  }

  for _, case in ipairs(byte_values) do
    tests["inline Decrypt then range Encrypt round-trips " .. case[1]] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local input = H.inline(case[2])
      table.insert(input, "other: keep")
      local buf = H.new_buffer(input)
      vim.cmd("1,3VaultDecrypt")
      H.wait_until(function()
        return not vim.deep_equal(H.lines(buf), input)
      end)
      eq(H.lines(buf)[#H.lines(buf)], "other: keep", "the neighbour must be untouched")

      local stdin = fake.dir .. "/stdin"
      vim.env.FAKE_VAULT_STDIN_LOG = stdin
      vim.cmd("1," .. (#H.lines(buf) - 1) .. "VaultEncrypt")
      H.wait_until(function()
        return H.text(buf):find("!vault", 1, true) ~= nil
      end)
      eq(H.read_file(stdin), case[2], "the value must survive decrypt -> encrypt byte for byte")
      eq(H.lines(buf)[1], "password: !vault |", "the key must come from the buffer, not from ansible-vault")
      eq(H.lines(buf)[#H.lines(buf)], "other: keep")
    end
  end

  tests["inline Decrypt leaves invalid UTF-8 encrypted"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    for _, value in ipairs({ "a\255", "a\n\192\128", "\237\160\128", "a\n\226\128" }) do
      local input = H.inline(value)
      local buf = H.new_buffer(input)
      H.command_fails("1,3VaultDecrypt")
      yes(H.notification_contains("UTF-8"), H.notification_text())
      eq(H.lines(buf), input)
      no(vim.bo[buf].modified)
    end
  end

  tests["an empty inline value survives Rekey"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local new = H.make_password_file(fake.dir, "rotated", "new")
    local input = H.inline("")
    local buf = H.new_buffer(input)
    vim.cmd("VaultRekey --new-vault-password-file " .. vim.fn.fnameescape(new))
    H.wait_until(function()
      return not vim.deep_equal(H.lines(buf), input)
    end)
    vim.cmd("1,3VaultDecrypt --vault-password-file " .. vim.fn.fnameescape(new))
    H.wait_until(function()
      return H.lines(buf)[1] == 'password: ""'
    end)
  end

  tests["a value ending in a newline survives at end of file without a final EOL"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local path = fake.dir .. "/noeol.yml"
    H.write_file(path, table.concat(H.inline("value\n"), "\n"))
    local buf = H.open_file(path)
    no(vim.bo[buf].endofline, "precondition: the fixture has no final newline")
    vim.cmd("1,3VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] ~= "password: !vault |"
    end)
    local stdin = fake.dir .. "/stdin"
    vim.env.FAKE_VAULT_STDIN_LOG = stdin
    vim.cmd("1," .. #H.lines(buf) .. "VaultEncrypt")
    H.wait_until(function()
      return H.text(buf):find("!vault", 1, true) ~= nil
    end)
    eq(H.read_file(stdin), "value\n", "the trailing newline is part of the value, not of the file")
  end

  local whole_bytes = {
    { "empty file", "" },
    { "no trailing newline", "plain: old" },
    { "several trailing newlines", "plain: old\n\n\n" },
    { "crlf file", "a: 1\r\nb: 2\r\n" },
  }
  for _, case in ipairs(whole_bytes) do
    tests["whole Decrypt writes plaintext byte for byte: " .. case[1]] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local buf, path = H.new_file_buffer(fake.dir, "vault.yml", H.envelope(case[2]))
      vim.cmd("VaultDecrypt")
      H.wait_until(function()
        return not H.encrypted(buf)
      end)
      vim.cmd("silent write")
      eq(H.read_file(path), case[2], "the decrypted bytes are what :w must save")
    end
  end

  ---Content ending in a carriage return with no final newline.
  ---
  ---Only content that *ends* with a newline can be `dos`. Without one the last
  ---line has no line ending for its carriage return to live in, so treating it
  ---as half of a CRLF pair and writing the buffer back with 'noendofline' drops
  ---that byte: "a\r" becomes "a". Every one of these goes through a different
  ---writer, and none of them may lose it.
  local cr_values = { { "trailing CR", "a\r" }, { "bare CR", "\r" }, { "CRLF then bare CR", "a\r\nb\r" } }

  for _, case in ipairs(cr_values) do
    tests["whole Decrypt then :w keeps a " .. case[1]] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local buf, path = H.new_file_buffer(fake.dir, "vault.yml", H.envelope(case[2]))
      vim.cmd("VaultDecrypt")
      H.wait_until(function()
        return not H.encrypted(buf)
      end)
      vim.cmd("silent write")
      eq(H.read_file(path), case[2], "the decrypted bytes are what :w must save")
    end

    tests["whole Edit re-encrypts a " .. case[1] .. " unchanged"] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local source = H.new_file_buffer(fake.dir, "vault.yml", H.envelope(case[2]))
      local scratch = H.open_scratch("VaultEdit", source)
      local stdin = fake.dir .. "/stdin"
      vim.env.FAKE_VAULT_STDIN_LOG = stdin
      -- Saving without editing anything at all must be a byte-for-byte identity.
      vim.cmd("silent write")
      H.wait_until(function()
        return not vim.api.nvim_buf_is_valid(scratch)
      end, "an unedited whole-file Edit save should still consume the plaintext scratch")
      eq(vim.api.nvim_get_current_buf(), source)
      no(vim.bo[source].modified)
      eq(H.read_file(stdin), case[2], "an unedited Edit must re-encrypt exactly what it decrypted")
    end

    tests["inline Edit re-encrypts a " .. case[1] .. " unchanged"] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local input = H.inline(case[2])
      table.insert(input, "other: keep")
      local source = H.new_buffer(input)
      vim.api.nvim_win_set_cursor(0, { 1, 0 })
      local scratch = H.open_scratch("VaultEdit", source)
      local stdin = fake.dir .. "/stdin"
      vim.env.FAKE_VAULT_STDIN_LOG = stdin
      vim.cmd("silent write")
      H.wait_until(function()
        return not vim.api.nvim_buf_is_valid(scratch)
      end, "an unedited inline Edit save should still consume the plaintext scratch")
      eq(vim.api.nvim_get_current_buf(), source)
      yes(vim.bo[source].modified, "the re-encrypted inline block still needs a normal source write")
      eq(H.read_file(stdin), case[2], "an unedited inline Edit must re-encrypt exactly what it decrypted")
    end
  end

  --- Structure preserved by range Encrypt ----------------------------------

  local shapes = {
    { "key", { "password: secret" }, "secret", "password: !vault |" },
    { "quoted-key-hash", { "'a # b': value" }, "value", "'a # b': !vault |" },
    { "quoted-key-comment", { [['a: b': "sec#ret" # comment]] }, "sec#ret", "'a: b': !vault | # comment" },
    -- The apostrophe is data, so the trailing comment is still a comment and
    -- never part of the secret handed to ansible-vault.
    {
      "apostrophe-comment",
      { [[password: don't # deployment password]] },
      "don't",
      "password: !vault | # deployment password",
    },
    { "nested-list-key", { "    - password: value" }, "value", "    - password: !vault |" },
    { "bare-list", { "    - value" }, "value", "    - !vault |" },
    { "scalar", { "plain-value" }, "plain-value", nil },
    { "literal-strip", { "password: |- # note", "  first", "  second" }, "first\nsecond", "password: !vault | # note" },
    { "standalone indicator", { "p:", "  |2-", "    a", "    b" }, "  a\n  b", "  !vault |", 2 },
    { "literal-clip", { "password: |", "  first", "  second" }, "first\nsecond\n", "password: !vault |" },
    { "literal-keep", { "password: |+", "  first", "", "" }, "first\n\n\n", "password: !vault |" },
    {
      "nested-multiline",
      { "  - 'a: b': |-", "      first", "      second" },
      "first\nsecond",
      "  - 'a: b': !vault |",
    },
    { "leading-space", { "password: |2-", "    indented", "  normal" }, "  indented\nnormal", "password: !vault |" },
  }
  for _, case in ipairs(shapes) do
    tests["range Encrypt preserves value bytes " .. case[1]] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local buf = H.new_buffer(case[2])
      local stdin = fake.dir .. "/stdin"
      vim.env.FAKE_VAULT_STDIN_LOG = stdin
      local start = case[5] or 1
      vim.cmd(start .. "," .. #case[2] .. "VaultEncrypt")
      H.wait_until(function()
        return H.text(buf):find("!vault", 1, true) ~= nil
      end)
      eq(H.read_file(stdin), case[3], "encrypt must receive only the YAML value, byte-for-byte")
      if case[4] then
        eq(H.lines(buf)[start], case[4], "raw key/list/indent structure must survive")
      end
    end
  end

  --- View ------------------------------------------------------------------

  tests["View is readonly protected disposable and preserves source filetype"] = function()
    local _, source, path = fixture()
    vim.bo[source].filetype = "yaml"
    local before = H.read_file(path)
    local view = H.open_scratch("VaultView", source)
    H.assert_hardened(view)
    no(vim.bo[view].modifiable, "the view must not be editable")
    yes(vim.bo[view].readonly, "the view must be read-only")
    -- `acwrite` rather than `nofile`: `nofile` only stops `:w`, because the buffer
    -- has no file of its own. `:w {path}` from a `nofile` buffer is not
    -- intercepted at all and writes the decrypted content straight out.
    eq(vim.bo[view].buftype, "acwrite")
    eq(vim.bo[view].filetype, "yaml")
    eq(H.lines(view), { "plain: old" })
    H.write_fails("silent write")
    vim.cmd("quit")
    no(vim.api.nvim_buf_is_valid(view), "View must wipe when closed")
    eq(H.read_file(path), before)
    yes(H.encrypted(source))
    eq(vim.bo[source].buftype, "", "viewing must not adopt the source buffer")
  end

  tests["inline View operates on an explicit single block without changing source"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local input = H.inline("secret\n\n")
    table.insert(input, "other: keep")
    local source = H.new_buffer(input)
    local view = H.open_scratch("1,3VaultView", source)
    eq(H.lines(view), { "secret", "" })
    H.assert_hardened(view)
    eq(H.lines(source), input)
    no(vim.bo[view].modifiable)
    vim.cmd("close")
    no(vim.api.nvim_buf_is_valid(view))
  end

  --- Edit -----------------------------------------------------------------

  tests["whole Edit saves then returns to its refreshed ciphertext source"] = function()
    local fake, source, path = fixture()
    local scratch = H.open_scratch("VaultEdit", source)
    H.assert_hardened(scratch)
    eq(vim.bo[scratch].buftype, "acwrite")
    yes(vim.api.nvim_buf_get_name(scratch):find("ansible-vault://", 1, true) == 1)

    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: first", "extra: line" })
    vim.cmd("silent write")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(scratch)
    end, "a successful Edit save should dispose its plaintext scratch")
    eq(vim.api.nvim_get_current_buf(), source)
    no(vim.bo[source].modified)
    yes(H.encrypted(source))
    yes(H.read_file(path):match("^%$ANSIBLE_VAULT;"))

    -- A further edit opens a fresh protected session from the returned source.
    local second = H.open_scratch("VaultEdit", source)
    vim.api.nvim_buf_set_lines(second, 0, -1, false, { "plain: second", "extra: line" })
    vim.cmd("silent write")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(second)
    end)
    eq(H.calls(fake, "encrypt"), 2)

    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.lines(source)[1] == "plain: second"
    end)
    eq(H.lines(source), { "plain: second", "extra: line" })
  end

  tests["inline Edit returns to a preexisting dirty source and only splices its block"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local input = { "before: original" }
    vim.list_extend(input, H.inline("old"))
    table.insert(input, "after: original")
    local source, path = H.new_file_buffer(fake.dir, "inline.yml", input)
    local disk = H.read_file(path)
    vim.api.nvim_buf_set_lines(source, 0, 1, false, { "before: user-dirty" })
    vim.api.nvim_win_set_cursor(0, { 3, 10 })
    local source_win = vim.api.nvim_get_current_win()
    local windows = #vim.api.nvim_list_wins()
    local scratch = H.open_scratch("VaultEdit", source)
    eq(#vim.api.nvim_list_wins(), windows + 1, "inline Edit opens a window of its own for the value")
    eq(H.lines(scratch), { "old" })
    H.assert_hardened(scratch)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "new" })
    vim.cmd("silent write")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(scratch)
    end, "a successful inline save should dispose its plaintext scratch")

    eq(#vim.api.nvim_list_wins(), windows, "the window it opened must go with the session it ended")
    eq(vim.api.nvim_get_current_win(), source_win, "the cursor belongs back where the value came from")
    eq(vim.api.nvim_get_current_buf(), source)
    eq(H.lines(source)[1], "before: user-dirty", "edits made before opening must be kept as they were")
    eq(H.lines(source)[#H.lines(source)], "after: original")
    yes(H.text(source):find("password: !vault |", 1, true))
    yes(vim.bo[source].modified, "the source is left for the user to save")
    eq(H.read_file(path), disk, "inline Edit must never save source YAML")

    vim.cmd("silent write")
    no(vim.bo[source].modified)
    no(H.read_file(path) == disk)
  end

  ---Closing the window an inline session opened beats leaving a duplicate of the
  ---window below it. Being the *last* window turns the same act into a way of
  ---quitting Neovim, which no save asked for.
  tests["an inline Edit alone in the last window keeps that window"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local input = { "before: keep" }
    vim.list_extend(input, H.inline("old"))
    local source = H.new_buffer(input)
    vim.api.nvim_win_set_cursor(0, { 2, 0 })
    local scratch = H.open_scratch("VaultEdit", source)

    vim.cmd("only")
    eq(#vim.api.nvim_list_wins(), 1)
    eq(vim.api.nvim_get_current_buf(), scratch, "precondition: the scratch is alone on screen")

    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "new" })
    vim.cmd("silent write")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(scratch)
    end, "a successful inline save should dispose its plaintext scratch")

    eq(#vim.api.nvim_list_wins(), 1, "the only window must survive the save that ended the session")
    eq(vim.api.nvim_get_current_buf(), source, "and must show the source the value went back into")
    yes(H.text(source):find("password: !vault |", 1, true) ~= nil)
  end

  tests["inline Edit writes back the exact bytes it was given"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local input = H.inline("one\ntwo\n", [["a\x00b":]])
    table.insert(input, "other: keep")
    local source = H.new_buffer(input)
    vim.api.nvim_win_set_cursor(0, { 1, 0 })
    local scratch = H.open_scratch("VaultEdit", source)
    eq(H.lines(scratch), { "one", "two" })
    yes(vim.bo[scratch].endofline, "a value ending in a newline keeps it in 'endofline'")
    local stdin = fake.dir .. "/stdin"
    vim.env.FAKE_VAULT_STDIN_LOG = stdin
    vim.cmd("silent write")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(scratch)
    end, "a successful inline byte-fidelity save should consume the plaintext scratch")
    eq(vim.api.nvim_get_current_buf(), source)
    eq(H.lines(source)[1], [["a\x00b": !vault |]], "the escaped key must stay intact")
    eq(H.read_file(stdin), "one\ntwo\n", "an unedited value must be re-encrypted unchanged")
  end

  tests["inline Edit can empty a value and fill it again"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local input = H.inline("old")
    table.insert(input, "other: keep")
    local source = H.new_buffer(input)
    vim.api.nvim_win_set_cursor(0, { 1, 0 })
    for _, value in ipairs({ "", "new" }) do
      local scratch = H.open_scratch("VaultEdit", source)
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { value })
      vim.cmd("silent write")
      H.wait_until(function()
        return not vim.api.nvim_buf_is_valid(scratch)
      end, "the value must be saved")
      eq(H.lines(source)[1], "password: !vault |")
      eq(H.lines(source)[#H.lines(source)], "other: keep")

      local again = H.open_scratch("VaultEdit", source)
      eq(H.lines(again), { value })
      no(vim.bo[again].endofline)
      vim.cmd("close")
    end
  end

  ---A session buffer's `ansible-vault://` name ends in the file name it came
  ---from, so a listed one reads as a second `vault.yml` in everything that shows
  ---only the tail. It stays out of the buffer list — and stays reachable, because
  ---an unsaved edit has to survive its window being navigated away.
  for _, kind in ipairs({ "whole", "inline", "create" }) do
    tests["a " .. kind .. " session buffer stays out of the buffer list"] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local scratch

      if kind == "create" then
        vim.cmd("VaultCreate " .. vim.fn.fnameescape(fake.dir .. "/created.yml"))
        scratch = vim.api.nvim_get_current_buf()
      else
        local input = kind == "whole" and H.envelope("plain: old\n") or H.inline("old", "plain:")
        local source = H.new_file_buffer(fake.dir, "vault.yml", input)
        vim.api.nvim_win_set_cursor(0, { 1, 0 })
        scratch = H.open_scratch("VaultEdit", source)
      end

      local name = vim.api.nvim_buf_get_name(scratch)
      no(vim.bo[scratch].buflisted, "a session buffer must not sit beside the file it came from")
      for _, info in ipairs(vim.fn.getbufinfo({ buflisted = 1 })) do
        no(info.bufnr == scratch, "the buffer list must not carry the plaintext session buffer")
      end

      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: unsaved" })
      vim.cmd("enew")
      no(vim.api.nvim_get_current_buf() == scratch, "precondition: the window moved off the session buffer")
      eq(vim.fn.bufexists(name), 1, "an unlisted session buffer must still exist by name")
      vim.cmd("buffer " .. vim.fn.fnameescape(name))
      eq(vim.api.nvim_get_current_buf(), scratch, ":buffer {name} must bring an unsaved session buffer back")
      yes(vim.bo[scratch].modified, "and it must still hold the edit")
      H.assert_hardened(scratch)
    end
  end

  --- Create ---------------------------------------------------------------

  tests["Create first write opens ciphertext and mode 0600"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local path = fake.dir .. "/new vault.yml"
    vim.cmd("VaultCreate " .. vim.fn.fnameescape(path))
    local scratch = vim.api.nvim_get_current_buf()
    H.assert_hardened(scratch)
    eq(vim.bo[scratch].buftype, "acwrite")
    eq(vim.api.nvim_buf_get_name(scratch), "ansible-vault://" .. path)
    eq(vim.fn.filereadable(path), 0)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "secret: created" })
    vim.cmd("silent write")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(scratch)
    end, "a successful Create save should dispose its plaintext scratch")
    eq(vim.api.nvim_buf_get_name(0), path)
    eq(vim.bo[0].buftype, "")
    yes(H.read_file(path):match("^%$ANSIBLE_VAULT;"))
    eq(vim.fn.getfperm(path), "rw-------")

    -- The file Create just made is the user's working buffer now, so it has to
    -- be an ordinary listed one. Unlisted, it is a dead end: nothing lists it
    -- and no buffer command comes back to it once they navigate away.
    local created = vim.api.nvim_get_current_buf()
    yes(vim.bo[created].buflisted, "the created file must be a listed buffer")
    H.new_buffer({ "somewhere: else" })
    local reachable = false
    for _ = 1, #vim.fn.getbufinfo({ buflisted = 1 }) do
      vim.cmd("bnext")
      reachable = reachable or vim.api.nvim_get_current_buf() == created
    end
    yes(reachable, "buffer navigation must be able to come back to the file Create made")
  end

  ---A buffer is identified by its exact name here. Vim's own name lookups match
  ---a *pattern* anywhere in a buffer name, which answers a vault file's path with
  ---this session's `ansible-vault://` scratch, or with a neighbouring backup
  ---whose name merely starts with it — and then reports that other buffer's
  ---unsaved changes as the reason the file cannot be opened.
  tests["Create opens its own file past look-alike buffer names"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local path = fake.dir .. "/vault.yml"

    -- Unsaved, and named so that a pattern match on the target would find it.
    local decoy = H.new_buffer({ "not the target" })
    vim.api.nvim_buf_set_name(decoy, path .. ".bak")
    vim.api.nvim_buf_set_lines(decoy, 0, -1, false, { "unsaved decoy" })
    yes(vim.bo[decoy].modified, "precondition: the look-alike has unsaved changes")

    vim.cmd("VaultCreate " .. vim.fn.fnameescape(path))
    local scratch = vim.api.nvim_get_current_buf()
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "secret: created" })
    vim.cmd("silent write")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(scratch)
    end, "a look-alike buffer name must not keep Create from finishing")

    eq(vim.api.nvim_buf_get_name(0), path, "the session must land on the file it wrote")
    yes(vim.bo[0].buflisted)
    yes(H.read_file(path):match("^%$ANSIBLE_VAULT;"))
    eq(H.lines(decoy), { "unsaved decoy" }, "the unrelated buffer must be left exactly as it was")
  end

  tests["a relative VaultCreate keeps its target across :cd"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local original_dir = H.temp_dir()
    local target = original_dir .. "/vault.yml"
    vim.cmd("cd " .. vim.fn.fnameescape(original_dir))
    vim.cmd("VaultCreate vault.yml")
    local scratch = vim.api.nvim_get_current_buf()
    eq(vim.api.nvim_buf_get_name(scratch), "ansible-vault://" .. target)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "secret: created" })

    local other_dir = H.temp_dir()
    vim.cmd("cd " .. vim.fn.fnameescape(other_dir))
    vim.cmd("silent write")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(scratch)
    end, "a successful relative Create should dispose its scratch")

    yes(H.read_file(target):match("^%$ANSIBLE_VAULT;"))
    eq(vim.fn.filereadable(other_dir .. "/vault.yml"), 0, ":cd must not retarget a Create write")
    eq(vim.api.nvim_buf_get_name(0), target)
  end

  ---`host[1].yml` is also a pattern matching `host1.yml`, which `!` would then
  ---overwrite.
  tests["Create targets exactly the file name it is given"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    H.write_file(fake.dir .. "/host1.yml", "keep me\n")
    vim.cmd("cd " .. vim.fn.fnameescape(fake.dir))
    vim.o.wildignore = "*.yml"
    vim.env.AVN_TEST_DIR = fake.dir
    for name, target in pairs({
      ["host[1].yml"] = "host[1].yml",
      ["a%b#c.yml"] = "a%b#c.yml",
      ["`echo`.yml"] = "`echo`.yml",
      ["./%:s?a?b?"] = "%:s?a?b?",
      ["${AVN_TEST_DIR}/{a,b}.yml"] = "{a,b}.yml",
    }) do
      vim.cmd("VaultCreate! " .. name)
      eq(vim.api.nvim_buf_get_name(0), "ansible-vault://" .. fake.dir .. "/" .. target)
    end
  end

  tests["Create expands a leading current file name and keeps the suffix literal"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local dir = H.temp_dir() .. "/project [1]"
    vim.fn.mkdir(dir)
    local current = H.open_file(dir .. "/prod.yml")
    H.write_file(dir .. "/new1.yml", "keep me")
    eq(vim.fn.getcompletion("VaultCreate %:h/ne", "cmdline"), { "%:h/new1.yml" })
    for name, target in pairs({
      ["%:h/new[1].yml"] = "new[1].yml",
      ["%:p:h/`echo`.yml"] = "`echo`.yml",
      ["%:r.local"] = "prod.local",
      ["%.bak"] = "prod.yml.bak",
    }) do
      vim.api.nvim_set_current_buf(current)
      vim.cmd("VaultCreate " .. name)
      eq(vim.api.nvim_buf_get_name(0), "ansible-vault://" .. dir .. "/" .. target)
    end
  end

  tests["Create completes a literal colon after the last file modifier"] = function()
    H.reset_config(H.create_fake_vault())
    local dir = H.temp_dir()
    H.open_file(dir .. "/a.dev.yml")
    H.write_file(dir .. "/a.dev:test.yml", "keep me")
    H.write_file(dir .. "/a.dev:release.yml", "keep me")
    local offered = vim.fn.getcompletion("VaultCreate %:r", "cmdline")
    eq(offered, { "%:r:test.yml" }, "a second :r in :release would remove .dev")
    vim.cmd("VaultCreate! " .. offered[1])
    eq(vim.api.nvim_buf_get_name(0), "ansible-vault://" .. dir .. "/a.dev:test.yml")
  end

  ---Neovim does not expand these for a command that completes its own arguments,
  ---so nothing else would.
  tests["Create accepts the current and alternate file names"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local dir = H.temp_dir()
    vim.env.HOME = dir
    H.open_file(dir .. "/dev.yml")
    local current = H.open_file(dir .. "/prod[1].yml")
    for name, target in pairs({
      ["%"] = "prod[1].yml",
      ["%:p"] = "prod[1].yml",
      ["%:r"] = "prod[1]",
      ["%:p:~"] = "prod[1].yml",
      ["#:p:~"] = "dev.yml",
      ["#:p:r"] = "dev",
    }) do
      vim.api.nvim_set_current_buf(current)
      vim.fn.setreg("#", dir .. "/dev.yml")
      H.clear_notifications()
      vim.cmd("VaultCreate " .. name)
      yes(H.notification_contains(dir .. "/" .. target), name .. ": " .. H.notification_text())
    end
  end

  tests["Create never clears an existing unsaved buffer at the target name"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local path = fake.dir .. "/not-created.yml"
    local original = H.open_file(path)
    vim.api.nvim_buf_set_lines(original, 0, -1, false, { "user data" })
    pcall(vim.cmd, "VaultCreate " .. vim.fn.fnameescape(path))
    eq(H.lines(original), { "user data" })
    yes(vim.bo[original].modified)
    eq(vim.fn.filereadable(path), 0)
  end

  tests["Create refuses existing files and a target appearing before first save"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local path = fake.dir .. "/exists.yml"
    H.write_file(path, "keep me\n")
    H.command_fails("VaultCreate " .. vim.fn.fnameescape(path))
    eq(H.read_file(path), "keep me\n")
    local new = fake.dir .. "/new.yml"
    vim.cmd("VaultCreate " .. vim.fn.fnameescape(new))
    local scratch = vim.api.nvim_get_current_buf()
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "mine" })
    H.write_file(new, "other writer\n")
    H.write_fails()
    eq(H.read_file(new), "other writer\n")
    yes(vim.bo[scratch].modified)
    vim.cmd("silent write!")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(scratch)
    end)
    yes(H.read_file(new):match("^%$ANSIBLE_VAULT;"), ":w! is how the user overrides that refusal")
  end

  for _, mode in ipairs({ "whole", "inline", "create" }) do
    tests[mode .. " Edit or Create rejects redirected writes"] = function()
      local fake, source, path = fixture()
      if mode == "inline" then
        vim.api.nvim_buf_set_lines(source, 0, -1, false, H.inline("old"))
      end
      local scratch
      if mode == "create" then
        vim.cmd("VaultCreate " .. vim.fn.fnameescape(fake.dir .. "/new.yml"))
        scratch = vim.api.nvim_get_current_buf()
      else
        scratch = H.open_scratch("VaultEdit", source)
      end
      local before = H.read_file(path)
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "modified" })
      local target = fake.dir .. "/redirect.yml"
      H.write_fails("silent write " .. vim.fn.fnameescape(target))
      eq(vim.fn.filereadable(target), 0)
      eq(H.read_file(path), before)
      yes(vim.bo[scratch].modified)
      H.write_fails("silent write! " .. vim.fn.fnameescape(target))
      eq(vim.fn.filereadable(target), 0, ":w! must not turn a redirected write into a plaintext copy")
    end
  end

  tests["fixed-target Create and Edit sessions recover from refused :saveas"] = function()
    for _, mode in ipairs({ "whole", "inline", "create" }) do
      local fake, source, path = fixture()
      if mode == "inline" then
        vim.api.nvim_buf_set_lines(source, 0, -1, false, H.inline("old"))
        vim.api.nvim_win_set_cursor(0, { 1, 0 })
      end

      local target = path
      local scratch
      if mode == "create" then
        target = fake.dir .. "/created.yml"
        vim.cmd("VaultCreate " .. vim.fn.fnameescape(target))
        scratch = vim.api.nvim_get_current_buf()
      else
        scratch = H.open_scratch("VaultEdit", source)
      end
      local scratch_name = vim.api.nvim_buf_get_name(scratch)
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "modified" })

      local redirect = fake.dir .. "/redirect.yml"
      for _, command in ipairs({ "saveas", "saveas!" }) do
        H.write_fails("silent " .. command .. " " .. vim.fn.fnameescape(redirect))
        eq(vim.api.nvim_buf_get_name(scratch), scratch_name, mode .. " must restore its protected scratch identity")
        yes(vim.bo[scratch].modified, mode .. " must retain plaintext edits for a normal retry")
        eq(vim.fn.filereadable(redirect), 0, mode .. " must not export plaintext through :" .. command)
      end

      vim.cmd("silent write")
      H.wait_until(function()
        return not vim.api.nvim_buf_is_valid(scratch)
      end, mode .. " should still be saveable after :saveas is refused")
      if mode == "inline" then
        yes(H.text(source):find("!vault", 1, true) ~= nil)
      else
        yes(H.read_file(target):match("^%$ANSIBLE_VAULT;"))
      end
    end
  end

  ---`:saveas` renames the buffer, so the session's idea of what it writes has to
  ---follow it. Otherwise the next plain `:w` refuses, or worse writes to the old
  ---path, and `:wq` cannot exit.
  tests["saveas on a decrypted buffer keeps it saveable afterwards"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local dir = H.temp_dir()
    local buf = H.new_file_buffer(dir, "vault.yml", H.envelope("plain: old\n"))
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "plain: old"
    end)

    local renamed = dir .. "/renamed.yml"
    vim.cmd("silent saveas " .. vim.fn.fnameescape(renamed))
    eq(vim.api.nvim_buf_get_name(buf), renamed, "the buffer should now be visiting the new path")
    eq(H.read_file(renamed), "plain: old\n")
    no(vim.bo[buf].modified)

    -- A plain `:w` must keep working against the new name.
    vim.api.nvim_buf_set_lines(buf, -1, -1, false, { "extra: line" })
    vim.cmd("silent write")
    eq(H.read_file(renamed), "plain: old\nextra: line\n")
    no(vim.bo[buf].modified)

    -- And another path is still only a copy.
    local copy = dir .. "/copy.yml"
    vim.api.nvim_buf_set_lines(buf, -1, -1, false, { "more: lines" })
    vim.cmd("silent write " .. vim.fn.fnameescape(copy))
    yes(H.read_file(copy):find("more: lines", 1, true) ~= nil, "the copy holds the current text")
    yes(vim.bo[buf].modified, ":w {other} copies the text and leaves this buffer unsaved")
    eq(vim.api.nvim_buf_get_name(buf), renamed)

    -- `:wq` has to be able to finish the job.
    vim.cmd("split")
    local windows = #vim.api.nvim_list_wins()
    vim.cmd("silent wq")
    eq(#vim.api.nvim_list_wins(), windows - 1, ":wq must exit after a successful write")
    eq(H.read_file(renamed), "plain: old\nextra: line\nmore: lines\n")
  end

  ---A `!vault` list item has no key. The plugin produces those itself, so every
  ---verb has to accept one back.
  tests["a keyless list item survives Edit"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local input = { "  - !vault | # note" }
    for _, line in ipairs(H.envelope("listed")) do
      table.insert(input, "      " .. line)
    end
    table.insert(input, "  - other")
    local source = H.new_buffer(input)
    vim.api.nvim_win_set_cursor(0, { 1, 0 })

    local scratch = H.open_scratch("VaultEdit", source)
    eq(H.lines(scratch), { "listed" }, "the scratch holds just the value")
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "rotated" })
    local stdin = fake.dir .. "/stdin"
    vim.env.FAKE_VAULT_STDIN_LOG = stdin
    vim.cmd("silent write")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(scratch)
    end)

    eq(vim.api.nvim_get_current_buf(), source)
    eq(H.lines(source)[1], "  - !vault | # note", "the list dash and indentation must come back unchanged")
    eq(H.lines(source)[#H.lines(source)], "  - other")
    eq(H.read_file(stdin), "rotated")
  end

  ---A keyless list item owns no mapping past its dash, so the literal block it
  ---decrypts into is indented from the sequence. Two extra spaces there are not
  ---cosmetic: YAML reads them as part of every line of the value.
  tests["a keyless list item round-trips a multiline value"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local input = { "- !vault | # note" }
    for _, line in ipairs(H.envelope("first\nsecond\n")) do
      table.insert(input, "    " .. line)
    end
    table.insert(input, "- other")
    local buf = H.new_buffer(input)

    vim.cmd("1," .. (#input - 1) .. "VaultDecrypt")
    H.wait_until(function()
      return H.text(buf):find("!vault", 1, true) == nil
    end)
    eq(
      H.lines(buf),
      { "- |2+ # note", "  first", "  second", "- other" },
      "the body belongs under the sequence, not past the dash"
    )

    local stdin = fake.dir .. "/stdin"
    vim.env.FAKE_VAULT_STDIN_LOG = stdin
    vim.cmd("1,3VaultEncrypt")
    H.wait_until(function()
      return H.text(buf):find("!vault", 1, true) ~= nil
    end)
    eq(H.read_file(stdin), "first\nsecond\n", "the value must survive decrypt -> encrypt byte for byte")
    eq(H.lines(buf)[1], "- !vault | # note", "the list dash must come from the buffer")
    eq(H.lines(buf)[#H.lines(buf)], "- other")
  end

  tests["a hand-written keyless envelope indented two spaces decrypts"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local input = { "- !vault |" }
    for _, line in ipairs(H.envelope("listed")) do
      table.insert(input, "  " .. line)
    end
    local buf = H.new_buffer(input)
    vim.cmd("1," .. #input .. "VaultDecrypt")
    H.wait_until(function()
      return H.lines(buf)[1] == "- listed"
    end, "a two-space payload under a keyless list item is a valid block")
  end

  --- Symbolic links -------------------------------------------------------

  local function linked_vault()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local link = fake.dir .. "/link.yml"
    local target = fake.dir .. "/real/vault.yml"
    vim.fn.mkdir(fake.dir .. "/real")
    H.write_file(target, table.concat(H.envelope("plain: old\n"), "\n") .. "\n")
    assert(vim.uv.fs_symlink("real/vault.yml", link))
    return H.open_file(link), link, target, fake
  end

  tests["Decrypt saves through a symlink and detects changes to its target"] = function()
    local buf, link, target = linked_vault()
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return not H.encrypted(buf)
    end)
    H.write_file(target, "external\n")
    H.write_fails()
    eq(H.read_file(target), "external\n")
    vim.cmd("silent write!")
    eq(vim.uv.fs_readlink(link), "real/vault.yml")
    eq(H.read_file(target), "plain: old\n")
    vim.api.nvim_buf_set_lines(buf, 0, -1, false, { "plain: new" })
    vim.cmd("silent write")
    eq(H.read_file(target), "plain: new\n")
  end

  tests["whole Edit saves through a symlink and reloads the new ciphertext"] = function()
    local source, link, target = linked_vault()
    local scratch = H.open_scratch("VaultEdit", source)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: edited" })
    vim.cmd("silent write")
    H.wait_until(function()
      return not vim.api.nvim_buf_is_valid(scratch)
    end)
    eq(vim.uv.fs_readlink(link), "real/vault.yml")
    eq(H.read_file(target), H.text(source) .. "\n")
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return H.text(source) == "plain: edited"
    end)
  end

  tests["whole Rekey rotates the target of a symlink"] = function()
    local buf, link, target, fake = linked_vault()
    local new = H.make_password_file(fake.dir, "new-secret", "new pass")
    vim.cmd("VaultRekey --new-vault-password-file " .. vim.fn.fnameescape(new))
    H.wait_until(function()
      return H.notification_contains("rekeyed successfully")
    end)
    eq(vim.uv.fs_readlink(link), "real/vault.yml")
    eq(H.read_file(target), H.text(buf) .. "\n")
    vim.cmd("VaultDecrypt --vault-password-file " .. vim.fn.fnameescape(new))
    H.wait_until(function()
      return H.text(buf) == "plain: old"
    end)
  end

  tests["retargeting a symlink to another name for the same inode conflicts with Edit"] = function()
    local source, link, target = linked_vault()
    assert(vim.uv.fs_link(target, target .. ".other"))
    local before = H.read_file(target)
    local scratch = H.open_scratch("VaultEdit", source)
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: edited" })
    assert(vim.uv.fs_unlink(link))
    assert(vim.uv.fs_symlink(target .. ".other", link))
    H.write_fails()
    yes(vim.bo[scratch].modified)
    eq(H.read_file(link), before)
    eq(H.read_file(target), before)
  end

  tests["Create refuses a dangling symlink even with a bang"] = function()
    H.reset_config(H.create_fake_vault())
    local link = H.temp_dir() .. "/link.yml"
    assert(vim.uv.fs_symlink("missing", link))
    for _, command in ipairs({ "VaultCreate ", "VaultCreate! " }) do
      H.clear_notifications()
      vim.cmd(command .. vim.fn.fnameescape(link))
      yes(H.notified_error() and H.notification_contains("link"), H.notification_text())
      eq(vim.uv.fs_readlink(link), "missing")
    end
  end

  tests["a symlink redirected during BufWritePre cannot receive plaintext"] = function()
    local buf, link, target = linked_vault()
    local other = target .. ".other"
    H.write_file(other, "unrelated\n")
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return not H.encrypted(buf)
    end)
    H.sabotage("BufWritePre", {
      buffer = buf,
      callback = function()
        assert(vim.uv.fs_unlink(link))
        assert(vim.uv.fs_symlink(other, link))
      end,
    })
    H.write_fails("silent write!")
    eq(H.read_file(other), "unrelated\n")
    yes(vim.bo[buf].modified)
  end

  tests["a forced save never replaces a dangling symlink"] = function()
    local buf, link, target = linked_vault()
    vim.cmd("VaultDecrypt")
    H.wait_until(function()
      return not H.encrypted(buf)
    end)
    assert(vim.uv.fs_unlink(target))
    local message = H.write_fails("silent write!")
    yes(message:find("symlink", 1, true), message)
    eq(vim.uv.fs_readlink(link), "real/vault.yml")
    yes(vim.bo[buf].modified)
  end

  --- Rekey ----------------------------------------------------------------

  for _, label in ipairs({ "", "prod" }) do
    tests["native Rekey preserves envelope " .. (label == "" and "1.1" or "1.2 label")] = function()
      local fake, buf, path = fixture("plain: old\n", label ~= "" and label or nil)
      local new = H.make_password_file(fake.dir, "new-secret", "new pass")
      local before = H.read_file(path)
      vim.cmd("VaultRekey --new-vault-password-file " .. vim.fn.fnameescape(new))
      H.wait_until(function()
        return H.read_file(path) ~= before and H.encrypted(buf)
      end)
      eq(H.calls(fake, "rekey"), 1)
      eq(H.calls(fake, "decrypt"), 0, "whole Rekey must use native rekey, not decrypt/encrypt")
      no(H.log_has_line(fake.log, "ARG:--encrypt-vault-id"))
      eq(
        H.read_file(path):match("^[^\n]+"),
        label ~= "" and "$ANSIBLE_VAULT;1.2;AES256;prod" or "$ANSIBLE_VAULT;1.1;AES256"
      )
      yes(H.log_has_line(fake.log, "ENV:ANSIBLE_VAULT_ENCRYPT_IDENTITY="), "rekey must not inherit an encrypt identity")
    end
  end

  tests["after a whole Rekey the new password opens the file and the old one does not"] = function()
    local fake, buf, path = fixture()
    local old = H.make_password_file(fake.dir, "secret")
    local new = H.make_password_file(fake.dir, "new-secret", "new pass")
    local before = H.read_file(path)
    vim.cmd("VaultRekey --new-vault-password-file " .. vim.fn.fnameescape(new))
    H.wait_until(function()
      return H.read_file(path) ~= before and H.encrypted(buf)
    end)

    vim.cmd("VaultDecrypt --vault-password-file " .. vim.fn.fnameescape(new))
    H.wait_until(function()
      return H.lines(buf)[1] == "plain: old"
    end, "the NEW password must open the rekeyed file")

    -- A copy, so the old password is tried against untouched ciphertext rather
    -- than against a buffer this test already decrypted.
    local copy = fake.dir .. "/copy.yml"
    H.write_file(copy, H.read_file(path))
    H.open_file(copy)
    H.command_fails("VaultDecrypt --vault-password-file " .. vim.fn.fnameescape(old))
    yes(H.encrypted(0), "the OLD password must no longer open the file")
  end

  -- "reported success but produced nothing usable" is the case that matters:
  -- `ansible-vault rekey` removes and recreates its target, so publishing
  -- whatever came back would destroy the only copy of the ciphertext.
  for _, failure in ipairs({ "fail", "invalid", "empty", "truncated" }) do
    tests["a whole Rekey that " .. failure .. "s leaves the original ciphertext alone"] = function()
      local fake, buf, path = fixture()
      local new = H.make_password_file(fake.dir, "new-secret", "new pass")
      local before = H.read_file(path)
      vim.env.FAKE_VAULT_ACTION = "rekey"
      if failure == "fail" then
        vim.env.FAKE_VAULT_FAIL = "rekey exploded"
      else
        vim.env.FAKE_VAULT_OUTPUT = failure
      end
      H.command_fails("VaultRekey --new-vault-password-file " .. vim.fn.fnameescape(new))
      eq(H.read_file(path), before, "a failed rekey must not touch the target")
      yes(H.encrypted(buf))
    end
  end

  for _, how in ipairs({ "option", "permissions" }) do
    for _, action in ipairs({ "Edit", "Decrypt", "Rekey" }) do
      tests[("%s overwrites a read-only file only with a bang (%s)"):format(action, how)] = function()
        local fake, buf, path = fixture()
        if how == "option" then
          vim.bo[buf].readonly = true
        else
          vim.fn.setfperm(path, "r--r--r--")
          vim.cmd("silent edit")
        end
        local before, mode = H.read_file(path), vim.fn.getfperm(path)

        if action == "Rekey" then
          local new = vim.fn.fnameescape(H.make_password_file(fake.dir, "new-secret", "new pass"))
          H.command_fails("VaultRekey --new-vault-password-file " .. new)
          yes(H.notification_contains("use :VaultRekey!"), H.notification_text())
          eq(H.calls(fake), 0, "nothing may be asked for or run first")
          vim.cmd("VaultRekey! --new-vault-password-file " .. new)
          H.wait_until(function()
            return H.notification_contains("rekeyed successfully")
          end)
        else
          vim.cmd("Vault" .. action)
          H.wait_until(function()
            return H.lines(0)[1] == "plain: old"
          end)
          vim.api.nvim_buf_set_lines(0, 0, -1, false, { "plain: new" })
          local message = H.write_fails()
          yes(message:find("add ! to override", 1, true), message)
          eq(H.read_file(path), before)
          vim.cmd("silent write!")
        end
        no(H.read_file(path) == before)
        eq(vim.fn.getfperm(path), mode)
        if action == "Decrypt" and how == "option" then
          vim.cmd("silent write")
        end
      end
    end
  end

  tests["Rekey refuses a modified buffer and a buffer with no file"] = function()
    local fake, buf = fixture()
    local new = H.make_password_file(fake.dir, "new-secret", "new pass")
    vim.api.nvim_buf_set_lines(buf, -1, -1, false, { "dirty" })
    H.command_fails("VaultRekey --new-vault-password-file " .. vim.fn.fnameescape(new))
    eq(H.calls(fake, "rekey"), 0)

    H.new_buffer(H.envelope("plain: old\n"))
    H.command_fails("VaultRekey --new-vault-password-file " .. vim.fn.fnameescape(new))
    eq(H.calls(fake, "rekey"), 0)
  end

  tests["Rekey without a new credential fails before running anything"] = function()
    local fake = fixture()
    H.command_fails("VaultRekey")
    eq(H.calls(fake), 0)
  end

  tests["inline Rekey never inserts intermediate plaintext or saves source"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local input = H.inline("PRIVATE-inline\n\n", "password:", nil, "prod")
    table.insert(input, "other: keep")
    local buf, path = H.new_file_buffer(fake.dir, "inline.yml", input)
    local before = H.read_file(path)
    local new = H.make_password_file(fake.dir, "rotated", "new")
    local plaintext_seen = false
    vim.api.nvim_buf_attach(buf, false, {
      on_lines = function()
        plaintext_seen = plaintext_seen or H.text(buf):find("PRIVATE-inline", 1, true) ~= nil
      end,
    })
    vim.cmd("1,3VaultRekey --new-vault-password-file " .. vim.fn.fnameescape(new))
    H.wait_until(function()
      return not vim.deep_equal(H.lines(buf), input)
    end)
    no(plaintext_seen, "the rotation plaintext must never reach the buffer")
    eq(H.read_file(path), before)
    eq(H.lines(buf)[#H.lines(buf)], "other: keep")
    eq(H.calls(fake, "rekey"), 0)
    eq(H.calls(fake, "decrypt"), 1)
    eq(H.calls(fake, "encrypt"), 1)
    no(vim.bo[buf].buftype == "acwrite", "rekey must not leave the source managed as plaintext")

    -- The value now opens with the new password and no longer with the old one.
    vim.cmd("1,3VaultDecrypt --vault-password-file " .. vim.fn.fnameescape(new))
    H.wait_until(function()
      return H.text(buf):find("PRIVATE%-inline")
    end, "the rekeyed value must open with the NEW password")
  end

  ---Two runs of `ansible-vault`, and `:cd` can come between them. The second one
  ---is handed the plaintext.
  tests["inline Rekey runs one program in one directory across :cd"] = function()
    for _, path in ipairs({ "./fake vault", "fake vault" }) do
      local fake = H.create_fake_vault()
      local other = H.create_fake_vault()
      H.write_file(other.path, "#!/bin/sh\ntouch '" .. other.dir .. "/started'\nexit 1\n")
      local new = H.make_password_file(fake.dir, "new", "new")
      H.reset_config(fake, { ansible_vault_path = path })
      vim.cmd("cd " .. vim.fn.fnameescape(fake.dir))
      local original = vim.env.PATH
      vim.env.PATH = fake.dir .. ":" .. original

      local buf = H.new_buffer(H.inline("old"))
      local before = H.text(buf)
      vim.cmd("VaultRekey --new-vault-password-file " .. vim.fn.fnameescape(new))
      vim.cmd("cd " .. vim.fn.fnameescape(other.dir))
      vim.env.PATH = other.dir .. ":" .. original
      H.wait_until(function()
        return H.text(buf) ~= before or vim.fn.filereadable(other.dir .. "/started") == 1 or H.notified_error()
      end, path)
      vim.env.PATH = original

      eq(vim.fn.filereadable(other.dir .. "/started"), 0, path .. ": the plaintext went to another program")
      eq(H.calls(fake, "encrypt"), 1, H.notification_text())
      for _, line in ipairs(H.log_lines(fake.log)) do
        yes(not vim.startswith(line, "CWD:") or line == "CWD:" .. fake.dir, line)
      end
    end
  end

  tests["a keyless list item survives Rekey with a real password change"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local old = H.make_password_file(fake.dir, "secret")
    local new = H.make_password_file(fake.dir, "rotated", "new pass")
    local input = { "  - !vault | # note" }
    for _, line in ipairs(H.envelope("listed")) do
      table.insert(input, "      " .. line)
    end
    table.insert(input, "  - other")
    local buf = H.new_buffer(input)

    vim.cmd("1,3VaultRekey --new-vault-password-file " .. vim.fn.fnameescape(new))
    H.wait_until(function()
      return not vim.deep_equal(H.lines(buf), input)
    end)
    eq(H.lines(buf)[1], "  - !vault | # note", "the list dash and indentation must survive the rotation")
    eq(H.lines(buf)[#H.lines(buf)], "  - other")

    local rotated = H.lines(buf)
    H.command_fails("1,3VaultDecrypt --vault-password-file " .. vim.fn.fnameescape(old))
    eq(H.lines(buf), rotated, "the OLD password must not open the rekeyed value")

    vim.cmd("1,3VaultDecrypt --vault-password-file " .. vim.fn.fnameescape(new))
    H.wait_until(function()
      return H.lines(buf)[1] == "  - listed # note"
    end, "the NEW password must open the rekeyed value")
  end

  tests["inline Rekey leaves the old block in place when re-encryption fails"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local input = H.inline("value", "password:")
    table.insert(input, "other: keep")
    local buf = H.new_buffer(input)
    local new = H.make_password_file(fake.dir, "rotated", "new")
    vim.env.FAKE_VAULT_ACTION = "encrypt"
    vim.env.FAKE_VAULT_FAIL = "no re-encryption for you"
    H.command_fails("1,3VaultRekey --new-vault-password-file " .. vim.fn.fnameescape(new))
    eq(H.lines(buf), input, "a failed second stage must leave the original block")
  end

  for name, read in pairs({ all = "cat", part = "dd bs=1 count=6 2>/dev/null" }) do
    tests["inline Rekey keeps the whole value when the new password script reads input: " .. name] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local root = H.make_project({ "[defaults]", "vault_password_file = .vault_pass", "[vault]", "username = alice" })
      local script = root .. "/new-pass"
      H.write_file(
        script,
        "#!/bin/sh\n" .. read .. " >/dev/null\ngrep -q '^username = alice' \"$ANSIBLE_CONFIG\" && echo rotated\n"
      )
      vim.fn.setfperm(script, "rwx------")
      local buf = H.new_file_buffer(root, "vars.yml", H.inline("SECRETTEXT"))
      local before = H.text(buf)
      vim.cmd("VaultRekey --new-vault-password-file " .. vim.fn.fnameescape(script))
      H.wait_until(function()
        return H.text(buf) ~= before or H.notified_error()
      end)
      eq(H.notified_error(), false, H.notification_text())
      vim.cmd(
        "VaultDecrypt --vault-password-file " .. vim.fn.fnameescape(H.make_password_file(fake.dir, "rotated", "new"))
      )
      H.wait_until(function()
        return H.lines(buf)[1]:find("SECRETTEXT", 1, true) or H.notified_error()
      end)
      eq(H.text(buf), "password: SECRETTEXT")
    end
  end

  tests["inline Rekey can run again after its new password script failed"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake)
    local script = fake.dir .. "/new-pass"
    H.write_file(script, "#!/bin/sh\nexit 1\n")
    vim.fn.setfperm(script, "rwx------")
    local buf = H.new_buffer(H.inline("value"))
    local before = H.lines(buf)
    H.command_fails("VaultRekey --new-vault-password-file " .. vim.fn.fnameescape(script))
    yes(H.notification_contains("Could not load a vault password"), H.notification_text())
    eq(H.lines(buf), before)
    eq(H.calls(fake), 0, "nothing should be decrypted without the new password")

    H.write_file(script, "#!/bin/sh\necho rotated\n")
    vim.cmd("VaultRekey --new-vault-password-file " .. vim.fn.fnameescape(script))
    H.wait_until(function()
      return H.notification_contains("rekeyed successfully")
    end)
    no(vim.deep_equal(H.lines(buf), before))
  end

  for _, disruption in ipairs({ "changed", "closed" }) do
    tests["inline Rekey leaves a buffer alone that was " .. disruption .. " while the script ran"] = function()
      local fake = H.create_fake_vault()
      H.reset_config(fake)
      local script = fake.dir .. "/new-pass"
      H.write_file(script, "#!/bin/sh\nsleep 0.3\necho rotated\n")
      vim.fn.setfperm(script, "rwx------")
      local buf = H.new_buffer(H.inline("value"))
      vim.cmd("VaultRekey --new-vault-password-file " .. vim.fn.fnameescape(script))
      local expected
      if disruption == "changed" then
        vim.api.nvim_buf_set_lines(buf, 0, 0, false, { "# newer" })
        expected = H.lines(buf)
      else
        vim.api.nvim_buf_delete(buf, { force = true })
      end
      H.wait_until(function()
        return H.notification_contains(expected and "the value was left alone" or "no longer exists")
      end)
      if expected then
        eq(H.lines(buf), expected)
      end
    end
  end

  tests["Rekey rejects a wrong --ask-vault-password even when the project password works"] = function()
    local fake = H.create_fake_vault()
    H.reset_config(fake, { password_files = false })
    local root = H.make_project({ "[defaults]", "vault_password_file = .vault_pass" })
    local buf, path = H.new_file_buffer(root, "vault.yml", H.envelope("token: keep\n", "cfgsecret"))
    local original = H.read_file(path)
    local new = H.make_password_file(fake.dir, "rotated", "new")
    H.patch(vim.fn, "inputsecret", function()
      return "typo"
    end)
    vim.cmd("VaultRekey --ask-vault-password --new-vault-password-file " .. vim.fn.fnameescape(new))
    H.wait_until(function()
      return H.notified_error() or H.notification_contains("success")
    end)
    no(H.notification_contains("rekeyed successfully"), H.notification_text())
    eq(H.read_file(path), original)
    yes(H.encrypted(buf))
  end
end
