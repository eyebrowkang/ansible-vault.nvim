---The claims only the real `ansible-vault` can settle.
---
---The fake in `make test` is byte-exact but deliberately not an authority on
---Ansible's own secret precedence. Everything here runs against ansible-core, and
---every claim about *which password* a file ended up under is checked by a
---separate `ansible-vault decrypt` invocation — never by an exit code and never
---by the header, because the two ways a rekey can silently do nothing both
---produce exit 0 and the expected header.
vim.opt.runtimepath:prepend(vim.fn.getcwd())

local vault = require("ansible-vault")

local ansible_vault = vim.env.ANSIBLE_VAULT_NVIM_REAL_BIN
if not ansible_vault or ansible_vault == "" then
  ansible_vault = vim.fn.getcwd() .. "/.venv/bin/ansible-vault"
end
if vim.fn.executable(ansible_vault) ~= 1 then
  error("real ansible-vault binary is not executable: " .. ansible_vault)
end

-- PyYAML comes from the same environment as the real binary, so what the plugin
-- wrote is read back by an actual YAML parser rather than by the plugin's own.
local python = vim.fn.fnamemodify(ansible_vault, ":h") .. "/python"
if vim.fn.executable(python) ~= 1 then
  python = vim.fn.getcwd() .. "/.venv/bin/python"
end
if vim.fn.executable(python) ~= 1 then
  error("a Python with PyYAML is required beside " .. ansible_vault)
end

-- The ambient environment must not decide what these tests resolve.
for key in pairs(vim.fn.environ()) do
  if key:match("^ANSIBLE_") then
    vim.env[key] = nil
  end
end
vim.o.hidden = true
vim.o.swapfile = false

--- Harness -----------------------------------------------------------------

local failures, ran = 0, 0
local notifications = {}

local function fail(message)
  error(message, 2)
end

local S = dofile(vim.fn.getcwd() .. "/tests/support.lua")
local assert_eq, assert_true = S.assert_eq, S.assert_true
local write_file, read_file, temp_dir = S.write_file, S.read_file, S.temp_dir
local lines, open_file = S.lines, S.open_file
vim.cmd.cd(temp_dir())

local function wait_until(predicate, message)
  if not vim.wait(20000, predicate, 20) then
    fail(message or "timed out waiting for condition")
  end
end

local function password_file(dir, name, value)
  local path = dir .. "/" .. name
  write_file(path, value .. "\n")
  vim.fn.setfperm(path, "rw-------")
  return path
end

---Run the real binary directly. This is the independent oracle: nothing the
---plugin does is trusted to report on itself.
local clean_dir, clean_env = temp_dir(), vim.fn.environ()
local function run_vault(args, stdin)
  local argv = { ansible_vault }
  vim.list_extend(argv, args)
  local opts = { cwd = clean_dir, env = clean_env, clear_env = true, stdin = stdin, text = false }
  return vim.system(argv, opts):wait(60000)
end

---Parse a YAML document with PyYAML and hand back what it holds.
---
---The independent oracle for the YAML the plugin writes: a value is only really
---preserved if a parser that has never seen this code reads the same bytes back.
---@param text string
---@return any
local function yaml_load(text)
  local result = vim
    .system({
      python,
      "-c",
      "import json, sys, yaml; json.dump(yaml.safe_load(sys.stdin.read()), sys.stdout)",
    }, { stdin = text, text = true })
    :wait(60000)
  assert_eq(result.code, 0, "PyYAML could not read the document: " .. tostring(result.stderr))
  return vim.json.decode(result.stdout)
end

---@return boolean opened, string plaintext
local function opens_with(pass, path)
  local result = run_vault({ "decrypt", "--vault-password-file", pass, "--output", "-", path })
  return result.code == 0, result.stdout or ""
end

---The two-sided rekey assertion: only "the new password works and the old one
---does not" distinguishes a real rotation from one that reported success and
---changed nothing.
local function assert_rotated(path, old_pass, new_pass, expected, label)
  local new_ok, plaintext = opens_with(new_pass, path)
  assert_true(new_ok, label .. ": the NEW password must open the rekeyed file")
  assert_eq(plaintext, expected, label .. ": the content must survive the rekey")
  local old_ok = opens_with(old_pass, path)
  assert_true(not old_ok, label .. ": the OLD password must NOT open the rekeyed file")
end

---Encrypt a fixture with the real binary, so no fixture is produced by the code
---being tested.
---
---Written to a new file: where there is no `shred`, as on macOS, `ansible-vault`
---fails to replace a file of a single byte.
local function make_vault_file(dir, name, content, vault_id, pass)
  local path = dir .. "/" .. name
  local args = { "encrypt" }
  if vault_id then
    vim.list_extend(args, { "--vault-id", vault_id .. "@" .. pass })
  else
    vim.list_extend(args, { "--vault-password-file", pass })
  end
  vim.list_extend(args, { "--output", path, "-" })
  local result = run_vault(args, content)
  assert_eq(result.code, 0, "failed to build fixture " .. name .. ": " .. tostring(result.stderr))
  return path
end

local function reset(opts)
  local config = { ansible_vault_path = ansible_vault }
  for key, value in pairs(opts or {}) do
    config[key] = value
  end
  vault.setup(config)
end

local function fresh_buffers()
  for _, buf in ipairs(vim.api.nvim_list_bufs()) do
    pcall(vim.api.nvim_buf_delete, buf, { force = true })
  end
end

---Run one check, and leave the environment as it was found.
---
---A check that sets an `ANSIBLE_*` variable and clears it on the way out never
---gets there if it fails, and because a failure here is reported and execution
---continues, that variable would then be in force for every later check. So the
---restoration happens here, where a failure cannot skip it.
local function check(name, fn)
  ran = ran + 1
  io.stdout:write("REAL ", name, "\n")
  io.stdout:flush()

  local env_before = {}
  for key, value in pairs(vim.fn.environ()) do
    if key:match("^ANSIBLE_") then
      env_before[key] = value
    end
  end

  local notify = vim.notify
  notifications = {}
  vim.notify = function(message, level)
    table.insert(notifications, { message = tostring(message), level = level })
  end
  local ok, err = xpcall(fn, debug.traceback)
  vim.notify = notify

  fresh_buffers()
  for key in pairs(vim.fn.environ()) do
    if key:match("^ANSIBLE_") and env_before[key] == nil then
      vim.env[key] = nil
    end
  end
  for key, value in pairs(env_before) do
    vim.env[key] = value
  end

  if not ok then
    failures = failures + 1
    io.stderr:write("FAILED ", name, "\n", tostring(err), "\n")
    io.stderr:flush()
  end
end

--- Whole-file lifecycle ----------------------------------------------------

check("whole Decrypt then :w saves the exact plaintext bytes", function()
  local dir = temp_dir()
  local pass = password_file(dir, "pass", "secret")
  reset({ password_files = pass })

  -- Every shape of trailing newline, plus CRLF, through real Ansible. The last
  -- three end in a carriage return with no final newline, where that byte has no
  -- line ending to live in and is easy to drop.
  local cases = {
    { "plain.yml", "plain: value\n" },
    { "noeol.yml", "plain: value" },
    { "blanks.yml", "plain: value\n\n\n" },
    { "crlf.yml", "a: 1\r\nb: 2\r\n" },
    { "trailing-cr.yml", "a\r" },
    { "bare-cr.yml", "\r" },
    { "crlf-then-cr.yml", "a\r\nb\r" },
  }
  for _, case in ipairs(cases) do
    local path = make_vault_file(dir, case[1], case[2], nil, pass)
    local buf = open_file(path)
    vim.cmd("VaultDecrypt")
    wait_until(function()
      return (lines(buf)[1] or ""):match("^%$ANSIBLE_VAULT") == nil
    end, case[1] .. ": decrypt did not finish")
    vim.cmd("silent write")
    assert_eq(read_file(path), case[2], case[1] .. ": :w after VaultDecrypt must save the plaintext byte for byte")
    fresh_buffers()
  end
end)

for _, setting in ipairs({ "ANSIBLE_VERBOSITY", "ANSIBLE_DEBUG" }) do
  check(setting .. " cannot add diagnostics to decrypted bytes", function()
    local dir = temp_dir()
    local pass = password_file(dir, "pass", "secret")
    local content = "Using my own text as config file\nno final newline"
    local path = make_vault_file(dir, "secret.yml", content, nil, pass)
    reset({ password_files = pass })
    local buf = open_file(path)
    local value = setting == "ANSIBLE_VERBOSITY" and "4" or "1"
    vim.env[setting] = value
    vim.cmd("VaultDecrypt")
    wait_until(function()
      return not lines(buf)[1]:match("^%$ANSIBLE_VAULT")
    end, "decrypt did not finish")
    vim.cmd("silent write")
    assert_eq(read_file(path), content)
    assert_eq(vim.env[setting], value, "the editor's own environment must not change")
  end)
end

check("whole Encrypt then :w saves ciphertext only", function()
  local dir = temp_dir()
  local pass = password_file(dir, "pass", "secret")
  reset({ password_files = pass })

  local path = dir .. "/live.yml"
  local bytes = "\239\187\191# caf\195\169\r\napi_key: SUPERSECRET\r\n"
  write_file(path, bytes)
  local buf = open_file(path)
  vim.cmd("VaultEncrypt")
  wait_until(function()
    return (lines(buf)[1] or ""):match("^%$ANSIBLE_VAULT") ~= nil
  end, "encrypt did not finish")
  vim.cmd("silent write")

  local contents = read_file(path)
  assert_true(contents:match("^%$ANSIBLE_VAULT"), "the file should be ciphertext")
  assert_true(contents:find("SUPERSECRET", 1, true) == nil, "plaintext reached disk")
  local ok, plaintext = opens_with(pass, path)
  assert_true(ok, "the configured password should open it")
  assert_eq(plaintext, bytes, "the content must round trip")
end)

check("whole Edit writes ciphertext the same password opens", function()
  local dir = temp_dir()
  local pass = password_file(dir, "pass", "secret")
  reset({ password_files = pass })
  local path = make_vault_file(dir, "edit.yml", "plain: before\n", nil, pass)

  local source = open_file(path)
  vim.cmd("VaultEdit")
  wait_until(function()
    return vim.api.nvim_get_current_buf() ~= source
  end, "VaultEdit did not open a scratch buffer")
  local scratch = vim.api.nvim_get_current_buf()
  assert_eq(lines(scratch), { "plain: before" }, "the scratch should hold the decrypted file")

  vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: after", "extra: line" })
  vim.cmd("silent write")
  wait_until(function()
    return not vim.api.nvim_buf_is_valid(scratch)
  end, "a successful whole-file Edit save must dispose its plaintext scratch")
  assert_eq(vim.api.nvim_get_current_buf(), source, "whole-file Edit should return to its source buffer")
  assert_true(not vim.bo[source].modified, "the refreshed ciphertext source should be clean")
  assert_true((lines(source)[1] or ""):match("^%$ANSIBLE_VAULT") ~= nil, "the source should show ciphertext")

  local ok, plaintext = opens_with(pass, path)
  assert_true(ok, "the edited file should open with the same password")
  assert_eq(plaintext, "plain: after\nextra: line\n")
end)

check("Create writes a file that only ever held ciphertext", function()
  local dir = temp_dir()
  local pass = password_file(dir, "pass", "secret")
  reset({ password_files = pass })

  local path = dir .. "/created.yml"
  vim.cmd("VaultCreate " .. vim.fn.fnameescape(path))
  local scratch = vim.api.nvim_get_current_buf()
  assert_eq(vim.fn.filereadable(path), 0, "nothing should exist on disk before the first write")
  vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "brand: new" })
  vim.cmd("silent write")
  wait_until(function()
    return not vim.api.nvim_buf_is_valid(scratch)
  end, "a successful Create save must dispose its plaintext scratch")
  assert_eq(vim.api.nvim_buf_get_name(0), path, "Create should open the ciphertext target after saving")
  assert_eq(vim.bo[0].buftype, "")
  assert_true(read_file(path):match("^%$ANSIBLE_VAULT"), "VaultCreate must write ciphertext")
  assert_eq(vim.fn.getfperm(path), "rw-------", "a new vault file must not be world readable")
  local ok, plaintext = opens_with(pass, path)
  assert_true(ok)
  assert_eq(plaintext, "brand: new\n")
end)

check("a 1.2 vault id label survives Decrypt then Encrypt", function()
  local dir = temp_dir()
  local pass = password_file(dir, "prod-pass", "prodsecret")
  local path = make_vault_file(dir, "labelled.yml", "plain: labelled\n", "prod", pass)
  assert_true(
    read_file(path):match("^%$ANSIBLE_VAULT;1%.2;AES256;prod") ~= nil,
    "fixture should be a labelled 1.2 file"
  )

  reset({ vault_ids = { "prod@" .. pass } })
  local buf = open_file(path)
  vim.cmd("VaultDecrypt")
  wait_until(function()
    return lines(buf)[1] == "plain: labelled"
  end, "decrypt of the labelled file did not finish")
  vim.cmd("VaultEncrypt")
  wait_until(function()
    return (lines(buf)[1] or ""):match("^%$ANSIBLE_VAULT") ~= nil
  end, "re-encrypt did not finish")
  vim.cmd("silent write")

  assert_eq(
    read_file(path):match("^[^\n]*"),
    "$ANSIBLE_VAULT;1.2;AES256;prod",
    "re-encrypting must not rewrite the file as 1.1 and drop its label"
  )
  local ok, plaintext = opens_with(pass, path)
  assert_true(ok)
  assert_eq(plaintext, "plain: labelled\n")
end)

check("only password_files configured still keeps a 1.2 label", function()
  local dir = temp_dir()
  local pass = password_file(dir, "prod-pass", "prodsecret")
  local path = make_vault_file(dir, "labelled.yml", "plain: labelled\n", "prod", pass)

  -- A password file has no label of its own, so the label has to come from the
  -- file's own header or this save fails outright.
  reset({ password_files = pass })
  local buf = open_file(path)
  vim.cmd("VaultDecrypt")
  wait_until(function()
    return lines(buf)[1] == "plain: labelled"
  end, "decrypt did not finish")
  vim.cmd("VaultEncrypt")
  wait_until(function()
    return (lines(buf)[1] or ""):match("^%$ANSIBLE_VAULT") ~= nil
  end, "re-encrypt with only password_files did not finish")
  vim.cmd("silent write")
  assert_eq(read_file(path):match("^[^\n]*"), "$ANSIBLE_VAULT;1.2;AES256;prod")
  assert_true(select(1, opens_with(pass, path)))
end)

--- Inline values ---------------------------------------------------------

---Pull the `!vault` block out of the buffer and write it out as a vault file, so
---the value can be read back through actual cryptography rather than through the
---code that put it there.
local function extract_envelope(buf, dir, name)
  local block = {}
  local started = false
  for _, line in ipairs(lines(buf)) do
    if line:match("^%s*%$ANSIBLE_VAULT;") then
      started = true
    end
    if started then
      if not line:match("^%s*%x+%s*$") and not line:match("^%s*%$ANSIBLE_VAULT;") then
        break
      end
      table.insert(block, (line:gsub("^%s+", "")))
    end
  end
  assert_true(#block >= 2, "no vault envelope was found in the buffer")
  local path = dir .. "/" .. (name or "extracted.vault")
  write_file(path, table.concat(block, "\n") .. "\n")
  return path, #block
end

local function decrypt_inline(buf, pass, dir)
  local path = extract_envelope(buf, dir)
  local ok, plaintext = opens_with(pass, path)
  assert_true(ok, "the extracted inline envelope should decrypt")
  return plaintext
end

for _, command in ipairs({ "VaultEdit", "VaultCreate" }) do
  check("inline encryption inside " .. command .. " uses the target project", function()
    local dir, other = temp_dir(), temp_dir()
    local ours = password_file(dir, "pass", "ours")
    local theirs = password_file(other, "pass", "theirs")
    write_file(dir .. "/ansible.cfg", "[defaults]\nvault_identity_list = target@pass\n")
    write_file(other .. "/ansible.cfg", "[defaults]\nvault_identity_list = other@pass\n")
    reset({})
    if command == "VaultEdit" then
      local source = open_file(make_vault_file(dir, "vault.yml", "token: value\n", "target", ours))
      vim.cmd("VaultEdit")
      wait_until(function()
        return vim.api.nvim_get_current_buf() ~= source
      end)
    else
      vim.cmd("VaultCreate " .. vim.fn.fnameescape(dir .. "/new.yml"))
      vim.api.nvim_buf_set_lines(0, 0, -1, false, { "token: value" })
    end

    local original = vim.fn.getcwd()
    vim.cmd("cd " .. vim.fn.fnameescape(other))
    local labels = vim.fn.getcompletion("VaultEncrypt --encrypt-vault-id ", "cmdline")
    vim.cmd("1VaultEncrypt")
    wait_until(function()
      return lines()[1]:find("!vault", 1, true)
    end)
    vim.cmd("cd " .. vim.fn.fnameescape(original))
    local path = extract_envelope(0, dir)
    local ok, plaintext = opens_with(ours, path)
    assert_true(ok, "the target project's password must open the value")
    assert_eq(plaintext, "value")
    assert_true(not select(1, opens_with(theirs, path)))
    assert_eq(labels, { "target" })
  end)
end

check("a team/dev label works for whole and inline encryption", function()
  local dir = temp_dir()
  local pass = password_file(dir, "pass", "secret")
  reset({ vault_ids = { "team/dev@" .. pass } })
  local path = dir .. "/vars.yml"
  write_file(path, "password: value\n")
  local buf = open_file(path)
  vim.cmd("1VaultEncrypt")
  wait_until(function()
    return lines(buf)[1] == "password: !vault |"
  end, "inline encryption did not finish")
  local header = "$ANSIBLE_VAULT;1.2;AES256;team/dev"
  assert_eq(vim.trim(lines(buf)[2]), header)
  assert_eq(decrypt_inline(buf, pass, dir), "value")

  vim.cmd("VaultEncrypt")
  wait_until(function()
    return lines(buf)[1] == header
  end, "whole-file encryption did not finish")
  vim.cmd("silent write")
  assert_true(select(1, opens_with(pass, path)))
end)

check("an inline value goes back to its own vault id among several", function()
  local dir = temp_dir()
  local dev, prod = password_file(dir, "dev", "dev-secret"), password_file(dir, "prod", "prod-secret")
  reset({ vault_ids = { "dev@" .. dev, "prod@" .. prod } })
  local path = dir .. "/vars.yml"
  write_file(path, "password: value\n")
  local buf = open_file(path)
  local command = "1VaultEncrypt --encrypt-vault-id prod"
  for _ = 1, 2 do
    vim.cmd(command)
    wait_until(function()
      return lines(buf)[1] == "password: !vault |"
    end, "inline encryption did not finish")
    assert_eq(vim.trim(lines(buf)[2]), "$ANSIBLE_VAULT;1.2;AES256;prod")
    assert_eq(decrypt_inline(buf, prod, dir), "value")
    vim.cmd("VaultDecrypt")
    wait_until(function()
      return lines(buf)[1] == "password: value"
    end, "inline decryption did not finish")
    command = "1VaultEncrypt"
  end
end)

check("a team/dev label works for Create and Rekey", function()
  local dir = temp_dir()
  local old = password_file(dir, "old", "old-secret")
  local new = password_file(dir, "new", "new-secret")
  reset({ vault_ids = "team/dev@" .. old })
  local path = dir .. "/created.yml"
  vim.cmd("VaultCreate " .. vim.fn.fnameescape(path))
  local scratch = vim.api.nvim_get_current_buf()
  vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "plain: value" })
  vim.cmd("silent write")
  wait_until(function()
    return not vim.api.nvim_buf_is_valid(scratch)
  end, "Create did not finish")
  local before = read_file(path)
  local header = "$ANSIBLE_VAULT;1.2;AES256;team/dev"
  assert_eq(before:match("^[^\n]*"), header)
  vim.cmd("VaultRekey --new-vault-id team/dev@" .. vim.fn.fnameescape(new))
  wait_until(function()
    return read_file(path) ~= before
  end, "Rekey did not finish")
  assert_eq(read_file(path):match("^[^\n]*"), header)
  assert_rotated(path, old, new, "plain: value\n", "team/dev rekey")
end)

check("range Encrypt preserves each value's exact bytes through real Ansible", function()
  local dir = temp_dir()
  local pass = password_file(dir, "pass", "secret")
  reset({ password_files = pass })

  local cases = {
    { { 'password: "a\\x00b\\u0000c\\U00000000d"' }, "a\0b\0c\0d" },
    { { "password: secret" }, "secret" },
    { { [["key\n$ANSIBLE_VAULT;1.1;AES256\n6162\n\n": secret]] }, "secret" },
    { { "password: |-", "  first", "  second" }, "first\nsecond" },
    { { "password: |", "  first", "  second" }, "first\nsecond\n" },
    { { "password: |+", "  first", "", "" }, "first\n\n\n" },
    { { "password: |2-", "    indented", "  normal" }, "  indented\nnormal" },
    { { "    - password: value" }, "value" },
    -- The apostrophe is data and the trailing comment is a comment, so the bytes
    -- real Ansible encrypted must be the password alone.
    { { "password: don't # deployment password" }, "don't" },
  }
  for index, case in ipairs(cases) do
    local buf = vim.api.nvim_create_buf(true, false)
    vim.api.nvim_set_current_buf(buf)
    vim.api.nvim_buf_set_lines(buf, 0, -1, false, case[1])
    vim.cmd("1," .. #case[1] .. "VaultEncrypt")
    wait_until(function()
      return table.concat(lines(buf), "\n"):find("!vault", 1, true) ~= nil
    end, "case " .. index .. ": inline encrypt did not finish")
    assert_eq(decrypt_inline(buf, pass, dir), case[2], "case " .. index .. ": the value's bytes must be preserved")
    fresh_buffers()
  end
end)

check("an empty inline string survives Encrypt and Rekey", function()
  local dir = temp_dir()
  local old = password_file(dir, "old", "secret")
  local new = password_file(dir, "new", "rotated")
  reset({ password_files = old })
  local buf = vim.api.nvim_create_buf(true, false)
  vim.api.nvim_set_current_buf(buf)
  local input = { 'password: ""', "  # note", "other: keep" }
  vim.api.nvim_buf_set_lines(buf, 0, -1, false, input)
  vim.cmd("1VaultEncrypt")
  wait_until(function()
    return lines(buf)[1] == "password: !vault |"
  end, "empty string encryption did not finish")
  assert_eq(decrypt_inline(buf, old, dir), "")

  vim.api.nvim_win_set_cursor(0, { 1, 0 })
  local before = lines(buf)
  vim.cmd("VaultRekey --new-vault-password-file " .. vim.fn.fnameescape(new))
  wait_until(function()
    return not vim.deep_equal(lines(buf), before)
  end, "empty string rekey did not finish")
  assert_rotated(extract_envelope(buf, dir), old, new, "", "empty value")

  vim.cmd("VaultDecrypt --vault-password-file " .. vim.fn.fnameescape(new))
  wait_until(function()
    return lines(buf)[1] ~= "password: !vault |"
  end)
  assert_eq(lines(buf), input)
end)

check("PyYAML reads decrypted strings exactly between neighbouring keys", function()
  local dir = temp_dir()
  local pass = password_file(dir, "pass", "secret")
  reset({ password_files = pass })

  local cases = {
    { "password: |\n  # 中文\n  \techo ok", "1,3", "# 中文\n\techo ok\n" },
    { 'password: "first\\n\\n"', "1", "first\n\n" },
    { 'password: "\\n"', "1", "\n" },
    { 'password: ",abc"', "1", ",abc" },
    { 'password: "? x"', "1", "? x" },
    { [[password: "a\0\x7f\x80\N\L\P\nend"]], "1", "a\0\127\194\128\194\133\226\128\168\226\128\169\nend" },
  }
  for i, case in ipairs(cases) do
    local path = dir .. "/vars" .. i .. ".yml"
    write_file(path, case[1] .. "\n\nother: keep\n")
    local buf = open_file(path)
    vim.cmd(case[2] .. "VaultEncrypt")
    wait_until(function()
      return lines(buf)[1] == "password: !vault |"
    end, "inline encrypt did not finish")
    vim.cmd("1," .. (#lines(buf) - 2) .. "VaultDecrypt")
    wait_until(function()
      return lines(buf)[1] ~= "password: !vault |"
    end, "inline decrypt did not finish")
    vim.cmd("silent write")
    assert_eq(lines(buf)[#lines(buf) - 1], "", "the separator should stay in place")
    assert_eq(yaml_load(read_file(path)), { password = case[3], other = "keep" })
  end
end)

-- A line-based extraction would silently discard a comment or spaces that
-- YAML actually includes in the ciphertext. Only remove the custom tag.
local function assert_yaml_vault(buf, pass, expected, suffix)
  assert_eq(lines(buf)[1], "password: !vault |")
  local document = table.concat(lines(buf), "\n"):gsub("!vault ", "", 1)
  assert_true(vim.endswith(document, suffix), "the neighbouring lines must stay in place")
  local ciphertext = yaml_load(document).password
  local result = run_vault({ "decrypt", "--vault-password-file", pass, "--output", "-", "-" }, ciphertext)
  assert_eq(result.code, 0, "Ansible could not decrypt the value read by PyYAML")
  assert_eq(result.stdout, expected)
end

for _, case in ipairs({ { "comment", "  # note" }, { "padded blank line", "     " } }) do
  check("inline Encrypt keeps a following " .. case[1] .. " outside the ciphertext", function()
    local dir = temp_dir()
    local pass = password_file(dir, "pass", "secret")
    reset({ password_files = pass })
    local path = dir .. "/vars.yml"
    local suffix = "\n" .. case[2] .. "\nother: keep"
    write_file(path, "password: value" .. suffix .. "\n")
    local buf = open_file(path)
    vim.cmd("1VaultEncrypt")
    wait_until(function()
      return lines(buf)[1] == "password: !vault |"
    end, "inline encryption did not finish")
    assert_yaml_vault(buf, pass, "value", suffix)
  end)
end

local function inline_with_comment(dir, pass, value)
  reset({ password_files = pass })
  local path = dir .. "/vars.yml"
  local suffix = "\n  # note\nother: keep"
  local result = run_vault({ "encrypt_string", "--vault-password-file", pass, "--stdin-name", "password", "-" }, value)
  assert_eq(result.code, 0)
  write_file(path, vim.trim(result.stdout) .. suffix .. "\n")
  return open_file(path), suffix, path
end

check("inline Edit keeps a following comment outside the ciphertext", function()
  local dir = temp_dir()
  local pass = password_file(dir, "pass", "secret")
  local buf, suffix = inline_with_comment(dir, pass, "old")
  vim.cmd("VaultEdit")
  wait_until(function()
    return vim.api.nvim_get_current_buf() ~= buf
  end, "inline Edit did not open")
  vim.api.nvim_buf_set_lines(0, 0, -1, false, { "edited" })
  vim.cmd("silent write")
  assert_yaml_vault(buf, pass, "edited", suffix)
end)

check("inline Rekey keeps a following comment outside the ciphertext", function()
  local dir = temp_dir()
  local old = password_file(dir, "old", "secret")
  local new = password_file(dir, "new", "new-secret")
  local buf, suffix = inline_with_comment(dir, old, "original")
  local before = lines(buf)
  vim.cmd("VaultRekey --new-vault-password-file " .. vim.fn.fnameescape(new))
  wait_until(function()
    return not vim.deep_equal(lines(buf), before)
  end, "inline Rekey did not finish")
  assert_yaml_vault(buf, new, "original", suffix)
end)

check("inline Decrypt leaves an indented comment outside the value", function()
  local dir = temp_dir()
  local pass = password_file(dir, "pass", "secret")
  local buf, suffix, path = inline_with_comment(dir, pass, "first\nsecond\n")
  vim.cmd("VaultDecrypt")
  wait_until(function()
    return lines(buf)[1] ~= "password: !vault |"
  end, "inline decryption did not finish")
  vim.cmd("silent write")
  assert_eq(yaml_load(read_file(path)), { password = "first\nsecond\n", other = "keep" })
  assert_true(vim.endswith(read_file(path), suffix .. "\n"))

  vim.cmd("1," .. (#lines(buf) - 2) .. "VaultEncrypt")
  wait_until(function()
    return lines(buf)[1] == "password: !vault |"
  end, "the comment should not prevent re-encryption")
  assert_yaml_vault(buf, pass, "first\nsecond\n", suffix)
end)

check("inline Decrypt then range Encrypt round trips through real Ansible", function()
  local dir = temp_dir()
  local pass = password_file(dir, "pass", "secret")
  reset({ password_files = pass })

  -- Build the block with the real binary via the plugin, then take it apart.
  local buf = vim.api.nvim_create_buf(true, false)
  vim.api.nvim_set_current_buf(buf)
  vim.api.nvim_buf_set_lines(buf, 0, -1, false, { "password: |", "  one", "  two" })
  vim.cmd("1,3VaultEncrypt")
  wait_until(function()
    return table.concat(lines(buf), "\n"):find("!vault", 1, true) ~= nil
  end, "inline encrypt did not finish")
  assert_eq(decrypt_inline(buf, pass, dir), "one\ntwo\n")

  vim.api.nvim_win_set_cursor(0, { 1, 0 })
  vim.env.ANSIBLE_VERBOSITY = "1"
  vim.cmd("VaultDecrypt")
  wait_until(function()
    return table.concat(lines(buf), "\n"):find("!vault", 1, true) == nil
  end, "inline decrypt did not finish")
  assert_eq(lines(buf), { "password: |2+", "  one", "  two" }, "the value must come back as a literal block")

  vim.cmd("1,3VaultEncrypt")
  wait_until(function()
    return table.concat(lines(buf), "\n"):find("!vault", 1, true) ~= nil
  end, "re-encrypt did not finish")
  vim.env.ANSIBLE_VERBOSITY = nil
  assert_eq(decrypt_inline(buf, pass, dir), "one\ntwo\n", "the value must survive a full round trip")
end)

---A keyless list item (`- !vault |`) has no mapping past its dash, so the block
---it decrypts into is indented from the sequence. A body pushed two spaces
---further is still valid YAML — and is silently a different value, with two
---leading spaces on every line. Only a real parser can settle that.
check("a keyless list item decrypts to the value YAML reads back", function()
  local dir = temp_dir()
  local pass = password_file(dir, "pass", "secret")
  reset({ password_files = pass })

  local buf = vim.api.nvim_create_buf(true, false)
  vim.api.nvim_set_current_buf(buf)
  vim.api.nvim_buf_set_lines(buf, 0, -1, false, { "- |", "  first", "  second", "- other" })
  vim.cmd("1,3VaultEncrypt")
  wait_until(function()
    return table.concat(lines(buf), "\n"):find("!vault", 1, true) ~= nil
  end, "keyless list encrypt did not finish")
  assert_eq(decrypt_inline(buf, pass, dir), "first\nsecond\n", "the list item's bytes must reach Ansible intact")

  local new = password_file(dir, "new", "rotated")
  local before = lines(buf)
  vim.api.nvim_win_set_cursor(0, { 1, 0 })
  vim.cmd("VaultRekey --new-vault-password-file " .. vim.fn.fnameescape(new))
  wait_until(function()
    return not vim.deep_equal(lines(buf), before)
  end, "keyless list rekey did not finish")
  assert_rotated(extract_envelope(buf, dir), pass, new, "first\nsecond\n", "keyless list rekey")

  reset({ password_files = new })
  vim.api.nvim_win_set_cursor(0, { 1, 0 })
  vim.cmd("VaultDecrypt")
  wait_until(function()
    return table.concat(lines(buf), "\n"):find("!vault", 1, true) == nil
  end, "keyless list decrypt did not finish")

  local document = yaml_load(table.concat(lines(buf), "\n") .. "\n")
  assert_eq(document[1], "first\nsecond\n", "PyYAML must read back exactly the decrypted bytes")
  assert_eq(document[2], "other", "the neighbouring list item must still be its own value")

  vim.cmd("1," .. (#lines(buf) - 1) .. "VaultEncrypt")
  wait_until(function()
    return table.concat(lines(buf), "\n"):find("!vault", 1, true) ~= nil
  end, "keyless list re-encrypt did not finish")
  assert_eq(decrypt_inline(buf, new, dir), "first\nsecond\n", "the value must survive a full round trip")
end)

check("inline Edit writes the edited value back into the buffer only", function()
  local dir = temp_dir()
  local pass = password_file(dir, "pass", "secret")
  reset({ password_files = pass })

  local path = dir .. "/vars.yml"
  write_file(path, "before: keep\n-password: original\nafter: keep\n")
  local source = open_file(path)
  vim.cmd("2VaultEncrypt")
  wait_until(function()
    return table.concat(lines(source), "\n"):find("!vault", 1, true) ~= nil
  end, "inline encrypt did not finish")
  vim.cmd("silent write")
  local on_disk = read_file(path)

  vim.api.nvim_win_set_cursor(0, { 2, 0 })
  vim.cmd("VaultEdit")
  wait_until(function()
    return vim.api.nvim_get_current_buf() ~= source
  end, "inline VaultEdit did not open a scratch buffer")
  local scratch = vim.api.nvim_get_current_buf()
  assert_eq(lines(scratch), { "original" }, "the scratch should hold just the value")

  vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "rotated" })
  vim.cmd("silent write")
  wait_until(function()
    return not vim.api.nvim_buf_is_valid(scratch)
  end, "a successful inline Edit save must dispose its plaintext scratch")
  assert_eq(vim.api.nvim_get_current_buf(), source, "inline Edit should return to its source buffer")
  assert_eq(read_file(path), on_disk, "an inline edit must never save the source YAML")
  assert_true(vim.bo[source].modified, "the source is left for the user to save")
  -- No trailing newline: the value it opened with had none, and 'endofline'
  -- carries that through the edit.
  assert_eq(decrypt_inline(source, pass, dir), "rotated", "the new value must be what the block now holds")

  -- `encrypt_string` would refuse this one.
  vim.cmd("VaultEdit")
  wait_until(function()
    return vim.api.nvim_get_current_buf() ~= source
  end, "inline VaultEdit did not open a second scratch buffer")
  vim.api.nvim_buf_set_lines(0, 0, -1, false, {})
  vim.cmd("silent write")
  assert_eq(decrypt_inline(source, pass, dir), "", "a value can be emptied")
  assert_eq(lines(source)[1], "before: keep")
  assert_eq(lines(source)[2], "-password: !vault |")
  assert_eq(lines(source)[#lines(source)], "after: keep")
end)

--- Rekey -----------------------------------------------------------------

check("whole Rekey 1.1 really changes the password", function()
  local dir = temp_dir()
  local old = password_file(dir, "old", "old-secret")
  local new = password_file(dir, "new", "new-secret")
  local path = make_vault_file(dir, "secret.yml", "token: original\n", nil, old)
  write_file(path, read_file(path) .. "\n\n")

  reset({ password_files = old })
  open_file(path)
  local before = read_file(path)
  vim.cmd("VaultRekey --new-vault-password-file " .. vim.fn.fnameescape(new))
  wait_until(function()
    local now = read_file(path)
    return now ~= before and now:match("^%$ANSIBLE_VAULT") ~= nil
  end, "the rekey did not rewrite the file as a complete envelope")

  assert_rotated(path, old, new, "token: original\n", "1.1 rekey")
end)

check("whole Rekey keeps a 1.2 label and really changes the password", function()
  local dir = temp_dir()
  local old = password_file(dir, "old", "old-secret")
  local new = password_file(dir, "new", "new-secret")
  local path = make_vault_file(dir, "secret.yml", "token: original\n", "prod", old)

  reset({ vault_ids = "prod@" .. old })
  open_file(path)
  local before = read_file(path)
  vim.cmd("VaultRekey --new-vault-password-file " .. vim.fn.fnameescape(new))
  wait_until(function()
    local now = read_file(path)
    return now ~= before and now:match("^%$ANSIBLE_VAULT") ~= nil
  end, "the rekey did not rewrite the file")

  assert_true(read_file(path):match("^%$ANSIBLE_VAULT;1%.2;AES256;prod") ~= nil, "the 1.2 label must survive a rekey")
  assert_rotated(path, old, new, "token: original\n", "1.2 rekey")
end)

---Behaviour 1, verified against ansible-core 2.21.4.
---
---`ansible-vault rekey` reads `--encrypt-vault-id` *or* the inherited
---`DEFAULT_VAULT_ENCRYPT_IDENTITY`, and if either is set it seeds the pool of
---NEW secrets with the OLD identities and then matches by label. With an
---`ansible.cfg` that sets `vault_encrypt_identity` to a label the old
---configuration also carries, the rekey prints "Rekey successful", writes the
---same 1.2 header back, and leaves the file on its OLD password.
check("an ansible.cfg encrypt identity cannot make a rekey a silent no-op", function()
  local dir = temp_dir()
  local old = password_file(dir, "old-pass", "old-secret")
  local new = password_file(dir, "new-pass", "new-secret")
  write_file(dir .. "/ansible.cfg", "[defaults]\nvault_identity_list = prod@old-pass\nvault_encrypt_identity = prod\n")
  local path = make_vault_file(dir, "secret.yml", "token: original\n", "prod", old)

  -- Nothing configured in the plugin: ansible.cfg is the credential source, and
  -- the encrypt identity is inherited exactly as a user's project would.
  reset({})
  open_file(path)
  local before = read_file(path)
  vim.cmd("VaultRekey --new-vault-password-file " .. vim.fn.fnameescape(new))
  wait_until(function()
    local now = read_file(path)
    return now ~= before and now:match("^%$ANSIBLE_VAULT") ~= nil
  end, "the rekey did not rewrite the file")

  -- Exit code and header are both useless here: the broken case produces both.
  assert_rotated(path, old, new, "token: original\n", "inherited encrypt identity")
end)

check("an inherited encrypt identity in the environment cannot make a rekey a no-op", function()
  local dir = temp_dir()
  local old = password_file(dir, "old-pass", "old-secret")
  local new = password_file(dir, "new-pass", "new-secret")
  write_file(dir .. "/ansible.cfg", "[defaults]\nvault_identity_list = prod@old-pass\n")
  local path = make_vault_file(dir, "secret.yml", "token: original\n", "prod", old)

  vim.env.ANSIBLE_VAULT_ENCRYPT_IDENTITY = "prod"
  reset({})
  open_file(path)
  local before = read_file(path)
  vim.cmd("VaultRekey --new-vault-password-file " .. vim.fn.fnameescape(new))
  wait_until(function()
    local now = read_file(path)
    return now ~= before and now:match("^%$ANSIBLE_VAULT") ~= nil
  end, "the rekey did not rewrite the file")

  -- No manual cleanup: `check` restores ANSIBLE_* however this ends.
  assert_rotated(path, old, new, "token: original\n", "inherited ANSIBLE_VAULT_ENCRYPT_IDENTITY")
end)

check("inline Rekey really changes the password for that value", function()
  local dir = temp_dir()
  local old = password_file(dir, "old", "old-secret")
  local new = password_file(dir, "new", "new-secret")
  reset({ password_files = old })

  local buf = vim.api.nvim_create_buf(true, false)
  vim.api.nvim_set_current_buf(buf)
  vim.api.nvim_buf_set_lines(buf, 0, -1, false, { '"-password": rotate-me' })
  vim.cmd("1VaultEncrypt")
  wait_until(function()
    return table.concat(lines(buf), "\n"):find("!vault", 1, true) ~= nil
  end, "inline encrypt did not finish")

  local before = table.concat(lines(buf), "\n")
  -- No range: a real envelope is many lines long, and the cursor sitting in the
  -- block is how this is used.
  vim.api.nvim_win_set_cursor(0, { 1, 0 })
  vim.cmd("VaultRekey --new-vault-password-file " .. vim.fn.fnameescape(new))
  wait_until(function()
    return table.concat(lines(buf), "\n") ~= before
  end, "inline rekey did not rewrite the value")

  assert_eq(lines(buf)[1], '"-password": !vault |')
  -- Same two-sided check, on the extracted envelope.
  local path = extract_envelope(buf, dir, "inline.vault")
  assert_rotated(path, old, new, "rotate-me", "inline rekey")
end)

--- ansible.cfg and identity precedence ------------------------------------

check("ansible.cfg alone supplies credentials", function()
  local dir = temp_dir()
  vim.fn.mkdir(dir .. "/group_vars/prod", "p")
  local pass = password_file(dir, ".vault_pass", "cfgsecret")
  write_file(dir .. "/ansible.cfg", "[defaults]\nvault_password_file = .vault_pass\nverbosity = 1\n")

  reset({})
  local path = dir .. "/group_vars/prod/vault.yml"
  write_file(path, "db_password: fromcfg\n")
  local buf = open_file(path)
  vim.cmd("VaultEncrypt")
  wait_until(function()
    return (lines(buf)[1] or ""):match("^%$ANSIBLE_VAULT") ~= nil
  end, "encrypting with ansible.cfg credentials failed")
  vim.cmd("silent write")
  local ok, plaintext = opens_with(pass, path)
  assert_true(ok, "the ansible.cfg password should open it")
  assert_eq(plaintext, "db_password: fromcfg\n")

  vim.cmd("VaultDecrypt")
  wait_until(function()
    return lines(buf)[1] == "db_password: fromcfg"
  end, "decrypting with ansible.cfg credentials failed")
  assert_eq(lines(buf), { "db_password: fromcfg" })
end)

check("no project config means no credentials from Neovim's directory or a skipped config", function()
  local dir, other = temp_dir(), temp_dir()
  local ours = password_file(dir, "pass", "ours")
  local theirs = password_file(other, "pass", "theirs")
  local config = "[defaults]\nvault_identity_list = prod@" .. theirs .. "\nvault_encrypt_identity = prod\n"
  write_file(other .. "/ansible.cfg", config)
  write_file(dir .. "/ansible.cfg", config)
  vim.fn.setfperm(dir, "rwxrwxrwx")
  local path = dir .. "/vars.yml"
  write_file(path, "keep: value\n")

  reset({})
  local original = vim.fn.getcwd()
  vim.cmd("cd " .. vim.fn.fnameescape(other))
  vim.env.ANSIBLE_CONFIG = ""
  vim.env.ANSIBLE_VAULT_PASSWORD_FILE = ours
  local buf = open_file(path)
  vim.cmd("VaultEncrypt")
  wait_until(function()
    return lines(buf)[1]:match("^%$ANSIBLE_VAULT") or #notifications > 1
  end)
  vim.cmd("cd " .. vim.fn.fnameescape(original))
  vim.env.ANSIBLE_VAULT_PASSWORD_FILE = nil
  vim.env.ANSIBLE_CONFIG = nil
  assert_true(notifications[1].message:find("Ignoring", 1, true))
  vim.cmd("silent write")
  local ok, plaintext = opens_with(ours, path)
  assert_true(ok, "only the environment password should work")
  assert_eq(plaintext, "keep: value\n")
  assert_true(not select(1, opens_with(theirs, path)))
end)

---A project config may be named `.ansible.cfg`, and Ansible reads that name from
---`$HOME` only — never from its working directory. So running the child in the
---directory the file was found in resolves nothing, and the credentials the
---health report says are available are not there.
check("a project .ansible.cfg supplies credentials, including for an inline rekey", function()
  local dir = temp_dir()
  vim.fn.mkdir(dir .. "/group_vars/prod", "p")
  local pass = password_file(dir, ".vault_pass", "dotcfgsecret")
  local new = password_file(dir, "new-pass", "new-secret")
  write_file(dir .. "/.ansible.cfg", "[defaults]\nvault_password_file = .vault_pass\n")

  reset({})
  local path = dir .. "/group_vars/prod/vault.yml"
  write_file(path, "db_password: fromdotcfg\n")
  local buf = open_file(path)
  vim.cmd("VaultEncrypt")
  wait_until(function()
    return (lines(buf)[1] or ""):match("^%$ANSIBLE_VAULT") ~= nil
  end, "encrypting with .ansible.cfg credentials failed")
  vim.cmd("silent write")
  local ok, plaintext = opens_with(pass, path)
  assert_true(ok, "the .ansible.cfg password should open it")
  assert_eq(plaintext, "db_password: fromdotcfg\n")

  vim.cmd("VaultDecrypt")
  wait_until(function()
    return lines(buf)[1] == "db_password: fromdotcfg"
  end, "decrypting with .ansible.cfg credentials failed")

  -- An inline rekey is two runs, and the second one builds its own credentials.
  local inline = dir .. "/group_vars/prod/inline.yml"
  write_file(inline, "password: rotate-me\n")
  local inline_buf = open_file(inline)
  vim.cmd("1VaultEncrypt")
  wait_until(function()
    return table.concat(lines(inline_buf), "\n"):find("!vault", 1, true) ~= nil
  end, "inline encrypt under .ansible.cfg did not finish")

  local before = table.concat(lines(inline_buf), "\n")
  vim.api.nvim_win_set_cursor(0, { 1, 0 })
  vim.cmd("VaultRekey --new-vault-password-file " .. vim.fn.fnameescape(new))
  wait_until(function()
    return table.concat(lines(inline_buf), "\n") ~= before
  end, "inline rekey under .ansible.cfg did not rewrite the value")
  assert_rotated(
    extract_envelope(inline_buf, dir, "dotcfg.vault"),
    pass,
    new,
    "rotate-me",
    "inline rekey under .ansible.cfg"
  )
end)

---This is what "The vault-ids default,default are available to encrypt" looks
---like when it is not handled: a configured password file alongside an
---ansible.cfg identity.
check("a configured password file works alongside an ansible.cfg identity", function()
  local dir = temp_dir()
  vim.fn.mkdir(dir .. "/group_vars/prod", "p")
  password_file(dir, ".vault_pass", "cfgsecret")
  write_file(dir .. "/ansible.cfg", "[defaults]\nvault_password_file = .vault_pass\n")
  local own = password_file(dir, "own_pass", "ownsecret")

  reset({ password_files = own })
  local path = dir .. "/group_vars/prod/clash.yml"
  write_file(path, "clash: value\n")
  local buf = open_file(path)
  vim.cmd("VaultEncrypt")
  wait_until(function()
    return (lines(buf)[1] or ""):match("^%$ANSIBLE_VAULT") ~= nil
  end, "encrypting alongside an ansible.cfg identity failed")
  vim.cmd("silent write")
  assert_true(select(1, opens_with(own, path)), "the configured password file should be the one used")
end)

for _, setting in ipairs({ "local_tmp", "home" }) do
  check("isolated encryption keeps the project " .. setting, function()
    local dir = temp_dir()
    local mine = password_file(dir, "mine", "selected")
    password_file(dir, "other", "other")
    write_file(dir .. "/ansible.cfg", "[defaults]\nvault_password_file = other\n" .. setting .. " = ./project-dir\n")
    local path = dir .. "/vars.yml"
    write_file(path, "value: keep\n")
    reset({ password_files = mine })
    if setting == "local_tmp" then
      -- Block the default temp directory even for a privileged test process.
      vim.env.ANSIBLE_HOME = dir .. "/not-a-directory"
      write_file(vim.env.ANSIBLE_HOME, "")
    end
    open_file(path)
    vim.cmd("VaultEncrypt")
    wait_until(function()
      return #notifications > 0
    end)
    vim.env.ANSIBLE_HOME = nil
    assert_eq(notifications[1].level, vim.log.levels.INFO, notifications[1].message)
    vim.cmd("silent write")
    assert_true(select(1, opens_with(mine, path)))
    local tmp = setting == "home" and "/project-dir/tmp" or "/project-dir"
    assert_eq(vim.fn.isdirectory(dir .. tmp), 1, "Ansible should create its temporary directory in the project")
  end)
end

check("several configured password files still encrypt", function()
  local dir = temp_dir()
  local first = password_file(dir, "first", "secret")
  local second = password_file(dir, "second", "other")
  reset({ password_files = { first, second } })

  local path = dir .. "/multi.yml"
  write_file(path, "multi: value\n")
  local buf = open_file(path)
  vim.cmd("VaultEncrypt")
  wait_until(function()
    return (lines(buf)[1] or ""):match("^%$ANSIBLE_VAULT") ~= nil
  end, "several password files must not make encryption unavailable")
  vim.cmd("silent write")
  assert_true(select(1, opens_with(first, path)), "the first identity is the one named for encryption")
end)

local function failing_script(dir)
  local path = dir .. "/unavailable"
  write_file(path, "#!/bin/sh\necho private-diagnostic >&2\nexit 1\n")
  vim.fn.setfperm(path, "rwx------")
  return path
end

local function check_refused(command, buf)
  local before = lines(buf)
  notifications = {}
  vim.cmd(command)
  wait_until(function()
    return #notifications > 0
  end)
  assert_eq(notifications[1].level, vim.log.levels.ERROR, vim.inspect(notifications))
  assert_eq(lines(buf), before, "no output from a failed operation should be applied")
  assert_true(not notifications[1].message:find("private-diagnostic", 1, true))
end

for _, kind in ipairs({ "missing", "empty", "script", "multiple", "ambiguous", "label" }) do
  check("credential failure on encrypt: " .. kind, function()
    local dir = temp_dir()
    local other = password_file(dir, "other", "other-secret")
    local path = dir .. "/vars.yml"
    write_file(path, "token: keep\n")
    local buf = open_file(path)
    local script = failing_script(dir)
    reset({})
    if kind == "multiple" then
      reset({ vault_ids = { "prod@" .. script, "dev@" .. other } })
      check_refused("VaultEncrypt", buf)
      reset({ vault_ids = { "dev@" .. other, "prod@" .. script, "prod@" .. other }, encrypt_vault_id = "prod" })
      check_refused("VaultEncrypt", buf)
      assert_true(notifications[1].message:find("prod", 1, true), notifications[1].message)
    elseif kind == "ambiguous" then
      write_file(dir .. "/ansible.cfg", "[defaults]\nvault_password_file = other\n")
      reset({ vault_ids = { "prod@" .. password_file(dir, "mine", "mine-secret"), "dev@" .. other } })
      check_refused("VaultEncrypt", buf)
      assert_true(notifications[1].message:find("--encrypt-vault-id", 1, true))
      assert_true(notifications[1].message:find("encrypt_vault_id in setup()", 1, true), notifications[1].message)
    elseif kind == "empty" then
      vim.env.ANSIBLE_VAULT_PASSWORD_FILE = other
      reset({ password_files = password_file(dir, "empty", "") })
      check_refused("1VaultEncrypt", buf)
    elseif kind == "missing" then
      write_file(dir .. "/ansible.cfg", "[defaults]\nvault_password_file = other\n")
      check_refused("VaultEncrypt --vault-password-file " .. dir .. "/missing", buf)
    else
      write_file(dir .. "/ansible.cfg", "[defaults]\nvault_identity_list = prod@other\n")
      if kind == "script" then
        check_refused("VaultEncrypt --vault-id prod@" .. script, buf)
      else
        local mine = password_file(dir, "mine", "mine-secret")
        check_refused("VaultEncrypt --vault-id dev@" .. mine .. " --encrypt-vault-id prod", buf)
      end
    end
  end)
end

for _, command in ipairs({ "VaultEncrypt", "1VaultEncrypt" }) do
  check("no write saves plaintext while a password script runs: " .. command, function()
    local dir = temp_dir()
    local script = dir .. "/slow"
    write_file(script, "#!/bin/sh\nsleep 0.5\necho secret\n")
    vim.fn.setfperm(script, "rwx------")
    reset({ password_files = script })
    local path = dir .. "/vars.yml"
    write_file(path, "token: old\n")
    local buf = open_file(path)
    vim.api.nvim_buf_set_lines(buf, 0, -1, false, { "token: PRIVATE" })
    vim.cmd("split")
    vim.cmd(command)
    for _, write in ipairs({ "write", "wall", "wq" }) do
      assert_true(not pcall(vim.cmd, "silent " .. write), ":" .. write .. " must be refused")
      assert_eq(read_file(path), "token: old\n", ":" .. write)
    end
    wait_until(function()
      return table.concat(lines(buf), "\n"):find("$ANSIBLE_VAULT;", 1, true) ~= nil
    end)
    vim.cmd("silent wq")
    local result = command == "VaultEncrypt" and path or extract_envelope(buf, dir)
    assert_true(not read_file(path):find("PRIVATE", 1, true))
    assert_true(select(1, opens_with(password_file(dir, "pass", "secret"), result)))
  end)
end

---The command line runs the same script, so the two have to agree on which names
---make it a client.
for _, name in ipairs({ "vault-client", "vault-client.py", ".vault-client", ".vault-client.sh", "a.b/vault-client" }) do
  check("a password script gets its vault id when Ansible would pass it: " .. name, function()
    local dir = temp_dir()
    local script = dir .. "/" .. name
    vim.fn.mkdir(vim.fs.dirname(script), "p")
    write_file(script, '#!/bin/sh\n[ "$*" = "--vault-id prod" ] && echo client || echo plain\n')
    vim.fn.setfperm(script, "rwx------")
    reset({ vault_ids = "prod@" .. script })
    local path = dir .. "/vars.yml"
    write_file(path, "token: keep\n")
    local buf = open_file(path)
    vim.cmd("VaultEncrypt")
    wait_until(function()
      return lines(buf)[1] == "$ANSIBLE_VAULT;1.2;AES256;prod"
    end)
    vim.cmd("silent write")
    local native = run_vault({ "decrypt", "--vault-id", "prod@" .. script, "--output", "-", path })
    assert_eq({ native.code, native.stdout }, { 0, "token: keep\n" }, native.stderr)
    assert_true(select(1, opens_with(password_file(dir, "pass", "client"), path)))
  end)
end

check("a selected project label cannot fall back to another file with the same label", function()
  local dir = temp_dir()
  password_file(dir, "other", "other-secret")
  write_file(dir .. "/ansible.cfg", "[defaults]\nvault_identity_list = dev@other, prod@missing, prod@other\n")
  local path = dir .. "/vars.yml"
  write_file(path, "token: keep\n")
  reset({})
  check_refused("VaultEncrypt --encrypt-vault-id prod", open_file(path))
  assert_true(notifications[1].message:find("prod", 1, true), notifications[1].message)
end)

local function vault_fixture(dir, kind, pass, label)
  local path = make_vault_file(dir, "vault.yml", "keep\n", label, pass)
  if kind == "inline" then
    write_file(path, "token: !vault |\n  " .. read_file(path):gsub("\n", "\n  ") .. "\n")
  end
  return path
end

for _, kind in ipairs({ "file", "inline" }) do
  for _, case in ipairs({ "password files", "same label", "project file", "project list", "default", "override" }) do
    check("Edit keeps the key and header unless explicitly changed: " .. kind .. " " .. case, function()
      local dir = temp_dir()
      local first = password_file(dir, "first", "first-secret")
      local second = password_file(dir, "second", "second-secret")
      local label, command = "prod", "VaultEdit"
      if case == "password files" then
        reset({ password_files = { first, second } })
        label = nil
      elseif case == "same label" then
        reset({ vault_ids = { "prod@" .. first, "prod@" .. second } })
      elseif case == "project file" then
        write_file(dir .. "/ansible.cfg", "[defaults]\nvault_password_file = second\n")
        reset({})
      elseif case == "project list" then
        write_file(
          dir .. "/ansible.cfg",
          "[defaults]\nvault_identity_list = dev@first, prod@second\nvault_encrypt_identity = dev\n"
        )
        reset({ password_files = first })
        label = nil
      else
        reset({ vault_ids = { "dev@" .. first, "prod@" .. second }, encrypt_vault_id = "dev" })
        if case == "override" then
          command = "VaultEdit --encrypt-vault-id dev"
        end
      end
      local path = vault_fixture(dir, kind, second, label)
      local source = open_file(path)
      vim.cmd(command)
      wait_until(function()
        return vim.api.nvim_get_current_buf() ~= source
      end)
      vim.api.nvim_buf_set_lines(0, 0, -1, false, { "edited" })
      vim.cmd("silent write")
      local result = kind == "inline" and extract_envelope(source, dir) or path
      if case == "override" then
        label, first, second = "dev", second, first
      end
      assert_rotated(result, first, second, "edited\n", case)
      assert_eq(
        read_file(result):match("^[^\n]+"),
        label and "$ANSIBLE_VAULT;1.2;AES256;" .. label or "$ANSIBLE_VAULT;1.1;AES256"
      )
    end)
  end
end

for _, source in ipairs({ "file", "encrypted file", "script that reads input" }) do
  check("inline Rekey to a new password from a " .. source, function()
    local dir = temp_dir()
    local old = password_file(dir, "old", "old-secret")
    local new = password_file(dir, "new", "new-secret")
    local target = new
    if source == "encrypted file" then
      target = make_vault_file(dir, "wrapped", "new-secret\n", nil, old)
    elseif source == "script that reads input" then
      target = dir .. "/script"
      write_file(target, "#!/bin/sh\ndd bs=1 count=6 of=/dev/null 2>/dev/null\necho new-secret\n")
      vim.fn.setfperm(target, "rwx------")
    end
    local path = make_vault_file(dir, "vault.yml", "SECRETTEXT", "prod", old)
    write_file(path, "token: !vault |\n  " .. read_file(path):gsub("\n", "\n  ") .. "\n")
    reset({ password_files = old })
    local buf = open_file(path)
    if source == "encrypted file" then
      -- Only the new password may be in reach here, so nothing can open the file.
      check_refused("VaultRekey --new-vault-password-file " .. target, buf)
      return
    end
    vim.cmd("VaultRekey --new-vault-password-file " .. target)
    wait_until(function()
      return #notifications > 0
    end)
    assert_eq(notifications[1].level, vim.log.levels.INFO, notifications[1].message)
    local result = extract_envelope(buf, dir)
    assert_rotated(result, old, new, "SECRETTEXT", source)
    assert_eq(read_file(result):match("^[^\n]+"), "$ANSIBLE_VAULT;1.2;AES256;prod")
  end)
end

for _, source in ipairs({ "ansible.cfg", "setup" }) do
  for _, command in ipairs({ "VaultEncrypt", "VaultEdit" }) do
    check(command .. " with an encrypted password file from " .. source, function()
      local dir = temp_dir()
      local master = password_file(dir, "master", "master-secret")
      local prod = password_file(dir, "verify", "prod-secret")
      local wrapped = make_vault_file(dir, "prodpass", "prod-secret\n", "master", master)
      local path = dir .. "/vars.yml"
      if command == "VaultEdit" then
        make_vault_file(dir, "vars.yml", "original\n", "prod", prod)
      else
        write_file(path, "value: keep\n")
      end
      if source == "setup" then
        reset({ vault_ids = { "master@" .. master, "prod@" .. wrapped }, encrypt_vault_id = "prod" })
      else
        reset({})
        write_file(
          dir .. "/ansible.cfg",
          "[defaults]\nvault_identity_list = master@master, prod@prodpass\nvault_encrypt_identity = prod\n"
        )
      end
      local buf = open_file(path)
      vim.cmd(command)
      if command == "VaultEdit" then
        wait_until(function()
          return vim.api.nvim_get_current_buf() ~= buf
        end)
        assert_eq(lines(0), { "original" })
        vim.api.nvim_buf_set_lines(0, 0, -1, false, { "value: keep" })
      else
        wait_until(function()
          return #notifications > 0
        end)
        assert_eq(notifications[1].level, vim.log.levels.INFO, notifications[1].message)
      end
      vim.cmd("silent write")
      local ok, plaintext = opens_with(prod, path)
      assert_true(ok, "the selected password must open the result")
      assert_eq(plaintext, "value: keep\n")
      assert_true(not select(1, opens_with(master, path)), "the earlier identity must only unlock the password file")
    end)
  end
end

---Ansible opens an encrypted password file with what it loaded before it, and it
---loads the project's identities first.
for _, name in ipairs({ "VaultDecrypt", "VaultView", "VaultEdit", "VaultRekey", "inline VaultRekey" }) do
  check(name .. " opens the password file with an identity of the project", function()
    local dir = temp_dir()
    local dev = password_file(dir, "dev", "dev-secret")
    local old = password_file(dir, "old", "old-secret")
    local new = password_file(dir, "new", "new-secret")
    local wrapped = make_vault_file(dir, "wrapped", "old-secret\n", "dev", dev)
    write_file(dir .. "/ansible.cfg", "[defaults]\nvault_identity_list = dev@dev\n")
    local command, inline = name:match("%S+$"), name:find("^inline")
    local path = vault_fixture(dir, inline and "inline" or "file", old)
    local rekey = command:find("Rekey") and " --new-vault-password-file " .. new or ""
    local setups = { {}, { password_files = wrapped }, { vault_ids = "prod@" .. wrapped } }
    -- Both have the label the vault gets, and Ansible takes the first one with it.
    table.insert(setups, { password_files = { dev, wrapped } })
    for _, setup in ipairs(setups) do
      reset(setup)
      notifications = {}
      local original, windows = read_file(path), #vim.api.nvim_list_wins()
      local buf = open_file(path)
      vim.cmd(command .. (next(setup) and "" or " --vault-password-file " .. wrapped) .. rekey)
      wait_until(function()
        return #notifications > 0 or #vim.api.nvim_list_wins() > windows
      end)
      if command == "VaultView" then
        assert_eq(notifications, {})
        vim.cmd("normal q")
      else
        assert_eq(notifications[1].level, vim.log.levels.INFO, notifications[1].message)
      end
      -- What is saved next still needs that password, and not the one of the project.
      if command == "VaultDecrypt" and next(setup) then
        vim.cmd("VaultEncrypt")
        wait_until(function()
          return lines(buf)[1]:find("$ANSIBLE_VAULT;", 1, true)
        end, vim.inspect(notifications))
      elseif command == "VaultEdit" then
        vim.api.nvim_buf_set_lines(0, 0, -1, false, { "edited: 1" })
      end
      if command == "VaultDecrypt" and next(setup) or command == "VaultEdit" then
        vim.cmd("silent write")
        assert_true(read_file(path) ~= original)
        assert_true(select(1, opens_with(old, path)), "encrypted with another password")
      end
      if rekey ~= "" then
        assert_true(select(1, opens_with(new, inline and extract_envelope(buf, dir) or path)))
      end
      fresh_buffers()
      write_file(path, original)
    end

    -- Without the key the message has to name that file.
    write_file(dir .. "/ansible.cfg", "[defaults]\n")
    reset({})
    notifications = {}
    open_file(path)
    vim.cmd(command .. " --vault-password-file " .. wrapped .. rekey)
    wait_until(function()
      return #notifications > 0
    end)
    assert_true(notifications[1].message:find(wrapped, 1, true), notifications[1].message)
  end)
end

---Ansible quotes input that is not a vault in its error.
for _, command in ipairs({ "VaultDecrypt", "VaultView" }) do
  check(command .. " does not report plaintext that arrives while a password script runs", function()
    local dir = temp_dir()
    local script = dir .. "/script"
    write_file(script, "#!/bin/sh\nsleep 0.3\necho secret\n")
    vim.fn.setfperm(script, "rwx------")
    reset({ password_files = script })
    local windows = #vim.api.nvim_list_wins()
    local buf = open_file(make_vault_file(dir, "vault.yml", "keep: 1\n", nil, password_file(dir, "pass", "secret")))
    vim.cmd(command)
    vim.api.nvim_buf_set_lines(buf, 0, -1, false, { "db_password: hunter2" })
    wait_until(function()
      return #notifications > 0 or #vim.api.nvim_list_wins() > windows
    end)
    assert_true(not vim.inspect(notifications):find("hunter2", 1, true), vim.inspect(notifications))
    assert_eq(lines(0), { command == "VaultView" and "keep: 1" or "db_password: hunter2" })
  end)
end

for _, command in ipairs({ "VaultDecrypt", "VaultView", "VaultEdit" }) do
  check(command .. " reports a damaged vault without quoting it", function()
    local dir = temp_dir()
    reset({ password_files = password_file(dir, "pass", "secret") })
    local path = dir .. "/vault.yml"
    write_file(path, "$ANSIBLE_VAULT;1.1;AES256\ndb_password: hunter2\n")
    open_file(path)
    -- Colours would hide the line with the error.
    vim.env.ANSIBLE_FORCE_COLOR = "1"
    vim.cmd(command)
    wait_until(function()
      return #notifications > 0
    end)
    local text = notifications[1].message
    assert_true(text:find("Non-hexadecimal digit found", 1, true), text)
    for _, noise in ipairs({ "hunter2", "Warning", "\27", "\n" }) do
      assert_true(not text:find(noise, 1, true), text)
    end
  end)
end

---Whoever could open the file before still can. Only without a label, or when no
---password is left for it, does the project's default decide.
for name, case in pairs({
  ["keeps its label"] = { header = "prod", want = "prod" },
  ["had no label"] = { want = "dev" },
  ["has a label without a password"] = { header = "old", want = "dev", setup = false },
}) do
  check("Decrypt and Encrypt in a project with a default identity, for a file that " .. name, function()
    local dir = temp_dir()
    local passes = { dev = password_file(dir, "dev", "dev-secret"), prod = password_file(dir, "prod", "prod-secret") }
    write_file(
      dir .. "/ansible.cfg",
      "[defaults]\nvault_identity_list = dev@dev, prod@prod\nvault_encrypt_identity = dev\n"
    )
    reset(case.setup ~= false and { password_files = password_file(dir, "mine", "mine-secret") } or {})
    local path = make_vault_file(dir, "vault.yml", "keep: 1\n", case.header, passes.prod)
    local buf = open_file(path)
    vim.cmd("VaultDecrypt")
    wait_until(function()
      return lines(buf)[1] == "keep: 1"
    end)
    vim.cmd("VaultEncrypt")
    wait_until(function()
      return lines(buf)[1]:match("^%$ANSIBLE_VAULT") ~= nil
    end)
    vim.cmd("silent write")
    assert_eq(read_file(path):match("^[^\n]+"), "$ANSIBLE_VAULT;1.2;AES256;" .. case.want)
    assert_eq({ opens_with(passes[case.want], path) }, { true, "keep: 1\n" })
    local changed = case.want ~= case.header and " with vault ID 'dev'" or ""
    assert_eq(notifications[#notifications].message, "Buffer encrypted successfully" .. changed)
  end)
end

---A script that finds the password only while it can read the project's config.
local function project_script(dir, secret)
  local path = dir .. "/script"
  write_file(path, "#!/bin/sh\ngrep -q '^username = alice' \"$ANSIBLE_CONFIG\" && echo " .. secret .. "\n")
  vim.fn.setfperm(path, "rwx------")
  return path
end

for _, kind in ipairs({ "file", "inline" }) do
  check("Edit saves when a script opens the encrypted password file: " .. kind, function()
    local dir = temp_dir()
    local master = password_file(dir, "master", "master-secret")
    local prod = password_file(dir, "prod", "prod-secret")
    local wrapped = make_vault_file(dir, "wrapped", "prod-secret\n", nil, master)
    write_file(dir .. "/ansible.cfg", "[defaults]\nforks = 5\n[vault]\nusername = alice\n")
    reset({ vault_ids = { "dev@" .. project_script(dir, "master-secret"), "prod@" .. wrapped } })
    local source = open_file(vault_fixture(dir, kind, prod, "prod"))
    vim.cmd("VaultEdit")
    wait_until(function()
      return vim.api.nvim_get_current_buf() ~= source or #notifications > 0
    end)
    assert_true(vim.api.nvim_get_current_buf() ~= source, vim.inspect(notifications))
    vim.api.nvim_buf_set_lines(0, 0, -1, false, { "edited" })
    vim.cmd("silent write")
    local result = extract_envelope(source, dir)
    assert_rotated(result, master, prod, "edited\n", kind)
    assert_eq(read_file(result):match("^[^\n]+"), "$ANSIBLE_VAULT;1.2;AES256;prod")
  end)
end

for _, case in ipairs({
  { name = "one identity", cfg = "vault_identity_list = dev@a\n", label = "dev", secret = "a" },
  { name = "one password file", cfg = "vault_password_file = a\n", secret = "a" },
  { name = "several identities", cfg = "vault_identity_list = dev@a, prod@b\n", choose = "prod", secret = "b" },
  {
    name = "an identity and a password file",
    cfg = "vault_identity_list = dev@a\nvault_password_file = b\n",
    choose = "default",
    secret = "b",
  },
  { name = "only an encryption identity", cfg = "vault_encrypt_identity = prod\n", label = "prod", secret = "b" },
  {
    name = "a script and its settings",
    cfg = "vault_identity_list = dev@a, prod@script\nvault_encrypt_identity = prod\n[vault]\nusername = alice\n",
    label = "prod",
    secret = "b",
  },
}) do
  check("Create saves with credentials only the project has: " .. case.name, function()
    local dir = temp_dir()
    local passes = { a = password_file(dir, "a", "secret-a"), b = password_file(dir, "b", "secret-b") }
    project_script(dir, "secret-b")
    write_file(dir .. "/ansible.cfg", "[defaults]\n" .. case.cfg)
    reset({})
    local path, before = dir .. "/new.yml", vim.api.nvim_get_current_buf()
    local label = case.label
    local answer = vim.fn.inputsecret
    vim.fn.inputsecret = function()
      return "secret-b"
    end
    local ok, err = pcall(function()
      if case.choose then
        vim.cmd("VaultCreate " .. path)
        assert_eq(vim.api.nvim_get_current_buf(), before, "an unsavable buffer must not open")
        label = case.choose ~= "default" and case.choose or nil
        vim.cmd("VaultCreate --encrypt-vault-id " .. case.choose .. " " .. path)
      else
        vim.cmd("VaultCreate " .. path)
      end
      vim.api.nvim_buf_set_lines(0, 0, -1, false, { "created" })
      vim.cmd("silent write")
    end)
    vim.fn.inputsecret = answer
    assert_true(ok, err)
    assert_eq({ opens_with(passes[case.secret], path) }, { true, "created\n" })
    assert_eq(
      read_file(path):match("^[^\n]+"),
      label and "$ANSIBLE_VAULT;1.2;AES256;" .. label or "$ANSIBLE_VAULT;1.1;AES256"
    )
  end)
end

for _, kind in ipairs({ "file", "inline" }) do
  check("an unavailable unselected label does not block encryption: " .. kind, function()
    local dir = temp_dir()
    local dev = password_file(dir, "dev", "dev-secret")
    local path = dir .. "/vars.yml"
    write_file(path, "token: keep\n")
    reset({ vault_ids = { "prod@" .. dir .. "/missing", "dev@" .. dev }, encrypt_vault_id = "dev" })
    local buf = open_file(path)
    vim.cmd(kind == "inline" and "1VaultEncrypt" or "VaultEncrypt")
    wait_until(function()
      return #notifications > 0
    end)
    assert_eq(notifications[1].level, vim.log.levels.INFO, notifications[1].message)
    local result = extract_envelope(buf, dir)
    local ok, plaintext = opens_with(dev, result)
    assert_true(ok)
    assert_eq(plaintext, kind == "inline" and "keep" or "token: keep\n")
  end)

  check("an unavailable unselected label does not block saving Edit: " .. kind, function()
    local dir = temp_dir()
    local dev = password_file(dir, "dev", "dev-secret")
    local path = vault_fixture(dir, kind, dev, "dev")
    reset({ vault_ids = { "dev@" .. dev, "prod@" .. dir .. "/missing" } })
    local source = open_file(path)
    vim.cmd("VaultEdit")
    wait_until(function()
      return vim.api.nvim_get_current_buf() ~= source
    end)
    local scratch = vim.api.nvim_get_current_buf()
    vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "edited" })
    vim.cmd("silent write")
    wait_until(function()
      return not vim.api.nvim_buf_is_valid(scratch)
    end)
    local result = kind == "inline" and extract_envelope(source, dir) or path
    local ok, plaintext = opens_with(dev, result)
    assert_true(ok)
    assert_eq(plaintext, "edited\n")
  end)

  check("credential failure on rekey: " .. kind, function()
    local dir = temp_dir()
    local old = password_file(dir, "old", "old-secret")
    local path = vault_fixture(dir, kind, old)
    if kind == "inline" then
      vim.env.ANSIBLE_VAULT_PASSWORD_FILE = old
    else
      write_file(dir .. "/ansible.cfg", "[defaults]\nvault_password_file = old\n")
    end
    reset({})
    local buf = open_file(path)
    local before = read_file(path)
    for _, args in ipairs({
      "--new-vault-password-file " .. dir .. "/missing",
      "--new-vault-id default@" .. failing_script(dir),
    }) do
      check_refused("VaultRekey " .. args, buf)
      assert_eq(read_file(path), before, "the original ciphertext must stay on disk")
    end
  end)
end

check("credential failure on decrypt warns even when the project password works", function()
  local dir = temp_dir()
  local pass = password_file(dir, "project", "project-secret")
  local path = make_vault_file(dir, "vault.yml", "keep\n", nil, pass)
  write_file(dir .. "/ansible.cfg", "[defaults]\nvault_password_file = project\n")
  reset({ password_files = failing_script(dir) })
  local buf = open_file(path)
  vim.cmd("VaultDecrypt")
  wait_until(function()
    return lines(buf)[1] == "keep"
  end)
  assert_true(
    vim.iter(notifications):any(function(item)
      return item.level == vim.log.levels.WARN and item.message:find("password", 1, true)
    end),
    vim.inspect(notifications)
  )
  assert_true(not vim.inspect(notifications):find("private-diagnostic", 1, true))
end)

check("credential failure when saving Edit leaves the original and the edit intact", function()
  local dir = temp_dir()
  local pass = password_file(dir, "project", "project-secret")
  local path = make_vault_file(dir, "vault.yml", "original\n", nil, pass)
  local original = read_file(path)
  write_file(dir .. "/ansible.cfg", "[defaults]\nvault_password_file = project\n")
  reset({ password_files = failing_script(dir) })
  local source = open_file(path)
  vim.cmd("VaultEdit")
  wait_until(function()
    return vim.api.nvim_get_current_buf() ~= source
  end)
  local scratch = vim.api.nvim_get_current_buf()
  vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "edited" })
  vim.fn.delete(pass)
  local ok, err = pcall(vim.cmd, "silent write")
  assert_true(not ok and tostring(err):find("password", 1, true), tostring(err))
  assert_eq(read_file(path), original)
  assert_eq(lines(scratch), { "edited" })
  assert_true(vim.bo[scratch].modified)
end)

---Behaviour 2, verified against ansible-core 2.21.4.
---
---`ansible-vault` builds its secret pool as `DEFAULT_VAULT_IDENTITY_LIST` first
---and the `--vault-id` flags after it, then encrypts with the FIRST secret whose
---label matches. So an `ansible.cfg` that happens to use the same label as the
---credential the user named on the command line wins, and the file is encrypted
---with a password the user did not choose: exit 0, expected header, wrong key.
check("a named identity outranks an ansible.cfg entry with the same label", function()
  local dir = temp_dir()
  vim.fn.mkdir(dir .. "/group_vars", "p")
  local cfg_pass = password_file(dir, "cfg-pass", "cfg-secret")
  local mine = password_file(dir, "my-pass", "my-secret")
  write_file(dir .. "/ansible.cfg", "[defaults]\nvault_identity_list = prod@cfg-pass\n")

  reset({ vault_ids = { "prod@" .. mine } })
  local path = dir .. "/group_vars/named.yml"
  write_file(path, "chosen: value\n")
  local buf = open_file(path)
  vim.cmd("VaultEncrypt")
  wait_until(function()
    return (lines(buf)[1] or ""):match("^%$ANSIBLE_VAULT") ~= nil
  end, "encrypt with a named identity failed")
  vim.cmd("silent write")

  local mine_ok, plaintext = opens_with(mine, path)
  assert_true(mine_ok, "the file must be sealed with the identity the user named")
  assert_eq(plaintext, "chosen: value\n")
  assert_true(
    not select(1, opens_with(cfg_pass, path)),
    "ansible.cfg's password must NOT be the one the file ended up under"
  )

  -- The configured entry is kept after ours, so content encrypted with it still
  -- opens.
  local cfg_file = make_vault_file(dir .. "/group_vars", "from_cfg.yml", "old: value\n", "prod", cfg_pass)
  local cfg_buf = open_file(cfg_file)
  vim.cmd("VaultDecrypt")
  wait_until(function()
    return lines(cfg_buf)[1] == "old: value"
  end, "content encrypted with the ansible.cfg identity must still decrypt")
end)

--- Identities that ask for a password --------------------------------------

---Answer the plugin's password prompt for the duration of `fn`.
---
---Restored however `fn` ends: a leaked `inputsecret` would silently answer for
---every later check. `answers` is keyed by a fragment of the question, so each
---identity can be given its own password.
---@param answers table<string, string>
---@param fn fun(asked: string[])
local function with_answers(answers, fn)
  local original = vim.fn.inputsecret
  local asked = {}
  vim.fn.inputsecret = function(question)
    question = tostring(question)
    table.insert(asked, question)
    for fragment, value in pairs(answers) do
      if question:find(fragment, 1, true) then
        return value
      end
    end
    fail("unexpected password prompt: " .. question)
  end
  local ok, err = pcall(fn, asked)
  vim.fn.inputsecret = original
  if not ok then
    error(err, 0)
  end
end

for _, kind in ipairs({ "file", "inline" }) do
  check("Edit refuses a wrong explicit answer despite project credentials: " .. kind, function()
    local dir = temp_dir()
    local pass = password_file(dir, "pass", "project-secret")
    local path = vault_fixture(dir, kind, pass)
    write_file(dir .. "/ansible.cfg", "[defaults]\nvault_password_file = pass\n")
    reset({})
    local source = open_file(path)
    with_answers({ [""] = "typo" }, function(asked)
      check_refused("VaultEdit --ask-vault-password", source)
      assert_eq(#asked, 1)
      assert_eq(vim.api.nvim_get_current_buf(), source)
    end)
  end)

  check("View and Decrypt refuse a wrong explicit answer despite project credentials: " .. kind, function()
    local dir = temp_dir()
    local path = vault_fixture(dir, kind, password_file(dir, "pass", "project-secret"), "dev")
    write_file(dir .. "/ansible.cfg", "[defaults]\nvault_identity_list = dev@pass\n")
    reset({})
    local source, windows = open_file(path), #vim.api.nvim_list_wins()
    with_answers({ [""] = "typo" }, function(asked)
      check_refused("VaultView --ask-vault-password", source)
      check_refused("VaultDecrypt --ask-vault-password", source)
      assert_eq(#asked, 2)
      assert_eq(#vim.api.nvim_list_wins(), windows, "nothing may be shown")
    end)
  end)

  ---Opening goes by the label in the ciphertext, whatever new ones are encrypted with.
  for source, label in pairs({ typed = "dev", file = "dev", client = "dev", ["file, no label"] = false }) do
    check("strict matching opens a vault despite encrypt_vault_id: " .. kind .. " " .. source, function()
      local dir = temp_dir()
      local old = password_file(dir, "old", "old-secret")
      local new = password_file(dir, "new", "new-secret")
      write_file(dir .. "/ansible.cfg", "[defaults]\nvault_id_match = True\n")
      local path = vault_fixture(dir, kind, old, label or nil)
      local flags = " --vault-password-file " .. old
      if source == "typed" then
        flags = " --ask-vault-password"
      elseif source == "client" then
        local client = dir .. "/pass-client"
        write_file(client, '#!/bin/sh\n[ "$*" = "--vault-id dev" ] && echo old-secret || echo other\n')
        vim.fn.setfperm(client, "rwx------")
        flags = " --vault-password-file " .. client
      end
      reset({ encrypt_vault_id = "prod" })
      local buf = open_file(path)
      if label then
        check_refused("VaultView --vault-id prod@" .. old, buf)
      end

      with_answers({ [""] = "old-secret" }, function()
        for _, command in ipairs({ "VaultView", "VaultEdit", "VaultDecrypt" }) do
          notifications = {}
          vim.cmd(command .. flags)
          wait_until(function()
            return #notifications > 0 or vim.api.nvim_get_current_buf() ~= buf
          end)
          local shown = table.concat(lines(), "\n")
          assert_true(shown:find("keep", 1, true), command .. ": " .. vim.inspect(notifications))
          if command ~= "VaultDecrypt" then
            vim.cmd("bwipeout!")
            vim.api.nvim_set_current_buf(buf)
          end
        end
        vim.cmd("silent edit!")
        notifications = {}
        vim.cmd("VaultRekey" .. flags .. " --new-vault-password-file " .. new)
        wait_until(function()
          return #notifications > 0
        end)
      end)
      assert_eq(notifications[1].level, vim.log.levels.INFO, notifications[1].message)
      local result = kind == "inline" and extract_envelope(buf, dir) or path
      assert_rotated(result, old, new, "keep\n", source)
      assert_eq(read_file(result):match("^[^\n]+"), "$ANSIBLE_VAULT;1.2;AES256;prod")
    end)
  end

  check("Edit with ask_vault_pass keeps the typed password: " .. kind, function()
    local dir = temp_dir()
    local mine = password_file(dir, "mine", "global-secret")
    local typed = password_file(dir, "typed", "typed-secret")
    local path = vault_fixture(dir, kind, typed)
    write_file(dir .. "/ansible.cfg", "[defaults]\nask_vault_pass = true\n")
    reset({ password_files = mine })
    local source = open_file(path)
    with_answers({ [""] = "typed-secret" }, function(asked)
      vim.cmd("VaultEdit")
      wait_until(function()
        return vim.api.nvim_get_current_buf() ~= source
      end)
      local scratch = vim.api.nvim_get_current_buf()
      assert_eq(lines(scratch), { "keep" })
      vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "edited" })
      vim.cmd("silent write")
      wait_until(function()
        return not vim.api.nvim_buf_is_valid(scratch)
      end)
      assert_eq(#asked, 2, "opening and saving must each ask")
    end)
    local result = kind == "inline" and extract_envelope(source, dir) or path
    local ok, plaintext = opens_with(typed, result)
    assert_true(ok, "the typed password must open the edit")
    assert_eq(plaintext, "edited\n")
    assert_true(not select(1, opens_with(mine, result)))
  end)

  check("Rekey to a typed password: " .. kind, function()
    local dir = temp_dir()
    local old = password_file(dir, "old", "old-secret")
    local new = password_file(dir, "new", "new-secret")
    -- The new label is one the project already has, with the old password.
    write_file(dir .. "/ansible.cfg", "[defaults]\nvault_identity_list = prod@old\nvault_encrypt_identity = prod\n")
    for source, header in pairs({ ["prod@prompt"] = "1.2;AES256;prod", ["prompt"] = "1.1;AES256" }) do
      local path = vault_fixture(dir, kind, old, "dev")
      reset({})
      local buf = open_file(path)
      with_answers({ Current = "old-secret", New = "new-secret" }, function(asked)
        vim.cmd("VaultRekey --ask-vault-password --new-vault-id " .. source)
        wait_until(function()
          return #notifications > 0
        end)
        assert_eq(#asked, 3)
      end)
      assert_eq(notifications[1].level, vim.log.levels.INFO, notifications[1].message)
      local result = kind == "inline" and extract_envelope(buf, dir) or path
      assert_rotated(result, old, new, "keep\n", source)
      assert_eq(read_file(result):match("^[^\n]+"), "$ANSIBLE_VAULT;" .. header)
      notifications = {}
      fresh_buffers()
      vim.fn.delete(path)
    end
  end)

  for _, case in ipairs({
    "ask_vault_pass",
    "project and prompt",
    "partial project",
    "global password",
    "missing argument",
  }) do
    check("Rekey reads old credentials with " .. case .. ": " .. kind, function()
      local dir = temp_dir()
      local old = password_file(dir, "old", "old-secret")
      local new = password_file(dir, "new", "new-secret")
      local path = vault_fixture(dir, kind, old, "dev")
      local command = "VaultRekey --new-vault-password-file " .. vim.fn.fnameescape(new)
      reset({})
      if case == "project and prompt" then
        write_file(dir .. "/ansible.cfg", "[defaults]\nask_vault_pass = true\nvault_identity_list = dev@old\n")
      elseif case == "partial project" then
        write_file(dir .. "/ansible.cfg", "[defaults]\nvault_identity_list = dev@old, prod@missing\n")
      elseif case == "missing argument" then
        write_file(dir .. "/ansible.cfg", "[defaults]\nvault_password_file = old\n")
        command = command .. " --vault-password-file " .. vim.fn.fnameescape(dir .. "/missing")
      else
        reset({ password_files = password_file(dir, "mine", "global-secret") })
        if case == "ask_vault_pass" then
          vim.env.ANSIBLE_ASK_VAULT_PASS = "true"
        else
          write_file(dir .. "/ansible.cfg", "[defaults]\nvault_password_file = old\n")
        end
      end
      local buf = open_file(path)
      local answer = case == "project and prompt" and "different-secret" or "old-secret"
      with_answers({ [""] = answer }, function(asked)
        vim.cmd(command)
        wait_until(function()
          return #notifications > 0 and notifications[#notifications].level ~= vim.log.levels.WARN
        end)
        assert_eq(#asked, (case == "ask_vault_pass" or case == "project and prompt") and 1 or 0)
      end)
      vim.env.ANSIBLE_ASK_VAULT_PASS = nil
      assert_eq(notifications[#notifications].level, vim.log.levels.INFO, vim.inspect(notifications))
      if case == "partial project" or case == "missing argument" then
        assert_eq(notifications[1].level, vim.log.levels.WARN)
        assert_true(notifications[1].message:find("password", 1, true))
      end
      local result = kind == "inline" and extract_envelope(buf, dir) or path
      assert_rotated(result, old, new, "keep\n", case)
    end)
  end
end

---`prompt` makes `ansible-vault` collect the password itself, from a terminal
---this child does not have — and its stdin is already carrying the content. So
---the literal source cannot work here: the plugin has to ask in Neovim and hand
---the answer over the way it hands over any other typed password.
check("a vault id that asks is answered in Neovim", function()
  local dir = temp_dir()
  local pass = password_file(dir, "prod-pass", "typed-prod")
  local path = make_vault_file(dir, "asked.yml", "token: asked\n", "prod", pass)

  reset({})
  local buf = open_file(path)
  with_answers({ prod = "typed-prod" }, function(asked)
    vim.cmd("VaultDecrypt --vault-id prod@prompt")
    wait_until(function()
      return lines(buf)[1] == "token: asked"
    end, "an asking vault id must decrypt without a controlling terminal")
    assert_eq(#asked, 1, "the plugin asks, exactly once")
    assert_true(asked[1]:find("prod", 1, true) ~= nil, "the question must name the identity: " .. asked[1])

    vim.cmd("VaultEncrypt --vault-id prod@prompt")
    wait_until(function()
      return (lines(buf)[1] or ""):match("^%$ANSIBLE_VAULT") ~= nil
    end, "an asking vault id must encrypt too")
    assert_eq(#asked, 3, "each operation asks again; the password is not cached")
  end)
  vim.cmd("silent write")

  assert_eq(read_file(path):match("^[^\n]*"), "$ANSIBLE_VAULT;1.2;AES256;prod", "the identity's label must be written")
  local ok, plaintext = opens_with(pass, path)
  assert_true(ok, "the typed password must be the one the file ended up under")
  assert_eq(plaintext, "token: asked\n")
end)

for _, case in ipairs({
  { "command", "@prompt" },
  { "setup", "prompt_ask_vault_pass" },
  { "environment", "@prompt_ask_vault_pass" },
  { "ansible.cfg", "prompt" },
}) do
  check("an unlabelled prompt from " .. case[1] .. " leaves stdin intact", function()
    local dir = temp_dir()
    local pass = password_file(dir, "pass", "typed-secret")
    local path = dir .. "/vars.yml"
    local content = "same\nsame\nkeep this line\n"
    write_file(path, content)
    local command = "VaultEncrypt"
    reset(case[1] == "setup" and { vault_ids = case[2] } or {})
    if case[1] == "command" then
      command = command .. " --vault-id " .. case[2]
    elseif case[1] == "environment" then
      vim.env.ANSIBLE_VAULT_IDENTITY_LIST = case[2]
    elseif case[1] == "ansible.cfg" then
      write_file(dir .. "/ansible.cfg", "[defaults]\nvault_identity_list = " .. case[2] .. "\n")
    end

    open_file(path)
    with_answers({ [""] = "typed-secret" }, function(asked)
      vim.cmd(command)
      wait_until(function()
        return #notifications > 0
      end)
      assert_eq(#asked, 2, "Neovim must ask and confirm the password")
      assert_eq(notifications[1].level, vim.log.levels.INFO, notifications[1].message)
    end)
    vim.env.ANSIBLE_VAULT_IDENTITY_LIST = nil
    vim.cmd("silent write")
    local ok, plaintext = opens_with(pass, path)
    assert_true(ok, "the typed password must open the vault")
    assert_eq(plaintext, content)
  end)
end

---An asking entry in the project's own `vault_identity_list` is inherited, not
---named by the plugin, and it reaches the child through the identity list rather
---than through a flag.
check("an asking identity inherited from ansible.cfg is answered too", function()
  local dir = temp_dir()
  vim.fn.mkdir(dir .. "/group_vars/prod", "p")
  local pass = password_file(dir, "cfg-pass", "typed-cfg")
  write_file(dir .. "/ansible.cfg", "[defaults]\nvault_identity_list = prod@prompt\n")

  reset({})
  local path = dir .. "/group_vars/prod/vault.yml"
  write_file(path, "db_password: fromprompt\n")
  local buf = open_file(path)
  with_answers({ prod = "typed-cfg" }, function(asked)
    vim.cmd("VaultEncrypt")
    wait_until(function()
      return (lines(buf)[1] or ""):match("^%$ANSIBLE_VAULT") ~= nil
    end, "an inherited asking identity must be answered by the plugin")
    assert_eq(#asked, 2)
  end)
  vim.cmd("silent write")

  assert_eq(read_file(path):match("^[^\n]*"), "$ANSIBLE_VAULT;1.2;AES256;prod", "the inherited label must be kept")
  local ok, plaintext = opens_with(pass, path)
  assert_true(ok, "the typed password must be the one the file ended up under")
  assert_eq(plaintext, "db_password: fromprompt\n")
end)

---Two identities that both ask are two separate passwords. Handing one label's
---answer to the other would seal the file with a password the user chose for
---something else — exit 0, expected header, wrong key.
check("each asking identity keeps its own password", function()
  local dir = temp_dir()
  local prod = password_file(dir, "prod-pass", "prod-secret")
  local dev = password_file(dir, "dev-pass", "dev-secret")

  reset({ vault_ids = { "prod@prompt", "dev@prompt" }, encrypt_vault_id = "dev" })
  local path = dir .. "/two.yml"
  write_file(path, "chosen: dev\n")
  local buf = open_file(path)
  with_answers({ prod = "prod-secret", dev = "dev-secret" }, function(asked)
    vim.cmd("VaultEncrypt")
    wait_until(function()
      return (lines(buf)[1] or ""):match("^%$ANSIBLE_VAULT") ~= nil
    end, "encryption with the selected identity did not finish")
    assert_eq(#asked, 2, "only the selected identity should ask on write")
    assert_true(asked[1]:find("dev", 1, true))
  end)
  vim.cmd("silent write")

  local ok, plaintext = opens_with(dev, path)
  assert_true(ok, "the file must be sealed with the answer given for the named label")
  assert_eq(plaintext, "chosen: dev\n")
  assert_true(not select(1, opens_with(prod, path)), "the other label's answer must NOT be what it ended up under")
end)

---The child runs where `ansible.cfg` is, so a relative path handed over as
---written finds the project's own file of that name: exit 0, the wrong key.
check("a relative credential path means Neovim's directory, not the config's", function()
  local home, project = temp_dir(), temp_dir()
  local ours = password_file(home, "pass", "ours")
  local theirs = password_file(project, "pass", "theirs")
  write_file(project .. "/ansible.cfg", "[defaults]\nforks = 5\n")
  local original = vim.fn.getcwd()
  vim.cmd("cd " .. vim.fn.fnameescape(home))

  for index, case in ipairs({
    { arguments = "--vault-password-file pass" },
    { arguments = "--vault-id prod@./pass" },
    { arguments = "--vault-id @pass" },
    { arguments = "", setup = { password_files = "./pass" } },
    { arguments = "", env = "ANSIBLE_VAULT_PASSWORD_FILE", value = "./pass" },
    { arguments = "", env = "ANSIBLE_VAULT_IDENTITY_LIST", value = "prod@pass" },
    { arguments = "", env = "ANSIBLE_VAULT_IDENTITY_LIST", value = "@pass" },
  }) do
    reset(case.setup)
    if case.env then
      vim.env[case.env] = case.value
    end
    local path = project .. "/relative" .. index .. ".yml"
    write_file(path, "token: relative\n")
    local buf = open_file(path)
    vim.cmd("VaultEncrypt " .. case.arguments)
    wait_until(function()
      return (lines(buf)[1] or ""):match("^%$ANSIBLE_VAULT") ~= nil
    end, "a relative path must be usable: " .. vim.inspect(case))
    vim.cmd("silent write")
    if case.env then
      vim.env[case.env] = nil
    end
    assert_true(select(1, opens_with(ours, path)), "sealed with the wrong password: " .. vim.inspect(case))
    assert_true(not select(1, opens_with(theirs, path)), "the project's file was used: " .. vim.inspect(case))
  end
  vim.cmd("cd " .. vim.fn.fnameescape(original))
end)

---An unlabelled identity is filed under the project's `vault_identity`. The
---working directory becomes part of the path, and Ansible splits an identity at
---its first `@`.
check("an unlabelled identity keeps the project's default label below an @ directory", function()
  local dir = temp_dir()
  vim.fn.mkdir(dir .. "/@org")
  local pass = password_file(dir .. "/@org", "pass", "ours")
  write_file(dir .. "/ansible.cfg", "[defaults]\nvault_identity = team\n")
  local original = vim.fn.getcwd()
  vim.cmd("cd " .. vim.fn.fnameescape(dir .. "/@org"))
  reset({})
  for index, identity in ipairs({ "pass", "@pass" }) do
    local path = dir .. "/labelled" .. index .. ".yml"
    write_file(path, "token: labelled\n")
    local buf = open_file(path)
    vim.cmd("VaultEncrypt --vault-id " .. identity)
    wait_until(function()
      return (lines(buf)[1] or ""):match("^%$ANSIBLE_VAULT") ~= nil
    end, "an unlabelled identity must be usable: " .. identity)
    assert_eq(lines(buf)[1], "$ANSIBLE_VAULT;1.2;AES256;team", identity)
    vim.cmd("silent write")
    assert_true(select(1, opens_with(pass, path)), "sealed with the wrong password: " .. identity)
  end
  vim.cmd("cd " .. vim.fn.fnameescape(original))
end)

---The plugin reads `ansible.cfg` itself, to know what Ansible will supply. Where
---the two disagree the plugin plans for credentials that are not there, so the
---answer key is Ansible's own dump rather than expectations written down here.
check("ansible.cfg is read the way Ansible reads it", function()
  local ansible_config = vim.fn.fnamemodify(ansible_vault, ":h") .. "/ansible-config"
  local KEYS = {
    DEFAULT_VAULT_PASSWORD_FILE = "vault_password_file",
    DEFAULT_VAULT_IDENTITY_LIST = "vault_identity_list",
    DEFAULT_VAULT_IDENTITY = "vault_identity",
    DEFAULT_VAULT_ID_MATCH = "vault_id_match",
    DEFAULT_VAULT_ENCRYPT_IDENTITY = "vault_encrypt_identity",
    DEFAULT_ASK_VAULT_PASS = "ask_vault_pass",
  }
  local runs = {}
  for _, text in ipairs({
    "[defaults] ; main\nvault_password_file = /p ; old\nask_vault_pass = y",
    "[defaults]\nvault_id_match = false",
    "[defaults] # main\nvault_password_file = /p # kept;kept",
    "[DEFAULTS]\nvault_password_file = /p",
    "[ defaults ]\nvault_password_file = /p",
    "[DEFAULT]\nvault_password_file = /p\n[defaults]\nask_vault_pass = T",
    "[DEFAULT]\nvault_password_file = /p",
    "[other]\nvault_password_file = /p\n  [defaults]\n  Vault_Password_File: /q=r\n  ask_vault_pass = on",
    "[defaults]\nvault_identity_list =\n  dev@/d,\n  # comment\n\n  ; comment\n  prod@/p ; comment\nask_vault_pass = 2",
    "[defaults]\nvault_identity_list = dev@/d,\n\tprod@/p\n[other]\n  vault_identity = no",
    "[defaults]\nvault_identity_list = dev@/d\n  prod@/p",
    '[defaults]\nvault_identity_list = "dev@/d", \'prod@/p\'\nvault_encrypt_identity = "prod"',
    "[defaults]\nvault_identity = 'x' y",
    "[defaults]\nfact_path = /f\n  vault_password_file = /p\nvault_identity = x",
    '[defaults]\r\nvault_identity_list = dev@/d,\r\n  prod@/p\r\nask_vault_pass = "yes"\r',
    "[defaults]\nvault_password_file = $AVN_TEST_DIR/$AVN_TEST_UNSET/${AVN_TEST_DIR/`x`/*[a]",
    "[defaults]\nvault_password_file = ${AVN_TEST_DIR}/p",
    "[defaults]\nvault_password_file = {{CWD}}/p",
    "[defaults]\nvault_identity_list = dev@/{{CWD}}/d",
    "[defaults]\nvault_identity_list =\n\194\160\194\160dev@/a\194\160b\194\160; comment",
    "[defaults]\nask_vault_pass = y\194\160; comment",
    "[defaults]\nvault_identity_list =\n\227\128\128dev@/a\227\128\128b\227\128\128; comment",
    "[defaults]\nask_vault_pass = y\227\128\128; comment",
    "[DEFAULT]\nvault_password_file = /p\n[DEFAULT]\nask_vault_pass = y\n[defaults]",
    -- Rejected by Ansible, so the plugin must not make its own guess either.
    "vault_password_file = /p",
    "[defaults]\nvault_password_file = /p\nVAULT_password_file = /q",
    "[defaults]\nvault_password_file = /p\n[defaults]\nask_vault_pass = y",
    "[defaults]\n<<<<<<< HEAD\nvault_password_file = /p\n=======\nask_vault_pass = y\n>>>>>>> other",
    "[defaults]\nvault_password_file = /p\n= /q",
  }) do
    local dir = temp_dir()
    write_file(dir .. "/ansible.cfg", text .. "\n")
    table.insert(runs, { text = text, dir = dir })
  end

  vim.env.AVN_TEST_DIR = "/from/env"
  for _, run in ipairs(runs) do
    run.process = vim.system(
      { ansible_config, "dump", "--only-changed", "--format", "json" },
      { cwd = run.dir, env = { ANSIBLE_CONFIG = run.dir .. "/ansible.cfg" }, text = true }
    )
  end
  reset({})
  for _, run in ipairs(runs) do
    local result = run.process:wait(60000)
    local resolved = require("ansible-vault.ansible_cfg").resolve(run.dir .. "/a.yml")
    assert_eq(resolved.error ~= nil, result.code ~= 0, run.text .. "\n" .. tostring(result.stderr))
    local expected = {}
    for _, entry in ipairs(result.code == 0 and vim.json.decode(result.stdout) or {}) do
      if KEYS[entry.name] then
        expected[KEYS[entry.name]] = entry.value
      end
    end
    -- `--only-changed` leaves out a value that equals the default, and the plugin
    -- one the file does not set.
    expected.ask_vault_pass = expected.ask_vault_pass or false
    local settings = vim.tbl_extend("keep", resolved.settings, { ask_vault_pass = false })
    assert_eq(settings, expected, run.text)
  end
  vim.env.AVN_TEST_DIR = nil
end)

---An identity the plugin fails to see in `ansible.cfg` is one it does not put the
---named credential ahead of, and Ansible then seals the file with the project's.
check("a named identity outranks an ansible.cfg entry however that is written", function()
  for _, text in ipairs({
    "[defaults]\nvault_identity_list =\n  dev@old,\n  prod@old\n",
    "[defaults] ; main settings\nvault_identity_list = prod@old\n",
    "[defaults]\nvault_identity_list = dev@old, prod@old ; both\n",
  }) do
    local dir = temp_dir()
    local old = password_file(dir, "old", "old-secret")
    local new = password_file(dir, "new", "new-secret")
    write_file(dir .. "/ansible.cfg", text)
    reset({})
    local path = dir .. "/vault.yml"
    write_file(path, "token: named\n")
    local buf = open_file(path)
    vim.cmd("VaultEncrypt --vault-id prod@" .. new .. " --encrypt-vault-id prod")
    wait_until(function()
      return (lines(buf)[1] or ""):match("^%$ANSIBLE_VAULT") ~= nil
    end, "encryption did not finish: " .. text)
    vim.cmd("silent write")
    assert_true(select(1, opens_with(new, path)), "the named password must open the file: " .. text)
    assert_true(not select(1, opens_with(old, path)), "the project's password must not: " .. text)
  end
end)

--- Report ----------------------------------------------------------------

if failures > 0 then
  io.stderr:write(string.format("REAL_SMOKE_FAILED %d of %d\n", failures, ran))
  io.stderr:flush()
  vim.cmd("cquit")
end

-- Flush explicitly: Neovim writes its own messages to the same stream, and on
-- exit this final line was sometimes lost, making a passing run look like a
-- failed one to anything grepping for the marker.
io.stdout:write(string.format("REAL_SMOKE_OK (%d checks)\n", ran))
io.stdout:flush()
vim.cmd("qa!")
