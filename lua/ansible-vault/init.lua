---The six commands: argument parsing, scope dispatch, registration and setup.
---
---`setup()` is the only thing this module exports. Commands are registered when
---the module loads, so they exist whether or not `setup()` was ever called, and
---registering again is harmless — which is what keeps a second `setup()` from
---disturbing an editing session that is already open.
---
---Scope is decided in `inline.lua` and is the same for every verb: an explicit
---`[range]` names one inline value, a vault header on line 1 means the whole file,
---and a cursor inside a `!vault` block names that block. `:VaultEncrypt` without a
---range is always the whole buffer — there is no state from an earlier command
---that can turn it into something else.
local M = {}

local ansible_cfg = require("ansible-vault.ansible_cfg")
local buffer = require("ansible-vault.buffer")
local config = require("ansible-vault.config")
local credentials = require("ansible-vault.credentials")
local edit = require("ansible-vault.edit")
local file = require("ansible-vault.file")
local fs = require("ansible-vault.fs")
local inline = require("ansible-vault.inline")

local is_nonempty_string = config.is_nonempty_string

--- Command arguments -------------------------------------------------------

---Split a command line into arguments, honouring quotes and backslash escapes.
---
---Neovim hands the argument list over as one string, so paths with spaces have to
---survive here or they cannot be passed at all:
---`:VaultEdit --vault-password-file "~/my secrets/pass"`.
---@param args string
---@return string[] args
---@return string|nil open_quote
---@return string|nil current Argument still being typed
local function parse_command_args(args)
  local result, token, quote = {}, nil, nil
  local i = 1
  while i <= #args do
    local c = args:sub(i, i)
    if not quote and (c == " " or c == "\t") then
      if token then
        table.insert(result, table.concat(token))
        token = nil
      end
    else
      token = token or {}
      if c == quote then
        quote = nil
      elseif not quote and (c == "'" or c == '"') then
        quote = c
      elseif c == "\\" and i < #args then
        i = i + 1
        table.insert(token, args:sub(i, i))
      else
        table.insert(token, c)
      end
    end
    i = i + 1
  end
  return result, quote, token and table.concat(token)
end

local function all_args(text)
  local args, quote, last = parse_command_args(text)
  if last then
    table.insert(args, last)
  end
  return args, quote
end

---Flags that name which credential opens a vault, spelled exactly as
---`ansible-vault` spells them.
---`complete` names what the flag's *value* is, for argument completion. A flag
---with a value but no `complete` is one whose value nothing here can enumerate.
local CREDENTIAL_FLAGS = {
  ["--vault-password-file"] = { key = "password_files", value = true, list = true, complete = "file" },
  ["--vault-id"] = { key = "vault_ids", value = true, list = true, complete = "vault_id" },
  ["--ask-vault-password"] = { key = "ask_password", value = false },
}

---Which flags each command accepts.
---
---Per command rather than one shared list, so a flag that cannot mean anything is
---an error instead of a silent no-op. `--encrypt-vault-id` is the one that matters:
---on `rekey` it selects from a pool seeded with the *old* identities, so accepting
---it there would let a rekey report success and leave the file on its old
---password.
local FLAG_SETS = {
  read = CREDENTIAL_FLAGS,
  write = vim.tbl_extend("force", {}, CREDENTIAL_FLAGS, {
    ["--encrypt-vault-id"] = { key = "encrypt_vault_id", value = true, complete = "label" },
  }),
  rekey = vim.tbl_extend("force", {}, CREDENTIAL_FLAGS, {
    ["--new-vault-password-file"] = { key = "new_password_file", value = true, complete = "file" },
    ["--new-vault-id"] = { key = "new_vault_id", value = true, complete = "vault_id" },
  }),
}

---@param flags table
---@return string[]
local function flag_names(flags)
  local names = vim.tbl_keys(flags)
  table.sort(names)
  return names
end

---Argument combinations that name two different answers to the same question.
---
---One ordered list rather than a check in the parser and another in completion:
---a rule the two disagreed about would be a flag offered and then refused. Each
---entry reads "`flag` cannot be combined with any of `with`".
---@type { flag: string, with: string[], message: string }[]
local CONFLICTS = {
  {
    flag = "--ask-vault-password",
    with = { "--vault-id", "--vault-password-file" },
    message = "--ask-vault-password cannot be combined with --vault-id or --vault-password-file",
  },
  {
    flag = "--vault-id",
    with = { "--vault-password-file" },
    message = "--vault-id cannot be combined with --vault-password-file; "
      .. "to use several sources, repeat --vault-id, which also takes a file without a label",
  },
  {
    flag = "--new-vault-id",
    with = { "--new-vault-password-file" },
    message = "--new-vault-id and --new-vault-password-file are mutually exclusive",
  },
}

---The first conflict `given` contains, if any.
---@param given table<string, boolean>
---@return string|nil message
local function conflict_in(given)
  for _, rule in ipairs(CONFLICTS) do
    if given[rule.flag] then
      for _, other in ipairs(rule.with) do
        if given[other] then
          return rule.message
        end
      end
    end
  end
  return nil
end

---Whether `name` may still be given once `given` has been.
---@param name string
---@param given table<string, boolean>
---@return boolean
local function still_offerable(name, given)
  for _, rule in ipairs(CONFLICTS) do
    local blocked = rule.flag == name and rule.with or (vim.tbl_contains(rule.with, name) and { rule.flag })
    for _, other in ipairs(blocked or {}) do
      if given[other] then
        return false
      end
    end
  end
  return true
end

---Turn command arguments into configuration overrides.
---
---Credential flags *replace* the configured credentials rather than adding to
---them, so `:VaultEdit --vault-id prod@~/.pass` uses exactly that identity. The
---`false` sentinel is what `config.effective` reads as "explicitly unset", which a
---`nil` could not express through `tbl_deep_extend`.
---
---A path is made absolute here rather than when it is used: `:VaultEdit` and
---`:VaultCreate` use it again at every save, and `:cd` may have come between.
---@param text string
---@param command table
---@return table|nil parsed, string|nil err
local function parse_operation_options(text, command)
  local args, quote = all_args(text)
  if quote then
    return nil, "unmatched quote. Escape it with a backslash or enclose the path in matching quotes."
  end

  local flags = FLAG_SETS[command.flags]
  local result = { overrides = {}, positionals = {} }
  local seen = {}
  local given = {}

  local index = 1
  while index <= #args do
    local arg = args[index]
    local flag = flags[arg]

    if flag then
      if given[arg] and not flag.list then
        return nil, "specify " .. arg .. " only once"
      end
      local value = true
      if flag.value then
        value = args[index + 1]
        if value == nil or value == "" or value:match("^%-%-") then
          return nil, string.format("missing value for %s", arg)
        end
        index = index + 2
      else
        index = index + 1
      end

      if flag.complete == "file" then
        value = credentials.expand_path(value)
      elseif flag.complete == "vault_id" then
        value = credentials.expand_vault_id(value)
      end

      seen[flag.key] = true
      given[arg] = true
      if flag.list then
        result.overrides[flag.key] = result.overrides[flag.key] or {}
        table.insert(result.overrides[flag.key], value)
      else
        result.overrides[flag.key] = value
      end
    elseif arg:match("^%-") then
      return nil, string.format("unknown argument: %s (accepted here: %s)", arg, table.concat(flag_names(flags), ", "))
    elseif command.positionals then
      table.insert(result.positionals, arg)
      index = index + 1
    else
      return nil, string.format("unexpected argument: %s", arg)
    end
  end

  local conflict = conflict_in(given)
  if conflict then
    return nil, conflict
  end

  -- Naming any credential on the command line means the configured ones do not
  -- apply at all; the same for a new identity on rekey.
  local EXCLUSIVE_GROUPS = {
    { "password_files", "vault_ids", "ask_password" },
    { "new_vault_id", "new_password_file" },
  }
  for _, group in ipairs(EXCLUSIVE_GROUPS) do
    local any = false
    for _, key in ipairs(group) do
      any = any or seen[key] == true
    end
    if any then
      for _, key in ipairs(group) do
        if not seen[key] then
          result.overrides[key] = false
        end
      end
    end
  end

  if command.positionals and #result.positionals > command.positionals then
    return nil, string.format("expected at most %d file name", command.positionals)
  end

  return result, nil
end

---Ansible's own spellings for "ask me", which are sources rather than paths.
local PROMPT_SOURCES = { "prompt", "prompt_ask_vault_pass" }

---Spell a completed argument so this command's own tokenizer reads it back
---whole.
---
---Neovim inserts a candidate verbatim, and `~/my secrets/pass` would arrive as
---two arguments. Backslash escaping is the form that survives both ends: Vim
---keeps it inside `ArgLead` rather than splitting there, and `parse_command_args`
---removes it again. Quotes and backslashes need it for the same reason spaces
---do.
---@param value string
---@return string
local function escape_arg(value)
  return (value:gsub("[\\'\"%s]", "\\%0"))
end

---The files whose path starts with `lead`, each spelled so that the command finds
---that very file.
---
---Read from the directory rather than asked of `getcompletion()`, which treats
---`lead` as a pattern and starts a shell for some of what it can hold. The
---directory is found by the rules the command itself uses.
---@param lead string
---@param create? boolean
---@return string[]
local function file_names(lead, create)
  local current = create and edit.expand_current(lead)
  if current == "" then
    return {}
  end
  local typed = lead
  lead = current or lead
  local dir, prefix = lead:match("^(.*/)([^/]*)$")
  dir, prefix = dir or "", prefix or lead
  local expanded_dir = current and dir or fs.expand(dir)

  -- `~` or `$VAR` as it stands is a directory of its own, not the start of a name.
  local expanded = current or fs.expand(lead)
  if
    (current and prefix ~= "" or expanded ~= expanded_dir .. prefix)
    and vim.fn.isdirectory(fs.absolute(expanded)) == 1
  then
    return { typed .. "/" }
  end

  local names = { ".", ".." }
  -- Not `vim.fs.dir()`, which expands `$VAR` in the directory once more.
  local entries = vim.uv.fs_scandir(fs.absolute(expanded_dir))
  while entries do
    local name = vim.uv.fs_scandir_next(entries)
    if not name then
      break
    end
    table.insert(names, name)
  end
  table.sort(names)

  local paths = {}
  for _, name in ipairs(names) do
    if vim.startswith(name, prefix) and (prefix ~= "" or name:sub(1, 1) ~= ".") then
      -- `~name`, a flag, and `:VaultCreate`'s `%`, `#` and `<cfile>` are only
      -- special at the start of an argument.
      local path = typed .. name:sub(#prefix + 1)
      if not current and dir == "" and name:find("^[~%%#<-]") then
        path = "./" .. path
      end
      -- A suffix can extend a modifier (e.g. :r in :release) or expand
      -- an environment variable. Only offer spellings that still name the entry.
      local expanded_path = current and edit.expand_current(path) or fs.expand(path)
      if expanded_path:sub(-#name) == name then
        local is_dir = vim.fn.isdirectory(fs.absolute(expanded_dir .. name)) == 1
        table.insert(paths, is_dir and path .. "/" or path)
      end
    end
  end
  return paths
end

---The vault id labels this project already uses.
---
---Most specific first: the label on the buffer's own ciphertext, then the ones
---`setup()` names, then the ones Ansible's own configuration does. Re-encrypting
---a 1.2 file under the label it already carries is the common case, and the file
---in front of the user is the only place that label can be read from.
---
---Read, never resolved: no child process, no password, no prompt. Everything
---here is a name the user has already written down somewhere, and a failure to
---find any of it just means fewer suggestions.
---@param line string
---@return string[]
local function known_labels(line)
  local labels, seen = {}, {}
  local function add(label)
    if is_nonempty_string(label) and not seen[label] then
      seen[label] = true
      table.insert(labels, label)
    end
  end

  ---@param identities any
  local function add_identities(identities)
    for _, identity in ipairs(credentials.as_list(identities)) do
      add(identity:match("^([^@]+)@"))
    end
  end

  pcall(function()
    local buf = vim.api.nvim_get_current_buf()
    -- What the buffer holds now, and what it held before it was decrypted.
    local header = buffer.parse_header(vim.api.nvim_buf_get_lines(buf, 0, 1, false))
    local ok, cmd = pcall(vim.api.nvim_parse_cmd, line, {})
    if ok and (cmd.range or not header) then
      local block = inline.block_at(buf, cmd.range and cmd.range[1])
      add(block and block.parsed.header.label)
    end
    add(header and header.label)
    add(vim.b[buf].ansible_vault_label)

    add_identities(config.values.vault_ids)
    add(config.values.encrypt_vault_id)

    local cfg = ansible_cfg.resolve(buffer.file_path(buf))
    add_identities(cfg.settings.vault_identity_list)
    add(cfg.settings.vault_encrypt_identity)
  end)

  return labels
end

---@param lead string
---@param line string
---@return string[]
local function complete_label(lead, line)
  local candidates = {}
  for _, label in ipairs(known_labels(line)) do
    if vim.startswith(label, lead) then
      table.insert(candidates, label)
    end
  end
  return candidates
end

---Complete the source half of a `label@source` vault id.
---
---The label is the user's own name for an identity, and nothing here can know
---which names their project uses, so completion begins at the `@`. What follows
---it is a password file or one of Ansible's prompt sources. Without a label it is
---only a password file, which `--vault-password-file` already completes.
---
---Candidates carry the label back with them: Neovim replaces the whole ArgLead,
---not just the part after the separator.
---@param lead string
---@param can_ask boolean
---@param line string
---@return string[]
local function complete_vault_id(lead, can_ask, line)
  local label, source = lead:match("^([^@]+)@(.*)$")
  if not label then
    -- Still naming the identity. The labels already in use are offered with the
    -- separator attached, so the next completion is of the source behind it.
    return vim.tbl_map(function(known)
      return known .. "@"
    end, complete_label(lead, line))
  end

  local candidates = {}
  for _, prompt in ipairs(PROMPT_SOURCES) do
    if can_ask and vim.startswith(prompt, source) then
      table.insert(candidates, label .. "@" .. prompt)
    end
  end
  for _, path in ipairs(file_names(source)) do
    if credentials.is_prompt_source(path) then
      path = "./" .. path
    end
    table.insert(candidates, label .. "@" .. path)
  end
  return candidates
end

---Read what is already on the command line the way the parser will read it.
---
---Walking rather than looking at each token on its own: a flag's *value* is not
---itself an argument, so `--vault-password-file secrets` has named one flag and
---no file name, and the file name `:VaultCreate` is still waiting for.
---@param given string[]
---@param flags table
---@return table<string, boolean> typed Flags already named
---@return integer positionals File names already given
local function scan_given(given, flags)
  local typed, positionals = {}, 0

  local index = 1
  while index <= #given do
    local arg = given[index]
    local flag = flags[arg]
    if flag then
      typed[arg] = true
      index = index + (flag.value and 2 or 1)
    else
      if not arg:match("^%-") then
        positionals = positionals + 1
      end
      index = index + 1
    end
  end

  return typed, positionals
end

---@param given string[]
---@param lead string
---@param command table
---@param line string
---@return string[]
local function candidates_for(given, lead, command, line)
  local flags = FLAG_SETS[command.flags]
  local awaiting = flags[given[#given] or ""]

  -- A flag that takes a value is followed by that value, never by another flag.
  -- Offering flag names here suggested exactly the `--vault-id --encrypt-vault-id`
  -- that the parser then rejects as a missing value.
  if awaiting and awaiting.value then
    if awaiting.complete == "file" then
      return file_names(lead)
    end
    if awaiting.complete == "vault_id" then
      return complete_vault_id(lead, awaiting.key ~= "new_vault_id", line)
    end
    if awaiting.complete == "label" then
      return complete_label(lead, line)
    end
    return {}
  end

  -- Omit single-value flags already given and flags that conflict with them.
  local typed, positionals = scan_given(given, flags)

  local candidates = {}
  for _, name in ipairs(flag_names(flags)) do
    local repeatable = flags[name].list or not typed[name]
    if repeatable and still_offerable(name, typed) and vim.startswith(name, lead) then
      table.insert(candidates, name)
    end
  end

  if command.positionals and positionals < command.positionals and not lead:match("^%-") then
    vim.list_extend(candidates, file_names(lead, true))
  end

  return candidates
end

---ArgLead extends to the end of the line, but Tab replaces only the
---part before the cursor. Quoted spaces can leave a prefix untouched too.
local function complete_args(arg_lead, cmd_line, cursor_pos, command)
  -- nvim_parse_cmd splits nargs=* at quoted spaces and strips backslashes.
  -- Keep the original text after the command, including abbreviated names.
  local line = cmd_line:sub(1, cursor_pos)
  local args = line:match("Vault%a+!?%s+(.*)$") or ""
  local right = cmd_line:sub(cursor_pos + 1)
  local given, open, lead = parse_command_args(args)
  local replacing = #arg_lead - #right
  local left = args:sub(1, #args - replacing)
  local _, left_quote, fixed = parse_command_args(left)
  fixed = fixed or ""

  -- A space or escape can span the replacement boundary. Check the exact
  -- arguments the command would receive, allowing only this one to change.
  local expected = all_args(args .. right)
  local index = #given + 1
  if not lead and right:match("^[ \t]") then
    table.insert(expected, index, "") -- Inserting between arguments.
  end
  local function matches(text)
    local actual, quote = all_args(left .. text .. right)
    return not quote and vim.deep_equal(actual, expected)
  end

  local results = {}
  for _, value in ipairs(candidates_for(given, lead or "", command, line)) do
    if vim.startswith(value, fixed) then
      expected[index] = value
      local text = escape_arg(value:sub(#fixed + 1))
      local quoted = left_quote and text .. left_quote or open and open .. text
      if matches(text) then
        table.insert(results, text)
      elseif quoted and matches(quoted) then
        table.insert(results, quoted)
      end
    end
  end
  return results
end

--- Verbs -------------------------------------------------------------------

---@param opts table
---@param want "ciphertext"|"plain"
---@return integer|nil target, table|nil scope
local function target_and_scope(opts, want)
  local target = vim.api.nvim_get_current_buf()
  if not buffer.is_valid(target) then
    vim.notify("Target buffer no longer exists", vim.log.levels.ERROR)
    return nil, nil
  end

  local scope, err = inline.resolve_scope(target, opts, want)
  if not scope then
    vim.notify(err, vim.log.levels.ERROR)
    return nil, nil
  end

  return target, scope
end

---@param opts table
local function vault_encrypt(opts)
  local target, scope = target_and_scope(opts, "plain")
  if not target then
    return
  end

  if scope.state == "ciphertext" then
    vim.notify(
      scope.scope == "file" and "Buffer is already encrypted" or "That value is already encrypted",
      vim.log.levels.WARN
    )
    return
  end

  if scope.scope == "file" then
    file.encrypt(target, opts)
  else
    inline.encrypt_region(target, scope.region, opts)
  end
end

---@param opts table
local function vault_decrypt(opts)
  local target, scope = target_and_scope(opts, "ciphertext")
  if not target then
    return
  end

  if scope.state ~= "ciphertext" then
    vim.notify("Nothing encrypted here to decrypt", vim.log.levels.WARN)
    return
  end

  if scope.scope == "file" then
    file.decrypt(target, opts)
  else
    inline.decrypt_region(target, scope.region, opts)
  end
end

---@param opts table
local function vault_view(opts)
  local target, scope = target_and_scope(opts, "ciphertext")
  if not target then
    return
  end

  if scope.state ~= "ciphertext" then
    vim.notify("Nothing encrypted here to view", vim.log.levels.WARN)
    return
  end

  if scope.scope == "file" then
    file.view(target, opts)
  else
    inline.view_region(target, scope.region, opts)
  end
end

---@param opts table
local function vault_edit(opts)
  local target, scope = target_and_scope(opts, "ciphertext")
  if not target then
    return
  end

  if scope.state ~= "ciphertext" then
    vim.notify("Nothing encrypted here to edit", vim.log.levels.WARN)
    return
  end

  if scope.scope == "file" then
    edit.edit_file(target, opts)
  else
    edit.edit_inline(target, scope.region, opts)
  end
end

---@param opts table
local function vault_rekey(opts)
  local target, scope = target_and_scope(opts, "ciphertext")
  if not target then
    return
  end

  if scope.state ~= "ciphertext" then
    vim.notify("Nothing encrypted here to rekey", vim.log.levels.WARN)
    return
  end

  if scope.scope == "file" then
    file.rekey(target, opts)
  else
    inline.rekey_region(target, scope.region, opts)
  end
end

--- Commands ----------------------------------------------------------------

---@type table[]
local COMMANDS = {
  {
    name = "VaultEncrypt",
    desc = "Encrypt the whole buffer, or the YAML value in [range]",
    flags = "write",
    range = true,
    run = vault_encrypt,
  },
  {
    name = "VaultDecrypt",
    desc = "Decrypt the buffer, or one inline !vault value, in place",
    flags = "read",
    range = true,
    run = vault_decrypt,
  },
  {
    name = "VaultView",
    desc = "Show decrypted content read-only, for the buffer or one inline value",
    flags = "read",
    range = true,
    run = vault_view,
  },
  {
    name = "VaultEdit",
    desc = "Edit a vault file, or one inline !vault value, in a protected buffer",
    flags = "write",
    range = true,
    run = vault_edit,
  },
  {
    name = "VaultCreate",
    desc = "Create a new Ansible Vault file",
    flags = "write",
    bang = true,
    positionals = 1,
    run = function(opts)
      edit.create(opts)
    end,
  },
  {
    name = "VaultRekey",
    desc = "Rekey the vault file, or one inline !vault value",
    flags = "rekey",
    bang = true,
    range = true,
    run = vault_rekey,
  },
}

local version_warned = false

---The plugin tracks the current Neovim release only. Older versions are not
---worked around and are not tested; they may happen to work, but that is not a
---promise.
local function check_version()
  if version_warned or vim.fn.has("nvim-" .. config.MIN_NVIM_VERSION) == 1 then
    return
  end
  version_warned = true
  vim.notify(
    string.format(
      "ansible-vault.nvim supports Neovim %s and newer; older versions are untested",
      config.MIN_NVIM_VERSION
    ),
    vim.log.levels.WARN
  )
end

local registered = false

---Register every user command. Idempotent, and called when this module loads, so
---the commands exist without `setup()` and a second `setup()` changes nothing.
local function register_commands()
  if registered then
    return
  end
  registered = true

  for _, command in ipairs(COMMANDS) do
    vim.api.nvim_create_user_command(command.name, function(cmd_opts)
      check_version()

      local parsed, err = parse_operation_options(cmd_opts.args, command)
      if not parsed then
        vim.notify(string.format(":%s: %s", command.name, err), vim.log.levels.ERROR)
        return
      end

      -- Scope and bang travel with the parsed options rather than being recovered
      -- from editor state later, which is what keeps a stale visual selection out
      -- of the decision.
      parsed.range = cmd_opts.range
      parsed.line1 = cmd_opts.line1
      parsed.line2 = cmd_opts.line2
      parsed.bang = cmd_opts.bang

      command.run(parsed)
    end, {
      nargs = "*",
      range = command.range or nil,
      bang = command.bang or nil,
      complete = function(arg_lead, cmd_line, cursor_pos)
        return complete_args(arg_lead, cmd_line, cursor_pos, command)
      end,
      desc = command.desc,
      force = true,
    })
  end
end

---Configure the plugin.
---
---Optional: the commands work with the defaults without it. Calling it again
---replaces the configuration and leaves any open vault buffer alone, because
---nothing an editing session depends on lives in the configuration.
---@param opts? AnsibleVaultConfig
function M.setup(opts)
  if opts == nil then
    opts = {}
  end

  local errors = config.validate(opts)
  if #errors > 0 then
    vim.notify("ansible-vault.nvim setup: " .. table.concat(errors, "; "), vim.log.levels.ERROR)
    return
  end

  config.apply(opts)
  ansible_cfg.clear_cache()
  register_commands()
end

register_commands()

return M
