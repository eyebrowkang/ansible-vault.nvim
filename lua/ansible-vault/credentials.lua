---Credential resolution.
---
---One implementation of the precedence rules, shared by the code that runs
---`ansible-vault` and by `:checkhealth`, so diagnostics report the credential
---source actually being used.
---
---Precedence, highest first:
---
---  1. per-command arguments (`:VaultEncrypt --vault-id prod@...`)
---  2. `setup()` configuration
---  3. `ANSIBLE_*` environment variables
---  4. `ansible.cfg`
---  5. interactive prompt
---
---An explicit ask or Ansible's ask_vault_pass overrides stored credentials.
---Reads, including the old side of rekey, can use project credentials after
---the plugin's. Encryption and the new side of rekey must never fall back
---from the selected password to a different one.
---
---Interactively entered passwords are handed to the child process through its
---environment and read back by a static helper script that contains no secret. If
---that helper cannot be installed the operation fails; there is no fallback that
---writes the password to a file. That is also how Ansible's asking sources
---(`prod@prompt`) are served: the child has no terminal to ask from, so the
---question is put here and only the answer is passed on.
local ansible_cfg = require("ansible-vault.ansible_cfg")
local fs = require("ansible-vault.fs")
local yaml = require("ansible-vault.yaml")

local M = {}

local uv = vim.uv

local PASSWORD_ENV = "ANSIBLE_VAULT_NVIM_PASSWORD"
local ENCRYPT_IDENTITY_ENV = "ANSIBLE_VAULT_ENCRYPT_IDENTITY"
local ASK_ENV = "ANSIBLE_ASK_VAULT_PASS"

local DIR_MODE = 448 -- 0700

---Ansible's magic vault id sources, which make `ansible-vault` ask for the
---password itself.
---
---It cannot, when the plugin runs it: the child has no terminal, and its stdin is
---already carrying the content being encrypted. So a `prompt` source handed
---straight through either reads that content as the password or waits for an
---answer that never comes. The plugin asks instead — see `M.resolve`.
local PROMPT_SOURCES = { prompt = true, prompt_ask_vault_pass = true }

---One operation can have to ask for several passwords, one per identity, and they
---must not be mixed up: each answer gets its own slot, with its own helper script
---and its own environment variable. Slot 1 keeps the original names because it is
---the only slot a single-credential operation ever uses.
---
---`ansible-vault` and everything it starts can read all of these variables. So it
---starts nothing but the helpers: a password script is run by `cli.load_identity`.
---@param slot integer
---@return string
local function password_env(slot)
  return slot == 1 and PASSWORD_ENV or string.format("%s_%d", PASSWORD_ENV, slot)
end

---@param slot integer
---@return string
local function askpass_script(slot)
  return "#!/bin/sh\n# Written by ansible-vault.nvim. Contains no secret.\nprintf '%s' \"${"
    .. password_env(slot)
    .. '-}"\n'
end

---@type table<integer, string>
local askpass_paths = {}

---Extra environment a specific subcommand needs, whatever the credentials are.
---
---`rekey` must not inherit an encrypt identity. `ansible-vault rekey` reads
---`--encrypt-vault-id` *or* `DEFAULT_VAULT_ENCRYPT_IDENTITY`, and if either is
---set it seeds the pool of *new* secrets with the *old* identities from
---`ansible.cfg` (`cli/vault.py`: `if encrypt_vault_id: new_vault_ids =
---default_vault_ids`) before matching by label. With `vault_encrypt_identity` or
---`ANSIBLE_VAULT_ENCRYPT_IDENTITY` set to a label the old configuration also
---carries, the rekey reports "Rekey successful", writes the same 1.2 header back,
---and leaves the file encrypted with the OLD password. Verified against
---ansible-core 2.21.4.
---
---An empty string is the clean way to switch it off: Ansible reads it as a set
---but falsy value. The old credentials are passed separately as flags, and the
---new identity carries its own label. That also keeps the label of the file:
---`--new-vault-id <label>@<source>` is what makes Ansible write a 1.2 envelope.
local ACTION_ENV = {
  rekey = { [ENCRYPT_IDENTITY_ENV] = "" },
}

---@param action string
---@return table|nil
function M.action_env(action)
  return ACTION_ENV[action]
end

---@param value any
---@return boolean
local function is_nonempty_string(value)
  return type(value) == "string" and value ~= ""
end

---The absolute path a credential setting or argument names.
---@param path string
---@return string
function M.expand_path(path)
  return fs.absolute(fs.expand(path))
end

---Whether a vault id source is one that makes `ansible-vault` ask for itself.
---
---Public because `:checkhealth` must not report such a source as an unreadable
---file, and a second list of the magic names could disagree with this one.
---@param source any
---@return boolean
function M.is_prompt_source(source)
  return type(source) == "string" and PROMPT_SOURCES[source] == true
end

---An executable password file is a script, which has to run where it can see the
---project's own config. See `cli.load_identity`.
---@param source string
---@return boolean
function M.is_password_script(source)
  local stat = uv.fs_stat(source)
  return stat ~= nil and stat.type == "file" and uv.fs_access(source, "X") == true
end

---Whether `source` is a password file that another password has to open.
---@param source string
---@return boolean
function M.is_encrypted_file(source)
  -- Never read a named pipe here: whoever reads it takes the password.
  local stat = uv.fs_stat(source)
  if not stat or stat.type ~= "file" or M.is_password_script(source) then
    return false
  end
  local content = fs.read_file(source)
  return content ~= nil and content:find("^%s*%$ANSIBLE_VAULT;") ~= nil
end

---Ansible's vault text must be ASCII, header included. A non-ASCII label is
---written successfully and then cannot be decrypted by Ansible at all.
---@param label string
---@return string|nil
local function written_label_error(label)
  if label:find("[\128-\255]") then
    return "Vault ID '"
      .. label
      .. "' contains non-ASCII characters. Ansible cannot decrypt a vault with that label; use an ASCII label"
  end
  return yaml.label_error(label)
end

---Expand the source of a vault id the way `expand_path` does, leaving Ansible's magic
---`prompt` sources alone: they are not paths, and they are answered in `resolve`.
---@param vault_id string
---@return string
function M.expand_vault_id(vault_id)
  return ansible_cfg.resolve_vault_id(vault_id, nil)
end

---Normalize a "string or list" config value to a list of non-empty strings.
---
---The flags these stand for are repeatable, so the plural form is the real
---shape; accepting a bare string keeps the common single-credential case from
---having to be written as a one-element table.
---@param value any
---@return string[]
function M.as_list(value)
  if is_nonempty_string(value) then
    return { value }
  end
  if type(value) ~= "table" then
    return {}
  end
  local result = {}
  for _, item in ipairs(value) do
    if is_nonempty_string(item) then
      table.insert(result, item)
    end
  end
  return result
end

---The label half of a `label@source` vault id.
---
---A vault id with no `@` is a bare password file, which `ansible-vault` files
---under `DEFAULT_VAULT_IDENTITY` — not under its own path, which is what reading
---the whole string as a label would claim.
---@param vault_id any
---@param default_identity string
---@return string
local function vault_id_label(vault_id, default_identity)
  if not is_nonempty_string(vault_id) then
    return default_identity
  end
  return vault_id:match("^([^@]+)@") or default_identity
end

--- Password helper script -------------------------------------------------

---@param slot integer
---@return string|nil path
---@return string|nil err
local function ensure_askpass(slot)
  local cached = askpass_paths[slot]
  if cached and uv.fs_stat(cached) then
    return cached, nil
  end

  if not uv.getuid then
    return nil, "no POSIX uid support"
  end

  local base = vim.fn.stdpath("run")
  if not is_nonempty_string(base) then
    return nil, "stdpath('run') is unavailable"
  end

  local dir = base .. "/ansible-vault.nvim"
  uv.fs_mkdir(dir, DIR_MODE)

  local dir_stat = uv.fs_stat(dir)
  if not dir_stat or dir_stat.type ~= "directory" then
    return nil, "could not create " .. dir
  end
  if dir_stat.uid ~= uv.getuid() then
    return nil, dir .. " is not owned by the current user"
  end
  if dir_stat.mode % 512 ~= DIR_MODE and not uv.fs_chmod(dir, DIR_MODE) then
    return nil, "could not restrict permissions on " .. dir
  end

  -- Written through a rename so a second Neovim starting at the same moment
  -- never observes the script mid-truncation and reads an empty password.
  local path = string.format("%s/askpass%s.sh", dir, slot == 1 and "" or tostring(slot))
  local tmp = string.format("%s.%d", path, uv.getpid())

  -- A crashed editor may have left this PID's temporary file behind.
  fs.remove(tmp)
  local written, write_err = fs.write_temp(tmp, askpass_script(slot), DIR_MODE)
  if not written then
    return nil, write_err
  end

  local renamed, rename_err = uv.fs_rename(tmp, path)
  if not renamed then
    os.remove(tmp)
    return nil, rename_err or ("could not install " .. path)
  end

  askpass_paths[slot] = path
  return path, nil
end

--- Asking for a password ----------------------------------------------------

---What one operation has had to ask for.
---
---Never held beyond that operation: the prompt runs per operation, and an answer
---lives only in this table and in the child's environment, both of which go out
---of scope when the operation ends. Caching would put a secret in the Lua heap
---for a window the user cannot see or audit.
---@class AnsibleVaultAnswers
---@field env table<string, string> Environment of the child, with the password variables
---@field helpers table<string, string|false> Identity or script -> helper that repeats its answer, false if it failed
---@field timed_out table<string, boolean> The same keys, for a script that did not finish in time
---@field confirm? boolean Whether this is a new encryption password
---@field side? "Current"|"New" Which password of a rekey the question is about

---Hand a password to the child through its environment. Line breaks around it are
---dropped, as Ansible does with what it reads from a file or a script.
---@param answers AnsibleVaultAnswers
---@param password string
---@return string|nil helper Path to the script that prints it
---@return string|nil err
function M.store_password(answers, password)
  password = password:gsub("^[\r\n]+", ""):gsub("[\r\n]+$", "")
  if password == "" or password:find("%z") then
    return nil, "the password is empty or contains a NUL byte"
  end
  local slot = 1
  while answers.env[password_env(slot)] do
    slot = slot + 1
  end
  local helper, err = ensure_askpass(slot)
  if not helper then
    return nil, err
  end
  answers.env[password_env(slot)] = password
  return helper, nil
end

---Whether a text contains a password that was handed over. Blanking it out would not
---do: with a short password, the gaps in a well-known message give it away.
---@param creds AnsibleVaultCredentials
---@param text string
---@return boolean
function M.quotes_password(creds, text)
  for name, value in pairs(creds.env) do
    if vim.startswith(name, PASSWORD_ENV) and text:find(value, 1, true) then
      return true
    end
  end
  return false
end

---Ask one question. Whitespace around the answer is dropped, as Ansible does at its
---own prompt: a password kept with it would open nothing on the command line.
---@param question string
---@return string|nil password
local function read_password(question)
  local ok, password = pcall(vim.fn.inputsecret, question)
  vim.cmd("redraw")
  return ok and vim.trim(password) or nil
end

---Ask for one password and install the helper that will read it back.
---@param answers AnsibleVaultAnswers
---@param label string|nil Identity the question is for, when it is for one
---@return string|nil helper Path to the script that prints the answer
---@return string|nil err Message to report when there is no answer to hand over
local function ask(answers, label)
  local question = label and string.format("Vault password (%s): ", label) or "Ansible Vault Password: "
  if answers.side then
    question = answers.side .. " vault password" .. (label and " (" .. label .. ")" or "") .. ": "
  end
  local password = read_password(question)
  if not is_nonempty_string(password) then
    return nil, "Password is required"
  end
  if answers.confirm and read_password("Confirm " .. question) ~= password then
    return nil, "Vault passwords do not match. Try again"
  end

  -- Fail closed. The only other way to hand a typed password to `ansible-vault`
  -- is a file, and a file is exactly what this plugin promises never to write.
  local helper, helper_err = M.store_password(answers, password)
  if not helper then
    return nil,
      "Cannot pass the vault password without writing it to disk ("
        .. (helper_err or "unknown reason")
        .. "); use password_files or vault_ids instead"
  end
  return helper, nil
end

---Ask for every identity whose source asks.
---
---An identity that appears twice is one credential named twice and is asked for
---once. Two identities are never merged because their labels match: they are
---separate credentials, and sharing an answer would seal content with a password
---typed for something else.
---@param answers AnsibleVaultAnswers
---@param identities string[]
---@param unnamed? boolean The first is not one the user configured, so its question names none
---@return string|nil err
local function answer_prompts(answers, identities, unnamed)
  for index, identity in ipairs(identities) do
    local label, source = ansible_cfg.split_vault_id(identity)
    if M.is_prompt_source(source) and not answers.helpers[identity] then
      local named = label ~= "" and not (unnamed and index == 1)
      local helper, err = ask(answers, named and label or nil)
      if not helper then
        return err
      end
      answers.helpers[identity] = helper
    end
  end
  return nil
end

--- Planning ---------------------------------------------------------------

---@class AnsibleVaultPlan
---@field identities string[] `label@source` for each credential the plugin supplies
---@field cwd string|nil Directory the child process should run in
---@field source string Human-readable credential source
---@field default_identity string Label a bare password file lands under
---@field needs_password boolean Whether an interactive prompt is required
---@field choice? AnsibleVaultChoice What an Edit was opened with, and is saved with
---@field cfg AnsibleVaultCfg Resolved ansible.cfg/environment state

---What a write encrypts with.
---@class AnsibleVaultChoice
---@field label string Label for the new header
---@field identities string[] The source to use, after the ones that could open it
---@field typed? boolean The source is a password the user types, not an identity of its own

---The flags that hand `identities` to `ansible-vault`, in the same order.
---
---`--vault-password-file` always lands under `DEFAULT_VAULT_IDENTITY`, and Ansible
---loads it after every `--vault-id`. So it is only used when all of them carry
---that label. Naming any other label needs `--vault-id`, which is also what makes
---`ansible-vault` write a 1.2 envelope carrying it.
---@param identities string[]
---@param default_identity string
---@return string[] args
function M.flags(identities, default_identity)
  local bare = vim.iter(identities):all(function(identity)
    return ansible_cfg.split_vault_id(identity) == default_identity
  end)
  local args = {}
  for _, identity in ipairs(identities) do
    local _, source = ansible_cfg.split_vault_id(identity)
    vim.list_extend(args, bare and { "--vault-password-file", source } or { "--vault-id", identity })
  end
  return args
end

---The flags for a write, down to the label. Naming it matters even for a single
---source, because the project's own default would otherwise be used.
---
---The source that opened a vault may be configured with another label than the vault
---has. Ansible encrypts with the first secret that carries the label, so the last
---source gets it, and none before it may have it.
---@param creds AnsibleVaultCredentials
---@param identities string[]
---@return string[] args
function M.write_flags(creds, identities)
  local wanted, default_identity = creds.encrypt_label, creds.plan.default_identity
  local relabelled = {}
  for index, identity in ipairs(identities) do
    local label, source = vault_id_label(identity, default_identity), select(2, ansible_cfg.split_vault_id(identity))
    if index == #identities then
      label = wanted
    elseif label == wanted then
      label = "opens-" .. label
    end
    table.insert(relabelled, label .. "@" .. source)
  end
  return vim.list_extend(M.flags(relabelled, default_identity), { "--encrypt-vault-id", wanted })
end

---@param cfg AnsibleVaultCfg
---@return string
local function default_label(cfg)
  return is_nonempty_string(cfg.settings.vault_identity) and cfg.settings.vault_identity or "default"
end

---The identities Ansible would load from the project, in its order.
---@param cfg AnsibleVaultCfg
---@return string[]
local function project_identities(cfg)
  local identities = vim.list_extend({}, cfg.settings.vault_identity_list or {})
  if is_nonempty_string(cfg.settings.vault_password_file) then
    table.insert(identities, default_label(cfg) .. "@" .. cfg.settings.vault_password_file)
  end
  return identities
end

---The sources of the configuration, as absolute paths.
---
---Expanded once: in a path that already was, a `$` is part of a name.
---@param config table Effective plugin configuration
---@return string[] password_files
---@return string[] vault_ids
function M.sources(config)
  local password_files, vault_ids = M.as_list(config.password_files), M.as_list(config.vault_ids)
  if config.settled then
    return password_files, vault_ids
  end
  return vim.tbl_map(M.expand_path, password_files), vim.tbl_map(M.expand_vault_id, vault_ids)
end

---Work out where credentials come from, without prompting for anything. A write
---makes its own choice among them, see `M.choose`.
---@param config table Effective plugin configuration
---@param context? { file_path?: string, header_label?: string }
---@return AnsibleVaultPlan
---@return string|nil err
function M.plan(config, context)
  -- An open Create or Edit keeps what was resolved for it.
  local cfg = config.cfg or ansible_cfg.resolve(context and context.file_path or nil)
  local default_identity = default_label(cfg)

  local plan = {
    identities = {},
    cwd = cfg.cwd,
    cfg = cfg,
    needs_password = false,
    default_identity = default_identity,
    source = "interactive",
  }

  local password_files, vault_ids = M.sources(config)

  -- A password file or a typed password has no label of its own. It gets the one it
  -- is encrypted with, because strict matching compares it and a password client is
  -- given it.
  local label = default_identity
  if is_nonempty_string(config.encrypt_vault_id) then
    label = config.encrypt_vault_id
  elseif context and is_nonempty_string(context.header_label) then
    label = context.header_label
  end

  -- Opening and saving an edit must agree on whether to ask, even when
  -- setup() supplies a global password file.
  if config.ask_password == true or cfg.settings.ask_vault_pass == true then
    plan.needs_password = true
    plan.source = config.ask_password == true and "ask_password" or "ansible.cfg ask_vault_pass"
  elseif #password_files > 0 then
    plan.source = #password_files > 1 and string.format("password_files (%d)", #password_files) or "password_files"
    for _, path in ipairs(password_files) do
      table.insert(plan.identities, label .. "@" .. path)
    end
  elseif #vault_ids > 0 then
    plan.source = #vault_ids > 1 and string.format("vault_ids (%d)", #vault_ids) or "vault_ids"
    vim.list_extend(plan.identities, vault_ids)
  elseif cfg.has_credentials then
    plan.source = cfg.credential_source or "ansible.cfg"
  else
    plan.needs_password = true
  end
  if plan.needs_password then
    plan.identities = { label .. "@prompt" }
  end

  -- Validate the entire pool before asking for even the first password.
  -- A source can itself contain @, so only check the label before the first one.
  local err = cfg.error or yaml.label_error(default_identity) or yaml.label_error(label)
  for _, identities in ipairs({ plan.identities, cfg.settings.vault_identity_list }) do
    for _, identity in ipairs(identities) do
      err = err or yaml.label_error(vault_id_label(identity, default_identity))
    end
  end
  return plan, err
end

---The sources to load for the last one in `identities`.
---
---Ansible opens an encrypted password file with the secrets loaded before it.
---Any other source stands alone, so that nothing else can take its place.
---@param identities string[]
---@return string[]
local function needed_sources(identities)
  local last = identities[#identities]
  local _, source = ansible_cfg.split_vault_id(last)
  return M.is_encrypted_file(source) and identities or { last }
end

---Choose the label and the source a write encrypts with.
---
---The only place that decides this. It reads no password file, starts no process
---and asks nothing, so a command can also call it to refuse before opening a
---buffer that could never be saved.
---
---A label names an identity wherever it comes from: the command, `setup()`, the
---project or the ciphertext being replaced. So the password is that identity's, from
---`setup()` or else from the project, as `ansible-vault` would use. Putting the label
---on another password would lock out everyone who has the right one. Only when
---nothing carries it may it go on a source that has no label.
---
---A vault that keeps its label, or for which nothing names one, also keeps the source
---that Decrypt opened it with, while that is still configured and there. Labels are
---free to choose, so another source with the same one can be another password.
---@param config table
---@param plan AnsibleVaultPlan
---@param context? { header_label?: string, opened?: string[] }
---@return AnsibleVaultChoice|nil choice
---@return string|nil err
function M.choose(config, plan, context)
  if plan.choice then
    return plan.choice, nil
  end

  local cfg, default_identity = plan.cfg, plan.default_identity
  local password_files, vault_ids = M.sources(config)
  local project = config.names_source and {} or project_identities(cfg)

  local function label_of(identity)
    return vault_id_label(identity, default_identity)
  end

  -- Where a label is looked up. A source given in the command is the one to use,
  -- so the project is left out then, and everything for a password to type.
  local unlabelled = vim.tbl_map(function(path)
    return default_identity .. "@" .. path
  end, password_files)
  local pools = config.ask_password and {} or { unlabelled, vault_ids, project }

  local header = context and is_nonempty_string(context.header_label) and context.header_label or "default"
  local opened = context and context.opened
  if opened then
    local last = opened[#opened]
    local _, source = ansible_cfg.split_vault_id(last)
    local configured = vim.iter(pools):flatten():any(function(identity)
      return identity == last or identity == default_identity .. "@" .. source
    end)
    if not configured or not (M.is_prompt_source(source) or uv.fs_access(source, "R")) then
      opened = nil
    end
  end

  ---@param label string
  ---@return string[]|nil identities
  local function carrying(label)
    for _, pool in ipairs(pools) do
      -- Asking for a password this write does not use would only confuse.
      local usable = vim.tbl_filter(function(identity)
        local _, source = ansible_cfg.split_vault_id(identity)
        return not M.is_prompt_source(source) or label_of(identity) == label
      end, pool)
      for index, identity in ipairs(usable) do
        -- Stop at the first match so no other source can supply the label.
        if label_of(identity) == label then
          return vim.list_slice(usable, 1, index)
        end
      end
    end
    return nil
  end

  ---@param label string
  ---@param identities string[]|nil Nil for the source without a label
  local function choice(label, identities)
    local err = written_label_error(label)
    if err then
      return nil, err
    end
    local typed = not identities and plan.needs_password
    identities = identities or { label .. "@" .. (typed and "prompt" or password_files[1]) }
    return { label = label, identities = identities, typed = typed }, nil
  end

  ---@param label string
  ---@param setting string|nil The project's setting that asks for it
  ---@return string err
  local function missing(label, setting)
    local err = written_label_error(label)
    if err or not setting then
      return err or string.format("No password for vault ID '%s'. Check --vault-id and --encrypt-vault-id", label)
    end
    local others = {}
    for _, identity in ipairs(vim.iter(pools):flatten():totable()) do
      if not vim.tbl_contains(others, label_of(identity)) then
        table.insert(others, label_of(identity))
      end
    end
    return string.format(
      "%s asks for vault ID '%s', but it has no password. Configure one for it, "
        .. "or choose another vault ID (%s) with --encrypt-vault-id or encrypt_vault_id in setup()",
      setting,
      label,
      table.concat(others, ", ")
    )
  end

  -- `attach`: may go on a password file that has no label. The project cannot know
  -- which password that is. A typed one is asked for by its label, so it always may.
  -- `required`: no other label may be used instead.
  --
  -- The header comes before the project's default: a project that encrypts new files
  -- for `dev` can hold `prod` files too, and who can open those must not change.
  local demanded = cfg.settings.vault_encrypt_identity
  local wanted = {
    { label = config.encrypt_vault_id, attach = true, required = true },
    {
      label = context and context.header_label,
      attach = true,
      required = #vault_ids == 0 and not is_nonempty_string(demanded),
    },
    {
      label = demanded,
      setting = cfg.env_settings.vault_encrypt_identity and "ANSIBLE_VAULT_ENCRYPT_IDENTITY"
        or string.format("vault_encrypt_identity in %s", cfg.cfg_path),
      required = not config.names_source,
    },
  }
  for _, want in ipairs(wanted) do
    if is_nonempty_string(want.label) then
      local identities = carrying(want.label)
      if identities or plan.needs_password or (want.attach and #password_files > 0) then
        return choice(want.label, want.label == header and opened or identities)
      end
      if want.required then
        if want.label == header and opened then
          return choice(want.label, opened)
        end
        return nil, missing(want.label, want.setting)
      end
    end
  end

  if plan.needs_password or #password_files > 0 then
    return choice(default_identity, opened)
  end
  if opened then
    return choice(label_of(opened[#opened]), opened)
  end
  -- Several sources can belong to one label. Different labels need a selection
  -- before any of them is loaded.
  local label
  for _, identity in ipairs(#vault_ids > 0 and vault_ids or project) do
    if label and label_of(identity) ~= label then
      return nil,
        "Multiple vault IDs are available. Choose one with --encrypt-vault-id or set encrypt_vault_id in setup()"
    end
    label = label_of(identity)
  end
  return choice(label, carrying(label))
end

---Save an Edit with the source that opened it, whatever the settings say then.
---@param plan AnsibleVaultPlan
---@param opened string[] From `op.decrypt`
---@param header? string Label the vault already carries
---@return AnsibleVaultPlan
function M.keep_source(plan, opened, header)
  plan.choice = {
    label = header or "default",
    identities = opened,
    typed = plan.needs_password,
  }
  return plan
end

--- Resolution -------------------------------------------------------------

---@class AnsibleVaultCredentials
---@field args? string[] Credential flags, once `op.load` or Edit has loaded the sources
---@field env table Extra environment for the child process
---@field cwd string|nil Working directory for the child process
---@field executable? string Program every run of the operation uses
---@field identities string[] Sources to load; `cli.load_identity` makes each readable
---@field loaded? string[] The same as the child can read them, without those that failed
---@field answers AnsibleVaultAnswers Passwords this operation already has
---@field verify? boolean The password must open the original vault before writing
---@field encrypt_label? string Only this vault ID may encrypt the content
---@field plan AnsibleVaultPlan
---@field target? AnsibleVaultCredentials What a rekey encrypts with

---The child reads an empty configuration instead of the project's, whose sources
---are passed as flags like any other. Left to Ansible, they would be loaded ahead
---of the flags, be added to the new secrets of a rekey, and have their scripts
---run with the passwords in the environment. An empty variable does not switch a
---source off: it resolves to a directory. The project's other vault settings are
---kept, including strict ID matching.
local empty_config

---@param plan AnsibleVaultPlan
---@param identities string[]
---@param answers AnsibleVaultAnswers
---@return AnsibleVaultCredentials|nil creds, string|nil err
local function isolated_credentials(plan, identities, answers)
  -- Neovim owns this private temporary directory. The file never contains
  -- a path, a password or any part of the user's configuration.
  if not empty_config or not uv.fs_stat(empty_config) then
    local path = vim.fn.tempname() .. ".cfg"
    if not fs.write_temp(path, "[defaults]\n", 384) then
      return nil, "Cannot isolate vault credentials; check permissions on Neovim's temporary directory"
    end
    empty_config = path
  end

  local settings = plan.cfg.settings
  local env = answers.env
  -- The child has no terminal, and its stdin is already carrying the content.
  env[ASK_ENV] = "False"
  env.ANSIBLE_CONFIG = empty_config
  env.ANSIBLE_HOME = os.getenv("ANSIBLE_HOME") or settings.home
  env.ANSIBLE_LOCAL_TEMP = os.getenv("ANSIBLE_LOCAL_TEMP") or settings.local_tmp
  env.ANSIBLE_VAULT_IDENTITY = plan.default_identity
  env[ENCRYPT_IDENTITY_ENV] = settings.vault_encrypt_identity
  -- Ansible treats even the string "false" as a request for strict
  -- matching. When unset, leave its boolean default alone.
  env.ANSIBLE_VAULT_ID_MATCH = os.getenv("ANSIBLE_VAULT_ID_MATCH") or settings.vault_id_match
  env.ANSIBLE_VAULT_ENCRYPT_SALT = os.getenv("ANSIBLE_VAULT_ENCRYPT_SALT") or settings.vault_encrypt_salt
  return { env = env, cwd = plan.cwd, plan = plan, identities = identities, answers = answers }, nil
end

---The identity a rekey encrypts with. It carries the label itself, because
---`--encrypt-vault-id` must never reach `rekey`; see `ACTION_ENV`.
---@param config table Effective plugin configuration
---@param plan AnsibleVaultPlan
---@param context? { header_label?: string }
---@return string|nil identity
---@return string|nil err
local function rekey_target(config, plan, context)
  local identity
  if is_nonempty_string(config.new_vault_id) then
    identity = M.expand_vault_id(config.new_vault_id)
  elseif is_nonempty_string(config.new_password_file) then
    -- A password file has no label. Without one Ansible writes a 1.1 envelope,
    -- dropping the label the file used to carry.
    local label = is_nonempty_string(config.encrypt_vault_id) and config.encrypt_vault_id
      or context and context.header_label
    label = is_nonempty_string(label) and label ~= "default" and label or plan.default_identity
    identity = label .. "@" .. M.expand_path(config.new_password_file)
  else
    return nil, "VaultRekey requires --new-vault-id or --new-vault-password-file"
  end

  local err = written_label_error(vault_id_label(identity, plan.default_identity))
  return not err and identity or nil, err and "VaultRekey: " .. err
end

---Resolve credentials, asking for a password only when one has to be asked for.
---
---Two things are asked for here, and both are answered before the child starts:
---the password for an operation nothing supplies a credential for, and the
---password behind each `label@prompt` identity the operation uses, including
---those inherited from `ansible.cfg` or `ANSIBLE_VAULT_IDENTITY_LIST`. The caller
---gets `identities` and still has to load them.
---
---A rekey reads with one side and writes with the other, its `target`. Both are asked
---for here, the old password first, so that cancelling either leaves nothing half
---done. The two sides share an environment, because one child may need both.
---@param config table Effective plugin configuration
---@param context? { file_path?: string, header_label?: string, opened?: string[] }
---@param callback fun(creds: AnsibleVaultCredentials|nil)
---@param action? "encrypt"|"decrypt"|"edit"|"save"|"rekey"
function M.resolve(config, context, callback, action)
  local plan, label_err = context and context.edit_plan, nil
  if action == "edit" then
    -- A requested change of label applies only to the new ciphertext.
    plan, label_err = M.plan(vim.tbl_extend("force", config, { encrypt_vault_id = false }), context)
  elseif not plan then
    plan, label_err = M.plan(config, context)
  end

  if plan.cfg.ignored then
    vim.notify(plan.cfg.ignored, vim.log.levels.WARN)
  end

  local function fail(message)
    vim.notify(message, vim.log.levels.ERROR)
    callback(nil)
  end

  if label_err then
    return fail(label_err)
  end

  local target, target_err
  if action == "rekey" then
    target, target_err = rekey_target(config, plan, context)
    if not target then
      return fail(target_err)
    end
  end

  local identities, choice = plan.identities, nil
  local replaces_key = action == "encrypt"
  if action == "encrypt" or action == "save" then
    local choice_err
    choice, choice_err = M.choose(config, plan, context)
    if not choice then
      return fail(choice_err)
    end
    identities = needed_sources(choice.identities)
    -- Another identity's prompt is a new key: confirm it, and do not demand that
    -- it also decrypt the file it is about to replace.
    if not choice.typed and choice.label ~= (context.header_label or "default") then
      replaces_key = replaces_key or M.is_prompt_source(select(2, ansible_cfg.split_vault_id(identities[#identities])))
    end
  elseif not config.ask_password and not (action == "edit" and plan.needs_password) then
    -- A read may fall back to the project's sources. An explicit answer must stand
    -- on its own, and so must the password an Edit is going to be saved with.
    identities = vim.list_extend(vim.deepcopy(identities), project_identities(plan.cfg))
  end

  local answers = { env = {}, helpers = {}, timed_out = {}, confirm = replaces_key, side = target and "Current" }
  -- A new password is asked for by the label it is going to carry.
  local unnamed = plan.needs_password
  if choice then
    unnamed = choice.typed and (plan.choice ~= nil or choice.label == plan.default_identity)
  end
  local err = answer_prompts(answers, identities, unnamed)
  -- The same `label@prompt` on both sides is two different passwords.
  local new_answers = { env = answers.env, helpers = {}, timed_out = {}, confirm = true, side = "New" }
  if target and not err then
    err = answer_prompts(new_answers, { target })
  end
  if err then
    return fail(err)
  end

  local creds, isolation_err = isolated_credentials(plan, identities, answers)
  if not creds then
    return fail(isolation_err)
  end
  if target then
    creds.target = vim.tbl_extend("force", creds, {
      identities = { target },
      answers = new_answers,
      encrypt_label = vault_id_label(target, plan.default_identity),
    })
  end
  creds.encrypt_label = choice and choice.label
  creds.verify = action == "save" and not replaces_key and (plan.choice ~= nil or next(answers.helpers) ~= nil)
  callback(creds)
end

return M
