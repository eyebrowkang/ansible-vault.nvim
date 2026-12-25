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
local IDENTITY_LIST_ENV = "ANSIBLE_VAULT_IDENTITY_LIST"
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
---must not be able to reach each other: each answer gets its own slot, with its
---own helper script and its own environment variable. Slot 1 keeps the original
---names because it is the only slot a single-credential operation ever uses.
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
---but falsy value. The old credentials are passed separately as flags.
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
---@field env table<string, string> Password variables for the child
---@field by_identity table<string, string|false> Original identity -> one the child can read, or false if it failed
---@field confirm boolean Whether this is a new encryption password
---@field count integer Slots handed out so far

---@return AnsibleVaultAnswers
local function new_answers(confirm)
  return { env = {}, by_identity = {}, count = 0, confirm = confirm }
end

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
  local slot = answers.count + 1
  local helper, err = ensure_askpass(slot)
  if not helper then
    return nil, err
  end
  answers.count = slot
  answers.env[password_env(slot)] = password
  return helper, nil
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

---Replace every identity whose source asks with one the plugin has answered.
---
---An identity that appears twice is one credential named twice and is asked for
---once. Two identities are never merged because their labels match: they are
---separate credentials, and sharing an answer would seal content with a password
---typed for something else.
---@param answers AnsibleVaultAnswers
---@param identities any
---@param unnamed? boolean The user configured no identity, so the question names none
---@return string[]|nil replaced
---@return boolean changed
---@return string|nil err
local function without_prompts(answers, identities, unnamed)
  local result, changed = {}, false
  if type(identities) ~= "table" then
    return result, changed, nil
  end

  for _, identity in ipairs(identities) do
    local label, source = ansible_cfg.split_vault_id(identity)
    if M.is_prompt_source(source) then
      changed = true
      local replacement = answers.by_identity[identity]
      if not replacement then
        local helper, err = ask(answers, not unnamed and label ~= "" and label or nil)
        if not helper then
          return nil, changed, err
        end
        replacement = (label or "") .. "@" .. helper
        answers.by_identity[identity] = replacement
      end
      table.insert(result, replacement)
    else
      table.insert(result, identity)
    end
  end

  return result, changed, nil
end

--- Planning ---------------------------------------------------------------

---@class AnsibleVaultPlan
---@field identities string[] `label@source` for each credential the plugin supplies
---@field cwd string|nil Directory the child process should run in
---@field source string Human-readable credential source
---@field our_label string Vault id label the plugin's own credential carries
---@field default_identity string Label a bare password file lands under
---@field needs_password boolean Whether an interactive prompt is required
---@field needs_disambiguation boolean Whether to pin our label over a project default
---@field choice? AnsibleVaultChoice What an Edit was opened with, and is saved with
---@field cfg AnsibleVaultCfg Resolved ansible.cfg/environment state

---What a write encrypts with.
---@class AnsibleVaultChoice
---@field label string Label for the new header
---@field identities string[] The source to use, after the ones that could open it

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
---@param creds AnsibleVaultCredentials
---@param identities string[]
---@return string[] args
function M.write_flags(creds, identities)
  return vim.list_extend(
    M.flags(identities, creds.plan.default_identity),
    { "--encrypt-vault-id", creds.encrypt_label }
  )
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
  if cfg.settings.vault_password_file then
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

---Work out where credentials come from, without prompting for anything.
---@param config table Effective plugin configuration
---@param context? { file_path?: string, header_label?: string }
---@return AnsibleVaultPlan
---@return string|nil err
function M.plan(config, context)
  local cfg = ansible_cfg.resolve(context and context.file_path or nil)
  local default_identity = default_label(cfg)

  local plan = {
    identities = {},
    cwd = cfg.cwd,
    cfg = cfg,
    needs_password = false,
    needs_disambiguation = false,
    our_label = default_identity,
    default_identity = default_identity,
    source = "interactive",
  }

  local password_files, vault_ids = M.sources(config)

  -- The label the result should carry, when the caller knows one. A password
  -- file has no label of its own, so this is what decides whether re-encrypting
  -- keeps the file's 1.2 identity or quietly rewrites it as 1.1.
  local wanted
  if is_nonempty_string(config.encrypt_vault_id) then
    wanted = config.encrypt_vault_id
  elseif context and is_nonempty_string(context.header_label) then
    wanted = context.header_label
  end

  -- Opening and saving an edit must agree on whether to ask, even when
  -- setup() supplies a global password file.
  if config.ask_password == true or cfg.settings.ask_vault_pass == true then
    plan.needs_password = true
    plan.source = config.ask_password == true and "ask_password" or "ansible.cfg ask_vault_pass"
    plan.our_label = wanted or default_identity
  elseif #password_files > 0 then
    plan.source = #password_files > 1 and string.format("password_files (%d)", #password_files) or "password_files"
    plan.our_label = wanted or default_identity
    for _, path in ipairs(password_files) do
      table.insert(plan.identities, plan.our_label .. "@" .. path)
    end
  elseif #vault_ids > 0 then
    plan.source = #vault_ids > 1 and string.format("vault_ids (%d)", #vault_ids) or "vault_ids"
    vim.list_extend(plan.identities, vault_ids)
    plan.our_label = vault_id_label(plan.identities[1], default_identity)
  elseif cfg.has_credentials then
    -- Ansible resolves these itself; adding flags would create a second identity.
    plan.source = cfg.credential_source or "ansible.cfg"
    plan.our_label = cfg.label or default_identity
  else
    plan.needs_password = true
    plan.our_label = wanted or default_identity
  end
  if plan.needs_password then
    plan.identities = { plan.our_label .. "@prompt" }
  end

  -- A project's encrypt identity must not override the sole named source.
  -- Several labels still need a choice, even in a project with credentials.
  plan.needs_disambiguation = #plan.identities == 1 and cfg.has_credentials

  -- Validate the entire pool before asking for even the first password.
  -- A source can itself contain @, so only check the label before the first one.
  local err = yaml.label_error(plan.default_identity) or yaml.label_error(wanted)
  if not config.new_vault_id and not config.new_password_file then
    err = err or yaml.label_error(M.encrypt_label(config, plan, context))
  end
  for _, identities in ipairs({ plan.identities, cfg.settings.vault_identity_list }) do
    for _, identity in ipairs(identities) do
      err = err or yaml.label_error(vault_id_label(identity, default_identity))
    end
  end
  return plan, err
end

---The identities a write may choose from: the plugin's, or else the project's.
---@param plan AnsibleVaultPlan
---@return string[]
local function write_identities(plan)
  return #plan.identities > 0 and plan.identities or project_identities(plan.cfg)
end

---The label the new ciphertext will carry, or nil when several are possible.
---
---An explicit setting always wins, even if nothing carries it: the user named an
---identity, and failing is better than encrypting with a different one. Otherwise
---the label already recorded in the file's own
---`$ANSIBLE_VAULT;1.2;AES256;<label>` header is reused, so re-encrypting does not
---silently downgrade the file to format 1.1 and drop its label — but only when
---the credential in hand actually carries that label, because naming one it does
---not carry would either fail outright or match some *other* identity that
---happens to share the name.
---@param config table
---@param plan AnsibleVaultPlan
---@param context? { header_label?: string }
---@return string|nil
function M.encrypt_label(config, plan, context)
  if is_nonempty_string(config.encrypt_vault_id) then
    return config.encrypt_vault_id
  end

  local labels = {}
  for _, identity in ipairs(write_identities(plan)) do
    labels[vault_id_label(identity, plan.default_identity)] = true
  end

  -- Keep requesting the header label even if the project no longer
  -- supplies it. A missing source must not silently change the label.
  local header = context and context.header_label
  if is_nonempty_string(header) and (labels[header] or #plan.identities == 0) then
    return header
  end

  -- Several password files can all belong to the same label.
  -- Different labels still need a selection before loading any of the files.
  local label = next(labels)
  local only = next(labels, label) == nil and label or nil
  if plan.needs_disambiguation or (only and #plan.identities > 1) then
    return plan.our_label
  end

  local configured = plan.cfg.settings.vault_encrypt_identity
  return is_nonempty_string(configured) and configured or only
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
---@param config table
---@param plan AnsibleVaultPlan
---@param context? { header_label?: string }
---@return AnsibleVaultChoice|nil choice
---@return string|nil err
function M.choose(config, plan, context)
  if plan.choice then
    return plan.choice, nil
  end

  local label = M.encrypt_label(config, plan, context)
  if not label then
    return nil,
      "Multiple vault IDs are available. Choose one with --encrypt-vault-id or set encrypt_vault_id in setup()"
  end
  local err = written_label_error(label)
  if err then
    return nil, err
  end
  -- A typed password belongs to no identity yet, so it takes the chosen label.
  if plan.needs_password then
    return { label = label, identities = { label .. "@prompt" } }, nil
  end

  -- Asking for a password this write does not use would only confuse.
  local usable = vim.tbl_filter(function(identity)
    local _, source = ansible_cfg.split_vault_id(identity)
    return not M.is_prompt_source(source) or vault_id_label(identity, plan.default_identity) == label
  end, write_identities(plan))
  for index, identity in ipairs(usable) do
    -- Stop at the first match so no other source can supply the label.
    if vault_id_label(identity, plan.default_identity) == label then
      return { label = label, identities = vim.list_slice(usable, 1, index) }, nil
    end
  end
  return nil, string.format("No password for vault ID '%s'. Check --vault-id and --encrypt-vault-id", label)
end

---Save an Edit with the source that opened it, whatever the settings say then.
---@param plan AnsibleVaultPlan
---@param identities string[] The sources tried, in order
---@param index integer The one that opened the vault
---@param header? string Label the vault already carries
---@return AnsibleVaultPlan
function M.keep_source(plan, identities, index, header)
  plan.choice = { label = header or "default", identities = vim.list_slice(identities, 1, index) }
  return plan
end

--- Resolution -------------------------------------------------------------

---@class AnsibleVaultCredentials
---@field args string[] Credential flags
---@field env table|nil Extra environment for the child process
---@field cwd string|nil Working directory for the child process
---@field executable? string Program every run of the operation uses
---@field isolated? boolean Only the supplied credential flags may be used
---@field identities? string[] Sources to load; `cli.load_identity` makes each readable
---@field loaded? string[] Those of a write, as the child can read them
---@field answers? AnsibleVaultAnswers Passwords this operation already has
---@field verify? boolean The password must open the original vault before writing
---@field encrypt_label? string Only this vault ID may encrypt the content
---@field plan? AnsibleVaultPlan Absent for the rekey target's own credentials

---Ansible loads the project's list first. On reads, prepend the plugin's
---identities to keep their priority while still allowing the others to open
---the content. Writes with explicit credentials use isolated_credentials.
---
---The configured entries are also what carries an inherited `label@prompt`, and
---an answered one has to reach the child in its place — so the list is written
---out for that alone, even when the plugin supplies no identity of its own. So is
---a list from the environment: its relative paths were written against Neovim's
---working directory, and the child has another.
---@param plan AnsibleVaultPlan
---@param pool AnsibleVaultPool
---@return table|nil env
---@return string|nil err
local function identity_list_env(plan, pool)
  local configured = pool.configured
  if type(configured) ~= "table" or #configured == 0 then
    return nil, nil
  end
  if #pool.ours == 0 and not pool.answered and not plan.cfg.env_settings.vault_identity_list then
    -- Nothing to put in front of Ansible's own list and nothing changed in it,
    -- so leave it to resolve the way it always would.
    return nil, nil
  end

  local entries = vim.list_extend(vim.deepcopy(pool.ours), configured)
  for _, entry in ipairs(entries) do
    if entry:find(",", 1, true) then
      -- The variable is comma separated with no escape, so a source containing
      -- one cannot be expressed. Failing is the only safe answer: continuing
      -- would change which credentials the child receives.
      return nil, string.format("a vault id source contains a comma, which %s cannot express", IDENTITY_LIST_ENV)
    end
  end

  return { [IDENTITY_LIST_ENV] = table.concat(entries, ",") }, nil
end

---The identities the child will be able to see.
---@class AnsibleVaultPool
---@field ours string[] What the plugin supplies, in order
---@field configured string[] Ansible's own list, with answered prompts replaced
---@field answered boolean Whether anything in `configured` was replaced

---@param plan AnsibleVaultPlan
---@param pool AnsibleVaultPool
---@param extra? table
---@return table|nil env
---@return string|nil err
local function child_env(plan, pool, extra)
  -- The plugin is supplying the secret, so the child must not also try to
  -- prompt: `ansible.cfg` may set `ask_vault_pass`, and with piped stdin and no
  -- tty that either blocks until the timeout or reads the content as a password.
  local env = { [ASK_ENV] = "False" }

  local isolation, err = identity_list_env(plan, pool)
  if err then
    return nil, err
  end

  -- The child must read the same config this plan was built from, not whatever
  -- its working directory happens to offer it.
  local from_cfg = ansible_cfg.config_env(plan.cfg)

  return vim.tbl_extend("force", env, from_cfg, isolation or {}, extra or {}), nil
end

---Ansible appends vault_password_file even to the NEW secrets on rekey.
---An empty environment override resolves to a directory, and an empty
---identity list to one unreadable file. Omit both settings altogether and
---pass the selected secrets only as flags. Keep the project's working
---directory and its other vault settings, including strict ID matching.
local empty_config

---@param cfg AnsibleVaultCfg
---@param args string[]
---@param answers AnsibleVaultAnswers
---@param force? boolean Ignore even a project configuration added after opening Edit
---@return AnsibleVaultCredentials|nil creds, string|nil err
local function isolated_credentials(cfg, args, answers, force)
  local settings = cfg.settings
  local env = answers.env
  env[ASK_ENV] = "False"
  env.ANSIBLE_CONFIG = ansible_cfg.config_env(cfg).ANSIBLE_CONFIG
  if force or (cfg.cfg_path and cfg.has_credentials) then
    -- Neovim owns this private temporary directory. The file never contains
    -- a path, a password or any part of the user's configuration.
    if not empty_config or not uv.fs_stat(empty_config) then
      local path = vim.fn.tempname() .. ".cfg"
      if not fs.write_temp(path, "[defaults]\n", 384) then
        return nil, "Cannot isolate vault credentials; check permissions on Neovim's temporary directory"
      end
      empty_config = path
    end
    env.ANSIBLE_CONFIG = empty_config
    env.ANSIBLE_HOME = vim.env.ANSIBLE_HOME or settings.home
    env.ANSIBLE_LOCAL_TEMP = vim.env.ANSIBLE_LOCAL_TEMP or settings.local_tmp
    env.ANSIBLE_VAULT_IDENTITY = settings.vault_identity
    env[ENCRYPT_IDENTITY_ENV] = settings.vault_encrypt_identity
    -- Ansible treats even the string "false" as a request for strict
    -- matching. When unset, leave its boolean default alone.
    env.ANSIBLE_VAULT_ID_MATCH = os.getenv("ANSIBLE_VAULT_ID_MATCH") or settings.vault_id_match
    env.ANSIBLE_VAULT_ENCRYPT_SALT = vim.env.ANSIBLE_VAULT_ENCRYPT_SALT or settings.vault_encrypt_salt
  end
  return { args = args, env = env, cwd = cfg.cwd, isolated = true, answers = answers }, nil
end

---Resolve credentials, asking for a password only when one has to be asked for.
---
---Two things are asked for here, and both are answered before the child starts:
---the password for an operation nothing supplies a credential for, and the
---password behind each `label@prompt` identity the operation uses, including
---those inherited from `ansible.cfg` or `ANSIBLE_VAULT_IDENTITY_LIST`. Every asking
---source is replaced by a helper-backed one, so nothing the child is handed can
---try to read a password from the pipe carrying its content.
---
---Edit and the writes get `identities` to load one at a time; `op.load` does that
---for a write.
---@param config table Effective plugin configuration
---@param context? { file_path?: string, header_label?: string }
---@param callback fun(creds: AnsibleVaultCredentials|nil)
---@param action? "encrypt"|"edit"|"save"|"rekey"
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
    if not plan.needs_password and choice.label ~= (context.header_label or "default") then
      replaces_key = replaces_key or M.is_prompt_source(select(2, ansible_cfg.split_vault_id(identities[#identities])))
    end
  elseif (action == "edit" and not plan.needs_password) or (action == "rekey" and not config.ask_password) then
    identities = vim.list_extend(vim.deepcopy(identities), project_identities(plan.cfg))
  end

  local answers = new_answers(replaces_key)
  local ours, _, err = without_prompts(answers, identities, plan.needs_password)
  if not ours then
    return fail(err)
  end

  -- An explicit answer must stand on its own, even on a read.
  if action or config.ask_password then
    local creds, isolation_err =
      isolated_credentials(plan.cfg, M.flags(ours, plan.default_identity), answers, action == "edit" or plan.choice)
    if not creds then
      return fail(isolation_err)
    end
    creds.plan = plan
    creds.identities = identities
    creds.encrypt_label = choice and choice.label
    creds.verify = action == "save" and not replaces_key and (plan.choice ~= nil or answers.count > 0)
    return callback(creds)
  end

  local configured, answered, configured_err = without_prompts(answers, plan.cfg.settings.vault_identity_list)
  if not configured then
    return fail(configured_err)
  end
  local env, env_err = child_env(plan, { ours = ours, configured = configured, answered = answered }, answers.env)
  if not env then
    return fail("Cannot run ansible-vault: " .. env_err)
  end
  callback({ args = M.flags(ours, plan.default_identity), env = env, cwd = plan.cwd, plan = plan })
end

--- Rekey -----------------------------------------------------------------

---Build the `--new-*` argv for `ansible-vault rekey`.
---
---`--encrypt-vault-id` must NOT appear here, even though it is correct for
---`encrypt` and `encrypt_string`. For `rekey` alone, passing it makes Ansible seed
---the *new* secret pool with the *old* identities from `ansible.cfg`
---(`cli/vault.py`: `if encrypt_vault_id: new_vault_ids = default_vault_ids`) and
---then pick from that mixed pool by label. So a 1.2 file labelled `prod` either
---fails with "Did not find a match for --encrypt-vault-id=prod" when no old
---identity carries the label, or — worse — is silently re-encrypted with the OLD
---password when one does, and reports success. `ACTION_ENV.rekey` closes the same
---hole for the inherited default.
---
---A label is preserved instead by naming it on the new identity itself:
---`--new-vault-id <label>@<source>` makes the new id non-default, which is what
---makes Ansible write a 1.2 envelope carrying that label.
---@param config table Effective plugin configuration
---@param context? { header_label?: string }
---@return string[]|nil args, string|nil err
function M.rekey_args(config, context)
  local new_vault_id = config.new_vault_id
  local new_password_file = config.new_password_file

  if is_nonempty_string(new_vault_id) and is_nonempty_string(new_password_file) then
    return nil, "new_vault_id and new_password_file are mutually exclusive"
  end

  local default_identity = default_label(ansible_cfg.resolve(context and context.file_path or nil))
  local label, args
  if is_nonempty_string(new_vault_id) then
    local _, source = ansible_cfg.split_vault_id(new_vault_id)
    if M.is_prompt_source(source) then
      return nil, "Cannot prompt for a new vault password yet; use a password file with --new-vault-password-file"
    end
    label = vault_id_label(new_vault_id, default_identity)
    args = { "--new-vault-id", M.expand_vault_id(new_vault_id) }
  elseif is_nonempty_string(new_password_file) then
    local path = M.expand_path(new_password_file)

    -- Keep a 1.2 label alive across the rekey. Without a label on the new
    -- identity, a password file resolves to the id "default" and Ansible writes
    -- a 1.1 envelope, dropping the label the file used to carry.
    label = is_nonempty_string(config.encrypt_vault_id) and config.encrypt_vault_id or context and context.header_label
    if is_nonempty_string(label) and label ~= "default" then
      args = { "--new-vault-id", label .. "@" .. path }
    else
      label = default_identity
      args = { "--new-vault-password-file", path }
    end
  else
    return nil, nil
  end

  local err = written_label_error(label)
  if err then
    return nil, err
  end
  return args, nil
end

---Credentials that encrypt with the rekey target, and with nothing else.
---
---`ansible-vault rekey` does the two halves itself, but inline rekey cannot use
---it: the ciphertext lives inside a YAML file that must keep its structure, so
---the value is decrypted and re-encrypted as two runs. The second run must not
---inherit the first one's secret pool — with `ansible.cfg` supplying an identity
---under the same label, "encrypt with the new password" would resolve to the old
---one, and the rekey would appear to succeed while changing nothing.
---
---So the new identity is the only one the child can see, and it is named
---explicitly rather than left to a pool of one.
---@param config table Effective plugin configuration
---@param context? { file_path?: string, header_label?: string }
---@return AnsibleVaultCredentials|nil creds, string|nil err
function M.new_credentials(config, context)
  local args, err = M.rekey_args(config, context)
  if err then
    return nil, err
  end
  if not args then
    return nil, nil
  end

  local plan, label_err = M.plan(config, context)
  if label_err then
    return nil, label_err
  end

  local identity = args[1] == "--new-vault-id" and args[2] or (plan.default_identity .. "@" .. args[2])
  local creds, isolation_err = isolated_credentials(plan.cfg, {}, new_answers(false))
  if not creds then
    return nil, isolation_err
  end
  creds.plan = plan
  creds.identities = { identity }
  creds.encrypt_label = vault_id_label(identity, plan.default_identity)
  return creds, nil
end

--- Diagnostics ------------------------------------------------------------

---Describe credential resolution for `:checkhealth` without side effects.
---@param config table
---@param context? { file_path?: string }
---@return table
function M.describe(config, context)
  local plan = M.plan(config, context)
  return {
    source = plan.source,
    cwd = plan.cwd,
    cfg_path = plan.cfg.cfg_path,
    cfg_source = plan.cfg.cfg_source,
    ignored = plan.cfg.ignored,
    needs_disambiguation = plan.needs_disambiguation,
    encrypt_label = M.encrypt_label(config, plan, context),
    settings = plan.cfg.settings,
  }
end

return M
