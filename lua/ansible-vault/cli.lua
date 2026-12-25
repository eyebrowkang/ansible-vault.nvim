---The `ansible-vault` process boundary.
---
---Everything here is about getting bytes in and out of the child safely. Three
---rules shape it and all of them are load-bearing:
---
---Process output never reaches a message. `ansible-vault decrypt` can write
---plaintext to stdout and *still* exit non-zero, so a failure that quoted stdout
---would leak the secret into `:messages` and whatever backend `vim.notify` logs
---to. A failure reports the exit code and a redacted, length-capped summary of
---stderr — never stdout, never the argv, never the child's environment, and never
---a raw spawn exception, which quotes the argv back.
---
---`vim.system` is called without `text = true`, so the bytes come back exactly as
---the child produced them. Normalizing CRLF here would quietly rewrite the line
---endings of whatever was decrypted.
---
---This module knows nothing about *which* identity to use — that is credential
---policy and lives in `credentials.lua`. It does apply the per-subcommand
---environment that module publishes, because the one case that needs it, `rekey`,
---fails silently rather than loudly when it is forgotten.
local M = {}

local ansible_cfg = require("ansible-vault.ansible_cfg")
local config = require("ansible-vault.config")
local credentials = require("ansible-vault.credentials")
local fs = require("ansible-vault.fs")

---How long to let `ansible-vault` run before giving up.
---
---Not configuration: an operation that takes longer than this is broken rather
---than slow, and a user-facing knob only invites tuning the symptom. The tests
---lower it to stay fast.
M.timeout_ms = 30000

---Upper bound on a reported failure, so a chatty child cannot flood `:messages`.
local MAX_MESSAGE = 500

---Flags whose *value* is a credential: a password file path, or a vault id
---carrying one.
local CREDENTIAL_FLAGS = {
  ["--vault-password-file"] = true,
  ["--vault-id"] = true,
  ["--new-vault-password-file"] = true,
  ["--new-vault-id"] = true,
}

---@return integer|nil
local function timeout()
  if type(M.timeout_ms) == "number" and M.timeout_ms > 0 then
    return math.floor(M.timeout_ms)
  end
  return nil
end

---The absolute path of the `ansible-vault` to run, honouring `ansible_vault_path`.
---
---A bare name is looked up on PATH here and not by the child, which runs in the
---directory of `ansible.cfg`: a relative PATH entry would let a project supply
---the program that is handed the plaintext.
---
---Public because `:checkhealth` reports the executable it would actually use, and
---resolving that itself would be a second implementation that could disagree.
---@param opts? table
---@return string|nil path
---@return string|nil err
function M.executable(opts)
  local effective = config.effective(opts)
  local executable = "ansible-vault"
  if config.is_nonempty_string(effective.ansible_vault_path) then
    executable = effective.settled and effective.ansible_vault_path or fs.expand(effective.ansible_vault_path)
    if executable:find("/", 1, true) then
      executable = fs.absolute(executable)
    end
  end

  -- `exepath()` raises on an empty name, which an empty variable expands to.
  local path = executable ~= "" and vim.fn.exepath(executable) or ""
  if path == "" then
    local name = executable ~= "" and executable or effective.ansible_vault_path
    return nil, string.format("ansible-vault executable not found: %s", name)
  end
  return path, nil
end

---@param executable string
---@param action string
---@param args string[]
---@param target? string|false
---@return string[]
function M.build_argv(executable, action, args, target)
  local argv = { executable, action }
  for _, arg in ipairs(args or {}) do
    table.insert(argv, tostring(arg))
  end
  if target == nil then
    target = "-"
  end
  if target ~= false then
    table.insert(argv, tostring(target))
  end
  return argv
end

---@param text string
---@param needle string
---@param replacement string
---@return string
local function replace_plain(text, needle, replacement)
  if needle == "" then
    return text
  end
  local parts, index = {}, 1
  while true do
    local first, last = text:find(needle, index, true)
    if not first then
      break
    end
    table.insert(parts, text:sub(index, first - 1))
    table.insert(parts, replacement)
    index = last + 1
  end
  table.insert(parts, text:sub(index))
  return table.concat(parts)
end

---Every string in this run that must not survive into a message: password file
---paths, vault id sources, the askpass helper, and the password itself.
---@param argv string[]
---@param creds AnsibleVaultCredentials
---@return string[]
local function sensitive_strings(argv, creds)
  local seen, values = {}, {}

  local function add(value)
    if type(value) ~= "string" or #value < 2 or seen[value] then
      return
    end
    seen[value] = true
    table.insert(values, value)
    local source = value:match("^[^@]*@(.+)$")
    if source then
      add(source)
    end
  end

  local pending = false
  for _, arg in ipairs(argv) do
    if pending then
      add(arg)
      pending = false
    else
      pending = CREDENTIAL_FLAGS[arg] == true
    end
  end

  for _, value in pairs(creds.env) do
    if type(value) == "string" and value ~= "False" then
      add(value)
    end
  end

  -- Longest first, so a full `label@source` is replaced before its source half
  -- turns the surrounding text into a partial match.
  table.sort(values, function(a, b)
    return #a > #b
  end)
  return values
end

---Describe a failed run without echoing anything the child was trusted with.
---@param action string
---@param exit_code integer
---@param stderr string
---@param argv string[]
---@param creds AnsibleVaultCredentials
---@return string
local function failure_message(action, exit_code, stderr, argv, creds)
  local summary = stderr
  for _, value in ipairs(sensitive_strings(argv, creds)) do
    summary = replace_plain(summary, value, "<redacted>")
  end

  summary = summary:gsub("%s+$", ""):gsub("^%s+", "")
  if #summary > MAX_MESSAGE then
    summary = summary:sub(1, MAX_MESSAGE) .. "..."
  end

  if summary == "" then
    return string.format("ansible-vault %s exited with status %d", action, exit_code)
  end
  return string.format("ansible-vault %s failed: %s", action, summary)
end

---@param identity string|nil The source that failed, when it is known
---@return string
function M.load_error(identity)
  local which = ""
  if identity then
    local label, source = ansible_cfg.split_vault_id(identity)
    which = " from " .. source .. (label and label ~= "" and string.format(" (vault ID '%s')", label) or "")
  end
  return "Could not load a vault password" .. which .. ". Check the password file or script and retry"
end

---The source Ansible could not load. Every other kind was tried before the child
---started, so for a read it is a password file that another password has to open.
---@param creds AnsibleVaultCredentials
---@return string|nil identity Nil when it could be more than one
local function unopened_source(creds)
  if creds.encrypt_label then
    return creds.identities[#creds.identities]
  end
  local encrypted = vim.tbl_filter(function(identity)
    local _, source = ansible_cfg.split_vault_id(identity)
    return credentials.is_encrypted_file(source)
  end, creds.identities)
  return #encrypted == 1 and encrypted[1] or nil
end

---Spawn `ansible-vault` and hand the result to `callback`.
---
---`vim.system` enforces the timeout itself and reports exit code 124 when it
---fires, so there is no timer to arm, cancel or leak. The program can exit with
---that code too, so it only means a timeout once the time is up.
---@param action string
---@param args string[]
---@param opts table|nil
---@param creds AnsibleVaultCredentials
---@param stdin string|nil Content to pipe in, or nil when operating on a file
---@param file string|nil File to operate on, or nil when piping stdin
---@param callback fun(success: boolean, output: string, interrupted?: boolean) The last is set when the run was cut
---short, which says nothing about its credentials
---@return vim.SystemObj|nil
local function spawn(action, args, opts, creds, stdin, file, callback)
  local executable, executable_err = creds.executable, nil
  if not executable then
    executable, executable_err = M.executable(opts)
  end
  if not executable then
    callback(false, executable_err)
    return nil
  end
  local argv = M.build_argv(executable, action, args or {}, file or "-")

  -- The subcommand's own environment is applied here rather than folded into the
  -- credentials, because it is a property of the subcommand: `rekey` inheriting
  -- an encrypt identity re-encrypts with the *old* password and still reports
  -- success, so this must not be something a caller can forget to ask for.
  -- Ansible writes diagnostics to stdout, where they cannot be distinguished
  -- from the user's plaintext, even by looking for complete lines.
  local env = vim.tbl_extend("force", creds.env, credentials.action_env(action) or {}, {
    ANSIBLE_VERBOSITY = "0",
    ANSIBLE_DEBUG = "False",
  })

  -- The flags name every source. vim.system merges by default, and removing a
  -- variable needs a full environment.
  local inherited = vim.fn.environ()
  inherited.ANSIBLE_VAULT_PASSWORD_FILE = nil
  inherited.ANSIBLE_VAULT_IDENTITY_LIST = nil

  local budget = timeout()
  -- The clock that timeout runs on.
  local deadline = budget and vim.uv.now() + budget or math.huge

  -- Deliberately not `text = true`: that would normalize CRLF in the output,
  -- rewriting the line endings of whatever was decrypted.
  local ok, result = pcall(vim.system, argv, {
    cwd = creds.cwd,
    env = vim.tbl_extend("force", inherited, env),
    clear_env = true,
    timeout = budget,
    stdin = stdin,
  }, function(completed)
    vim.schedule(function()
      -- Ansible skips a failed file or script when another secret loads.
      -- Never quote the warning: it can include the script's own stderr.
      local stderr = completed.stderr or ""
      local skipped = stderr:find("Error getting vault password file", 1, true)
        or stderr:find("Error in vault password file loading", 1, true)
      if completed.code == 124 and vim.uv.now() >= deadline then
        callback(false, string.format("ansible-vault %s timed out after %dms", action, budget), true)
      elseif completed.signal ~= 0 then
        -- A killed child can report exit code zero with only part of the plaintext.
        callback(
          false,
          string.format("ansible-vault %s was stopped by signal %d; retry the operation", action, completed.signal),
          true
        )
      elseif skipped and completed.code ~= 0 then
        callback(false, M.load_error(unopened_source(creds)))
      elseif completed.code == 0 then
        -- A successful write with a pinned label can only have skipped
        -- another label. Reads (including the old side of rekey) still warn.
        if skipped and not creds.encrypt_label then
          vim.notify("Ansible skipped a vault password; check the password file or script", vim.log.levels.WARN)
        end
        callback(true, completed.stdout or "")
      else
        callback(false, failure_message(action, completed.code, stderr, argv, creds))
      end
    end)
  end)

  if not ok then
    -- The exception quotes the argv back, which carries vault ids and the
    -- askpass helper path, so it is dropped rather than summarised.
    callback(false, string.format("Failed to start %s", argv[1] or "ansible-vault"))
    return nil
  end

  return result
end

---Whether Ansible takes a password script for a client, by the rule of its
---`script_is_client`: the dots a name starts with do not begin an extension.
---@param source string
---@return boolean
local function is_password_client(source)
  local name = vim.fs.basename(source):gsub("^%.+", ""):gsub("%.[^.]*$", "")
  return vim.endswith(name, "-client")
end

---Turn one source into something `ansible-vault` can read by itself.
---
---A password file stays for Ansible to read, and is only checked here. A password
---script is run here: the child sees a config stripped of the project's
---credentials and has the passwords of the operation in its environment, and it
---would run the script with both. A named pipe is read here, because it gives its
---password once and an operation can start several children. Either happens once
---per operation, even if it fails, and a helper repeats the answer.
---
---As in Ansible, only a password client receives the vault id, and only when
---there is one. Neither output stream is ever reported.
---@param identity string `label@source`, or a bare source
---@param creds AnsibleVaultCredentials
---@param callback fun(identity: string|nil) The identity to pass on, or nil on failure
function M.load_identity(identity, creds, callback)
  local helpers = creds.answers.helpers
  local label, source = ansible_cfg.split_vault_id(identity)
  local stat = vim.uv.fs_stat(source)
  local is_pipe = stat ~= nil and stat.type ~= "file" and stat.type ~= "directory"
  local is_script, is_client = credentials.is_password_script(source), is_password_client(source)
  -- Only a client can answer differently for another label.
  local key = (is_pipe or is_script and not is_client) and source or identity
  local function finish()
    callback(helpers[key] and (label or "") .. "@" .. helpers[key] or nil)
  end

  if helpers[key] ~= nil then
    return finish()
  end
  if not is_pipe and not is_script then
    -- Ansible expands a path once more, and could find another file.
    local readable = fs.expand(source) == source and vim.trim(fs.read_file(source) or "") ~= ""
    return callback(readable and identity or nil)
  end

  local argv = is_pipe and { "cat", source } or { source }
  if label and label ~= "" and is_script and is_client then
    vim.list_extend(argv, { "--vault-id", label })
  end
  local ok = pcall(
    vim.system,
    argv,
    { cwd = creds.cwd, env = ansible_cfg.config_env(creds.plan.cfg), timeout = timeout() },
    vim.schedule_wrap(function(completed)
      local succeeded, password = completed.code == 0 and completed.signal == 0, completed.stdout or ""
      if is_pipe then
        -- As Ansible reads a file, except that it would decrypt an encrypted one.
        password = vim.trim(password)
        succeeded = succeeded and not vim.startswith(password, "$ANSIBLE_VAULT;")
      end
      helpers[key] = succeeded and credentials.store_password(creds.answers, password) or false
      finish()
    end)
  )
  if not ok then
    helpers[key] = false
    finish()
  end
end

---Run `ansible-vault` over content piped on stdin.
---
---The returned handle is how a caller cancels a run whose result it no longer
---wants — a buffer closed mid-operation, or a save that has already been
---superseded. `callback` still fires for a killed process.
---@param action string The vault action (encrypt, decrypt)
---@param input string Input content
---@param args string[] Additional arguments
---@param callback fun(success: boolean, output: string, interrupted?: boolean): nil
---@param opts table|nil
---@param creds AnsibleVaultCredentials Supplies the child cwd and environment
---@return vim.SystemObj|nil
function M.run(action, input, args, callback, opts, creds)
  return spawn(action, args, opts, creds, input, nil, callback)
end

---Run `ansible-vault` against a file path.
---
---The path is passed to the child as given, so it must be absolute: the child
---runs in the directory `ansible.cfg` was found in, not in Neovim's.
---@param action string
---@param file_path string
---@param args string[]
---@param callback fun(success: boolean, output: string): nil
---@param opts table|nil
---@param creds AnsibleVaultCredentials
---@return vim.SystemObj|nil
function M.run_file(action, file_path, args, callback, opts, creds)
  return spawn(action, args, opts, creds, nil, file_path, callback)
end

return M
