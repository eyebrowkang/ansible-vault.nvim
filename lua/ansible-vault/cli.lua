---The `ansible-vault` process boundary.
---
---Everything here is about getting bytes in and out of the child safely. Three
---rules shape it and all of them are load-bearing:
---
---Process output never reaches a message. `ansible-vault decrypt` can write
---plaintext to stdout and *still* exit non-zero, so a failure that quoted stdout
---would leak the secret into `:messages` and whatever backend `vim.notify` logs
---to. A failure reports the one line of stderr that holds the error, because the
---lines around it can quote the input — never stdout, never the argv, and never a
---password. Paths are not secret: without them nobody can find the cause.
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
    return nil,
      string.format(
        "ansible-vault executable not found: %s. Install Ansible or set ansible_vault_path in setup()",
        name
      )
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

---Describe a failed run in one line.
---
---Ansible puts the whole reason on the line it starts with "[ERROR]: ", or with
---"ERROR! " in older versions. Python warnings can come before that line, and after
---it Ansible quotes input that it cannot decrypt, which may be plaintext. A program
---that fails in another way usually has its reason on the last line.
---@param action string
---@param exit_code integer
---@param stderr string
---@param creds AnsibleVaultCredentials
---@return string
local function failure_message(action, exit_code, stderr, creds)
  local reason = ("\n" .. stderr):match("\n%[?ERROR[%]:!]+ +([^\n]+)") or vim.trim(stderr):gsub("^.*\n", "")
  -- The file is "-", or a copy that the user has never seen.
  reason = vim.trim((reason:gsub("^Failed to %l+ '[^']*': ", "")))

  if reason == "" or credentials.quotes_password(creds, reason) then
    return string.format(
      "ansible-vault %s failed with status %d and no error that can be shown. Run it in a terminal to see why",
      action,
      exit_code
    )
  end
  if #reason > MAX_MESSAGE then
    reason = reason:sub(1, MAX_MESSAGE) .. "..."
  end
  return string.format("ansible-vault %s failed: %s", action, reason)
end

---@param identity string|nil The source that failed, when it is known
---@param timed_out? boolean
---@return string
local function load_error(identity, timed_out)
  local which = ""
  if identity then
    local label, source = ansible_cfg.split_vault_id(identity)
    which = " from " .. source .. (label and label ~= "" and string.format(" (vault ID '%s')", label) or "")
  end
  local message = "Could not load a vault password" .. which
  if timed_out then
    -- A script that leaves a process behind looks fine in a terminal.
    return string.format(
      "%s: it did not finish within %g seconds. Check what it waits for, or which process it leaves running, and retry",
      message,
      M.timeout_ms / 1000
    )
  end
  return message .. ". Check the password file or script and retry"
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

---Start a child and report how it ended, or nil once its time is up.
---
---`vim.system` stops the child at the timeout, but a process that the child left
---behind can keep its output open, and Neovim waits for that without a limit. So the
---timeout is reported from here. This timer is armed first, and so is first to fire.
---@param argv string[]
---@param opts vim.SystemOpts
---@param callback fun(completed: vim.SystemCompleted|nil)
---@return vim.SystemObj|nil
---@return string|nil err
local function start(argv, opts, callback)
  local timer, reported
  local function report(completed)
    if reported then
      return
    end
    reported = true
    if not timer:is_closing() then
      timer:close()
    end
    callback(completed)
  end

  timer = vim.defer_fn(report, M.timeout_ms)
  opts.timeout = M.timeout_ms
  local ok, result = pcall(vim.system, argv, opts, vim.schedule_wrap(report))
  if not ok then
    timer:close()
    return nil, (tostring(result):gsub("^[^ ]*:%d+: ", ""))
  end
  return result, nil
end

---Spawn `ansible-vault` and hand the result to `callback`.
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
  -- from the user's plaintext, even by looking for complete lines. Colours would
  -- hide the line with the error.
  local env = vim.tbl_extend("force", creds.env, credentials.action_env(action) or {}, {
    ANSIBLE_VERBOSITY = "0",
    ANSIBLE_DEBUG = "False",
    ANSIBLE_FORCE_COLOR = "False",
  })

  -- The flags name every source. vim.system merges by default, and removing a
  -- variable needs a full environment.
  local inherited = vim.fn.environ()
  inherited.ANSIBLE_VAULT_PASSWORD_FILE = nil
  inherited.ANSIBLE_VAULT_IDENTITY_LIST = nil

  -- Deliberately not `text = true`: that would normalize CRLF in the output,
  -- rewriting the line endings of whatever was decrypted.
  local handle, start_err = start(argv, {
    cwd = creds.cwd,
    env = vim.tbl_extend("force", inherited, env),
    clear_env = true,
    stdin = stdin,
  }, function(completed)
    if not completed then
      return callback(
        false,
        string.format("ansible-vault %s timed out after %dms; retry the operation", action, M.timeout_ms),
        true
      )
    end
    -- Ansible skips a failed file or script when another secret loads.
    local stderr = completed.stderr or ""
    local skipped = stderr:find("Error getting vault password file", 1, true)
      or stderr:find("Error in vault password file loading", 1, true)
    if completed.signal ~= 0 then
      -- A killed child can report exit code zero with only part of the plaintext.
      callback(
        false,
        string.format("ansible-vault %s was stopped by signal %d; retry the operation", action, completed.signal),
        true
      )
    elseif skipped and completed.code ~= 0 then
      callback(false, load_error(unopened_source(creds)))
    elseif completed.code == 0 then
      -- A successful write with a pinned label can only have skipped
      -- another label. Reads (including the old side of rekey) still warn.
      if skipped and not creds.encrypt_label then
        vim.notify(load_error(unopened_source(creds)), vim.log.levels.WARN)
      end
      callback(true, completed.stdout or "")
    else
      callback(false, failure_message(action, completed.code, stderr, creds))
    end
  end)
  if not handle then
    callback(false, string.format("Failed to start %s: %s", executable, start_err))
  end
  return handle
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
---there is one. Neither output stream is ever reported, and standard error is not
---even connected: a process left behind could hold it open until the timeout.
---@param identity string `label@source`, or a bare source
---@param creds AnsibleVaultCredentials
---@param callback fun(identity: string|nil, err: string|nil) The identity to pass on, or why there is none
function M.load_identity(identity, creds, callback)
  local helpers, timed_out = creds.answers.helpers, creds.answers.timed_out
  local label, source = ansible_cfg.split_vault_id(identity)
  local stat = vim.uv.fs_stat(source)
  local is_pipe = stat ~= nil and stat.type ~= "file" and stat.type ~= "directory"
  local is_script, is_client = credentials.is_password_script(source), is_password_client(source)
  -- Only a client can answer differently for another label.
  local key = (is_pipe or is_script and not is_client) and source or identity
  local function finish()
    if not helpers[key] then
      return callback(nil, load_error(identity, timed_out[key]))
    end
    callback((label or "") .. "@" .. helpers[key], nil)
  end

  if helpers[key] ~= nil then
    return finish()
  end
  if not is_pipe and not is_script then
    -- Ansible expands a path once more, and could find another file.
    local readable = fs.expand(source) == source and vim.trim(fs.read_file(source) or "") ~= ""
    if not readable then
      return callback(nil, load_error(identity))
    end
    return callback(identity, nil)
  end

  local argv = is_pipe and { "cat", source } or { source }
  if label and label ~= "" and is_script and is_client then
    vim.list_extend(argv, { "--vault-id", label })
  end
  local env = ansible_cfg.config_env(creds.plan.cfg)
  local handle = start(argv, { cwd = creds.cwd, env = env, stderr = false }, function(completed)
    timed_out[key] = completed == nil
    local succeeded = completed ~= nil and completed.code == 0 and completed.signal == 0
    local password = succeeded and completed.stdout or ""
    if is_pipe then
      -- As Ansible reads a file, except that it would decrypt an encrypted one.
      password = vim.trim(password)
      succeeded = succeeded and not vim.startswith(password, "$ANSIBLE_VAULT;")
    end
    helpers[key] = succeeded and credentials.store_password(creds.answers, password) or false
    finish()
  end)
  if not handle then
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
