---The plumbing every vault operation shares.
---
---Resolve credentials for the target file and decide which identity to encrypt
---with. `rekey` has separate identity rules because `--encrypt-vault-id` can
---silently re-encrypt with the old password there.
---
---Credential *policy* still lives in `credentials.lua`. This module only threads
---the effective configuration through to it.
local M = {}

local ansible_cfg = require("ansible-vault.ansible_cfg")
local cli = require("ansible-vault.cli")
local config = require("ansible-vault.config")
local credentials = require("ansible-vault.credentials")

---Whether another password has to open this source first. Ansible does that with what
---it loaded before, and loads the project's identities first. Here they come last, so
---for a read such a source has to go after them.
---@param identity string
---@return boolean
local function is_encrypted(identity)
  local _, source = ansible_cfg.split_vault_id(identity)
  return credentials.is_encrypted_file(source)
end

---Load the sources of an operation, which completes `args`.
---
---This can take as long as a password script does, so a buffer with plaintext in
---it has to be protected before. A write needs the last source, and as in Ansible
---one that was only there to open it may fail. A read makes do with any.
---@param creds AnsibleVaultCredentials
---@param callback fun(err: string|nil)
function M.load(creds, callback)
  local loaded, failed = {}, {}
  local function load(index)
    local source = creds.identities[index]
    cli.load_identity(source, creds, function(identity, err)
      table.insert(identity and loaded or failed, identity or err)
      if index < #creds.identities then
        return load(index + 1)
      end
      if #loaded == 0 or (creds.encrypt_label and not identity) then
        return callback(failed[#failed])
      end
      creds.loaded = loaded
      if creds.encrypt_label then
        creds.args = credentials.write_flags(creds, loaded)
      else
        local plain, encrypted = {}, {}
        for _, each in ipairs(loaded) do
          table.insert(is_encrypted(each) and encrypted or plain, each)
        end
        creds.args = credentials.flags(vim.list_extend(plain, encrypted), creds.plan.default_identity)
        for _, skipped in ipairs(failed) do
          vim.notify(skipped, vim.log.levels.WARN)
        end
      end
      callback(nil)
    end)
  end
  load(1)
end

---Open a vault and find out with which source, for the encryption that may follow.
---
---Ansible does not report which password opened a vault. Add one source at a time,
---and stop at the first that works. Only its name is passed on, never the password.
---@param source integer Buffer the vault is in; once it is closed, no other source is tried
---@param input string
---@param opts table|nil
---@param creds AnsibleVaultCredentials From `credentials`, with nothing loaded yet
---@param callback fun(success: boolean, output: string, opened: string[]|nil) `opened` ends with the source that
---opened the vault, after those that may be needed to open that one
function M.decrypt(source, input, opts, creds, callback)
  local waiting, encrypted = vim.list_slice(creds.identities), {}
  local tried, loaded, skipped = {}, {}, nil

  local function closed()
    if vim.api.nvim_buf_is_loaded(source) then
      return false
    end
    callback(false, "Target buffer no longer exists")
    return true
  end

  local function attempt(reason)
    -- Looked at only now: a file that turns out not to be needed is not read.
    while waiting[1] and is_encrypted(waiting[1]) do
      table.insert(encrypted, table.remove(waiting, 1))
    end
    local next_one = table.remove(waiting[1] and waiting or encrypted, 1)
    if not next_one then
      return callback(false, skipped or reason)
    end
    if closed() then
      return
    end
    table.insert(tried, next_one)
    cli.load_identity(next_one, creds, function(identity, err)
      if closed() then
        return
      end
      if not identity then
        skipped = err
        return attempt(reason)
      end
      table.insert(loaded, identity)
      local args = credentials.flags(loaded, creds.plan.default_identity)
      cli.run("decrypt", input, args, function(success, output, interrupted)
        if interrupted then
          return callback(false, output)
        end
        if not success then
          return attempt(output)
        end
        if skipped then
          vim.notify(skipped, vim.log.levels.WARN)
        end
        callback(true, output, tried)
      end, opts, creds)
    end)
  end

  attempt()
end

---Resolve credentials for an operation, prompting only if nothing supplies them.
---
---For a View and a rekey this loads the sources as well. Otherwise it runs no
---script, `callback` runs before this returns, and the caller has to load them.
---The program and the directory are settled here too, because `:cd`, `setup()` or a
---new PATH while a script runs would hand the plaintext to another program, or
---have it read another `ansible.cfg`.
---@param callback fun(creds: AnsibleVaultCredentials|nil) nil once the failure is reported
---@param opts? table
---@param context? { file_path?: string, header_label?: string, opened?: string[] }
---@param action? "encrypt"|"decrypt"|"edit"|"save"|"rekey"
function M.credentials(callback, opts, context, action)
  local executable, err = cli.executable(opts)
  if not executable then
    vim.notify(err, vim.log.levels.ERROR)
    return callback(nil)
  end

  local cwd = vim.uv.cwd()
  credentials.resolve(config.effective(opts), context or {}, function(creds)
    if not creds then
      return callback(nil)
    end
    creds.executable, creds.cwd = executable, creds.cwd or cwd
    if action and not creds.target then
      return callback(creds)
    end

    local function finish(load_err)
      if load_err then
        vim.notify(load_err, vim.log.levels.ERROR)
      end
      callback(not load_err and creds or nil)
    end
    if not creds.target then
      return M.load(creds, finish)
    end
    creds.target.executable, creds.target.cwd = creds.executable, creds.cwd
    M.load(creds.target, function(load_err)
      if load_err then
        return finish(load_err)
      end
      M.load(creds, finish)
    end)
  end, action)
end

return M
