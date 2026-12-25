---The plumbing every vault operation shares.
---
---Resolve credentials for the target file and decide which identity to encrypt
---with. `rekey` has separate identity rules because `--encrypt-vault-id` can
---silently re-encrypt with the old password there.
---
---Credential *policy* still lives in `credentials.lua`. This module only threads
---the effective configuration through to it.
local M = {}

local cli = require("ansible-vault.cli")
local config = require("ansible-vault.config")
local credentials = require("ansible-vault.credentials")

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
    cli.load_identity(source, creds, function(identity)
      table.insert(identity and loaded or failed, identity or source)
      if index < #creds.identities then
        return load(index + 1)
      end
      if #loaded == 0 or (creds.encrypt_label and not identity) then
        return callback(cli.load_error(failed[#failed]))
      end
      creds.loaded = loaded
      if creds.encrypt_label then
        creds.args = credentials.write_flags(creds, loaded)
      else
        creds.args = credentials.flags(loaded, creds.plan.default_identity)
        for _, skipped in ipairs(failed) do
          vim.notify(cli.load_error(skipped), vim.log.levels.WARN)
        end
      end
      callback(nil)
    end)
  end
  load(1)
end

---Resolve credentials for an operation, prompting only if nothing supplies them.
---
---Without an action this is for a read, and loads its sources as well. Otherwise it
---runs no script, `callback` runs before this returns, and the caller has to load
---them. The program and the directory are settled here too, because `:cd`,
---`setup()` or a new PATH while a script runs would hand the plaintext to another
---program, or have it read another `ansible.cfg`.
---@param callback fun(creds: AnsibleVaultCredentials|nil) nil once the failure is reported
---@param opts? table
---@param context? { file_path?: string, header_label?: string }
---@param action? "encrypt"|"edit"|"save"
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
    if action then
      return callback(creds)
    end
    M.load(creds, function(load_err)
      if load_err then
        vim.notify(load_err, vim.log.levels.ERROR)
      end
      callback(not load_err and creds or nil)
    end)
  end, action)
end

---Credentials that encrypt with a rekey's target identity and nothing else.
---
---For inline rekey, which decrypts and re-encrypts as two separate runs and must
---not let the first run's secret pool decide what the second one encrypts with.
---`M.load` has to complete them.
---Returns `nil, nil` when no rekey target was configured or named.
---@param opts? table
---@param context? { file_path?: string, header_label?: string }
---@return AnsibleVaultCredentials|nil creds, string|nil err
function M.new_credentials(opts, context)
  return credentials.new_credentials(config.effective(opts), context or {})
end

return M
