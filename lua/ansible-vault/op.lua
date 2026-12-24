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

---Load the source a write encrypts with, which completes `args`.
---
---This can take as long as a password script does, so a buffer with plaintext in
---it has to be protected before. As in Ansible, a source that was only there to
---open the selected one may fail.
---@param creds AnsibleVaultCredentials
---@param callback fun(err: string|nil)
function M.load(creds, callback)
  local loaded = {}
  local function load(index)
    cli.load_identity(creds.identities[index], creds, function(identity)
      if identity then
        table.insert(loaded, identity)
      end
      if index < #creds.identities then
        return load(index + 1)
      end
      if not identity then
        return callback(cli.load_error(creds))
      end
      creds.loaded, creds.args = loaded, credentials.write_flags(creds, loaded)
      callback(nil)
    end)
  end
  load(1)
end

---Resolve credentials for an operation, prompting only if nothing supplies them.
---
---`callback` runs before this returns: it runs no script, which `M.load` does for
---a write. The program and the directory are settled here too, because `:cd`,
---`setup()` or a new PATH while a script runs would hand the plaintext to another
---program, or have it read another `ansible.cfg`.
---@param callback fun(creds: AnsibleVaultCredentials|nil) nil once the failure is reported
---@param opts? table
---@param context? { file_path?: string, header_label?: string }
---@param action? "encrypt"|"edit"|"save"|"rekey"
function M.credentials(callback, opts, context, action)
  local executable, err = cli.executable(opts)
  if not executable then
    vim.notify(err, vim.log.levels.ERROR)
    return callback(nil)
  end

  local cwd = vim.uv.cwd()
  credentials.resolve(config.effective(opts), context or {}, function(creds)
    if creds then
      creds.executable, creds.cwd = executable, creds.cwd or cwd
    end
    callback(creds)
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
