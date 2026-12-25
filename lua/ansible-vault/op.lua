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
        -- Ansible opens an encrypted password file with what it loaded before, and
        -- loads the project's identities first. Here they come last.
        local plain, encrypted = {}, {}
        for _, each in ipairs(loaded) do
          local _, path = ansible_cfg.split_vault_id(each)
          table.insert(credentials.is_encrypted_file(path) and encrypted or plain, each)
        end
        creds.args = credentials.flags(vim.list_extend(plain, encrypted), creds.plan.default_identity)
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
---For a read and a rekey this loads the sources as well. Otherwise it runs no
---script, `callback` runs before this returns, and the caller has to load them.
---The program and the directory are settled here too, because `:cd`, `setup()` or a
---new PATH while a script runs would hand the plaintext to another program, or
---have it read another `ansible.cfg`.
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
