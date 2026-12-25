---`:checkhealth ansible-vault`.
---
---Answers exactly four questions: can this Neovim run the plugin, can it run
---`ansible-vault`, which credentials would an operation use, and which
---of the checked global options can keep a copy of decrypted content.
---
---Everything is read through the same code the operations use, so the report
---cannot describe a credential source that is not the one in effect. Nothing here
---has side effects: a diagnostic that installs the password helper would be
---reporting on a state it created.
local M = {}

local ansible_cfg = require("ansible-vault.ansible_cfg")
local buffer = require("ansible-vault.buffer")
local cli = require("ansible-vault.cli")
local config = require("ansible-vault.config")
local credentials = require("ansible-vault.credentials")
local secure = require("ansible-vault.secure")
local health = vim.health

local function check_password_file(path, label)
  -- The credential plan already expanded each path in its own directory.
  local stat = vim.uv.fs_stat(path)
  if stat and stat.type == "directory" then
    health.error(string.format("%s is a directory: %s. Specify a password file or script.", label, path))
    return
  end
  if not stat or stat.type ~= "file" or not vim.uv.fs_access(path, "R") then
    health.error(string.format("%s is not readable: %s. Check the path and permissions.", label, path))
    return
  end

  local perm = vim.fn.getfperm(path)
  if credentials.is_password_script(path) then
    label = label .. " (executable password script)"
  end
  if perm:sub(4) ~= "------" then
    local access = perm:sub(4):find("r") and "readable by" or "accessible to"
    health.warn(string.format("%s is %s group/other: %s (%s). Check its permissions.", label, access, path, perm))
  else
    health.ok(string.format("%s is readable with restrictive permissions: %s", label, path))
  end
end

local function check_vault_ids(identities, default_identity)
  for _, identity in ipairs(identities or {}) do
    local name, source = ansible_cfg.split_vault_id(identity)
    local label = "Vault ID " .. (config.is_nonempty_string(name) and name or default_identity)
    if credentials.is_prompt_source(source) then
      health.info(label .. " prompts for a password")
    else
      check_password_file(source, label)
    end
  end
end

function M.check()
  health.start("ansible-vault.nvim")

  local v = vim.version()
  if vim.fn.has("nvim-" .. config.MIN_NVIM_VERSION) == 1 then
    health.ok(string.format("Neovim %d.%d.%d", v.major, v.minor, v.patch))
  else
    health.error(
      string.format(
        "Neovim %s is required; this plugin tracks the current release only and does not support older ones",
        config.MIN_NVIM_VERSION
      )
    )
  end

  local executable, executable_err = cli.executable()
  if executable then
    health.ok("ansible-vault executable found: " .. executable)
  else
    health.error(executable_err)
  end

  local values = config.values

  -- :checkhealth opens its own buffer, leaving the file it came from as #.
  local buf = vim.api.nvim_buf_get_name(0) == "health://" and vim.fn.bufnr("#") or vim.api.nvim_get_current_buf()
  local path = buf > 0 and buffer.file_path(buf) or ""
  local context = {}
  if path:sub(1, 1) == "/" and vim.fn.isdirectory(vim.fs.dirname(path)) == 1 then
    context.file_path = path
    health.info("Checking file: " .. path)
  else
    health.info("Checking directory: " .. vim.fn.getcwd())
  end
  if buf > 0 and vim.api.nvim_buf_is_loaded(buf) then
    local header = buffer.parse_header(vim.api.nvim_buf_get_lines(buf, 0, 1, false))
    if header then
      context.header_label = header.label
    else
      context.header_label = vim.b[buf].ansible_vault_label
    end
  end
  local plan, err = credentials.plan(values, context)
  local cfg = plan.cfg
  local source = cfg.env_settings.ask_vault_pass and "ANSIBLE_ASK_VAULT_PASS" or plan.source
  health.info("Credential source: " .. source)
  if cfg.cfg_path then
    health.info(string.format("ansible.cfg: %s (found via %s)", cfg.cfg_path, cfg.cfg_source))
    health.info("ansible-vault will run in: " .. cfg.cwd)
  else
    health.info("No ansible.cfg found")
  end
  if cfg.ignored then
    health.warn(cfg.ignored)
  end

  if plan.source == "interactive" and not cfg.error then
    health.warn("No credential source is configured. Commands will prompt for a password.")
  elseif plan.source:match("^vault_ids") then
    health.info(string.format("Configured vault IDs: %d", #plan.identities))
  end
  check_vault_ids(plan.identities, plan.default_identity)

  -- Reads try the project's sources after these, and a write takes the one with the
  -- chosen label.
  if cfg.has_credentials then
    if #plan.identities > 0 then
      health.info("Additional Ansible credentials for decryption, and to encrypt for a label only they have")
    end
    check_vault_ids(cfg.settings.vault_identity_list, plan.default_identity)
    if cfg.settings.vault_password_file then
      check_password_file(cfg.settings.vault_password_file, "vault_password_file")
    end
  end

  if err then
    health.error(err)
  else
    local choice, choice_err = credentials.choose(values, plan, context)
    if choice then
      health.info("Encryption vault ID: " .. choice.label)
    else
      health.warn("Encryption: " .. choice_err)
    end
  end

  -- Global options the plugin deliberately leaves alone.
  local warnings, info = secure.global_warnings()
  if info then
    health.info(info)
  elseif #warnings == 0 then
    health.ok("'shada' and 'patchmode' are empty; 'backup', 'writebackup', 'autowrite' and 'autowriteall' are off")
  end
  for _, warning in ipairs(warnings) do
    health.warn(warning)
  end
end

return M
