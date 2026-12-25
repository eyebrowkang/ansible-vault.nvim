---Discovery of `ansible.cfg` and `ANSIBLE_*` environment variables.
---
---Ansible only looks for `ansible.cfg` in the process working directory; it does
---not walk upward. In an editor the working directory is rarely the playbook
---directory, so this module walks up from the buffer's own file instead, and then
---runs `ansible-vault` with its cwd set to the directory the config was found in.
---Relative paths inside the config then resolve exactly the way Ansible resolves
---them, which is relative to the config file itself.
---
---The directory alone is not enough, because the config Ansible would pick up
---there is not always the one found here: `.ansible.cfg` is read from `$HOME`
---only, never from the working directory. So the file that was actually selected
---is handed to the child as `ANSIBLE_CONFIG` — see `M.config_env`.
---
---Knowing what Ansible would resolve on its own also lets the plugin stay out of
---the way: passing `--vault-password-file` when `ansible.cfg` already supplies one
---makes `ansible-vault encrypt` fail outright with
---"The vault-ids default,default are available to encrypt".
local M = {}

local fs = require("ansible-vault.fs")

local uv = vim.uv

local CONFIG_NAMES = { "ansible.cfg", ".ansible.cfg" }

local KEYS = {
  home = "path",
  local_tmp = "path",
  vault_password_file = "path",
  vault_identity_list = "list",
  vault_identity = "string",
  vault_id_match = "string",
  vault_encrypt_salt = "string",
  vault_encrypt_identity = "string",
  ask_vault_pass = "boolean",
}

---@param value string
---@return boolean
local function truthy(value)
  return vim.list_contains({ "y", "yes", "on", "1", "true", "t" }, vim.trim(value):lower())
end

---Resolve a path the way Ansible does: `~` expands, and a relative path is taken
---relative to the config file that declared it, or to Neovim's working directory
---when no config file did.
---@param value string
---@param base_dir string|nil
---@return string
local function resolve_path(value, base_dir)
  local expanded = fs.expand(value)
  if not base_dir then
    return fs.absolute(expanded)
  end
  if expanded:sub(1, 1) == "/" then
    return expanded
  end
  return base_dir .. "/" .. expanded
end

---Resolve a setting whose type is a path, where Ansible also fills in its own
---spelling for the working directory. It does not in a vault id. Done here because
---a value from the environment is not meant to name the child's directory.
---@param value string
---@param base_dir? string
---@return string
local function resolve_path_setting(value, base_dir)
  local filled = value:gsub("{{CWD}}", function()
    return base_dir or vim.fn.getcwd()
  end)
  return resolve_path(filled, base_dir)
end

---@param value string
---@return string|nil label
---@return string source
function M.split_vault_id(value)
  local label, source = value:match("^([^@]*)@(.*)$")
  return label, source or value
end

---A vault id is `label@source`, split at the first `@`, or a bare source; only the
---source is a path. An empty label means what a bare source does: Ansible files
---both under its default identity.
---@param value string
---@param base_dir string|nil Directory of the config file that declared it
---@return string
function M.resolve_vault_id(value, base_dir)
  local label, source = M.split_vault_id(value)
  if source == "" or source == "prompt" or source == "prompt_ask_vault_pass" then
    return value
  end
  local path = resolve_path(source, base_dir)
  if not label and path:find("@", 1, true) then
    -- The directory may contain an `@`, and what precedes it is not a label.
    label = ""
  end
  return label and label .. "@" .. path or path
end

---Strip the quotes Ansible strips: one matching pair around the whole value.
---@param value string
---@return string
local function unquote(value)
  local quote = value:match("^(['\"]).*%1$")
  if quote and value:sub(-2, -2) ~= "\\" then
    return value:sub(2, -2)
  end
  return value
end

---@param value string
---@param base_dir? string
---@return string[]
local function parse_identity_list(value, base_dir)
  local entries = {}
  for entry in value:gmatch("[^,]+") do
    local item = unquote(vim.trim(entry))
    if item ~= "" then
      table.insert(entries, M.resolve_vault_id(item, base_dir))
    end
  end
  return entries
end

---Two spaces Python counts as whitespace and Lua's `%s` does not: the no-break
---space of a config copied from a web page, and the ideographic one of a Chinese
---or Japanese input method. While a config is parsed each has a stand-in that
---both count and nobody types. Python's rarer spaces are not covered.
local STAND_INS = { ["\194\160"] = "\v", ["\227\128\128"] = "\f" }

---@param value string
---@return string
local function restore_spaces(value)
  for space, stand_in in pairs(STAND_INS) do
    value = value:gsub(stand_in, space)
  end
  return value
end

---Read the `[defaults]` options of an INI file as Python's configparser does,
---set up the way Ansible sets it up.
---
---The rules that are easy to miss: a line indented deeper than its option
---continues that option's value, whatever it looks like; `;` after whitespace
---starts a comment anywhere, `#` only at the start of a line; what follows the
---`]` of a section header is ignored; and `[DEFAULT]` supplies what an existing
---`[defaults]` leaves out.
---
---What configparser rejects is rejected here as well, because `ansible-vault` never
---sees the file: a line that is no option, one outside a section, and a section or
---an option that is there twice, where either value would be a guess.
---@param file file*
---@return table<string, string>|nil
---@return integer|nil bad_line
local function read_defaults(file)
  local sections = {}
  local section, option
  local indent, number = 0, 0

  for line in file:lines() do
    number = number + 1
    for space, stand_in in pairs(STAND_INS) do
      line = line:gsub(space, stand_in)
    end
    local comment = line:find("^%s*[#;]") or line:find("%s;")
    local text = vim.trim(comment and line:sub(1, comment - 1) or line)
    local column = #line:match("^%s*")

    if text == "" then
      if option and not comment then
        table.insert(option, "")
      end
    elseif option and column > indent then
      table.insert(option, text)
    else
      indent = column
      option = nil
      local header = text:match("^%[(.+)%]")
      if header then
        if sections[header] and header ~= "DEFAULT" then
          return nil, number
        end
        section = sections[header] or {}
        sections[header] = section
      else
        local key, value = text:match("^(.-)%s*[=:]%s*(.*)$")
        key = key and key:lower()
        if not section or not key or key == "" or section[key] then
          return nil, number
        end
        option = { value }
        section[key] = option
      end
    end
  end

  local defaults = {}
  if sections.defaults then
    for key, value in pairs(vim.tbl_extend("keep", sections.defaults, sections.DEFAULT or {})) do
      defaults[key] = table.concat(value, "\n"):gsub("%s+$", "")
    end
  end
  return defaults
end

---Read anew each time: the file and the variables in it can change while Neovim
---runs, and Ansible will read the values of the moment.
---@param path string
---@return table settings
---@return string|nil err
local function file_settings_from(path)
  local file, open_err = io.open(path, "r")
  if not file then
    return {}, "Cannot read " .. tostring(open_err)
  end
  local defaults, bad_line = read_defaults(file)
  file:close()
  if not defaults then
    return {},
      string.format(
        "Cannot use %s: line %d is not valid there, or repeats a section or an option. "
          .. "Ansible rejects the file as well; correct it and retry",
        path,
        bad_line
      )
  end

  local settings = {}
  local base_dir = vim.fn.fnamemodify(path, ":h")
  for key, kind in pairs(KEYS) do
    local value = defaults[key]
    if value then
      if kind == "path" then
        settings[key] = restore_spaces(resolve_path_setting(value, base_dir))
      elseif kind == "list" then
        settings[key] = vim.tbl_map(restore_spaces, parse_identity_list(value, base_dir))
      elseif kind == "boolean" then
        settings[key] = truthy(value)
      elseif kind == "string" then
        settings[key] = restore_spaces(unquote(value))
      end
    end
  end
  return settings, nil
end

---Whether every user on the machine can put files in the directory of `path`.
---@param path string
---@return boolean
local function in_world_writable_dir(path)
  local stat = uv.fs_stat(vim.fs.dirname(path))
  return stat ~= nil and bit.band(stat.mode, 2) ~= 0
end

---Find the config file, passing over one that cannot be read, as Ansible does, and
---one that anyone could have written.
---
---Ansible refuses a config from a world-writable working directory, because it
---can name a script to run. It does not refuse one named in `ANSIBLE_CONFIG`,
---and that is how the choice made here reaches it, so the check has to be made
---here as well. A file the user named that way is theirs to vouch for.
---@param start_dir string Searched upward only when it is absolute
---@return string|nil path
---@return string source
---@return { path: string, reason: string }|nil ignored The nearest config passed over
local function find_config(start_dir)
  local ignored

  ---@param path string
  ---@param searched? boolean Found by walking upward, not at a place the user chose
  local function usable(path, searched)
    local stat = uv.fs_stat(path)
    if not stat or stat.type == "directory" or (searched and stat.type ~= "file") then
      return false
    end
    local reason
    if not uv.fs_access(path, "R") then
      reason = "it cannot be read. To use it, make it readable for your user."
    elseif searched and in_world_writable_dir(path) then
      reason = "every user can write to its directory. "
        .. "To use it, run chmod o-w on that directory or set ANSIBLE_CONFIG to the file."
    end
    if reason then
      ignored = ignored or { path = path, reason = reason }
    end
    return not reason
  end

  local configured = vim.env.ANSIBLE_CONFIG
  if configured and configured ~= "" then
    local path = fs.expand(configured)
    if usable(path) then
      return path, "ANSIBLE_CONFIG", ignored
    end
    for _, name in ipairs(CONFIG_NAMES) do
      if usable(path .. "/" .. name) then
        return path .. "/" .. name, "ANSIBLE_CONFIG", ignored
      end
    end
  end

  -- Not `vim.fs.find()`, which expands `$VAR` in the names it returns: the
  -- directory checked here would not be the one the file is in.
  local dir = start_dir:sub(1, 1) == "/" and start_dir or nil
  while dir do
    for _, name in ipairs(CONFIG_NAMES) do
      local path = (dir == "/" and "" or dir) .. "/" .. name
      if usable(path, true) then
        return path, "upward", ignored
      end
    end
    local parent = vim.fs.dirname(dir)
    dir = parent ~= dir and parent or nil
  end

  local home = fs.expand("~/.ansible.cfg")
  if usable(home) then
    return home, "home", ignored
  end
  if usable("/etc/ansible/ansible.cfg") then
    return "/etc/ansible/ansible.cfg", "system", ignored
  end

  return nil, "none", ignored
end

---Settings coming from `ANSIBLE_*` environment variables, which outrank the
---config file even when they are empty.
---
---Not read through `vim.env`, where an empty variable looks like a missing one.
---@return table
function M.env_settings()
  local password_file = os.getenv("ANSIBLE_VAULT_PASSWORD_FILE")
  local identity_list = os.getenv("ANSIBLE_VAULT_IDENTITY_LIST")
  local ask = os.getenv("ANSIBLE_ASK_VAULT_PASS")
  -- An empty path would resolve to a directory, which holds no password.
  if password_file and password_file ~= "" then
    password_file = resolve_path_setting(password_file)
  end
  return {
    vault_password_file = password_file,
    vault_identity_list = identity_list and parse_identity_list(identity_list),
    vault_identity = os.getenv("ANSIBLE_VAULT_IDENTITY"),
    vault_encrypt_identity = os.getenv("ANSIBLE_VAULT_ENCRYPT_IDENTITY"),
    ask_vault_pass = ask and truthy(ask),
  }
end

---@class AnsibleVaultCfg
---@field cfg_path string|nil Config file Ansible would read
---@field cfg_source string Where the config came from
---@field error string|nil Why the config cannot be used; no setting of it applies
---@field ignored string|nil What to tell the user about a config passed over
---@field cwd string|nil Directory `ansible-vault` should run in
---@field settings table Merged settings, environment winning over the file
---@field env_settings table The part of `settings` that came from the environment
---@field has_credentials boolean Whether Ansible can find a password on its own
---@field credential_source string|nil Which layer supplies them, when it does
---@field label string|nil Vault id label Ansible would encrypt with

---Resolve everything Ansible itself would resolve for a given file.
---@param file_path string|nil Buffer path; its directory starts the upward walk
---@return AnsibleVaultCfg
function M.resolve(file_path)
  -- Buffers with a scheme-style name, such as the `health://` report or the
  -- plugin's own `ansible-vault://` scratch buffers, do not expand to a real
  -- directory. Fall back to the working directory rather than searching upward
  -- from something that does not exist.
  local start_dir
  if file_path and file_path ~= "" then
    local candidate = vim.fn.fnamemodify(file_path, ":p:h")
    local stat = uv.fs_stat(candidate)
    if stat and stat.type == "directory" then
      start_dir = candidate
    end
  end
  start_dir = start_dir or vim.fn.getcwd()

  local cfg_path, cfg_source, ignored = find_config(start_dir)
  -- Settled here, once, while Neovim's working directory is still the one the
  -- path was written against: the child runs somewhere else, and this same path
  -- is what tells it which config to read.
  if cfg_path then
    cfg_path = vim.fn.fnamemodify(cfg_path, ":p")
  end
  -- Ansible reads `~/.ansible.cfg` whatever the mode of the home directory, so
  -- the search can end at the very file it passed over on the way up.
  if ignored and ignored.path == cfg_path then
    ignored = nil
  end

  local file_settings, file_err = {}, nil
  if cfg_path then
    file_settings, file_err = file_settings_from(cfg_path)
  end

  local env_settings = M.env_settings()
  local settings = vim.tbl_extend("force", file_settings, env_settings)

  local identities = settings.vault_identity_list
  local has_password_file = type(settings.vault_password_file) == "string" and settings.vault_password_file ~= ""
  local has_identities = type(identities) == "table" and #identities > 0
  local has_credentials = has_password_file or has_identities

  local credential_source
  if has_credentials then
    local from_env = (has_password_file and env_settings.vault_password_file ~= nil)
      or (has_identities and env_settings.vault_identity_list ~= nil)
    credential_source = from_env and "ANSIBLE_* environment" or "ansible.cfg"
  end

  local label = settings.vault_encrypt_identity
  if (not label or label == "") and type(identities) == "table" and #identities == 1 then
    label = identities[1]:match("^([^@]+)@") or settings.vault_identity
  end
  if not label or label == "" then
    label = nil
  end

  return {
    cfg_path = cfg_path,
    cfg_source = cfg_source,
    error = file_err,
    ignored = ignored and string.format("Ignoring %s: %s", ignored.path, ignored.reason) or nil,
    -- With no config, Ansible searches its cwd again. Keep that search in
    -- the directory we checked, even when Neovim is in another project.
    cwd = cfg_path and vim.fn.fnamemodify(cfg_path, ":h") or start_dir,
    settings = settings,
    env_settings = env_settings,
    has_credentials = has_credentials,
    credential_source = credential_source,
    label = label,
  }
end

---The environment that makes the child read what this module resolved.
---
---Without the config's path the child only gets a working directory and Ansible re-runs its own
---discovery there — which finds `ansible.cfg` but never `.ansible.cfg`, since that
---name is only ever read from `$HOME`. A project using the dotted name would have
---its credentials reported as available here and resolve to nothing in the child.
---
---A password file from the environment is passed on too, because the child would
---look a relative one up in its own working directory. An identity list needs the
---same, and `credentials.identity_list_env` sees to it.
---
---This names the files Ansible was going to read anyway, so it cannot change which
---layer wins. Only the child sees it: the user's own environment is not the
---plugin's to rewrite.
---@param cfg AnsibleVaultCfg
---@return table
function M.config_env(cfg)
  return {
    -- An empty or missing relative override can become valid after chdir,
    -- even in a world-writable directory. Keep it missing in the child.
    ANSIBLE_CONFIG = cfg.cfg_path or (os.getenv("ANSIBLE_CONFIG") and vim.fn.tempname()),
    ANSIBLE_VAULT_PASSWORD_FILE = cfg.env_settings.vault_password_file,
  }
end

return M
