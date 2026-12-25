---Health diagnostics must describe credentials without creating them.
---@param H table
---@param tests table
return function(H, tests)
  local eq, yes = H.assert_eq, H.assert_true

  --- Health -------------------------------------------------------------

  local function report_for(setup)
    local script = H.temp_dir() .. "/health.lua"
    H.write_file(
      script,
      string.format(
        [[
vim.opt.runtimepath:prepend(%q)
%s
vim.cmd('checkhealth ansible-vault')
assert(vim.wait(10000, function()
  return vim.bo.filetype == 'checkhealth'
end, 10), 'timed out waiting for checkhealth')
io.stdout:write(table.concat(vim.api.nvim_buf_get_lines(0, 0, -1, false), '\n'))
]],
        H.root,
        setup
      )
    )
    local result = vim.system({ vim.v.progpath, "--headless", "-u", "NONE", "-l", script }):wait(20000)
    eq(result.code, 0, result.stdout .. result.stderr)
    return result.stdout
  end

  tests["checkhealth starts from the edited file outside the working directory"] = function()
    local root = H.make_project({ "[defaults]", "vault_password_file = .vault_pass" })
    local path = root .. "/group_vars/prod/vault.yml"
    H.write_file(path, "key: value\n")
    local report = report_for(string.format("vim.cmd.edit(%q)", path))
    yes(report:find(path, 1, true), report)
    yes(report:find("ansible.cfg: " .. root .. "/ansible.cfg", 1, true), report)
    yes(report:find("Credential source: ansible.cfg", 1, true), report)
  end

  tests["checkhealth checks inherited files and labeled and bare identity sources"] = function()
    local root = H.make_project({
      "[defaults]",
      "vault_password_file = missing",
      "vault_identity_list = prod@group_vars, .vault_pass, dev@prompt",
    })
    vim.fn.setfperm(root .. "/.vault_pass", "rw-r--r--")
    local report = report_for(string.format("vim.cmd.cd(%q)", root))
    yes(report:find("not readable: " .. root .. "/missing", 1, true), report)
    yes(report:find("is a directory: " .. root .. "/group_vars", 1, true), report)
    yes(report:find("readable by group/other: " .. root .. "/.vault_pass", 1, true), report)
    vim.env.ANSIBLE_VAULT_PASSWORD_FILE = root .. "/from-env"
    vim.env.ANSIBLE_VAULT_IDENTITY_LIST = "prod@" .. root .. "/env-id"
    report = report_for(string.format("vim.cmd.cd(%q)", root))
    yes(report:find("not readable: " .. root .. "/from-env", 1, true), report)
    yes(report:find("not readable: " .. root .. "/env-id", 1, true), report)
    eq(report:find("/missing", 1, true), nil, report)
    eq(report:find("/.vault_pass", 1, true), nil, report)
  end

  tests["checkhealth skips setup credentials when the environment requests a prompt"] = function()
    vim.env.ANSIBLE_ASK_VAULT_PASS = "true"
    local report = report_for([[
require('ansible-vault').setup({ password_files = 'unused-pass', vault_ids = 'dev@unused-id' })
]])
    yes(report:find("ANSIBLE_ASK_VAULT_PASS", 1, true), report)
    eq(report:find("unused-", 1, true), nil, report)
    eq(report:find("takes precedence", 1, true), nil, report)
  end

  tests["checkhealth names the vault ID that encrypts, wherever it is configured"] = function()
    local root = H.make_project({ "[defaults]", "vault_identity_list = prod@.vault_pass" })
    for label, expected in pairs({ prod = "Encryption vault ID: prod", old = "No password for vault ID 'old'" }) do
      local report = report_for(string.format(
        [[
vim.cmd.cd(%q)
require('ansible-vault').setup({ vault_ids = 'dev@prompt', encrypt_vault_id = %q })
]],
        root,
        label
      ))
      yes(report:find("Vault ID dev prompts", 1, true), report)
      yes(report:find(root .. "/.vault_pass", 1, true), report)
      yes(report:find(expected, 1, true), report)
    end
  end

  tests["checkhealth uses the unlabelled header after a reload"] = function()
    local fake = H.create_fake_vault()
    local path = fake.dir .. "/vault.yml"
    H.write_file(path, table.concat(H.envelope("old", nil, "blue"), "\n") .. "\n")
    local report = report_for(string.format(
      [[
require('ansible-vault').setup({ ansible_vault_path = %q, password_files = %q })
local path = %q
vim.cmd.edit(path)
local source = vim.api.nvim_get_current_buf()
vim.cmd('VaultView')
assert(vim.wait(5000, function() return vim.api.nvim_get_current_buf() ~= source end))
vim.cmd('close')
vim.fn.writefile(%s, path)
vim.cmd('edit!')
]],
      fake.path,
      H.make_password_file(fake.dir),
      path,
      vim.inspect(H.envelope("new"))
    ))
    yes(report:find("Encryption vault ID: default", 1, true), report)
    eq(report:find("blue", 1, true), nil, report)
  end

  tests["checkhealth reports the credential in effect without creating one"] = function()
    local fake = H.create_fake_vault()
    local pass = H.make_password_file(fake.dir)
    local script = H.temp_dir() .. "/health.lua"
    H.write_file(
      script,
      string.format(
        [[
vim.opt.runtimepath:prepend(%q)
require('ansible-vault').setup({ ansible_vault_path = %q, password_files = %q })
vim.cmd('checkhealth ansible-vault')
assert(vim.wait(10000, function()
  return vim.bo.filetype == 'checkhealth'
end, 10), 'timed out waiting for checkhealth')
local report = table.concat(vim.api.nvim_buf_get_lines(0, 0, -1, false), '\n')
assert(report:find('ansible-vault.nvim', 1, true), report)
assert(report:find('Credential source: password_files', 1, true), report)
assert(report:find(%q, 1, true), report)
assert(not report:find('E5108', 1, true), report)
for _, forbidden in ipairs({'User Events', 'statusline', 'ansible_vault_password'}) do
  assert(not report:find(forbidden, 1, true), 'health still reports ' .. forbidden .. ':\n' .. report)
end
-- A diagnostic that installs the password helper would be reporting on a state
-- it created itself.
assert(vim.fn.filereadable(vim.fn.stdpath('run') .. '/ansible-vault.nvim/askpass.sh') == 0, 'health created a helper')
io.stdout:write('HEALTH_OK\n'); io.stdout:flush()
]],
        H.root,
        fake.path,
        pass,
        pass
      )
    )
    local helper = H.askpass_path()
    vim.fn.delete(helper)
    local result = vim.system({ vim.v.progpath, "--headless", "-u", "NONE", "-l", script }):wait(20000)
    eq(result.code, 0, result.stdout .. result.stderr)
    yes(result.stdout:find("HEALTH_OK", 1, true))
  end

  tests["checkhealth names an ansible.cfg it cannot use"] = function()
    local shared = H.make_project({ "[defaults]", "vault_password_file = .vault_pass" })
    vim.fn.setfperm(shared, "rwxrwxrwx")
    local report = report_for(string.format("vim.cmd.cd(%q)", shared))
    yes(report:find("WARNING Ignoring " .. shared .. "/ansible.cfg", 1, true), report)
    yes(report:find("Checking directory: " .. shared, 1, true), report)

    -- Commands stop on such a file, so none of them would prompt.
    local broken = H.make_project({ "[defaults]", "vault_password_file = a", "vault_password_file = b" })
    report = report_for(string.format("vim.cmd.cd(%q)", broken))
    yes(report:find("ERROR Cannot use " .. broken .. "/ansible.cfg: line 3", 1, true), report)
    eq(report:find("will prompt", 1, true), nil)
  end

  for _, option in ipairs({ "autowrite", "autowriteall", "backup", "patchmode=.orig", "writebackup" }) do
    tests["checkhealth warns that '" .. option .. "' can save decrypted content"] = function()
      local report = report_for("vim.cmd('set shada= nobackup nowritebackup backupcopy=yes " .. option .. "')")
      yes(report:find("WARNING '" .. option:match("%a+") .. "' is enabled", 1, true), report)
    end
  end

  tests["checkhealth explains temporary backups without warning for auto or no"] = function()
    for _, mode in ipairs({ "auto", "no" }) do
      local report = report_for("vim.cmd('set shada= nobackup writebackup backupcopy=" .. mode .. "')")
      yes(report:find("'writebackup' is enabled", 1, true), report)
      eq(report:find("WARNING 'writebackup'", 1, true), nil, report)
      eq(report:find("are off", 1, true), nil, report)
    end
  end

  tests["checkhealth limits its all-clear to the options it checked"] = function()
    -- `nvim -i NONE` leaves 'shada' as it is.
    for _, off in ipairs({ "shada=", "shadafile=NONE shada='100" }) do
      local report =
        report_for(('vim.cmd("set shadafile= %s nobackup nowritebackup noautowrite noautowriteall")'):format(off))
      for _, name in ipairs({ "shada", "backup", "patchmode", "writebackup", "autowrite", "autowriteall" }) do
        yes(report:find("'" .. name .. "'", 1, true), report)
      end
      eq(report:find("WARNING 'shada'", 1, true), nil, report)
      eq(report:find("No global options", 1, true), nil, report)
    end
  end

  ---Replacing a password never yanks it, but the old one lands in a register too.
  tests["checkhealth warns that deleted and changed text reaches the shada file"] = function()
    local script = H.temp_dir() .. "/health_shada.lua"
    H.write_file(
      script,
      string.format(
        [[
vim.opt.runtimepath:prepend(%q)
vim.o.shada = "'100,<50"
-- `nvim -l` turns it off, unlike a normal start.
vim.o.shadafile = ''
vim.cmd('checkhealth ansible-vault')
assert(vim.wait(10000, function()
  return vim.bo.filetype == 'checkhealth'
end, 10), 'timed out waiting for checkhealth')
local report = table.concat(vim.api.nvim_buf_get_lines(0, 0, -1, false), '\n')
local warning = report:match("WARNING 'shada'[^\n]*")
assert(warning, report)
for _, action in ipairs({ 'yanked', 'deleted', 'changed' }) do
  assert(warning:find(action, 1, true), warning)
end
io.stdout:write('HEALTH_OK\n'); io.stdout:flush()
]],
        H.root
      )
    )
    local result = vim.system({ vim.v.progpath, "--headless", "-u", "NONE", "-l", script }):wait(20000)
    eq(result.code, 0, result.stdout .. result.stderr)
    yes(result.stdout:find("HEALTH_OK", 1, true))
  end

  ---Both of Ansible's asking sources name a password the user types, not a file
  ---to read, so neither can be "not readable".
  tests["checkhealth does not report an asking vault id as unreadable"] = function()
    local report = report_for([[
require('ansible-vault').setup({
  vault_ids = { 'prod@prompt', 'dev@prompt_ask_vault_pass' },
  encrypt_vault_id = 'prod',
})
]])
    yes(report:find("Configured vault IDs: 2", 1, true), report)
    eq(report:find("not readable", 1, true), nil, report)
  end
end
