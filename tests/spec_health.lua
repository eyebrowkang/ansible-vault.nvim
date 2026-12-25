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

  tests["checkhealth names an ansible.cfg it ignores"] = function()
    local shared = H.make_project({ "[defaults]", "vault_password_file = .vault_pass" })
    vim.fn.setfperm(shared, "rwxrwxrwx")
    local script = H.temp_dir() .. "/health_ignored.lua"
    H.write_file(
      script,
      string.format(
        [[
vim.opt.runtimepath:prepend(%q)
vim.cmd('cd ' .. vim.fn.fnameescape(%q))
vim.cmd('checkhealth ansible-vault')
assert(vim.wait(10000, function()
  return vim.bo.filetype == 'checkhealth'
end, 10), 'timed out waiting for checkhealth')
local report = table.concat(vim.api.nvim_buf_get_lines(0, 0, -1, false), '\n')
assert(report:find('WARNING Ignoring ' .. %q, 1, true), report)
assert(report:find('Checking directory: ' .. vim.fn.getcwd(), 1, true), report)
io.stdout:write('HEALTH_OK\n'); io.stdout:flush()
]],
        H.root,
        shared,
        shared .. "/ansible.cfg"
      )
    )
    local result = vim.system({ vim.v.progpath, "--headless", "-u", "NONE", "-l", script }):wait(20000)
    eq(result.code, 0, result.stdout .. result.stderr)
    yes(result.stdout:find("HEALTH_OK", 1, true))
  end

  for _, option in ipairs({ "autowrite", "autowriteall" }) do
    tests["checkhealth warns that '" .. option .. "' can save decrypted content"] = function()
      local script = H.temp_dir() .. "/health_autowrite.lua"
      H.write_file(
        script,
        string.format(
          [[
vim.opt.runtimepath:prepend(%q)
vim.o[%q] = true
vim.cmd('checkhealth ansible-vault')
assert(vim.wait(10000, function()
  return vim.bo.filetype == 'checkhealth'
end, 10), 'timed out waiting for checkhealth')
local report = table.concat(vim.api.nvim_buf_get_lines(0, 0, -1, false), '\n')
assert(report:find(%q, 1, true), report)
io.stdout:write('HEALTH_OK\n'); io.stdout:flush()
]],
          H.root,
          option,
          "WARNING '" .. option .. "' is enabled"
        )
      )
      local result = vim.system({ vim.v.progpath, "--headless", "-u", "NONE", "-l", script }):wait(20000)
      eq(result.code, 0, result.stdout .. result.stderr)
      yes(result.stdout:find("HEALTH_OK", 1, true))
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
    local fake = H.create_fake_vault()
    local script = H.temp_dir() .. "/health_prompt.lua"
    H.write_file(
      script,
      string.format(
        [[
vim.opt.runtimepath:prepend(%q)
require('ansible-vault').setup({
  ansible_vault_path = %q,
  vault_ids = { 'prod@prompt', 'dev@prompt_ask_vault_pass' },
  encrypt_vault_id = 'prod',
})
vim.cmd('checkhealth ansible-vault')
assert(vim.wait(10000, function()
  return vim.bo.filetype == 'checkhealth'
end, 10), 'timed out waiting for checkhealth')
local report = table.concat(vim.api.nvim_buf_get_lines(0, 0, -1, false), '\n')
assert(report:find('Configured vault IDs: 2', 1, true), report)
assert(not report:find('not readable', 1, true), report)
io.stdout:write('HEALTH_OK\n'); io.stdout:flush()
]],
        H.root,
        fake.path
      )
    )
    local result = vim.system({ vim.v.progpath, "--headless", "-u", "NONE", "-l", script }):wait(20000)
    eq(result.code, 0, result.stdout .. result.stderr)
    yes(result.stdout:find("HEALTH_OK", 1, true))
  end
end
