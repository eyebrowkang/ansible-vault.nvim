---Plaintext protection helpers.
---
---Neovim persists buffer contents to disk in several ways that outlive a crash:
---the swap file, the persistent undo file, and 'backup'/'writebackup'. Decrypted
---vault content must never reach any of them.
---
---Ordering matters. Resetting 'swapfile' deletes the buffer's existing swap file
---immediately, so it has to happen *before* plaintext enters the buffer, never
---after. Routing writes through a 'buftype' of "acwrite" takes care of the rest:
---Neovim skips its own write path entirely, so no backup file is made and no
---undo file is written.
---
---Coming back out is not symmetrical with going in, which is why `restore` takes
---an argument: an undo file can still be written *after* the buffer is ciphertext
---again, carrying the plaintext the undo history still holds. See `restore`.
local M = {}

local fs = require("ansible-vault.fs")

local SAVED_OPTS = "ansible_vault_saved_opts"

M.UNPROTECTED = "the buffer could not be secured against swap and undo files"

---@param buf integer
---@return boolean
local function is_valid(buf)
  return type(buf) == "number" and vim.api.nvim_buf_is_valid(buf)
end

---Whether the options of a buffer are kept off for plaintext it holds or held.
---@param buf integer
---@return boolean
function M.is_protected(buf)
  return vim.b[buf][SAVED_OPTS] ~= nil
end

---Correct a short name that a directory change left behind.
---
---Neovim keeps the relative name a buffer was opened by up to date across `:cd`,
---'autochdir' and the like, but skips `acwrite` buffers. Reads and writes use that
---name, so they would go to a file in the new directory.
---
---Only a directory change makes Neovim work the names out again. Going to the
---previous directory and back is one that leaves `:cd -` as it was; where there is
---none to go to, "changing" to the current directory has to do. A directory that
---cannot be entered is not left, as there would be no way back.
---@param buf integer
function M.refresh_name(buf)
  local name = vim.api.nvim_buf_get_name(buf)
  local cwd = vim.fn.getcwd()
  if name == "" or vim.fn.bufname(buf) == vim.fn.fnamemodify(name, ":.") or not vim.uv.fs_access(cwd, "X") then
    return
  end

  local buftype = vim.bo[buf].buftype
  vim.bo[buf].buftype = ""
  if pcall(vim.cmd, "noautocmd call chdir('-')") then
    pcall(vim.cmd, "noautocmd call chdir('-')")
  else
    pcall(vim.cmd, "noautocmd call chdir(getcwd())")
  end
  vim.bo[buf].buftype = buftype
end

-- For every protected buffer: one whose reload failed has no session any more, but
-- the next `:edit!` still reads by its name. Not for 'autochdir', whose event comes
-- while Neovim is still changing directories. It always goes to the directory of the
-- current file, where a short name is right.
vim.api.nvim_create_autocmd("DirChanged", {
  pattern = { "global", "tabpage", "window" },
  group = vim.api.nvim_create_augroup("ansible_vault_directory", { clear = true }),
  desc = "Keep the short names of decrypted buffers right, as Neovim does for ordinary ones",
  callback = function()
    for _, buf in ipairs(vim.api.nvim_list_bufs()) do
      if M.is_protected(buf) and vim.bo[buf].buftype == "acwrite" then
        M.refresh_name(buf)
      end
    end
  end,
})

---Keep the options of every protected buffer off that a setting, a plugin or a view
---turned on again.
---
---`OptionSet` does not report most of those, as autocommands do not nest. But a swap
---file only gets the text of a buffer while Neovim waits for input, or during a write,
---like the undo file. `SafeState` comes just before Neovim waits for the next command,
---whatever turned the options on. It does not come before a prompt, such as hit-enter,
---so the events that settings commonly use are watched as well. Each `protect` puts
---this behind the autocommands that exist by then.
local function watch_options()
  local events = { "SafeState", "BufWritePre", "BufEnter", "BufWinEnter", "WinEnter", "FileType" }
  vim.api.nvim_create_autocmd(events, {
    group = vim.api.nvim_create_augroup("ansible_vault_options", { clear = true }),
    desc = "Keep decrypted buffers out of swap and undo files",
    callback = function()
      for _, buf in ipairs(vim.api.nvim_list_bufs()) do
        local saved = vim.b[buf][SAVED_OPTS]
        if saved then
          if vim.bo[buf].swapfile then
            vim.bo[buf].swapfile = false
          end
          if saved.plaintext and vim.bo[buf].undofile then
            vim.bo[buf].undofile = false
          end
        end
      end
    end,
  })
end

---Disable every buffer-local option that can persist buffer contents to disk.
---
---Must be called before decrypted content is written into the buffer. Safe to
---call repeatedly; the first call is the one that records the original values.
---
---Reports whether the buffer is *now* protected, by reading the options back
---rather than by assuming the assignments took. Every caller has to treat `false`
---as "do not put plaintext in this buffer": it is the one question whose wrong
---answer puts a secret in a swap or undo file.
---@param buf integer
---@return boolean protected
function M.protect(buf)
  if not is_valid(buf) then
    return false
  end

  local saved = vim.b[buf][SAVED_OPTS]
    or {
      swapfile = vim.bo[buf].swapfile,
      undofile = vim.bo[buf].undofile,
      buftype = vim.bo[buf].buftype,
    }
  saved.plaintext = true
  vim.b[buf][SAVED_OPTS] = saved
  watch_options()

  -- Resetting 'swapfile' deletes any swap file that already exists.
  pcall(function()
    vim.bo[buf].swapfile = false
    vim.bo[buf].undofile = false
  end)

  return vim.bo[buf].swapfile == false and vim.bo[buf].undofile == false
end

---Restore the options saved by `protect`, once a read has replaced the buffer's
---contents.
---
---'swapfile' and 'undofile' only come back when `history_cleared` says the caller
---has thrown the undo history away, with `clear_undo_history` after a read. The
---read is itself one undoable change holding the plaintext it replaced: undoing it
---would put that in the swap file, and the next ordinary write puts the whole
---history in the undo file.
---
---Where it is safe it has to come back rather than stay off. An undo file from
---before the encryption holds plaintext too, and only an ordinary write with
---'undofile' on replaces it.
---@param buf integer
---@param history_cleared boolean Whether no undo state can hold the plaintext
function M.restore(buf, history_cleared)
  if not is_valid(buf) then
    return
  end

  local saved = vim.b[buf][SAVED_OPTS]
  if not saved then
    return
  end

  pcall(function()
    vim.bo[buf].buftype = saved.buftype or ""
    if history_cleared then
      vim.bo[buf].swapfile = saved.swapfile
      vim.bo[buf].undofile = saved.undofile
    end
  end)

  vim.b[buf][SAVED_OPTS] = nil
end

---Restore ordinary writes for a buffer that was encrypted in place, with its undo
---history cleared.
---
---'swapfile' has to wait for `restore`. Neovim keeps a buffer in blocks of memory
---that it reuses without wiping, and a swap file is a copy of those blocks, so
---one created now would hold pieces of the plaintext the buffer no longer shows.
---Reading the file again starts from fresh blocks.
---@param buf integer
function M.restore_writes(buf)
  local saved = is_valid(buf) and vim.b[buf][SAVED_OPTS]
  if not saved then
    return
  end

  pcall(function()
    vim.bo[buf].buftype = saved.buftype or ""
    vim.bo[buf].undofile = saved.undofile
  end)
  saved.plaintext = false
  vim.b[buf][SAVED_OPTS] = saved
  M.refresh_name(buf)
end

---Remove the undo file of an earlier save once a protected buffer has been saved.
---
---It can hold plaintext from before the encryption, and only a save with 'undofile'
---on replaces it. Neovim uses it only for the exact text whose hash is in its header,
---so one for another text is of no use any more.
---@param buf integer
function M.remove_stale_undo_file(buf)
  if not M.is_protected(buf) or vim.bo[buf].undofile then
    return
  end
  local path = vim.fn.undofile(vim.api.nvim_buf_get_name(buf))
  local data = fs.read_file(path)
  -- Not `nvim_buf_get_lines`: the hash is of the text as Neovim stores it, where a NUL
  -- in a line is a newline.
  local text = table.concat(vim.fn.getbufline(buf, 1, "$"), "\0") .. "\0"
  if
    data
    and vim.startswith(data, "Vim\159UnDo\229")
    and vim.text.hexencode(data:sub(12, 43)):lower() ~= vim.fn.sha256(text)
  then
    fs.remove(path)
  end
end

---Protect a buffer while its plaintext is being encrypted.
---
---If the text is not replaced in the end, the buffer goes back to what it was: an
---ordinary one is still the user's own unencrypted file and gets its swap and undo
---files back, and one with decrypted content stays protected. What it was is kept
---here and not in the buffer, which may be another one by then.
---@param buf integer
---@return fun()|nil unprotect Nil when the buffer could not be protected
function M.protect_temporarily(buf)
  local saved = vim.b[buf][SAVED_OPTS]
  local swapfile, undofile = vim.bo[buf].swapfile, vim.bo[buf].undofile

  local function unprotect()
    -- `or`: reading the file again may have turned them on already.
    pcall(function()
      vim.bo[buf].swapfile = vim.bo[buf].swapfile or swapfile
      vim.bo[buf].undofile = vim.bo[buf].undofile or undofile
    end)
    vim.b[buf][SAVED_OPTS] = vim.b[buf][SAVED_OPTS] and saved
  end

  if not M.protect(buf) then
    unprotect()
    return nil
  end
  return unprotect
end

---Put plaintext in a buffer or take it out, protecting the buffer first.
---
---Checked before the change, not after: by then the secret can be in a swap file.
---@param buf integer
---@param change fun(): boolean, any
---@return boolean ok
---@return any err
function M.change_protected(buf, change)
  local unprotect = M.protect_temporarily(buf)
  if not unprotect then
    return false, M.UNPROTECTED
  end

  local tick = vim.b[buf].changedtick
  local ok, err = change()
  if not ok and vim.b[buf].changedtick == tick then
    unprotect()
  end
  return ok, err
end

---Refuse the writes that would otherwise go around this plugin's writer.
---
---`acwrite` sends `:w`, `:w {file}` and `:saveas` through the buffer's
---`BufWriteCmd`, but it does *not* cover a partial-range write or an append:
---`:1w {file}` raises `FileWriteCmd` and `:w >> {file}` raises `FileAppendCmd`,
---and with no handler Neovim writes those lines out itself — unencrypted, without
---the atomic write, and with the umask's permissions rather than 0600.
---
---Registered per buffer, so nobody else's `:w` is affected.
---@param buf integer
---@param message string
---@return integer autocmd id
function M.refuse_partial_writes(buf, message)
  return vim.api.nvim_create_autocmd({ "FileWriteCmd", "FileAppendCmd" }, {
    buffer = buf,
    desc = "Refuse writes that would bypass the Ansible Vault writer",
    callback = function()
      error(message, 0)
    end,
  })
end

---Replace the line Neovim keeps for the `U` command.
---
---That copy of the last changed line is separate from the undo tree: it survives
---clearing the tree, and it is written to the undo file. No command drops it, but
---changing one line overwrites it, unless that line has the number it already
---holds. Hence two blank lines, changed in turn and removed again.
---@param buf integer
local function forget_changed_line(buf)
  local last = vim.api.nvim_buf_line_count(buf)
  vim.api.nvim_buf_set_lines(buf, last, last, false, { "", "" })
  vim.api.nvim_buf_set_lines(buf, last, last + 1, false, { "" })
  vim.api.nvim_buf_set_lines(buf, last + 1, last + 2, false, { "" })
  vim.api.nvim_buf_set_lines(buf, last, last + 2, false, {})
end

---Run `fn` with undo disabled, so the change it makes leaves no recoverable
---state behind. Restoring the saved 'undolevels' re-enables undo for subsequent
---edits; the value may be -123456, meaning "use the global value".
---@param buf integer
---@param fn fun()
---@return boolean ok
---@return any result_or_error
function M.with_cleared_undo(buf, fn)
  if not is_valid(buf) then
    return pcall(fn)
  end

  local saved = vim.bo[buf].undolevels
  vim.bo[buf].undolevels = -1

  local ok, result = pcall(function()
    fn()
    forget_changed_line(buf)
  end)

  pcall(function()
    vim.bo[buf].undolevels = saved
  end)

  return ok, result
end

---Discard a buffer's entire undo history, in place.
---
---`with_cleared_undo` stops a *change* being recorded; this throws away what is
---already there. Needed because reloading a buffer is itself one undoable change,
---so a buffer that was decrypted and then re-read still has the plaintext sitting
---one `:undo` away — and one ordinary write away from an undo file.
---
---With 'undolevels' at -1 any change discards the tree instead of adding to it, and
---forgetting the changed line makes some that cancel out. Not by typing, as
---`:h clear-undo` does it: 'formatoptions' and abbreviations apply to typed text.
---'modified' is put back because this must not make a freshly read buffer look edited.
---
---Reports whether the history is *actually* gone, by looking at the resulting
---undo tree. Callers must treat `false` as "the plaintext is still reachable".
---@param buf integer
---@return boolean cleared
function M.clear_undo_history(buf)
  if not is_valid(buf) then
    return false
  end

  local modified = vim.bo[buf].modified
  local modifiable = vim.bo[buf].modifiable

  -- Something may protect every file it reads this way. The text stays the same.
  vim.bo[buf].modifiable = true
  local ok = M.with_cleared_undo(buf, function() end)

  pcall(function()
    vim.bo[buf].modifiable = modifiable
    vim.bo[buf].modified = modified
  end)

  return ok and #vim.fn.undotree(buf).entries == 0
end

---Replace a buffer's contents with plaintext, hardening it first and leaving no
---undo history that could reach an undo file.
---@param buf integer
---@param lines string[]
---@param start_row? integer 0-based, inclusive; defaults to 0
---@param end_row? integer 0-based, exclusive; defaults to -1 (end of buffer)
---@return boolean ok
---@return any err
function M.set_plaintext_lines(buf, lines, start_row, end_row)
  if not is_valid(buf) then
    return false, "buffer no longer exists"
  end

  return M.change_protected(buf, function()
    return M.with_cleared_undo(buf, function()
      vim.api.nvim_buf_set_lines(buf, start_row or 0, end_row or -1, false, lines)
    end)
  end)
end

---Create a buffer that is safe to hold plaintext from the moment it exists.
---@param listed boolean
---@param scratch boolean
---@return integer buf
---@return boolean protected
function M.create_buffer(listed, scratch)
  local buf = vim.api.nvim_create_buf(listed, scratch)
  -- Before `protect` records them, so that they also stay off in what `:edit!` leaves.
  vim.bo[buf].swapfile = false
  vim.bo[buf].undofile = false
  return buf, M.protect(buf)
end

---The option that lets Neovim save a modified buffer without being told to.
---@return "autowriteall"|"autowrite"|nil
function M.autowrite_option()
  return vim.o.autowriteall and "autowriteall" or vim.o.autowrite and "autowrite" or nil
end

---The option that makes Neovim keep the old version of a file it saves.
---@return "backup"|"patchmode"|nil
function M.backup_option()
  return vim.o.backup and "backup" or vim.o.patchmode ~= "" and "patchmode" or nil
end

---Global options the plugin deliberately does not change, but which can still
---leak plaintext the user put somewhere we do not control.
---@return string[] warnings
---@return string|nil info
function M.global_warnings()
  local warnings, info = {}, nil

  -- `nvim -i NONE` sets 'shadafile' and leaves 'shada' alone.
  if vim.o.shada ~= "" and vim.o.shadafile ~= "NONE" then
    table.insert(
      warnings,
      "'shada' is enabled: text yanked, deleted or changed in a decrypted buffer is written to the shada file on exit"
    )
  end

  local backup = M.backup_option()
  if backup then
    table.insert(
      warnings,
      string.format("'%s' is enabled: writes outside this plugin can keep a plaintext copy of the file", backup)
    )
  end

  if vim.o.writebackup then
    local message = "'writebackup' is enabled: writes outside this plugin can leave a temporary plaintext backup"
    if vim.list_contains(vim.opt_global.backupcopy:get(), "yes") then
      table.insert(warnings, message)
    else
      info = message
    end
  end

  local autowrite = M.autowrite_option()
  if autowrite then
    table.insert(
      warnings,
      string.format(
        "'%s' is enabled: after :VaultDecrypt, commands such as :make or :!cmd can save the plaintext without :w",
        autowrite
      )
    )
  end

  return warnings, info
end

return M
