---Managed buffers: every buffer this plugin lets hold decrypted content.
---
---A managed buffer has 'swapfile' and 'undofile' off and a 'buftype' of
---`acwrite`, which means Neovim runs no write path of its own: no backup file, no
---undo file, and exactly one `BufWriteCmd` deciding what reaches the disk. Three
---different things can be behind that one command, and keeping them apart is the
---point of this module:
---
---  * `:VaultDecrypt` leaves *real plaintext* in the buffer, and `:w` saves that
---    plaintext. Decrypting and then saving is how you decrypt a file; it does not
---    quietly re-encrypt, ask for a password again, or confirm anything.
---  * `:VaultCreate` and `:VaultEdit` put plaintext in a buffer whose writes
---    encrypt. Those writers live in `edit.lua`; they register here so the
---    hardening, the teardown and the "did this write actually land" rules are
---    shared rather than reimplemented per command.
---
---Teardown is ordering-sensitive. Reloading a buffer fires `BufUnload` *while the
---plaintext is still in it* and only then `BufReadPre`/`BufReadPost`, so restoring
---'swapfile' at either of the first two points would write the secret to a swap
---file on the way out. The session is therefore dropped immediately — no further
---write can be hijacked — but the options are put back from a one-shot
---`BufReadPost`, after the new contents have replaced the plaintext. A read that
---fails never reaches that point, and the buffer stays protected.
local M = {}

local buffer = require("ansible-vault.buffer")
local config = require("ansible-vault.config")
local fs = require("ansible-vault.fs")
local secure = require("ansible-vault.secure")

---@class AnsibleVaultSession
---@field buf integer The managed buffer
---@field kind "plaintext"|"create"|"file"|"inline"
---@field write fun(session: AnsibleVaultSession, path: string, bang: boolean): boolean, string|nil
---@field context? { file_path?: string, header_label?: string }
---@field target? string Path this session writes to, for the fixed-target kinds
---@field signature? table Baseline for detecting outside changes to `target`
---@field conflict? string How `target` differed from the buffer before that baseline
---@field epoch? integer Owned by this module; advanced on write and teardown
---@field writing? boolean Whether the BufWriteCmd handler is running
---@field autocmds? integer[] Installed by manage
---@field on_release? fun(session: AnsibleVaultSession) Called after invalidation
---@field on_write_success? fun(session: AnsibleVaultSession, win: integer|nil) Queues post-write cleanup

---@type table<integer, AnsibleVaultSession>
local sessions = {}

---Buffers whose plaintext is being encrypted right now, and by which operation.
---@type table<integer, integer>
local encrypting = {}

local STILL_ENCRYPTING = "ansible-vault is still encrypting this buffer, so writing now would save the plaintext; "
  .. "write again once the encryption has finished"

---@param buf? integer
---@return AnsibleVaultSession|nil
function M.get(buf)
  if type(buf) ~= "number" then
    return nil
  end
  return sessions[buf]
end

---Whether a buffer is one this plugin manages, and of which kind.
---@param buf? integer
---@return "plaintext"|"create"|"file"|"inline"|nil
function M.kind(buf)
  local session = M.get(buf)
  return session and session.kind or nil
end

---Whether a buffer holds decrypted content that `:w` would save as plaintext.
---@param buf? integer
---@return boolean
function M.holds_plaintext(buf)
  return M.kind(buf) == "plaintext"
end

---Whether the session, and optionally one of its writes, still owns this buffer.
---@param session AnsibleVaultSession
---@param epoch? integer
---@return boolean
function M.current(session, epoch)
  return sessions[session.buf] == session and (epoch == nil or session.epoch == epoch)
end

---Start a write whose callbacks must check current before taking effect.
---@param session AnsibleVaultSession
---@return integer|nil epoch
function M.start_write(session)
  if not M.current(session) then
    return nil
  end
  session.epoch = (session.epoch or 0) + 1
  return session.epoch
end

---Invalidate outstanding callbacks, without invalidating a newer write.
---@param session AnsibleVaultSession
---@param epoch? integer Omit when tearing down the entire session
function M.invalidate(session, epoch)
  if epoch ~= nil and session.epoch ~= epoch then
    return
  end
  session.epoch = (session.epoch or 0) + 1
end

---Put a buffer's options back once a read has replaced what it held.
---@param buf integer
local function restore_on_read(buf)
  local id
  -- `BufNewFile` as well as `BufReadPost`: re-editing a file that has since
  -- been deleted fires only the former, and the buffer is just as empty either
  -- way. A read that fails outright fires neither, and that buffer keeps its
  -- hardened options deliberately — `:w` then failing with E676 is the correct
  -- end of a write path whose owner is gone.
  id = vim.api.nvim_create_autocmd({ "BufReadPost", "BufNewFile" }, {
    buffer = buf,
    desc = "Restore normal write behaviour once the plaintext is gone",
    callback = function()
      -- Not `once`, which would keep the other event waiting. That one could then
      -- unprotect what is decrypted by the time it comes.
      vim.api.nvim_del_autocmd(id)
      -- A read replaces the *contents*, but it is itself one undoable change,
      -- so the plaintext it replaced is still one `:undo` away. The swap file and
      -- persistent undo come back only if the history *actually* went away.
      secure.restore(buf, secure.clear_undo_history(buf))
    end,
  })
end

---Stop managing a buffer.
---
---`restore` says when normal write behaviour may come back:
---  * `"on_read"` — after the buffer's contents have been replaced by a read;
---  * `"never"`   — the buffer is going away, or the caller sees to it.
---@param buf integer
---@param restore? "on_read"|"never"
function M.release(buf, restore)
  local session = sessions[buf]
  if not session then
    return
  end

  sessions[buf] = nil
  -- Anything still in flight for this session is now stale: it must not write,
  -- clear 'modified', or release a lock a later operation took.
  M.invalidate(session)

  for _, id in ipairs(session.autocmds or {}) do
    pcall(vim.api.nvim_del_autocmd, id)
  end
  session.autocmds = {}

  if session.on_release then
    pcall(session.on_release, session)
  end

  if not buffer.is_valid(buf) or restore == "never" then
    return
  end

  if restore ~= nil then
    -- `:edit!` reads by the short name, so it has to be right before the read.
    secure.refresh_name(buf)
    restore_on_read(buf)
  end
end

---Run one write for a session, turning its result into the success or failure the
---`:w` that triggered it needs to see.
---
---A `BufWriteCmd` that only notifies is reported as a *successful* write: `:wq`
---would then quit with the buffer's changes unsaved. Failure therefore leaves
---'modified' set and raises, which is what makes `:wq` and `:x` stay put.
---@param session AnsibleVaultSession
---@param event table
local function run_write(session, event)
  local buf = event.buf

  if not M.current(session) then
    error("this buffer is no longer managed by ansible-vault.nvim; reopen it with :VaultEdit", 0)
  end

  if session.writing then
    error("a vault write is already running for this buffer", 0)
  end

  local path = event.file
  if not config.is_nonempty_string(path) then
    path = vim.api.nvim_buf_get_name(buf)
  end
  if not config.is_nonempty_string(path) then
    error("cannot write a vault buffer with no file name", 0)
  end

  -- For `++p` Neovim has already created the directory.
  local arguments = vim.trim((vim.v.cmdarg:gsub("%+%+p%f[%s%z]", "")))
  if arguments ~= "" then
    error(
      arguments .. " is not supported for decrypted content; set 'fileformat' or 'fileencoding' instead, then use :w",
      0
    )
  end

  local win = vim.api.nvim_get_current_win()
  if not vim.api.nvim_win_is_valid(win) or vim.api.nvim_win_get_buf(win) ~= buf then
    win = nil
  end

  session.writing = true
  local called, ok, err = pcall(session.write, session, path, vim.v.cmdbang == 1)
  session.writing = false

  if not called then
    error("vault write failed: " .. tostring(ok), 0)
  end
  if not ok then
    error(err or "vault write failed", 0)
  end

  if session.on_write_success then
    local finalized, finalize_err = pcall(session.on_write_success, session, win)
    if not finalized then
      vim.notify(
        "Vault content was saved, but the protected buffer could not be closed: " .. tostring(finalize_err),
        vim.log.levels.WARN
      )
    end
  end
end

---Take ownership of a buffer that is about to hold, or already holds, plaintext.
---
---Hardening happens here rather than in the caller's success path, because
---resetting 'swapfile' deletes an existing swap file and must precede the
---plaintext, never follow it.
---
---Returns `nil` if the buffer could not actually be secured, and leaves nothing
---half-installed behind. Every step is checked rather than assumed: a buffer that
---is treated as managed while its writes still go through Neovim's own path is
---the one failure that puts plaintext on disk, so "we asked for it" is not good
---enough — the options are read back to confirm they took.
---@param session AnsibleVaultSession
---@return AnsibleVaultSession|nil
function M.manage(session)
  local buf = session.buf
  M.release(buf, "never")

  secure.protect(buf)
  pcall(function()
    vim.bo[buf].buftype = "acwrite"
  end)

  session.epoch = session.epoch or 0
  session.writing = false
  session.autocmds = {}

  ---@param ok boolean
  ---@param id any
  ---@return boolean
  local function installed(ok, id)
    if ok then
      table.insert(session.autocmds, id)
    end
    return ok
  end

  local secured = installed(pcall(vim.api.nvim_create_autocmd, "BufWriteCmd", {
    buffer = buf,
    desc = "Write an Ansible Vault buffer through the plugin",
    callback = function(event)
      run_write(session, event)
    end,
  })) and installed(
    pcall(
      secure.refuse_partial_writes,
      buf,
      "a partial or appending write would put this buffer's plaintext on disk "
        .. "unencrypted, bypassing the vault writer; write the whole buffer instead"
    )
  ) and installed(pcall(vim.api.nvim_create_autocmd, { "BufUnload", "BufWipeout" }, {
    buffer = buf,
    desc = "Drop the Ansible Vault session for a buffer being replaced",
    callback = function()
      -- BufUnload fires while the plaintext is still in the buffer, so the
      -- options stay locked down until a read has replaced it. It comes before
      -- every read, and unlike the read events no plugin repeats it.
      M.release(buf, "on_read")
    end,
  })) and vim.bo[buf].buftype == "acwrite" and vim.bo[buf].swapfile == false and vim.bo[buf].undofile == false

  if not secured then
    for _, id in ipairs(session.autocmds) do
      pcall(vim.api.nvim_del_autocmd, id)
    end
    session.autocmds = {}
    -- Deliberately *not* `secure.restore`: this buffer may already hold
    -- plaintext, and putting 'swapfile' back would write that secret to a swap
    -- file immediately, without the user ever asking for a write. Failing to
    -- secure a buffer is no reason to unsecure it.
    return nil
  end

  sessions[buf] = session

  return session
end

---Make one filesystem path absolute without expanding wildcards in its name.
---@param path string
---@return string
local function absolute_path(path)
  return vim.fn.fnamemodify(path, ":p")
end

---Resolve a plaintext write target and whether it saves this buffer itself.
---
---For a write to the buffer's own file, `event.file` is always the buffer's short
---name, however the user spelled that file. A directory change would leave an
---`acwrite` buffer with the old short name, which means another file by then;
---`refresh_name` below keeps the two apart. After `:noautocmd cd` it cannot, and
---then the full name is the safe reading: no plaintext copy nobody asked for.
---@param buf integer
---@param path string
---@return string path
---@return boolean own
local function plaintext_target(buf, path)
  local name = vim.api.nvim_buf_get_name(buf)
  if name ~= "" and path == vim.fn.bufname(buf) then
    return name, true
  end
  -- An unnamed buffer has nothing for a write to be "other" than. `acwrite`
  -- needs to adopt the name itself because its handler owns the write.
  return absolute_path(path), name == ""
end

-- Not for 'autochdir', whose event comes while Neovim is still changing directories.
-- It always goes to the directory of the current file, where a short name is right.
vim.api.nvim_create_autocmd("DirChanged", {
  pattern = { "global", "tabpage", "window" },
  group = vim.api.nvim_create_augroup("ansible_vault_directory", { clear = true }),
  desc = "Keep the short names of decrypted buffers right, as Neovim does for ordinary ones",
  callback = function()
    for buf, session in pairs(sessions) do
      if session.kind == "plaintext" then
        secure.refresh_name(buf)
      end
    end
  end,
})

---Tell the rest of the editor that this buffer was written.
---
---Once a `BufWriteCmd` takes a write over, Neovim fires none of its ordinary
---write events: no `BufWritePre`, no `BufWritePost`, and not even
---`BufModifiedSet` when the handler clears 'modified'. Nothing then tells a
---statusline, a bufferline or a linter that the buffer is saved, so it goes on
---showing as modified until some unrelated event happens to redraw it.
---
---Only this writer says it, and only for a whole-buffer save of the buffer's own
---file, because only then is it true. A Create or Edit scratch writes
---*ciphertext to a different path* under a buffer name that is never written, so
---announcing one as a file write would be a lie — and would hand a buffer full
---of decrypted content to every formatter and linter hooked on these events.
---@param buf integer
local function announce_write(buf)
  if not buffer.is_valid(buf) then
    return
  end
  pcall(vim.api.nvim_exec_autocmds, "BufWritePost", { buffer = buf, modeline = false })
end

---Run the `BufWritePre` autocommands, reporting whether they all succeeded.
---
---Through `nvim_exec2`, because `nvim_exec_autocmds` called from Lua shows the
---user a failing handler but does not tell its caller.
---@param buf integer
---@return boolean ok
---@return string|nil err What the failing handler said
local function before_write(buf)
  local command = "call nvim_exec_autocmds('BufWritePre', #{buffer: %d, modeline: v:false})"
  local ok, err = pcall(vim.api.nvim_exec2, command:format(buf), {})
  if ok then
    return true
  end
  -- Without the chain of callers in front and the Lua traceback behind.
  return false, tostring(err):gsub('^.*BufWritePre Autocommands for ".-": ', ""):match("^[^\n]*")
end

---Save the plaintext a `:VaultDecrypt`ed buffer is holding.
---
---This is the one writer that puts decrypted bytes on disk, and it does so
---because the user asked for exactly that. It still goes through `atomic_write`
---so a failed write cannot truncate the file it replaces.
---@param session AnsibleVaultSession
---@param path string
---@param bang boolean
---@return boolean ok
---@return string|nil err
local function write_plaintext(session, path, bang)
  local buf = session.buf
  if encrypting[buf] then
    return false, STILL_ENCRYPTING
  end

  local own
  path, own = plaintext_target(buf, path)
  local asked = vim.uv.fs_realpath(path)

  -- Before the bytes are read, so an autocmd that reformats on save still
  -- decides what gets written, exactly as it would for an ordinary buffer. And
  -- before the file is checked, because it can change while a slow one runs.
  if own then
    local ready, hook_err = before_write(buf)
    if not buffer.is_valid(buf) then
      return false, "the buffer went away while it was being written"
    end
    if not ready then
      return false, "nothing was written because a BufWritePre autocommand failed: " .. hook_err
    end
  end

  local data = buffer.encoded_bytes(buf)
  if not data then
    return false,
      string.format(
        "nothing was written because this text cannot be saved as %s; "
          .. "use :setlocal fileencoding=utf-8 nobomb to save it as UTF-8",
        vim.bo[buf].fileencoding
      )
  end

  local current, target_err = fs.signature(path)
  if target_err then
    return false, target_err
  end
  -- Not even `!` was meant for a file the hooks made a link point to.
  if asked and current and current.path ~= asked then
    return false, path .. " leads to another file since the save began; check the link and retry"
  end
  -- A file that is gone is no conflict: saving overwrites nobody's work.
  if current and not bang then
    if not own or path ~= session.target then
      return false, path .. " already exists; use :w! to overwrite it"
    end
    if session.conflict then
      return false,
        string.format("%s %s on disk before it was decrypted; use :w! to overwrite it anyway", path, session.conflict)
    end
    if not fs.unchanged(session.signature, current) then
      return false, path .. " changed on disk since it was decrypted; use :w! to overwrite it anyway"
    end
  end

  local ok, err = fs.atomic_write(path, data, current or false)
  if not ok then
    return false, "failed to write " .. path .. ": " .. tostring(err)
  end

  if own then
    if buffer.is_valid(buf) and vim.api.nvim_buf_get_name(buf) == "" then
      pcall(vim.api.nvim_buf_set_name, buf, path)
    end
    session.target = path
    session.signature, session.conflict = fs.snapshot(path), nil
    -- Only the buffer's own file being saved means the buffer is saved. `:w
    -- {other}` copies the text elsewhere and leaves this buffer unsaved.
    if buffer.is_valid(buf) then
      vim.bo[buf].modified = false
      -- Only `:w!` gets here with it on, and turns it off for an ordinary buffer.
      vim.bo[buf].readonly = false
    end
    announce_write(buf)
  end

  vim.notify("Saved decrypted content: " .. path, vim.log.levels.INFO)
  return true, nil
end

---Manage a buffer that now holds real plaintext, so `:w` saves that plaintext.
---
---The buffer stays managed afterwards: writing it out does not make the remaining
---decrypted content in it any less decrypted.
---@param buf integer
---@param signature? table From `buffer.file_state`, before the plaintext went in
---@param conflict? string From `buffer.file_state` as well
---@return boolean secured
function M.enter(buf, signature, conflict)
  if not buffer.is_valid(buf) then
    return false
  end

  -- A buffer whose writes already encrypt keeps that writer. Decrypting one
  -- `!vault` value inside a `:VaultEdit` scratch adds plaintext to plaintext; it
  -- does not turn the scratch into something that saves itself in the clear.
  if M.kind(buf) then
    secure.protect(buf)
    return true
  end

  local name = vim.api.nvim_buf_get_name(buf)
  local target = name ~= "" and absolute_path(name) or nil
  local session = M.manage({
    buf = buf,
    kind = "plaintext",
    target = target,
    signature = signature,
    conflict = conflict,
    write = write_plaintext,
  })

  if not session then
    vim.notify(
      "This buffer holds decrypted content but could not be secured; do not write it. "
        .. "Undo the decryption or close it without saving.",
      vim.log.levels.ERROR
    )
    return false
  end

  local message, level = "Buffer holds decrypted content. :w saves it as plaintext.", vim.log.levels.INFO
  local option = secure.autowrite_option()
  if option then
    message = message
      .. string.format(
        " '%s' is on, so Neovim may also save it without :w; use :VaultEdit or :VaultView to keep the file encrypted.",
        option
      )
    level = vim.log.levels.WARN
  end
  vim.notify(message, level)
  return true
end

---Keep a buffer off the disk until its encryption has finished.
---
---The child runs in the background, so a `:wq` typed right after `:VaultEncrypt`
---would otherwise save the plaintext and quit before the ciphertext arrived. And
---Neovim syncs the swap file by itself, so that has to go as well.
---
---`BufWriteCmd` rather than `BufWritePre`: when a Lua handler for the latter
---fails, Neovim reports the error and then carries out a typed `:w` regardless.
---The `acwrite` covers what that autocmd cannot. `:noautocmd w` skips it, and an
---unnamed ordinary buffer loses it: Neovim drops the buffer-local autocmds while
---naming the buffer after its first `:w {file}`. `acwrite` only guards the
---buffer's own file, though: `:noautocmd w! {other}` still writes the plaintext
---there, as nothing can hook a command that skips autocmds.
---
---Marking the buffer modified is part of the refusal. Neovim quits an unmodified
---buffer after `:wq` even if the write failed, and `:x` and `:wqa` do not try to
---write one at all.
---@param buf integer
---@param operation integer From `buffer.start_operation`
---@param callback fun(success: boolean, output: string|nil, was_modified?: boolean) Handles the child's result, and
---is told what 'modified' was if this changed it
---@return (fun(success: boolean, output?: string))|nil callback Allows writes again, then handles it. A failure
---without output was already reported. Nil when the buffer could not be protected, which `callback` has been told
function M.refuse_writes_until(buf, operation, callback)
  local kind = M.kind(buf)
  if kind and kind ~= "plaintext" then
    return callback
  end

  -- First, because it records the 'buftype' to go back to.
  local unprotect = secure.protect_temporarily(buf)
  if not unprotect then
    callback(false, secure.UNPROTECTED)
    return nil
  end

  local guard, buftype
  if not kind then
    buftype = vim.bo[buf].buftype
    vim.bo[buf].buftype = "acwrite"
    guard = vim.api.nvim_create_autocmd({ "BufWriteCmd", "FileWriteCmd", "FileAppendCmd" }, {
      buffer = buf,
      desc = "Refuse to save plaintext that is still being encrypted",
      callback = function()
        error(STILL_ENCRYPTING, 0)
      end,
    })
  end
  encrypting[buf] = operation

  local was_modified = vim.bo[buf].modified
  vim.bo[buf].modified = true
  local tick = buffer.changedtick(buf)

  return function(success, output)
    if encrypting[buf] == operation then
      encrypting[buf] = nil
    end
    if guard then
      pcall(vim.api.nvim_del_autocmd, guard)
    end

    -- Closed meanwhile. If it was opened again, the rest is no longer ours to
    -- change: a newer encryption may be relying on it.
    if not buffer.owns_operation(buf, operation) then
      if success and buffer.is_valid(buf) then
        vim.notify(
          "Vault operation finished, but the buffer was closed; the result was not applied",
          vim.log.levels.WARN
        )
      else
        callback(success, output)
      end
      return
    end

    if guard then
      vim.bo[buf].buftype = buftype
      secure.refresh_name(buf)
    end

    -- Not put back before this: the callback compares 'changedtick' to tell whether
    -- the user edited the buffer, and must see it untouched.
    local finished_tick = buffer.changedtick(buf)
    callback(success, output, was_modified)
    if not buffer.is_valid(buf) then
      return
    end

    if not was_modified and buffer.changedtick(buf) == tick then
      vim.bo[buf].modified = false
    end
    if buffer.changedtick(buf) == finished_tick then
      unprotect()
    end
  end
end

---Give a buffer its normal write behaviour back.
---
---Only correct once the caller has established that no plaintext is left in it or
---in its undo history: encrypting one value in a file proves nothing about the
---rest of it.
---
---Not only for managed buffers: encrypting turns protection on without a session.
---
---The swap file comes back with the next read. That is armed by `BufUnload`, which
---only a real reload fires, because plugins replay `BufReadPost` on open buffers.
---@param buf integer
function M.leave(buf)
  M.release(buf, "never")
  secure.restore_writes(buf)
  vim.api.nvim_create_autocmd("BufUnload", {
    buffer = buf,
    once = true,
    desc = "Restore the swap file once the encrypted file is read again",
    callback = function()
      restore_on_read(buf)
    end,
  })
end

return M
