---The three buffers whose writes encrypt: `:VaultCreate`, `:VaultEdit` on a whole
---file, and `:VaultEdit` on one inline value.
---
---All three are the same idea — a protected buffer holding plaintext whose `:w`
---produces ciphertext — so they share one session shape, one write guard and one
---teardown, registered with `plaintext.lua`. What differs is only where the
---ciphertext goes:
---
---  * `create` writes it to a path that did not exist yet;
---  * `file` writes it to the file the scratch was decrypted from;
---  * `inline` writes it back into *one block of the source buffer* and never
---    touches the source YAML file. Saving the file stays the user's decision, so
---    an inline edit cannot smuggle their other unsaved changes onto disk.
---
---Nothing secret is kept in the session. Credentials are resolved when the buffer
---opens and again for every save, so no password, environment or credential
---closure sits in memory for the lifetime of an editing session — and a session
---that outlives its credentials simply asks again.
---
---Every guard is checked twice, before the child process starts and again once it
---returns, because a decrypt or encrypt takes long enough for the user to rename,
---reload, edit or delete either end of the operation in between.
local M = {}

local ansible_cfg = require("ansible-vault.ansible_cfg")
local buffer = require("ansible-vault.buffer")
local cli = require("ansible-vault.cli")
local config = require("ansible-vault.config")
local credentials = require("ansible-vault.credentials")
local fs = require("ansible-vault.fs")
local op = require("ansible-vault.op")
local plaintext = require("ansible-vault.plaintext")
local secure = require("ansible-vault.secure")
local yaml = require("ansible-vault.yaml")

---@class AnsibleVaultEditSession: AnsibleVaultSession
---@field publish fun(session: AnsibleVaultEditSession, output: string, bang: boolean): boolean, string|nil
---@field write_name string Fixed buffer name accepted by the writer
---@field opts? table Per-command options, without resolved credentials
---@field context { file_path?: string, header_label?: string }
---@field filetype? string
---@field source_buf? integer Buffer the ciphertext came from
---@field source_name? string Name of the inline source when Edit opened, or when that buffer was last unloaded
---@field source_signature? table What the file of an inline source was when Edit opened
---@field return_buf? integer Safe buffer to show after a successful write
---@field opened_win? integer Window this session split open for itself
---@field origin_win? integer Window `opened_win` was split from
---@field block_lines? string[] Encrypted block this value came from
---@field block_mark? integer Extmark following that block in the source buffer
---@field only_copy? boolean Whether the source held that block just once
---@field parsed? table YAML prefix and vault metadata
---@field value_name? string Human-readable inline value name
---@field retained? boolean Whether this buffer may hold the only copy left, 'modified' or not
---@field quitting? boolean Whether Neovim is on its way out, writing buffers as it goes

local SCHEME = "ansible-vault://"
local RECOVERY = "This buffer's text is not lost; to reopen it, see :help ansible-vault-troubleshooting"
local RECONNECT = "This buffer's text is not lost: %srun :VaultEdit on %s to return to it, then save. "
  .. "If that opens another buffer, copy the text there; see :help ansible-vault-troubleshooting"
local BLOCK_MARKS = vim.api.nvim_create_namespace("ansible_vault_edited_blocks")

---How long a `:w` may block waiting for `ansible-vault`.
---
---`vim.system` enforces its own timeout and reports it as a failure, so this is
---only a backstop for a child that never reports at all. It has to be longer than
---the CLI's own budget or the backstop would fire first and hide the real error.
---@return integer
local function wait_budget()
  local budget = type(cli.timeout_ms) == "number" and cli.timeout_ms or 0
  if budget <= 0 then
    budget = 30000
  end
  return budget + 5000
end

--- Delivering the ciphertext ------------------------------------------------

---What the buffer an inline value came from is called now, or was before it closed.
---@param session AnsibleVaultEditSession
---@return string
local function source_name(session)
  local source = session.source_buf
  return buffer.is_valid(source) and vim.api.nvim_buf_get_name(source) or session.source_name
end

---What to call that buffer in a message.
---@param session AnsibleVaultEditSession
---@return string
local function source_label(session)
  local name = source_name(session)
  return name ~= "" and vim.fn.fnamemodify(name, ":t") or "the unnamed buffer it came from"
end

---Where the block an inline session is editing starts now.
---@param session AnsibleVaultEditSession
---@return integer|nil row 1-based; nil once the block was deleted, replaced or read again
local function tracked_row(session)
  local mark =
    vim.api.nvim_buf_get_extmark_by_id(session.source_buf, BLOCK_MARKS, session.block_mark, { details = true })
  return mark[1] and not mark[3].invalid and mark[1] + 1 or nil
end

---Whether the block an inline session is editing can be replaced.
---
---It does not matter what the source is called now, only that this is the value
---that Edit opened.
---@param session AnsibleVaultEditSession
---@return boolean ok
---@return string|nil err
local function check_inline_source(session)
  local source = session.source_buf
  if not vim.api.nvim_buf_is_loaded(source) then
    return false,
      "the buffer this value came from was closed; nothing was written back. "
        .. (
          source_name(session) == "" and "This buffer's text is not lost; copy it from here"
          or RECONNECT:format("open the file again, ", "the value")
        )
  end

  -- Both, because either can hold for a value the user never opened: ciphertext
  -- can be copied, and other text can end up on the lines that were tracked.
  local row = tracked_row(session)
  local lines = row and vim.api.nvim_buf_get_lines(source, row - 1, row - 1 + #session.block_lines, false)
  if not vim.deep_equal(lines, session.block_lines) then
    return false,
      ("the encrypted value in %s was changed, replaced or read again; nothing was written back. "):format(
        source_label(session)
      ) .. RECONNECT:format("", "the value")
  end
  return true, nil
end

---Whether the ciphertext still has a place to go: for a whole file, the source is
---also where a successful session returns to.
---
---Checking before starting a child avoids needless encryption, and checking again
---when publishing closes the race while the child was running.
---@param session AnsibleVaultEditSession
---@return boolean ok
---@return string|nil err
local function check_source(session)
  if session.kind == "inline" then
    return check_inline_source(session)
  elseif session.kind == "create" then
    return true, nil
  end

  local source = session.source_buf
  if not buffer.is_valid(source) then
    return false,
      "the buffer this file came from no longer exists; nothing was written. " .. RECONNECT:format(
        "open the file again, ",
        "it"
      )
  end
  if vim.api.nvim_buf_get_name(source) ~= session.target then
    return false, "the buffer this file came from was renamed; nothing was written. " .. RECOVERY
  end
  -- Without 'hidden' Neovim unloads the source once Edit has its window. There is
  -- nothing in it to lose then, and the file is compared before it is replaced.
  if vim.api.nvim_buf_is_loaded(source) and buffer.content(source) ~= session.context.original then
    return false, "the buffer this file came from changed while it was open; nothing was written. " .. RECOVERY
  end
  return true, nil
end

---@param session AnsibleVaultEditSession
---@param output string
---@param bang boolean
---@return boolean ok
---@return string|nil err
local function publish_file(session, output, bang)
  -- `ansible-vault` exiting 0 is not proof that it produced a vault file; writing
  -- whatever it said over the only copy of the ciphertext would be data loss.
  if not yaml.vault_lines(output) then
    return false, "ansible-vault produced no valid encrypted content; nothing was written"
  end

  local source = session.source_buf
  local source_ok, source_err = check_source(session)
  if not source_ok then
    return false, source_err
  end

  local current, target_err = fs.signature(session.target)
  if target_err then
    return false, target_err
  end
  if session.kind == "create" and session.signature == nil then
    if current and not bang then
      return false, session.target .. " appeared on disk while you were editing it; use :w! to overwrite it"
    end
  elseif not bang and not fs.unchanged(session.signature, current) then
    return false, session.target .. " changed on disk; the encrypted output was not written"
  end

  local ok, err = fs.atomic_write(session.target, output, current or false)
  if not ok then
    return false, "failed to write " .. session.target .. ": " .. tostring(err)
  end

  session.signature = fs.signature(session.target)
  if buffer.is_valid(session.buf) then
    vim.bo[session.buf].modified = false
  end

  if session.kind == "file" then
    session.context.original = output:gsub("\n$", "")
  end
  if session.kind == "file" and vim.api.nvim_buf_is_loaded(source) then
    -- The source was compared above, so it can now be refreshed without
    -- discarding a second set of edits. The write already landed if a hostile
    -- autocmd makes this reload fail; report that honestly and let teardown remove
    -- the plaintext scratch rather than offering a misleading retry.
    session.return_buf = source
    local refreshed = pcall(vim.api.nvim_buf_call, source, function()
      vim.cmd("edit!")
    end)
    if refreshed then
      -- This runs in an autocommand, where the reload raises no events of its own.
      buffer.remember_file(source, session.signature)
      buffer.remember_header(source)
    else
      vim.notify(
        "Encrypted and saved: " .. session.target .. "; the source buffer could not be refreshed",
        vim.log.levels.WARN
      )
    end
  end

  vim.notify("Encrypted and saved: " .. session.target, vim.log.levels.INFO)
  return true, nil
end

---How many times a buffer holds exactly these lines.
---@param buf integer
---@param block_lines string[]
---@return integer
local function count_copies(buf, block_lines)
  local lines = vim.api.nvim_buf_get_lines(buf, 0, -1, false)
  local copies = 0
  for row = 1, #lines - #block_lines + 1 do
    if
      lines[row] == block_lines[1]
      and vim.deep_equal(vim.list_slice(lines, row, row + #block_lines - 1), block_lines)
    then
      copies = copies + 1
    end
  end
  return copies
end

---@param session AnsibleVaultEditSession
local function untrack_block(session)
  pcall(vim.api.nvim_buf_del_extmark, session.source_buf, BLOCK_MARKS, session.block_mark)
end

---Follow the block an inline session is editing, wherever its buffer moves it.
---@param session AnsibleVaultEditSession
---@param source integer
---@param start_row integer 1-based
local function track_block(session, source, start_row)
  untrack_block(session)
  session.source_buf = source
  session.only_copy = count_copies(source, session.block_lines) == 1
  session.block_mark = vim.api.nvim_buf_set_extmark(source, BLOCK_MARKS, start_row - 1, 0, {
    end_row = start_row + #session.block_lines - 2,
    end_col = #session.block_lines[#session.block_lines],
    invalidate = true,
  })
end

---Put one re-encrypted value back into the buffer it came from.
---@param session AnsibleVaultEditSession
---@param output string
---@param bang boolean
---@return boolean ok
---@return string|nil err
local function publish_inline(session, output, bang)
  local source = session.source_buf
  local source_ok, source_err = check_source(session)
  if not source_ok then
    return false, source_err
  end

  -- Saving the source changes its file too, but is no conflict.
  local signature, conflict = buffer.file_state(source)
  if not bang and conflict == "changed" and not fs.same_signature(session.source_signature, signature) then
    return false, source_name(session) .. " changed on disk; use :w! to write the value back anyway"
  end

  local lines, format_err = yaml.format_vault(output, session.parsed)
  if not lines then
    return false, format_err or "ansible-vault returned an invalid encrypted scalar"
  end

  local row = tracked_row(session)
  local ok, err = pcall(vim.api.nvim_buf_set_lines, source, row - 1, row - 1 + #session.block_lines, false, lines)
  if not ok then
    return false, "failed to update the buffer: " .. tostring(err)
  end

  -- So that the value can be saved again without reopening it.
  session.block_lines = lines
  session.source_signature = signature
  track_block(session, source, row)
  session.return_buf = source

  if buffer.is_valid(session.buf) then
    vim.bo[session.buf].modified = false
  end

  vim.notify(
    string.format("Encrypted %s back into %s; save that buffer to keep it", session.value_name, source_label(session)),
    vim.log.levels.INFO
  )
  return true, nil
end

--- The shared write ---------------------------------------------------------

---Encrypt what a session's buffer holds and hand the result to its publisher.
---
---Synchronous from `:w`'s point of view: it drives the asynchronous credential
---resolution and child process to completion and reports the real outcome, so
---`:wq` and `:x` wait for the write instead of quitting on a promise. Every
---callback is gated on the session's epoch, which the write bumps on entry and
---again on exit — a result that arrives after the wait gave up belongs to nobody
---and must not write, clear 'modified' or release a lock.
---@param session AnsibleVaultEditSession
---@param path string
---@param bang boolean
---@return boolean ok
---@return string|nil err
local function write_session(session, path, bang)
  local buf = session.buf

  if path ~= session.write_name then
    -- `:saveas` adopts its argument as the buffer name before BufWriteCmd runs.
    -- This session still has one fixed encrypted target, so put the protected
    -- scratch identity back before refusing the redirected write. Otherwise one
    -- failed :saveas would strand the scratch under a name that can never save.
    if buffer.is_valid(buf) and vim.api.nvim_buf_get_name(buf) ~= session.write_name then
      local restored, restore_err = pcall(vim.api.nvim_buf_set_name, buf, session.write_name)
      if not restored then
        return false, "could not restore the protected buffer name: " .. tostring(restore_err)
      end
    end
    return false,
      string.format(
        "this buffer only writes to %s; :w {file} would write plaintext, so it is refused",
        session.write_name
      )
  end

  local operation
  if session.kind == "inline" then
    if session.quitting then
      return false,
        string.format(
          "%s is not saved: :w only updates the buffer it came from, so quitting now would lose it. "
            .. "Go to the edit with :buffer %d and use :w, then %s",
          session.value_name,
          buf,
          source_name(session) ~= "" and (":wqa to save " .. source_label(session) .. " and quit")
            or ":w {file} in the buffer it came from, which has no file name yet"
        )
    end
  end
  local source_ok, source_err = check_source(session)
  if not source_ok then
    return false, source_err
  end
  if session.kind == "inline" then
    operation = buffer.start_operation(session.source_buf, "edit_inline")
    if not operation then
      return false, "another vault operation is running on the buffer this value came from"
    end
  end

  local epoch = plaintext.start_write(session)
  if not epoch then
    if session.kind == "inline" then
      buffer.finish_operation(session.source_buf, operation)
    end
    return false, "this vault session is no longer active; nothing was written"
  end
  local content = buffer.bytes(buf)
  local content_tick = buffer.changedtick(buf)
  local done, ok, err = false, false, nil

  local function current()
    return plaintext.current(session, epoch)
  end

  local function settle(success, message)
    if not current() then
      return
    end
    done, ok, err = true, success, message
  end

  local handle
  local password_file, signature
  local function encrypt(creds)
    if not current() then
      return
    end

    -- For an inline value as well: `encrypt_string` refuses an empty one.
    handle = cli.run("encrypt", content, creds.args, function(success, output)
      if not current() then
        return
      end
      if not success then
        settle(false, "encryption failed, nothing was written: " .. output)
        return
      end
      if buffer.changedtick(buf) ~= content_tick then
        settle(false, "the protected buffer changed while it was being encrypted; nothing was written")
        return
      end
      if password_file and not fs.same_signature(signature, fs.signature(password_file)) then
        settle(false, "the vault password file changed during the write; check the file and retry")
        return
      end
      -- Ansible omits the literal ID "default" even when the original
      -- envelope explicitly named it. The label is header metadata only.
      if session.context.edit_plan and session.context.header_label == "default" then
        output = output:gsub("%$ANSIBLE_VAULT;1%.1;AES256([\r\n])", "$ANSIBLE_VAULT;1.2;AES256;default%1", 1)
      end
      settle(session.publish(session, output, bang))
    end, session.opts, creds)
  end

  ---An Edit save proves the password first: this one source, and no other, has to
  ---open the vault that is about to be replaced.
  local function verify(creds, source)
    local header = session.context.header_label
    local default_identity = creds.plan.default_identity
    -- With strict matching, the source has to carry the original label.
    local args = credentials.flags({ (header or default_identity) .. "@" .. source }, default_identity)
    handle = cli.run("decrypt", session.context.original, args, function(success, output)
      if not success then
        local reason = output:match("^ansible%-vault decrypt timed out")
          or "could not verify the original vault password"
        settle(false, reason .. "; nothing was written. Check the password or its source and retry")
        return
      end
      creds.args = credentials.write_flags(creds, { creds.encrypt_label .. "@" .. source })
      encrypt(creds)
    end, session.opts, creds)
  end

  local function loaded(creds)
    if not creds.verify then
      return encrypt(creds)
    end

    local last = #creds.loaded
    local _, source = ansible_cfg.split_vault_id(creds.loaded[last])
    if last > 1 and credentials.is_encrypted_file(source) then
      -- Checked together with the sources that open it, one of those could open
      -- the vault in its place. Get the password out and check that alone.
      local args = credentials.flags(vim.list_slice(creds.loaded, 1, last - 1), creds.plan.default_identity)
      handle = cli.run("decrypt", fs.read_file(source) or "", args, function(success, output)
        if not current() then
          return
        end
        local helper = success and credentials.store_password(creds.answers, output)
        if not helper then
          settle(false, "could not load the original vault password; check the password file or script and retry")
          return
        end
        verify(creds, helper)
      end, session.opts, creds)
      return
    end

    -- Ansible reads a password file once to check it and once to encrypt. A helper
    -- repeats the same answer.
    if creds.loaded[last] == creds.identities[#creds.identities] then
      password_file, signature = source, fs.signature(source)
      if not signature then
        settle(false, "cannot read the vault password file; check the file and retry")
        return
      end
    end
    verify(creds, source)
  end

  local sources = 0
  op.credentials(function(creds)
    if not creds then
      return settle(false, "the vault write could not start; nothing was written")
    end
    sources = #creds.identities
    op.load(creds, function(load_err)
      if not current() then
        return
      end
      if load_err then
        return settle(false, "nothing was written: " .. load_err)
      end
      loaded(creds)
    end)
  end, session.opts, session.context, session.kind == "create" and "encrypt" or "save")

  -- Every source, opening the password file, the check and the encryption can each
  -- be a child of its own.
  local finished, stopped = vim.wait(wait_budget() * (sources + 3), function()
    return done
  end, 20)

  -- Past this point nothing from this write may take effect, including a child
  -- that is still running and about to report.
  plaintext.invalidate(session, epoch)

  if session.kind == "inline" then
    buffer.finish_operation(session.source_buf, operation)
  end

  if not finished then
    if handle then
      pcall(function()
        handle:kill(15)
      end)
    end
    if stopped == -2 then -- CTRL-C
      return false, "the vault write was cancelled; nothing was written"
    end
    return false, "timed out waiting for the vault write to finish; nothing was written"
  end

  return ok, err
end

--- Opening a session -------------------------------------------------------

---Put the decrypted bytes into a scratch buffer.
---
---Reports failure rather than leaving an empty buffer behind that looks like an
---empty document: `:w` on one of those would encrypt nothing and replace the
---user's file with it.
---@param buf integer
---@param content string
---@return boolean ok
local function fill_plaintext(buf, content)
  local lines, eol, dos = buffer.content_to_lines(content)
  local ok = secure.set_plaintext_lines(buf, lines)
  if not ok then
    return false
  end

  pcall(function()
    vim.bo[buf].fileformat = dos and "dos" or "unix"
    vim.bo[buf].endofline = eol
    vim.bo[buf].modified = false
  end)
  return true
end

---Put a prepared buffer in front of the user, reporting whether that needed a
---window of its own. A window this plugin opened is one it also closes when the
---session ends, so which it was has to be remembered rather than guessed at from
---the layout later.
---@param buf integer
---@param preferred_win integer
---@param split boolean
---@return boolean shown
---@return integer|nil opened Window this call created, if it had to create one
local function show_buffer(buf, preferred_win, split)
  if not split and vim.api.nvim_win_is_valid(preferred_win) then
    if pcall(vim.api.nvim_win_set_buf, preferred_win, buf) then
      pcall(vim.api.nvim_set_current_win, preferred_win)
      return true, nil
    end
  end

  if not pcall(vim.cmd, "botright split") then
    return false, nil
  end

  local opened = vim.api.nvim_get_current_win()
  if not pcall(vim.api.nvim_win_set_buf, opened, buf) then
    -- Nothing was shown, so nothing may be left of the attempt either.
    pcall(vim.api.nvim_win_close, opened, true)
    return false, nil
  end
  return true, opened
end

---@param buf integer
local function discard_buffer(buf)
  plaintext.release(buf, "never")
  pcall(vim.api.nvim_buf_delete, buf, { force = true })
end

---Create and name a protected buffer without leaving failed attempts behind.
---
---Deliberately unlisted. Its `ansible-vault://` name ends in the file name it
---was decrypted from, so every statusline, tabline and bufferline that shows the
---tail renders it as the source file: two entries reading `vault.yml`, one of
---them ciphertext and one plaintext. A session buffer is not part of the user's
---buffer list anyway — it exists for one edit and is disposed when that edit is
---saved. `:ls!`, `<C-^>` and `:buffer {full-name}` still reach it, which is what
---makes an unsaved one recoverable after navigating its window away.
---@param name string
---@return integer|nil buf
---@return any err
local function named_buffer(name)
  local buf = secure.create_buffer(false, false)
  local named, err = pcall(vim.api.nvim_buf_set_name, buf, name)
  if not named then
    discard_buffer(buf)
    return nil, err
  end
  return buf, nil
end

---The buffer whose name is exactly `path`, if there is one.
---
---Deliberately not `bufnr()`: that treats its argument as a *pattern* and
---accepts a match anywhere in a buffer's name, so it answers a vault file's path
---with this session's own `ansible-vault://` scratch — which contains it — or
---with an unrelated `vault.yml.bak` that merely has it as a prefix.
---@param path string
---@return integer|nil
local function buffer_named(path)
  for _, buf in ipairs(vim.api.nvim_list_bufs()) do
    if vim.api.nvim_buf_get_name(buf) == path then
      return buf
    end
  end
  return nil
end

---Whether throwing a session buffer away loses nothing.
---@param buf integer
---@return boolean
local function disposable(buf)
  -- What `:q!` and `:bdelete` leave behind: the name, without the text.
  if not vim.api.nvim_buf_is_loaded(buf) then
    return true
  end

  -- `:edit!` ends the session and leaves an empty buffer. Whatever has been typed
  -- into it since is the user's, and 'modified' is no longer ours to rely on.
  local session = plaintext.get(buf)
  if not session then
    return vim.api.nvim_buf_line_count(buf) == 1 and vim.api.nvim_buf_get_lines(buf, 0, 1, false)[1] == ""
  end
  if vim.bo[buf].modified or session.retained or session.writing then
    return false
  end

  -- An inline Edit opened inside a whole-file one still has to write back here.
  for _, other in ipairs(vim.api.nvim_list_bufs()) do
    local inner = plaintext.get(other)
    if inner and inner.source_buf == buf then
      return false
    end
  end
  return true
end

---Open the ciphertext file a finished session hands the user back to.
---@param path string
---@return integer|nil buf
---@return string|nil err
local function load_target_buffer(path)
  local existing = buffer_named(path)
  if existing and vim.bo[existing].modified then
    return nil, path .. " is open with unsaved changes"
  end

  local added, buf = pcall(vim.fn.bufadd, path)
  if not added or type(buf) ~= "number" or buf <= 0 then
    return nil, "could not open " .. path
  end

  -- `bufadd()` makes an *unlisted* buffer, and this one becomes the buffer the
  -- user is working in. Left unlisted, their own file is a dead end: `:ls` does
  -- not mention it and `:bnext` cannot come back to it once they navigate away.
  -- Set before loading, so `BufAdd` arrives ahead of `BufReadPre`/`BufReadPost`
  -- the way it does for `:edit`, rather than after everything else.
  pcall(function()
    vim.bo[buf].buflisted = true
  end)

  if not vim.api.nvim_buf_is_loaded(buf) then
    local loaded, load_err = pcall(vim.fn.bufload, buf)
    if not loaded then
      return nil, "could not read " .. path .. ": " .. tostring(load_err)
    end
  elseif existing then
    local refreshed, refresh_err = pcall(vim.api.nvim_buf_call, buf, function()
      vim.cmd("edit!")
    end)
    if not refreshed then
      return nil, "could not refresh " .. path .. ": " .. tostring(refresh_err)
    end
  end
  if not buffer.is_valid(buf) then
    return nil, "could not open " .. path
  end

  return buf, nil
end

---@param session AnsibleVaultEditSession
---@return integer|nil buf
---@return string|nil err
local function return_buffer(session)
  if session.return_buf and buffer.is_valid(session.return_buf) then
    return session.return_buf, nil
  end
  if session.kind == "inline" then
    return nil, "the source buffer is no longer available; the protected buffer remains available for recovery"
  end
  return load_target_buffer(session.target)
end

---@param buf integer
---@return integer[] wins
local function windows_showing(buf)
  local wins = {}
  for _, win in ipairs(vim.fn.win_findbuf(buf)) do
    if vim.api.nvim_win_is_valid(win) then
      table.insert(wins, win)
    end
  end
  return wins
end

---Queue the privacy-sensitive teardown only after BufWriteCmd has returned.
---
---`:wq` and `:x` may close their window before scheduled work runs, so cleanup
---must not revive that window or navigate another one. A normal `:w` still has
---its writing window, which is the safe signal to replace the scratch visibly.
---@param session AnsibleVaultEditSession
---@param write_win integer|nil
local function finish_successful_write(session, write_win)
  local scratch = session.buf
  local tick = buffer.changedtick(scratch)
  local epoch = session.epoch
  local original_bufhidden = vim.bo[scratch].bufhidden

  -- A successful :wq/:x must get through its quit phase before the scheduled
  -- cleanup runs. With 'hidden' off, its normal close would unload the scratch
  -- in between, losing the chance to preserve it if (notably for inline Edit)
  -- the only ciphertext destination disappears in that same gap. Hide it just
  -- long enough for the deferred finalizer; all retained recovery buffers put
  -- their original close behaviour back.
  vim.bo[scratch].bufhidden = "hide"

  local function retain_scratch(message)
    if buffer.is_valid(scratch) and plaintext.current(session, epoch) then
      vim.bo[scratch].bufhidden = original_bufhidden
      session.retained = true
    end
    vim.notify(message, vim.log.levels.WARN)
  end

  vim.schedule(function()
    if not buffer.is_valid(scratch) then
      return
    end

    if not plaintext.current(session, epoch) then
      -- An explicit unload can still beat this callback. An unloaded buffer with
      -- its original URI cannot contain newer edits or have been repurposed, so
      -- wipe it. A loaded or renamed buffer may have been re-read or reused; do
      -- not touch it or a newer session.
      if not vim.api.nvim_buf_is_loaded(scratch) and vim.api.nvim_buf_get_name(scratch) == session.write_name then
        discard_buffer(scratch)
      end
      return
    end

    if buffer.changedtick(scratch) ~= tick or vim.bo[scratch].modified then
      retain_scratch(
        "Vault content was saved, but the protected buffer changed before it could be closed; it remains open"
      )
      return
    end

    local write_win_shows_scratch = write_win
      and vim.api.nvim_win_is_valid(write_win)
      and vim.api.nvim_win_get_buf(write_win) == scratch
    local wins = windows_showing(scratch)

    -- A normal :w leaves at least the writing window visible. :wq/:x normally
    -- leaves none, but another split may still show the same plaintext scratch.
    -- A successful protected save ends that session in every case, so route every
    -- surviving view to the safe destination before wiping it.
    if #wins == 0 then
      -- Inline publishing exists only in the source buffer. If an autocmd
      -- deletes that buffer after publication but before this deferred cleanup,
      -- there is no durable ciphertext destination to recover from. Retain the
      -- hardened scratch rather than turn that narrow race into data loss.
      if session.kind == "inline" then
        local destination, destination_err = return_buffer(session)
        if not destination then
          retain_scratch("Vault content was saved, but " .. tostring(destination_err))
          return
        end
      end
      discard_buffer(scratch)
      return
    end

    local destination, destination_err = return_buffer(session)
    if not destination then
      retain_scratch("Vault content was saved, but " .. tostring(destination_err))
      return
    end

    -- A window this session split open for itself goes away with the session.
    -- Leaving it behind showing the destination is the leftover an inline edit
    -- is most often confused by: a split that now duplicates the window it was
    -- split from. Windows the *user* opened on the same plaintext are theirs, so
    -- those are routed to the destination instead of closed — and so is the
    -- session's own window when it is the last one, because saving a value is no
    -- reason to quit Neovim.
    local closed_own = false
    for _, win in ipairs(wins) do
      if win == session.opened_win and #vim.api.nvim_list_wins() > 1 then
        closed_own = pcall(vim.api.nvim_win_close, win, false) or closed_own
      end
      if vim.api.nvim_win_is_valid(win) then
        pcall(vim.api.nvim_win_set_buf, win, destination)
      end
    end

    -- The window that wrote is where the user is, so it keeps the cursor when it
    -- survives. When it was this session's own window, the window it was split
    -- from is where the user was before, and where the re-encrypted value now is.
    if write_win_shows_scratch and vim.api.nvim_win_is_valid(write_win) then
      pcall(vim.api.nvim_set_current_win, write_win)
    elseif closed_own and session.origin_win and vim.api.nvim_win_is_valid(session.origin_win) then
      pcall(vim.api.nvim_set_current_win, session.origin_win)
    end
    discard_buffer(scratch)
  end)
end

---Notice when an inline session's write is part of quitting Neovim.
---
---`:wqa` and `:xa` write each buffer once, in order, and then quit without
---looking back. The source buffer comes before the scratch, so it has already
---been passed over when the scratch puts new ciphertext into it, and Neovim would
---exit with the only copy of that ciphertext unsaved. `ExitPre` arrives before
---the first of those writes. A quit that did not happen is over once Neovim
---waits for the user again; a timer or `vim.schedule` would not do, because
---another buffer's write can run the event loop halfway through the quit.
---@param session AnsibleVaultEditSession
local function watch_quit(session)
  table.insert(
    session.autocmds,
    vim.api.nvim_create_autocmd("ExitPre", {
      desc = "Keep Neovim open while an inline vault value would be lost",
      callback = function()
        session.quitting = true
        vim.api.nvim_create_autocmd({ "SafeState", "CmdlineEnter" }, {
          once = true,
          desc = "The quit was refused, so inline vault values can be written again",
          callback = function()
            session.quitting = false
          end,
        })
      end,
    })
  )
end

---Stop tracking an inline value when its source is unloaded or read again.
---
---A reload keeps the mark on its old line, whatever the file now has there. Not a
---buffer-local autocommand: a buffer loses those when `:w {file}` first names it.
---@param session AnsibleVaultEditSession
local function watch_source(session)
  table.insert(
    session.autocmds,
    vim.api.nvim_create_autocmd({ "BufReadPre", "BufUnload" }, {
      desc = "Stop tracking an edited vault value in a buffer being replaced",
      callback = function(event)
        if event.buf == session.source_buf then
          untrack_block(session)
          session.source_name = source_name(session)
        end
      end,
    })
  )
end

---Discard an unchanged session that no window shows.
---
---Otherwise the decrypted content would stay loaded in a buffer nothing lists.
---@param session AnsibleVaultEditSession
local function discard_unused(session)
  local buf = session.buf
  if
    buffer.is_valid(buf)
    and vim.api.nvim_buf_get_name(buf) == session.write_name
    and #windows_showing(buf) == 0
    and disposable(buf)
  then
    discard_buffer(buf)
  end
end

---Discard an unchanged session once its last window is closed.
---
---Scheduled because the window is still there when `WinClosed` runs, and because
---a finishing `:wq` has to dispose of the buffer its own way first.
---@param session AnsibleVaultEditSession
local function watch_close(session)
  table.insert(
    session.autocmds,
    vim.api.nvim_create_autocmd("WinClosed", {
      buffer = session.buf,
      desc = "Discard an unchanged vault buffer with its last window",
      callback = vim.schedule_wrap(function()
        discard_unused(session)
      end),
    })
  )
end

---Let go of the source of an inline session that is over.
---@param session AnsibleVaultEditSession
local function release_source(session)
  untrack_block(session)
  -- A whole-file Edit may have been kept only so that this value could be saved.
  vim.schedule(function()
    local outer = plaintext.get(session.source_buf)
    if outer then
      discard_unused(outer)
    end
  end)
end

---Whether a session is editing this very block, rather than a copy of it.
---
---Answers no when it cannot tell. Taking a copy for the original would put the
---user in the wrong value without a word, while a wrong no only opens it again.
---@param session AnsibleVaultEditSession
---@param source integer
---@param block table From `inline.resolve_scope`
---@return boolean
local function edits_block(session, source, block)
  if not vim.deep_equal(session.block_lines, block.lines) then
    return false
  end

  if session.source_buf == source then
    local row = tracked_row(session)
    if row then
      return row == block.start_row
    end
  elseif
    buffer.is_valid(session.source_buf)
    or session.source_name == ""
    or session.source_name ~= vim.api.nvim_buf_get_name(source)
  then
    return false
  end

  -- The position is lost, to a reload for example. Ciphertext is salted, so the
  -- only copy then and the only copy now are the same value.
  return session.only_copy and count_copies(source, block.lines) == 1
end

---The buffer in which this block is already being edited, connected to it again if
---the source it was opened from is gone or was read again.
---@param source integer
---@param block table From `inline.resolve_scope`
---@return integer|nil
local function block_editor(source, block)
  for _, buf in ipairs(vim.api.nvim_list_bufs()) do
    local session = plaintext.get(buf)
    if
      session
      and session.kind == "inline"
      -- Renamed is how an edit that could not be saved is put aside.
      and vim.api.nvim_buf_get_name(buf) == session.write_name
      and edits_block(session, source, block)
    then
      if session.source_buf ~= source or not tracked_row(session) then
        track_block(session, source, block.start_row)
      end
      return buf
    end
  end
  return nil
end

---A name for an inline edit. Values under different parents can share a key, and
---list items have none, so the name may need a number.
---@param base string
---@return string
local function free_name(base)
  local name, count = base, 1
  local buf = buffer_named(name)
  while buf do
    if not plaintext.get(buf) and disposable(buf) then
      discard_buffer(buf)
      break
    end
    count = count + 1
    name = base .. "-" .. count
    buf = buffer_named(name)
  end
  return name
end

---Show a session's buffer, remembering which window that opened.
---@param session AnsibleVaultEditSession
---@param win integer
---@param split boolean
---@return boolean shown
local function show_session(session, win, split)
  local shown, opened = show_buffer(session.buf, win, split)
  session.opened_win = opened
  session.origin_win = opened and vim.api.nvim_win_is_valid(win) and win or nil
  return shown
end

---Answer a repeated command with the session it already opened.
---
---One target has one session, so running the command again is how a user gets
---back to an edit whose window is gone. A buffer nobody is looking at and nobody
---changed is not worth going back to: it is discarded, and the caller opens a
---fresh one from the current ciphertext.
---@param buf integer|nil The buffer that session would have
---@param label string What the user would call the target
---@param split boolean
---@return boolean handled Whether there is nothing left for the caller to open
local function resume_session(buf, label, split)
  if not buf then
    return false
  end

  local session = plaintext.get(buf)
  local wins = windows_showing(buf)
  if (#wins == 0 or not session) and disposable(buf) then
    discard_buffer(buf)
    return false
  end

  if not session then
    vim.notify(
      string.format(
        "%s cannot be opened: buffer %d has its name and holds text that is no longer protected. "
          .. "Keep what you need from it, then use :bdelete! %d",
        label,
        buf,
        buf
      ),
      vim.log.levels.ERROR
    )
    return true
  end

  local shown
  if #wins > 0 then
    local here = vim.fn.bufwinid(buf)
    shown = pcall(vim.api.nvim_set_current_win, here ~= -1 and here or wins[1])
  else
    shown = show_session(session, vim.api.nvim_get_current_win(), split)
  end
  if not shown then
    vim.notify(
      string.format("%s is already open in buffer %d, which could not be shown", label, buf),
      vim.log.levels.ERROR
    )
    return true
  end

  local state = vim.bo[buf].modified and " has unsaved changes here; :bdelete! discards them" or " is already open here"
  vim.notify(label .. state, vim.log.levels.INFO)
  return true
end

---Register the shared writer before exposing a prepared buffer to the user.
---@param session AnsibleVaultEditSession
---@param win integer
---@param split boolean
---@param start_row? integer 1-based line of the block, for an inline value
---@return boolean opened
---@return "secure"|"show"|nil failure
local function open_session(session, win, split, start_row)
  session.write = write_session
  session.on_write_success = finish_successful_write
  session.on_release = start_row and release_source or nil
  local secured = plaintext.manage(session)
  if secured and session.filetype then
    -- Only now that 'buftype' says this is not an ordinary file. Neovim decides
    -- whether to attach a language server while `FileType` runs, and one that
    -- attaches is sent the whole buffer.
    vim.bo[session.buf].filetype = session.filetype
    -- The user's own settings for the filetype ran as well, and any of them may
    -- have turned the swap file back on.
    secured = plaintext.manage(session)
  end
  if not secured then
    discard_buffer(session.buf)
    return false, "secure"
  end
  watch_close(session)
  if start_row then
    watch_quit(session)
    watch_source(session)
    track_block(session, session.source_buf, start_row)
  end
  if not show_session(session, win, split) then
    discard_buffer(session.buf)
    return false, "show"
  end
  return true, nil
end

---Expand only the leading current-file reference. The suffix can contain
---wildcards, backticks or even a substitution expression and stays literal.
-- Stop where :edit stops consuming modifiers, even if another colon follows.
local CURRENT_FILE = vim.regex([[^%\%(:p\)\?\%(:[.~]\)*\%(:h\)*\%(:t\)\?\%(:[er]\)*]])
local FILE_KEYWORD = vim.regex([[^\%(#\d*\|<cfile>\)\%(:[p~.htre]\)*$]])

---@param name string
---@return string|nil
function M.expand_current(name)
  local _, last = CURRENT_FILE:match_str(name)
  if last then
    local path = vim.fn.expand(name:sub(1, last))
    if path == "~" or vim.startswith(path, "~/") then
      path = vim.uv.os_homedir() .. path:sub(2)
    end
    return path ~= "" and path .. name:sub(last + 1) or ""
  end
end

---The absolute path a `:VaultCreate` argument names.
---@param name string
---@return string
local function create_target(name)
  if FILE_KEYWORD:match_str(name) then
    local path = vim.fn.expand(name)
    return path ~= "" and vim.fn.fnamemodify(path, ":p") or ""
  end
  local path = M.expand_current(name)
  if path then
    return path ~= "" and fs.absolute(path) or ""
  end
  return credentials.expand_path(name)
end

---Refuse a command whose buffer could not be saved, before asking or opening.
---
---The save uses the options captured now, so a later `setup()` cannot supply a
---missing label or source.
---@param command string
---@param opts table
---@param context table
---@return boolean refused
local function refuse_unsavable(command, opts, context)
  local plan, err = credentials.plan(opts.snapshot, context)
  if not err then
    err = select(2, credentials.choose(opts.snapshot, plan, context))
  end
  if not err then
    return false
  end
  if plan.cfg.ignored then
    vim.notify(plan.cfg.ignored, vim.log.levels.WARN)
  end
  vim.notify(command .. ": " .. err, vim.log.levels.ERROR)
  return true
end

---The settings a session keeps for its saves, whatever `setup()` says by then.
---
---After `:cd` a relative path would hand the plaintext to another program, or
---encrypt it with another password. So the paths are settled now, and so is what
---Ansible's environment variables and configuration say.
---@param opts? table
---@param context { file_path?: string }
---@return table|nil snapshot nil once the failure is reported
local function session_settings(opts, context)
  local executable, err = cli.executable(opts)
  if not executable then
    vim.notify(err, vim.log.levels.ERROR)
    return nil
  end
  local snapshot = vim.deepcopy(config.effective(opts))
  snapshot.password_files, snapshot.vault_ids = credentials.sources(snapshot)
  snapshot.ansible_vault_path, snapshot.settled = executable, true
  snapshot.cfg = ansible_cfg.resolve(context.file_path)
  return snapshot
end

---Create a new vault file.
---
---Nothing is created on disk until the first `:w`, and that write is ciphertext.
---A buffer already visiting the path is left alone rather than emptied: the point
---is a new file, not a blank slate over someone's work. Running the command again
---goes back to that buffer and saves it with the new command's settings.
---@param opts table
function M.create(opts)
  local name = opts and opts.positionals and opts.positionals[1]
  local path = config.is_nonempty_string(name) and create_target(name) or ""
  if path == "" then
    vim.notify("VaultCreate requires a file path", vim.log.levels.ERROR)
    return
  end

  local signature, target_err = fs.signature(path)
  if target_err then
    vim.notify("VaultCreate: " .. target_err, vim.log.levels.ERROR)
    return
  end
  if signature and not opts.bang then
    vim.notify("File already exists (use :VaultCreate! to overwrite): " .. path, vim.log.levels.ERROR)
    return
  end

  local dir = vim.fn.fnamemodify(path, ":h")
  local dir_stat = vim.uv.fs_stat(dir)
  -- Still relative means Neovim's working directory is gone, though `.` can be
  -- looked up as long as something is in it.
  if path:sub(1, 1) ~= "/" or not dir_stat or dir_stat.type ~= "directory" then
    vim.notify("Directory does not exist: " .. dir, vim.log.levels.ERROR)
    return
  end

  -- `:bdelete` leaves an unloaded, unlisted buffer behind. The user closed that
  -- file, so its name is free again.
  if vim.fn.bufloaded(path) == 1 or vim.fn.buflisted(path) == 1 then
    vim.notify(path .. " is already open; write or close that buffer first", vim.log.levels.ERROR)
    return
  end

  -- Before going back to an open buffer as well: a command that cannot be saved
  -- must not replace the settings of one that can.
  local context = { file_path = path }
  local snapshot = session_settings(opts, context)
  if not snapshot then
    return
  end
  opts = { snapshot = snapshot }
  if refuse_unsavable("VaultCreate", opts, context) then
    return
  end

  local scratch_name = SCHEME .. path
  if resume_session(buffer_named(scratch_name), path, false) then
    local session = plaintext.get(buffer_named(scratch_name))
    if session and session.kind == "create" then
      session.opts, session.context = opts, context
    end
    return
  end

  local buf, name_err = named_buffer(scratch_name)
  if not buf then
    vim.notify("VaultCreate: " .. tostring(name_err), vim.log.levels.ERROR)
    return
  end

  local opened, failure = open_session({
    buf = buf,
    kind = "create",
    filetype = vim.filetype.match({ filename = path }) or "",
    publish = publish_file,
    write_name = scratch_name,
    target = path,
    signature = signature,
    opts = opts,
    context = context,
  }, vim.api.nvim_get_current_win(), false)

  if not opened then
    if failure == "secure" then
      vim.notify("VaultCreate: the new buffer could not be secured; nothing was opened", vim.log.levels.ERROR)
    else
      vim.notify("Failed to open a buffer for " .. path, vim.log.levels.ERROR)
    end
    return
  end

  vim.notify("New vault buffer. :w encrypts and creates " .. path, vim.log.levels.INFO)
end

---Ansible does not report which password opened a vault. Add one source at a time,
---in the order Ansible needs for encrypted password files, and stop at the first
---that works. Only its name is kept, never the password.
---@param source integer Buffer the vault is in; once it is closed, no other source is tried
---@param input string
---@param opts table
---@param context table
---@param creds AnsibleVaultCredentials
---@param callback fun(success: boolean, output: string)
local function decrypt_edit(source, input, opts, context, creds, callback)
  local loaded, skipped = {}, nil

  local function closed()
    if vim.api.nvim_buf_is_loaded(source) then
      return false
    end
    vim.notify("Target buffer no longer exists", vim.log.levels.WARN)
    return true
  end

  local function attempt(index, reason)
    if index > #creds.identities then
      return callback(false, skipped and cli.load_error(skipped) or reason)
    end
    if closed() then
      return
    end
    cli.load_identity(creds.identities[index], creds, function(identity)
      if closed() then
        return
      end
      if not identity then
        skipped = creds.identities[index]
        return attempt(index + 1, reason)
      end
      table.insert(loaded, identity)
      cli.run(
        "decrypt",
        input,
        credentials.flags(loaded, creds.plan.default_identity),
        function(success, output, interrupted)
          if interrupted then
            return callback(false, output)
          end
          if not success then
            return attempt(index + 1, output)
          end
          if skipped then
            vim.notify(cli.load_error(skipped), vim.log.levels.WARN)
          end
          context.original = input
          if not opts.snapshot.encrypt_vault_id then
            context.edit_plan = credentials.keep_source(creds.plan, creds.identities, index, context.header_label)
          end
          callback(true, output)
        end,
        opts,
        creds
      )
    end)
  end

  attempt(1)
end

local function edit_options(opts, context)
  local snapshot = session_settings(opts, context)
  if not snapshot then
    return nil
  end
  snapshot.encrypt_vault_id = opts and opts.overrides and opts.overrides.encrypt_vault_id
  return { snapshot = snapshot }
end

---Edit a whole encrypted file in a protected scratch buffer.
---@param source integer
---@param opts? table
function M.edit_file(source, opts)
  if vim.bo[source].modified then
    vim.notify("Write or discard changes before VaultEdit", vim.log.levels.ERROR)
    return
  end

  local file = vim.api.nvim_buf_get_name(source)
  if file == "" then
    vim.notify("VaultEdit requires a file-backed buffer", vim.log.levels.ERROR)
    return
  end

  local scratch_name = SCHEME .. file
  local function resume()
    local open = buffer_named(scratch_name)
    local session = plaintext.get(open)
    -- Every save compares what the source holds, so this buffer will do as well as
    -- the one that is gone.
    if session and session.kind == "file" and not buffer.is_valid(session.source_buf) then
      session.source_buf = source
    end
    return resume_session(open, file, false)
  end
  if resume() then
    return
  end

  local existing, stale, target_err = buffer.file_state(source)
  if target_err then
    vim.notify("VaultEdit: " .. target_err, vim.log.levels.ERROR)
    return
  end
  if stale then
    vim.notify(
      string.format("VaultEdit: %s %s on disk since it was read; reload it with :edit first", file, stale),
      vim.log.levels.ERROR
    )
    return
  end

  local win = vim.api.nvim_get_current_win()
  local filetype = vim.bo[source].filetype
  -- Taken before any question: a timer can put plaintext in the buffer during one,
  -- and Ansible quotes what it cannot decrypt in its error.
  local tick, content = buffer.changedtick(source), buffer.content(source)
  local context = buffer.capture_context(source)

  opts = edit_options(opts, context)
  if not opts then
    return
  end
  if opts.snapshot.encrypt_vault_id and refuse_unsavable("VaultEdit", opts, context) then
    return
  end
  op.credentials(function(creds)
    if not creds then
      return
    end
    if not buffer.is_valid(source) then
      vim.notify("Target buffer no longer exists", vim.log.levels.WARN)
      return
    end

    decrypt_edit(source, content, opts, context, creds, function(success, output)
      if not success then
        vim.notify("Decryption failed: " .. output, vim.log.levels.ERROR)
        return
      end
      if not buffer.is_valid(source) then
        vim.notify("Target buffer no longer exists", vim.log.levels.WARN)
        return
      end
      if vim.api.nvim_buf_get_name(source) ~= file then
        vim.notify("The buffer was renamed before VaultEdit opened; the edit was cancelled", vim.log.levels.ERROR)
        return
      end
      if buffer.changedtick(source) ~= tick or vim.bo[source].modified then
        vim.notify("The buffer changed before VaultEdit opened; the edit was cancelled", vim.log.levels.ERROR)
        return
      end
      local signature, conflict, late_err = buffer.file_state(source)
      if existing and not signature then
        vim.notify(
          (late_err or file .. " was deleted before VaultEdit opened") .. "; the edit was cancelled",
          vim.log.levels.ERROR
        )
        return
      end
      if conflict then
        vim.notify(
          file .. " changed on disk before VaultEdit opened; the edit was cancelled; reload it with :edit first",
          vim.log.levels.ERROR
        )
        return
      end
      if resume() then
        return
      end

      local buf = named_buffer(scratch_name)
      if not buf then
        vim.notify("VaultEdit: buffer name conflict for " .. scratch_name, vim.log.levels.ERROR)
        return
      end

      -- Hardened before the decrypted lines land, not after: `fill_plaintext`
      -- refuses to write them into a buffer it could not secure.
      if not fill_plaintext(buf, output) then
        discard_buffer(buf)
        vim.notify("VaultEdit: the decrypted content could not be put in a buffer", vim.log.levels.ERROR)
        return
      end
      -- Neovim then asks for a `!`, as it would for the file itself.
      vim.bo[buf].readonly = buffer.is_readonly(source)

      local opened, failure = open_session({
        buf = buf,
        kind = "file",
        filetype = filetype,
        publish = publish_file,
        write_name = scratch_name,
        target = file,
        signature = signature,
        source_buf = source,
        opts = opts,
        context = context,
      }, win, false)

      if not opened then
        if failure == "secure" then
          vim.notify("VaultEdit: the scratch buffer could not be secured; nothing was opened", vim.log.levels.ERROR)
        else
          vim.notify("Failed to open the VaultEdit buffer", vim.log.levels.ERROR)
        end
        return
      end

      vim.notify("Editing decrypted content. :w encrypts and saves " .. file, vim.log.levels.INFO)
    end)
  end, opts, context, "edit")
end

---Edit one inline `!vault` value in a protected scratch buffer.
---
---The source buffer may have unsaved changes, and more can follow while the value
---is open; they are kept exactly as they are.
---@param source integer
---@param block table From `inline.resolve_scope`
---@param opts? table
function M.edit_inline(source, block, opts)
  local parsed = block.parsed

  -- A list item has no key.
  local value_name = parsed.var_name or "the value"
  local name = vim.api.nvim_buf_get_name(source)
  if resume_session(block_editor(source, block), value_name, true) then
    return
  end

  local win = vim.api.nvim_get_current_win()
  local tick = buffer.changedtick(source)
  local context = buffer.capture_context(source)
  context.header_label = parsed.header.label

  opts = edit_options(opts, context)
  if not opts then
    return
  end
  if opts.snapshot.encrypt_vault_id and refuse_unsavable("VaultEdit", opts, context) then
    return
  end
  op.credentials(function(creds)
    if not creds then
      return
    end
    if not buffer.is_valid(source) then
      vim.notify("Target buffer no longer exists", vim.log.levels.WARN)
      return
    end

    decrypt_edit(source, parsed.vault_content, opts, context, creds, function(success, output)
      if not success then
        vim.notify("Decryption failed: " .. output, vim.log.levels.ERROR)
        return
      end
      if not buffer.is_valid(source) or buffer.changedtick(source) ~= tick then
        vim.notify("The buffer changed before VaultEdit opened; the edit was cancelled", vim.log.levels.ERROR)
        return
      end

      if resume_session(block_editor(source, block), value_name, true) then
        return
      end

      local scratch_name = free_name(SCHEME .. (name ~= "" and name or "buffer") .. "#" .. (parsed.var_name or "value"))
      local buf = named_buffer(scratch_name)
      if not buf then
        vim.notify("VaultEdit: buffer name conflict for " .. scratch_name, vim.log.levels.ERROR)
        return
      end

      -- The decrypted bytes are the value, trailing newline and all: 'endofline'
      -- carries whether there was one, so saving reproduces it exactly.
      if not fill_plaintext(buf, output) then
        discard_buffer(buf)
        vim.notify("VaultEdit: the decrypted value could not be put in a buffer", vim.log.levels.ERROR)
        return
      end

      local session = {
        buf = buf,
        kind = "inline",
        publish = publish_inline,
        write_name = scratch_name,
        source_buf = source,
        source_name = name,
        source_signature = fs.signature(name),
        block_lines = vim.deepcopy(block.lines),
        parsed = parsed,
        value_name = value_name,
        opts = opts,
        context = context,
      }
      local opened, failure = open_session(session, win, true, block.start_row)

      if not opened then
        if failure == "secure" then
          vim.notify("VaultEdit: the scratch buffer could not be secured; nothing was opened", vim.log.levels.ERROR)
        else
          vim.notify("Failed to open the VaultEdit buffer", vim.log.levels.ERROR)
        end
        return
      end

      vim.notify(
        string.format(
          "Editing %s. :w encrypts it back into %s, which you then save.",
          value_name,
          source_label(session)
        ),
        vim.log.levels.INFO
      )
    end)
  end, opts, context, "edit")
end

return M
