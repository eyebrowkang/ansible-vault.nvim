---Buffer identity, the re-entrancy lock, and getting content in and out safely.
---
---Two things here are easy to get wrong and are therefore centralised.
---
---`replace_lines` hardens the buffer *before* plaintext enters it. Resetting
---`'swapfile'` deletes any swap file that already exists, so doing it afterwards
---is too late — see `secure.lua`.
---
---`capture_context` reads the vault header while the buffer still holds
---ciphertext. Once decrypted there is nothing left to recover the vault id label
---from, and re-encrypting without it rewrites the file as format 1.1, silently
---dropping the label. That ordering is a correctness requirement, which is why
---this is named for what it does rather than looking like a plain getter.
local M = {}

local ansible_cfg = require("ansible-vault.ansible_cfg")
local credentials = require("ansible-vault.credentials")
local fs = require("ansible-vault.fs")
local secure = require("ansible-vault.secure")
local yaml = require("ansible-vault.yaml")

---@param buf? integer
---@return integer
function M.normalize(buf)
  return buf or vim.api.nvim_get_current_buf()
end

---@param buf? integer
---@return boolean
function M.is_valid(buf)
  return type(buf) == "number" and vim.api.nvim_buf_is_valid(buf)
end

---@param buf integer
---@return integer
function M.changedtick(buf)
  return vim.b[buf].changedtick or 0
end

---Whether Neovim would want a `!` before it overwrites a buffer's file.
---@param buf integer
---@return boolean
function M.is_readonly(buf)
  local name = vim.api.nvim_buf_get_name(buf)
  return vim.bo[buf].readonly or vim.uv.fs_stat(name) ~= nil and not vim.uv.fs_access(name, "W")
end

---@param buf integer
---@return string
function M.content(buf)
  return table.concat(vim.api.nvim_buf_get_lines(buf, 0, -1, false), "\n")
end

---The bytes a buffer stands for, as this plugin would write them.
---
---'fileformat' and 'endofline' are part of the content, not presentation: a value
---decrypted without a trailing newline has to be written back without one, and a
---file read as `dos` has to keep its CRLFs. Reproducing them here is what makes a
---decrypt/write round trip byte-for-byte.
---@param buf integer
---@return string
function M.bytes(buf)
  local eol = ({ dos = "\r\n", mac = "\r" })[vim.bo[buf].fileformat] or "\n"
  local lines = vim.api.nvim_buf_get_lines(buf, 0, -1, false)
  return table.concat(lines, eol) .. (vim.bo[buf].endofline and eol or "")
end

---The bytes Neovim would write for a buffer, in its 'fileencoding'.
---
---What cannot be converted back is refused, and so are UTF-16 and UTF-32: `iconv`
---does not agree with Neovim on their byte order and BOM.
---@param buf integer
---@return string|nil bytes
---@return string|nil err
function M.encoded_bytes(buf)
  local data, encoding = M.bytes(buf), vim.bo[buf].fileencoding
  if encoding == "" or encoding == "utf-8" then
    return (vim.bo[buf].bomb and "\239\187\191" or "") .. data
  end
  local encoded = not encoding:find("^u[ct][sf]") and vim.iconv(data, "utf-8", encoding)
  if encoded and vim.iconv(encoded, encoding, "utf-8") == data then
    return encoded
  end
  return nil,
    string.format(
      "this text cannot be converted to %s; use :setlocal fileencoding=utf-8 nobomb to make it UTF-8",
      encoding
    )
end

---What the file of each buffer was when Neovim last read or wrote it: a digest of
---its text, its signature, or both. The file is unchanged if either still matches.
---
---Neovim keeps a record like this for its own check before a write, but a decrypted
---buffer is not written by Neovim, and nothing lets a plugin read that record.
---@type table<integer, { name: string, digest?: string, signature?: table, reading?: boolean }>
local seen = {}

---Copying the text of a large buffer would be noticed each time one is opened.
local MAX_DIGEST_SIZE = 1024 * 1024

---@param buf integer
---@return boolean
local function is_small(buf)
  return vim.api.nvim_buf_get_offset(buf, vim.api.nvim_buf_line_count(buf)) <= MAX_DIGEST_SIZE
end

---@param data string
---@return string
local function digest(data)
  -- With 'fixendofline' a save adds a final newline that the buffer does not show.
  if data:sub(-1) ~= "\n" then
    data = data .. (data:find("\r\n", 1, true) and "\r\n" or "\n")
  end
  return vim.fn.sha256(data)
end

---Remember the file a buffer was just read from or written to.
---
---The digest is of the buffer's text, not of the file: by now a hook such as a
---formatter may have written the file again. It also tells a file that was only
---touched from one that changed. The signature is for what cannot be compared as
---text, and for files without a vault, which are not worth a digest.
---
---After a read, a hook may have changed the text instead. The digest is then of the
---file, as long as that is still the one that was read.
---@param buf integer
---@param signature? table
---@param reading? boolean
function M.remember_file(buf, signature, reading)
  local name = vim.api.nvim_buf_get_name(buf)
  local text = is_small(buf) and M.bytes(buf) or ""
  local has_vault = text:find("$ANSIBLE_VAULT;", 1, true)
  if reading and has_vault then
    local now, _, data = fs.snapshot(name)
    if data and fs.same_signature(signature, now) then
      seen[buf] = { name = name, digest = digest(data), signature = signature }
      return
    end
  end
  -- A hook changed the text already, so it is no longer what the file has.
  if vim.bo[buf].modified then
    return
  end

  local encoding = vim.bo[buf].fileencoding
  local comparable = has_vault and (encoding == "" or encoding == "utf-8") and not vim.bo[buf].bomb
  if comparable or signature then
    seen[buf] = { name = name, digest = comparable and digest(text) or nil, signature = signature }
  end
end

local group = vim.api.nvim_create_augroup("ansible_vault_seen_files", { clear = true })
vim.api.nvim_create_autocmd("BufReadPre", {
  group = group,
  desc = "Remember the file an Ansible Vault command may find changed",
  callback = function(event)
    local name = vim.api.nvim_buf_get_name(event.buf)
    seen[event.buf] = { name = name, signature = fs.signature(name), reading = true }
  end,
})
vim.api.nvim_create_autocmd("BufReadPost", {
  group = group,
  desc = "Remember the file an Ansible Vault command may find changed",
  callback = function(event)
    -- Plugins repeat this event for buffers that are already open. Only a real
    -- read has `BufReadPre` before it.
    local known = seen[event.buf]
    if not known or known.reading then
      M.remember_file(event.buf, known and known.signature, true)
    end
  end,
})
vim.api.nvim_create_autocmd("BufWritePost", {
  group = group,
  desc = "Remember the file an Ansible Vault command may find changed",
  callback = function(event)
    -- `:w {other}` says nothing about the buffer's own file. That file can still
    -- go by two names here, when it was opened through a link to its directory.
    local written, own = fs.signature(event.match), fs.signature(vim.api.nvim_buf_get_name(event.buf))
    if not written or not own or written.path ~= own.path then
      return
    end
    secure.remove_stale_undo_file(event.buf)
    M.remember_file(event.buf, written)
    -- A hook may have changed the file since the write. Not so for a read, where
    -- the signature is from before it.
    local known = seen[event.buf]
    if known and known.digest then
      known.signature = nil
    end
  end,
})
vim.api.nvim_create_autocmd("BufWipeout", {
  group = group,
  desc = "Forget the file of a buffer that is gone",
  callback = function(event)
    seen[event.buf] = nil
  end,
})

---Snapshot a buffer's file, and tell whether the buffer is still based on it.
---
---Has to run before decrypted text replaces what was read from the file. A file
---that is gone is no conflict: saving overwrites nobody's work.
---@param buf integer
---@return table|nil signature
---@return "changed"|"may have changed"|nil conflict
---@return string|nil err
function M.file_state(buf)
  local name = M.is_valid(buf) and vim.api.nvim_buf_get_name(buf) or ""
  if name == "" then
    return nil
  end

  -- First, so that a change made while this compares is found by the next check.
  local signature, err, data = fs.snapshot(name)
  if not signature then
    return nil, nil, err
  end

  if not vim.bo[buf].modified and data == M.bytes(buf) then
    return signature
  end
  data = data or ""
  local known = seen[buf]
  if not known or known.name ~= name then
    return signature, "may have changed"
  end
  local same = known.digest == digest(data) or fs.same_signature(known.signature, signature)
  return signature, not same and "changed" or nil
end

---Snapshot the file of a buffer for a command that takes the two to be the same.
---@param buf integer
---@return table|nil signature
---@return string|nil err
function M.unchanged_file(buf)
  local signature, conflict, err = M.file_state(buf)
  if conflict then
    local name = vim.api.nvim_buf_get_name(buf)
    return nil, string.format("%s %s on disk since it was read; reload it with :edit first", name, conflict)
  end
  return signature, err
end

-- A plugin manager can load the plugin just after Neovim read its first files. One
-- that still has the text of its file is as good as read now.
for _, buf in ipairs(vim.api.nvim_list_bufs()) do
  if vim.api.nvim_buf_is_loaded(buf) and is_small(buf) then
    local signature, conflict = M.file_state(buf)
    if signature and not conflict then
      M.remember_file(buf, signature)
    end
  end
end

---Split raw bytes into buffer lines, reporting how they ended.
---
---`vim.split` on its own turns "a\n" into `{ "a", "" }`, which is a trailing blank
---*line* rather than a trailing newline; writing that back out would grow the
---content by a newline on every round trip. The final newline is returned
---separately so it can live in 'endofline' where it belongs.
---@param content string
---@return string[] lines
---@return boolean eol Whether the content ended with a newline
---@return boolean dos Whether every line ended with CRLF
function M.content_to_lines(content)
  local lines = vim.split(content, "\n", { plain = true })
  local eol = #lines > 1 and lines[#lines] == ""
  if eol then
    table.remove(lines)
  end

  -- Only content that *ends* with a newline can be `dos`. Without one, the final
  -- line has no line ending for its carriage return to live in: stripping it as
  -- part of a CRLF pair and then writing the buffer back with 'noendofline'
  -- would drop that byte silently, turning "a\r" into "a". Left alone it is an
  -- ordinary character, shown as ^M and written back verbatim.
  local dos = eol and #lines > 0
  for _, line in ipairs(lines) do
    if line:sub(-1) ~= "\r" then
      dos = false
      break
    end
  end
  if dos then
    for i, line in ipairs(lines) do
      lines[i] = line:sub(1, -2)
    end
  end

  return lines, eol, dos
end

---@param content string|string[]
---@return string
local function first_line_of(content)
  if type(content) == "table" then
    return content[1] or ""
  end
  return content:match("^[^\n]*") or ""
end

---Parse the `$ANSIBLE_VAULT` header of some content.
---@param content string|string[]
---@return AnsibleVaultHeader|nil
---@return string|nil err
function M.parse_header(content)
  return yaml.parse_header(first_line_of(content))
end

---@param content string|string[]
---@return boolean
---@return string|nil err
function M.is_encrypted(content)
  local header, err = M.parse_header(content)
  return header ~= nil, err
end

---@param buf? integer
---@return boolean
---@return string|nil err
function M.is_buffer_encrypted(buf)
  local target = M.normalize(buf)
  if not M.is_valid(target) then
    return false
  end
  return M.is_encrypted(vim.api.nvim_buf_get_lines(target, 0, 1, false))
end

---Record the vault format version and id label a buffer's ciphertext carries, so
---re-encrypting can preserve them instead of silently downgrading to format 1.1.
---@param buf integer
---@param content? string|string[]
function M.remember_header(buf, content)
  if not M.is_valid(buf) then
    return
  end

  local header = M.parse_header(content or vim.api.nvim_buf_get_lines(buf, 0, 1, false))

  -- Deliberately no else branch. This runs again once the buffer holds plaintext,
  -- and that content has no header to read a label from; keeping the last one
  -- seen is exactly what lets `:VaultDecrypt` + `:VaultEncrypt` put the 1.2 label
  -- back instead of silently rewriting the file as 1.1.
  if header then
    vim.b[buf].ansible_vault_version = header.version
    vim.b[buf].ansible_vault_label = header.label
    vim.b[buf].ansible_vault_opened = nil
  end
end

---What a success message adds when the vault does not get the label or the password
---it had before. Another label means another password. One that was just typed for it
---is no surprise.
---@param output string The new ciphertext
---@param context { header_label?: string, opened?: string[] }
---@param creds AnsibleVaultCredentials What it was encrypted with
---@return string
function M.label_note(output, context, creds)
  local header = M.parse_header(output)
  local label = header and header.label or "default"
  if label ~= (context.header_label or "default") then
    return string.format(" with vault ID '%s'", label)
  end
  if context.opened then
    local _, before = ansible_cfg.split_vault_id(context.opened[#context.opened])
    local _, now = ansible_cfg.split_vault_id(creds.identities[#creds.identities])
    if now ~= before and not credentials.is_prompt_source(now) then
      before = credentials.is_prompt_source(before) and "a typed password" or before
      return string.format(" with the password from %s. Decrypt used %s", now, before)
    end
  end
  return ""
end

---What inline values had before they were decrypted, per buffer.
---
---`span` is an extmark over the lines of the value. A line put in directly above
---ends up inside it, so `row` marks the first line on its own.
---@class AnsibleVaultValueLabel
---@field key? string
---@field label? string
---@field opened string[] From `op.decrypt`
---@field span integer
---@field row integer
---@field settled? boolean Encrypted since, or the user was told about it

---@type table<integer, AnsibleVaultValueLabel[]>
local value_labels = {}
local VALUE_MARKS = vim.api.nvim_create_namespace("ansible_vault_value_labels")

---@param buf integer
local function forget_value_labels(buf)
  value_labels[buf] = nil
  vim.api.nvim_buf_clear_namespace(buf, VALUE_MARKS, 0, -1)
end

vim.api.nvim_create_autocmd("BufUnload", {
  group = vim.api.nvim_create_augroup("ansible_vault_value_labels", { clear = true }),
  desc = "Forget the vault ids of values decrypted in a buffer whose text goes away",
  callback = function(event)
    if value_labels[event.buf] then
      forget_value_labels(event.buf)
    end
  end,
})

---Remember the label of a value that was just decrypted, wherever edits move it.
---@param buf integer
---@param key string|nil
---@param label string|nil Nil for a value without one, which must not get another's
---@param opened string[] From `op.decrypt`
---@param start_row integer 1-based, inclusive
---@param end_row integer 1-based, inclusive
function M.remember_value_label(buf, key, label, opened, start_row, end_row)
  value_labels[buf] = value_labels[buf] or {}
  table.insert(value_labels[buf], {
    key = key,
    label = label,
    opened = opened,
    span = vim.api.nvim_buf_set_extmark(buf, VALUE_MARKS, start_row - 1, 0, {
      end_row = end_row,
      end_col = 0,
      right_gravity = false,
    }),
    row = vim.api.nvim_buf_set_extmark(buf, VALUE_MARKS, start_row - 1, 0, {}),
  })
end

---Find what is known about the value on these lines from before it was decrypted.
---
---Its content and key may have changed, but it has to start on the line that was
---tracked and take in all that became of it. A value that was deleted, split or
---joined with another line could be any value now. So could one with the key that
---another value had: swapping two values can leave the lines where they are.
---@param buf integer
---@param key string|nil
---@param start_row integer 1-based, inclusive
---@param end_row integer 1-based, inclusive
---@return AnsibleVaultValueLabel|nil value
---@return AnsibleVaultValueLabel[] candidates The value itself, or those it may be
function M.value_label(buf, key, start_row, end_row)
  local same, others, deleted, owner = {}, {}, {}, nil
  for _, value in ipairs(value_labels[buf] or {}) do
    local span = vim.api.nvim_buf_get_extmark_by_id(buf, VALUE_MARKS, value.span, { details = true })
    local first = vim.api.nvim_buf_get_extmark_by_id(buf, VALUE_MARKS, value.row, {})[1] + 1
    -- Neither end is at the start of a line any more once lines were joined.
    local joined = span[2] > 0 or span[3].end_col > 0
    local last = span[3].end_row + (span[3].end_col > 0 and 1 or 0)
    if key and value.key == key then
      owner = value
    end
    if first > last then
      table.insert(deleted, not value.settled and value or nil)
    elseif first == start_row and last <= end_row and not joined then
      table.insert(same, value)
    elseif first <= end_row and last >= start_row then
      table.insert(others, value)
    end
  end
  if #same == 1 and #others == 0 then
    if not owner or same[1].key == key then
      return same[1], same
    end
    table.insert(others, owner)
  end
  return nil, vim.iter({ same, others, deleted }):flatten():totable()
end

---A scratch name is a URI. Only the session knows which project it belongs to.
---@param buf integer
---@return string
function M.file_path(buf)
  local session = require("ansible-vault.plaintext").get(buf)
  return session and session.context and session.context.file_path or vim.api.nvim_buf_get_name(buf)
end

---Describe which file an operation applies to, so credentials and the encryption
---label resolve the way Ansible would resolve them there.
---
---Records the header as a side effect, and must therefore be called before the
---buffer is decrypted.
---@param buf? integer
---@param value? AnsibleVaultHeader Of the inline value it is about. One without a label must not get the file's
---@return { file_path?: string, header_label?: string, opened?: string[] }
function M.capture_context(buf, value)
  local context = {}
  if buf and vim.api.nvim_buf_is_valid(buf) then
    M.remember_header(buf)

    local name = M.file_path(buf)
    if name ~= "" then
      context.file_path = name
    end
    if value then
      context.header_label = value.label
    else
      context.header_label, context.opened = vim.b[buf].ansible_vault_label, vim.b[buf].ansible_vault_opened
    end
  end
  if not context.file_path then
    context.file_path = vim.api.nvim_buf_get_name(vim.api.nvim_get_current_buf())
    if context.file_path == "" then
      context.file_path = nil
    end
  end
  return context
end

local operations = 0

---Claim a buffer for one operation at a time.
---
---Each claim has an id of its own: `:bdelete` drops the claim with the other buffer
---variables, and the number can then be reused while the old child still runs.
---@param buf integer
---@param name string
---@return integer|nil operation
function M.start_operation(buf, name)
  local pending = vim.b[buf].ansible_vault_pending
  if pending then
    vim.notify(string.format("Vault operation already running: %s", pending.name), vim.log.levels.WARN)
    return nil
  end

  operations = operations + 1
  vim.b[buf].ansible_vault_pending = { id = operations, name = name }
  return operations
end

---@param buf integer
---@param operation integer
---@return boolean
function M.owns_operation(buf, operation)
  local pending = M.is_valid(buf) and vim.b[buf].ansible_vault_pending
  return pending and pending.id == operation or false
end

---@param buf integer
---@param operation integer
function M.finish_operation(buf, operation)
  if M.owns_operation(buf, operation) then
    vim.b[buf].ansible_vault_pending = nil
  end
end

---Put `ansible-vault` output into a buffer, hardening first when it is plaintext.
---
---The buffer's 'fileformat' and 'endofline' are set from the output rather than
---left over from whatever the file used to be, because they are the only place a
---final newline can be recorded. A vault file stored with CRLFs would otherwise
---put a carriage return back on every line of the plaintext written out of it.
---The encoding of the file says as little about the output, whose bytes are in the
---buffer as they are.
---@param buf integer
---@param expected_changedtick integer
---@param output string
---@param success_message string
---@return boolean
function M.replace_lines(buf, expected_changedtick, output, success_message)
  if not M.is_valid(buf) then
    vim.notify("Vault operation finished, but the target buffer no longer exists", vim.log.levels.WARN)
    return false
  end

  if M.changedtick(buf) ~= expected_changedtick then
    vim.notify("Vault operation finished, but the buffer changed; result was not applied", vim.log.levels.ERROR)
    return false
  end

  local lines, eol, dos = M.content_to_lines(output)
  local becomes_plaintext = not M.is_encrypted(lines)

  local ok, err
  if becomes_plaintext then
    -- Harden first: resetting 'swapfile' deletes any existing swap file, and
    -- doing it before the plaintext lands is what keeps it off disk.
    ok, err = secure.set_plaintext_lines(buf, lines)
  else
    -- Protected as well: an ordinary file has a swap file full of the plaintext,
    -- and it would outlive the encryption.
    --
    -- A change made while 'undolevels' is -1 discards the undo tree, so the
    -- plaintext this content replaces is not left sitting in undo history that a
    -- later 'undofile' write could persist.
    ok, err = secure.change_protected(buf, function()
      return secure.with_cleared_undo(buf, function()
        vim.api.nvim_buf_set_lines(buf, 0, -1, false, lines)
      end)
    end)
  end

  if not ok then
    vim.notify("Failed to update buffer: " .. tostring(err), vim.log.levels.ERROR)
    return false
  end

  pcall(function()
    vim.bo[buf].fileformat = dos and "dos" or "unix"
    vim.bo[buf].endofline = eol
    vim.bo[buf].fileencoding = "utf-8"
    vim.bo[buf].bomb = false
  end)

  forget_value_labels(buf)
  M.remember_header(buf, lines)
  vim.notify(success_message, vim.log.levels.INFO)
  return true
end

return M
