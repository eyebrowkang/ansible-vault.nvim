---The inline `!vault` lifecycle, and working out what a command should act on.
---
---An inline value is a single YAML scalar encrypted in place, in a file that is
---otherwise plain. Everything here exists because that is a different shape from a
---whole-file vault: the key, its indentation and its list dash have to survive the
---round trip, the ciphertext has to be indented under it, and only that one value
---may be touched.
---
---Scope resolution lives here too, because it is the same question asked from the
---other side: given a buffer, a range and a cursor, is this a whole file or one
---inline value? The rule reads nothing the user cannot see — in particular never
---the `'<`/`'>` marks, which made the old no-range commands act on a stale
---selection elsewhere in the buffer. And `:VaultEncrypt` without a range is always
---the whole buffer, never "whatever the cursor is near": in a YAML file almost
---every line looks like a value, so guessing there would encrypt the wrong one.
local M = {}

local buffer = require("ansible-vault.buffer")
local cli = require("ansible-vault.cli")
local config = require("ansible-vault.config")
local op = require("ansible-vault.op")
local plaintext = require("ansible-vault.plaintext")
local secure = require("ansible-vault.secure")
local ui = require("ansible-vault.ui")
local yaml = require("ansible-vault.yaml")

---@class AnsibleVaultRegion
---@field start_row integer 1-based, inclusive
---@field end_row integer 1-based, inclusive
---@field lines string[]
---@field parent_indent? integer Indentation of the key or dash above a standalone value
---@field parsed table|nil Set when the region is a `!vault` block

---Whole lines, always.
---
---A vault value occupies whole lines once it is encrypted, and a partial-line
---selection could only ever produce invalid YAML, so charwise and blockwise
---selections are deliberately not a concept here.
---@param buf integer
---@param start_row integer 1-based
---@param end_row integer 1-based
---@return AnsibleVaultRegion|nil
function M.line_region(buf, start_row, end_row)
  local line_count = vim.api.nvim_buf_line_count(buf)
  start_row = math.max(1, math.min(start_row, line_count))
  end_row = math.max(1, math.min(end_row, line_count))
  if start_row > end_row then
    start_row, end_row = end_row, start_row
  end

  local lines = vim.api.nvim_buf_get_lines(buf, start_row - 1, end_row, false)
  if #lines == 0 then
    return nil
  end

  return { start_row = start_row, end_row = end_row, lines = lines }
end

---The `!vault` block at a given row, or at the cursor if no row was given.
---@param buf integer
---@param row? integer
---@return AnsibleVaultRegion|nil
---@return string|nil err
function M.block_at(buf, row)
  if not row and vim.api.nvim_win_get_buf(0) ~= buf then
    return nil
  end

  local cursor_row = row or vim.api.nvim_win_get_cursor(0)[1]
  -- Most completion requests and plaintext ranges are outside a vault.
  -- Avoid copying the whole buffer for an unrelated YAML line.
  local line = vim.api.nvim_buf_get_lines(buf, cursor_row - 1, cursor_row, false)[1]
  if not line or not (line:find("!vault", 1, true) or line:match("^%s*%$ANSIBLE_VAULT;") or yaml.is_payload(line)) then
    return nil
  end
  local start_row, end_row, err = yaml.find_block(vim.api.nvim_buf_get_lines(buf, 0, -1, false), cursor_row)
  if not start_row then
    return nil, err
  end

  local region = M.line_region(buf, start_row, end_row)
  if not region then
    return nil
  end

  region.parsed = yaml.parse_block(table.concat(region.lines, "\n"))
  if not region.parsed then
    return nil
  end

  return region
end

---Whether a newline will follow the last line of a region once it is rewritten.
---
---Only false at the very end of a file that has no final newline, which is
---exactly the case where a value ending in a newline could not otherwise be told
---apart from one that does not.
---@param buf integer
---@param end_row integer 1-based
---@return boolean
local function has_trailing_eol(buf, end_row)
  if end_row < vim.api.nvim_buf_line_count(buf) then
    return true
  end
  return vim.bo[buf].endofline
end

---Work out what a command should act on.
---
---One rule, applied in order:
---
---  1. an explicit `[range]`      -> those lines, as one inline value
---  2. line 1 is a vault header   -> the whole file
---  3. looking for ciphertext     -> the `!vault` block under the cursor
---  4. looking for plaintext      -> the whole buffer
---
---Step 2 comes before step 3 so a whole-file vault never resolves as an inline
---value, and step 4 has no cursor case at all: encrypting one value asks for a
---range, `:.VaultEncrypt` for the current line.
---@param buf integer
---@param opts? table
---@param want "ciphertext"|"plain"
---@return { scope: "file"|"inline", state: "ciphertext"|"plain", region?: AnsibleVaultRegion }|nil
---@return string|nil err
function M.resolve_scope(buf, opts, want)
  if opts and opts.range and opts.range > 0 then
    local region = M.line_region(buf, opts.line1, opts.line2)
    if not region then
      return nil, "the given range is empty"
    end
    -- The first few payload lines alone can look like a complete envelope.
    local block, block_err = M.block_at(buf, region.start_row)
    if not block and not block_err and region.end_row > region.start_row then
      local last, err = M.block_at(buf, region.end_row)
      -- A complete block can itself be text inside a selected literal.
      if want == "ciphertext" or (last and last.end_row > region.end_row) then
        block, block_err = last, err
      end
    end
    if block and (region.start_row ~= block.start_row or region.end_row ~= block.end_row) then
      return nil,
        ("The !vault block spans lines %d-%d. Select the entire value."):format(block.start_row, block.end_row)
    end
    -- Even a complete-looking vault block can be text inside a larger value.
    if want == "plain" then
      local start, err
      start, region.parent_indent, err = yaml.value_above(buf, region.start_row, region.lines[1])
      if err then
        return nil, "VaultEncrypt: " .. err
      end
      if start then
        return nil,
          ("VaultEncrypt: the selection starts inside the value that begins on line %d. "):format(start)
            .. "Select the entire value."
      end
    end
    if block_err then
      return nil, block_err
    end
    region.parsed = block and block.parsed
    return { scope = "inline", state = region.parsed and "ciphertext" or "plain", region = region }, nil
  end

  local encrypted, header_err = buffer.is_buffer_encrypted(buf)
  if header_err then
    return nil, header_err
  end
  if encrypted then
    return { scope = "file", state = "ciphertext" }, nil
  end

  if want == "ciphertext" then
    local region, err = M.block_at(buf)
    if err then
      return nil, err
    end
    if region then
      return { scope = "inline", state = "ciphertext", region = region }, nil
    end
    if plaintext.holds_plaintext(buf) then
      return nil, "this buffer already holds decrypted content"
    end
    return nil,
      "nothing encrypted here: this buffer is not an Ansible Vault file, and the cursor "
        .. "is not inside a !vault block. Give a [range] to name one."
  end

  return { scope = "file", state = "plain" }, nil
end

---@return integer|nil blank_width Widest intervening blank line
---@return integer|nil indent Indentation of the next nonblank line
---@return boolean|nil comment
local function following_lines(buf, end_row)
  local width
  for row = end_row, vim.api.nvim_buf_line_count(buf) - 1 do
    local line = vim.api.nvim_buf_get_lines(buf, row, row + 1, false)[1]
    if yaml.is_document_marker(line) then
      break
    end
    if line:find("%S") then
      return width, yaml.indent_width(line), line:find("^%s*#") ~= nil
    end
    width = math.max(width or 0, #line)
  end
  return width
end

---Whether the value carries on past the end of the selection.
---
---`parse_plaintext` only sees the selected lines, so on its own it reads `vars:`
---with a nested mapping under it as a key with an empty value — and encrypting
---that would turn the parent of those lines into a scalar and orphan them. The
---same applies to a literal block whose body was only half selected. Both are
---silent corruption, so they are refused instead.
---@param buf integer
---@param region AnsibleVaultRegion
---@param parsed table From `parse_plaintext`
---@return string|nil err
---@return integer|nil min_indent Minimum width that keeps the following lines out of the ciphertext
function M.continues_below(buf, region, parsed)
  local blank_width, indent, comment = following_lines(buf, region.end_row)
  if parsed.blank_continues_at and blank_width and blank_width >= parsed.blank_continues_at then
    return "the selection omits part of the literal value; include the trailing blank lines"
  end
  -- A comment ends a single-line scalar, even an empty quoted string.
  local complete = comment and not parsed.blank_continues_at
  if not complete and indent and indent >= parsed.continues_at then
    return "the selection stops in the middle of this value; select all of it, "
      .. "or a line that is a value on its own"
  end
  return nil, math.max(blank_width or 0, comment and indent + 1 or 0)
end

---@param buf integer
---@param region AnsibleVaultRegion
---@param lines string[]
---@return boolean ok
---@return any err
local function replace_region(buf, region, lines)
  return pcall(vim.api.nvim_buf_set_lines, buf, region.start_row - 1, region.end_row, false, lines)
end

---Encrypt one selected YAML value in place.
---
---The selection is parsed before `ansible-vault` is invoked, and a selection that
---cannot be read as exactly one scalar is an error rather than a guess: quietly
---encrypting a key, or a neighbouring line, would be indistinguishable from data
---loss once the ciphertext is there.
---@param buf integer
---@param region AnsibleVaultRegion
---@param opts? table
function M.encrypt_region(buf, region, opts)
  local parsed, parse_err =
    yaml.parse_plaintext(region.lines, has_trailing_eol(buf, region.end_row), region.parent_indent)
  if not parsed then
    vim.notify("VaultEncrypt: " .. (parse_err or "the selection is not a single YAML value"), vim.log.levels.ERROR)
    return
  end

  local truncated, min_indent = M.continues_below(buf, region, parsed)
  if truncated then
    vim.notify("VaultEncrypt: " .. truncated, vim.log.levels.ERROR)
    return
  end

  local planned_tick = buffer.changedtick(buf)
  local context = buffer.capture_context(buf)

  local value, candidates = buffer.value_label(buf, parsed.key, region.start_row, region.end_row)
  if value then
    context.header_label, context.opened = value.label, value.opened
  end

  local operation = buffer.start_operation(buf, "encrypt")
  if not operation then
    return
  end
  local labels = {}
  for _, candidate in ipairs(candidates) do
    if candidate.label and not vim.list_contains(labels, candidate.label) then
      table.insert(labels, candidate.label)
    end
  end
  local chosen = opts and opts.overrides and opts.overrides.encrypt_vault_id
  ---@param advice string
  ---@param tried string|nil The label it was encrypted with, or was to be
  ---@return string|nil hint
  local function label_hint(advice, tried)
    if value or #labels == 0 or chosen or vim.deep_equal(labels, { tried }) then
      return nil
    end
    local had = table.concat(labels, " or ")
    return ("A value decrypted in this buffer had vault ID %s, and this may be that value. "):format(had)
      .. ("If so, %s --encrypt-vault-id %s"):format(advice, had)
  end

  local used
  -- Before asking for a password: a timer can save the buffer during the prompt.
  local finish = plaintext.refuse_writes_until(buf, operation, function(success, output, was_modified)
    buffer.finish_operation(buf, operation)

    if not success then
      if output then
        vim.notify("Encryption failed: " .. output, vim.log.levels.ERROR)
      end
      -- Nothing was replaced, so an undo would take back an edit of the user.
      local hint = label_hint("retry with", used and used.encrypt_label or config.values.encrypt_vault_id)
      if hint then
        vim.notify(hint, vim.log.levels.WARN)
      end
      return
    end
    if not buffer.is_valid(buf) then
      vim.notify("Vault operation finished, but the target buffer no longer exists", vim.log.levels.WARN)
      return
    end
    if buffer.changedtick(buf) ~= planned_tick then
      vim.notify("Vault operation finished, but the buffer changed; the result was not applied", vim.log.levels.ERROR)
      return
    end

    local lines, format_err = yaml.format_vault(output, parsed, min_indent)
    if not lines then
      vim.notify("VaultEncrypt: " .. format_err, vim.log.levels.ERROR)
      return
    end

    -- The undo history records whether the text it goes back to was saved.
    if was_modified == false then
      vim.bo[buf].modified = false
    end

    -- Encrypting replaces plaintext, so the plaintext becomes undo history.
    -- Hardening first turns off this buffer's 'undofile' until the file is read
    -- again, which is what stops the value the user just encrypted reaching an
    -- undo file on their next `:w`. The undo history itself is kept: `:undo`
    -- bringing back the value you just encrypted is the behaviour people expect,
    -- and it never leaves memory.
    local ok, err = secure.change_protected(buf, function()
      return replace_region(buf, region, lines)
    end)
    if not ok then
      vim.notify("Failed to update the selection: " .. tostring(err), vim.log.levels.ERROR)
      return
    end

    for _, candidate in ipairs(candidates) do
      candidate.settled = true
    end
    local message = "Value encrypted successfully" .. buffer.label_note(output, context, used)
    local hint = label_hint("undo this and encrypt it with", used.encrypt_label)
    vim.notify(hint and message .. ". " .. hint or message, vim.log.levels[hint and "WARN" or "INFO"])
    plaintext.warn_backup(buf)
  end)
  if not finish then
    return
  end

  op.credentials(function(creds)
    if not creds then
      return finish(false)
    end
    used = creds
    op.load(creds, function(err)
      if err then
        return finish(false, err)
      end
      cli.run("encrypt", parsed.content, creds.args, finish, opts, creds)
    end)
  end, opts, context, "encrypt")
end

---Decrypt one inline value in place. `:w` then saves that plaintext.
---@param buf integer
---@param region AnsibleVaultRegion
---@param opts? table
function M.decrypt_region(buf, region, opts)
  local parsed = region.parsed
  local planned_tick = buffer.changedtick(buf)
  -- Before any password script runs: started twice, it could ask the user twice.
  local operation = buffer.start_operation(buf, "decrypt_string")
  if not operation then
    return
  end
  local context = buffer.capture_context(buf, parsed.header)

  op.credentials(function(creds)
    if not creds then
      return buffer.finish_operation(buf, operation)
    end
    if not buffer.is_valid(buf) then
      vim.notify("Target buffer no longer exists", vim.log.levels.WARN)
      return
    end

    op.decrypt(buf, parsed.vault_content, opts, creds, function(success, output, opened)
      buffer.finish_operation(buf, operation)

      if not success then
        vim.notify("Decryption failed: " .. output, vim.log.levels.ERROR)
        return
      end
      if not buffer.is_valid(buf) then
        vim.notify("Vault operation finished, but the target buffer no longer exists", vim.log.levels.WARN)
        return
      end
      if buffer.changedtick(buf) ~= planned_tick then
        vim.notify("Vault operation finished, but the buffer changed; the result was not applied", vim.log.levels.ERROR)
        return
      end

      local last_eol = has_trailing_eol(buf, region.end_row)
      local blank_width, indent = following_lines(buf, region.end_row)
      local replacement, format_err = yaml.format_plaintext(output, parsed, last_eol, blank_width, indent)
      if not replacement then
        vim.notify("VaultDecrypt: " .. format_err, vim.log.levels.ERROR)
        return
      end

      local signature, conflict = buffer.file_state(buf)
      -- Hardened before the plaintext is spliced in, so it never reaches the swap
      -- file this buffer would otherwise keep. Clearing the undo history is part
      -- of the same rule: an undone decrypt must not leave the value recoverable
      -- from an undo file.
      local ok, err = secure.set_plaintext_lines(buf, replacement, region.start_row - 1, region.end_row)
      if not ok then
        vim.notify("Failed to update the selection: " .. tostring(err), vim.log.levels.ERROR)
        return
      end

      local last_row = region.start_row + #replacement - 1
      buffer.remember_value_label(buf, parsed.key, parsed.header.label, opened, region.start_row, last_row)
      plaintext.enter(buf, signature, conflict)
      vim.notify(string.format("%s decrypted in place", parsed.var_name or "Value"), vim.log.levels.INFO)
    end)
  end, opts, context, "decrypt")
end

---Show one inline value read-only, without changing the buffer.
---@param buf integer
---@param region AnsibleVaultRegion
---@param opts? table
function M.view_region(buf, region, opts)
  local parsed = region.parsed
  local filetype = vim.bo[buf].filetype
  local context = buffer.capture_context(buf, parsed.header)

  op.credentials(function(creds)
    if not creds then
      return
    end

    cli.run("decrypt", parsed.vault_content, creds.args, function(success, output)
      if not success then
        vim.notify("View failed: " .. output, vim.log.levels.ERROR)
        return
      end

      local title = parsed.var_name and string.format(" %s (read-only) ", parsed.var_name)
        or " Vault value (read-only) "
      ui.open_float(output, title, filetype)
    end, opts, creds)
  end, opts, context)
end

---Rekey one inline `!vault` value.
---
---`ansible-vault rekey` only takes file paths, so the only way to rotate one
---inline value is decrypt-with-old then encrypt-with-new. The plaintext does
---briefly exist in this process, but only as a local in this function: it is never
---put in a buffer, a buffer variable or a notification, so none of the paths that
---could persist it are involved.
---
---The second stage runs with the *new* identity alone.
---Reusing the old ones would let an `ansible.cfg` entry with the same label win
---the lookup and silently re-encrypt with the old password.
---@param buf integer
---@param region AnsibleVaultRegion
---@param opts? table
function M.rekey_region(buf, region, opts)
  local parsed = region.parsed
  local value_name = parsed.var_name or "encrypted_string"

  -- Before any password script runs: started twice, it could ask the user twice.
  local operation = buffer.start_operation(buf, "rekey")
  if not operation then
    return
  end
  local context = buffer.capture_context(buf, parsed.header)

  local planned_tick = buffer.changedtick(buf)

  op.credentials(function(creds)
    if not creds then
      return buffer.finish_operation(buf, operation)
    end
    if not buffer.is_valid(buf) then
      vim.notify("Target buffer no longer exists", vim.log.levels.WARN)
      return
    end

    cli.run("decrypt", parsed.vault_content, creds.args, function(ok, output)
      if not ok then
        buffer.finish_operation(buf, operation)
        vim.notify("Rekey failed to decrypt the value: " .. output, vim.log.levels.ERROR)
        return
      end

      -- The decrypted bytes are the value, trailing newline and all. Trimming
      -- here would change what the next decrypt returns.
      cli.run("encrypt", output, creds.target.args, function(enc_ok, enc_output)
        buffer.finish_operation(buf, operation)

        if not enc_ok then
          -- Nothing was replaced, so the block is still there under its old key.
          vim.notify("Rekey failed to re-encrypt the value: " .. enc_output, vim.log.levels.ERROR)
          return
        end
        if not buffer.is_valid(buf) or buffer.changedtick(buf) ~= planned_tick then
          vim.notify("The buffer changed during rekey; the value was left alone", vim.log.levels.ERROR)
          return
        end

        local lines, format_err = yaml.format_vault(enc_output, parsed)
        if not lines then
          vim.notify("VaultRekey: " .. format_err, vim.log.levels.ERROR)
          return
        end

        local replaced, replace_err = replace_region(buf, region, lines)
        if not replaced then
          vim.notify("Failed to update the value: " .. tostring(replace_err), vim.log.levels.ERROR)
          return
        end

        vim.notify(value_name .. " rekeyed successfully", vim.log.levels.INFO)
      end, opts, creds.target)
    end, opts, creds)
  end, opts, context, "rekey")
end

return M
