---Single YAML scalars and vault envelopes.
---
---Deliberately not a YAML document parser. It knows exactly two shapes and
---rejects everything else *before* Ansible is invoked, because a wrong guess here
---silently encrypts or destroys data the user never selected:
---
---  * one scalar — `key: value`, `- key: value`, `- value`, or a literal `|`
---    block with its indented body;
---  * one vault envelope — `key: !vault |` plus an evenly indented
---    `$ANSIBLE_VAULT` header and hex payload.
---
---The pair `parse_plaintext` / `format_plaintext` is the whole reason an inline
---value survives a decrypt/encrypt round trip byte for byte. A decrypted value is
---arbitrary bytes: it can be empty, start with a space, contain newlines, or end
---with none, one or several of them. Rendering it as a literal block with an
---explicit indentation indicator and an explicit chomping indicator is what makes
---all of those readable in the buffer *and* recoverable exactly.
local M = {}

local BARE_KEY_REJECT_FIRST = "[#!&*%[%]{}|>%%@`,]"

---A label must survive a vault header, a label@source argument and Ansible's
---comma-separated identity list without changing any of their boundaries.
---@param label? string
---@return string|nil err
function M.label_error(label)
  if label and (label:find("[@,;%c]") or label:match("^ *%-")) then
    return "Invalid vault ID label. Remove @, commas, semicolons, control characters and any leading hyphen."
  end
end

---@return table|nil header
---@return string|nil err
function M.parse_header(line)
  if type(line) ~= "string" then
    return nil
  end
  local body = line:match("^%s*%$ANSIBLE_VAULT;(.-)%s*$")
  if not body then
    return nil
  end
  local parts = vim.split(body, ";", { plain = true })
  if #parts < 2 or not parts[1]:match("^%d[%d%.]*$") or not parts[2]:match("^%w+$") then
    return nil
  end
  local label = parts[3] and table.concat(parts, ";", 3):gsub("^ +", "") or ""
  local err = M.label_error(label)
  if err then
    return nil, err
  end
  return { version = parts[1], cipher = parts[2], label = label ~= "" and label or nil }
end

function M.is_vault_header(line)
  return M.parse_header(line) ~= nil
end

function M.indent_width(line)
  return #(line:match("^([ \t]*)") or "")
end

---Find a key separator or comment outside quotes. A quote only opens at
---the start of a scalar: the apostrophe in `don't # note` is ordinary data.
---When scanning earlier lines, also track open flow collections. Their
---entries can continue at column zero, regardless of the parent's indent.
local function scan(line, open, key)
  local quote = open and open.quote
  local depth = open and open.depth or 0
  local started = open and open.started
  local i = 1
  while i <= #line do
    local c = line:sub(i, i)
    if quote then
      if (quote == '"' and c == "\\") or (quote == "'" and line:sub(i, i + 1) == "''") then
        i = i + 1
      elseif c == quote then
        quote = nil
      end
    elseif not started and (c == "'" or c == '"') then
      quote = c
    elseif c == "#" and (not started or i == 1 or line:sub(i - 1, i - 1):match("%s")) then
      break
    elseif key and c == ":" and line:match("^:%f[%s%z]", i) then
      return i
    elseif open and (c == "[" or c == "{") then
      depth, started = depth + 1, false
    elseif depth > 0 and (c == "]" or c == "}") then
      depth, started = depth - 1, false
      if depth == 0 then
        return
      end
    elseif depth > 0 and c == ":" then
      -- A plain scalar can contain a colon, but `"key":"value"` needs no space.
      started = started and not line:match("^:%f[%s%z]", i)
    elseif depth > 0 and (c == "," or c == "?") then
      started = false
    elseif depth > 0 and not started and (c == "!" or c == "&") then
      i = line:match("^%S+()", i) - 1
    elseif c:match("%S") then
      started = true
    end
    i = i + 1
  end
  if open and (quote or depth > 0) then
    return nil, { quote = quote, depth = depth, started = started }
  end
  if not key then
    return i
  end
end

function M.strip_comment(line)
  return line:sub(1, scan(line) - 1)
end

local ESCAPES = {
  ["0"] = "\0",
  a = "\7",
  b = "\8",
  t = "\t",
  n = "\n",
  v = "\11",
  f = "\12",
  r = "\r",
  e = "\27",
  [" "] = " ",
  ['"'] = '"',
  ["/"] = "/",
  ["\\"] = "\\",
  N = "\194\133",
  _ = "\194\160",
  L = "\226\128\168",
  P = "\226\128\169",
}

local function scalar(value)
  local quote = value:sub(1, 1)
  if quote ~= "'" and quote ~= '"' then
    if value == "" or value:match("^[!&*%[%]{}|>@`%%]") or value:match(":%s") or value:match("^[-?:]%f[%s%z]") then
      return nil, "select one scalar, not a YAML collection, tag, or alias"
    end
    return value
  end
  local out, i = {}, 2
  while i <= #value do
    local c = value:sub(i, i)
    if c == quote then
      if quote == "'" and value:sub(i + 1, i + 1) == "'" then
        out[#out + 1] = "'"
        i = i + 2
      elseif i == #value then
        return table.concat(out)
      else
        return nil, "unexpected text after quoted scalar"
      end
    elseif quote == '"' and c == "\\" then
      local escape = value:sub(i + 1, i + 1)
      local width = ({ x = 2, u = 4, U = 8 })[escape]
      if width then
        local hex = value:sub(i + 2, i + 1 + width)
        local code = #hex == width and hex:match("^%x+$") and tonumber(hex, 16) or nil
        if not code or code > 0x10ffff or (code >= 0xd800 and code <= 0xdfff) then
          return nil, "invalid Unicode escape"
        end
        out[#out + 1] = code == 0 and "\0" or vim.fn.nr2char(code)
        i = i + width + 2
      elseif ESCAPES[escape] then
        out[#out + 1] = ESCAPES[escape]
        i = i + 2
      else
        return nil, "invalid quoted scalar escape"
      end
    else
      out[#out + 1] = c
      i = i + 1
    end
  end
  return nil, "unterminated quoted scalar"
end

function M.unquote(value)
  return scalar(M.strip_comment(value):gsub("[ \t]+$", ""))
end

---Keep the raw key and list prefix, not Ansible's re-rendering of the key.
function M.parse_key_line(line)
  if type(line) ~= "string" then
    return nil
  end
  local indent = line:match("^([ \t]*)") or ""
  local remainder = line:sub(#indent + 1)
  local dash, after = remainder:match("^(%-[ \t]+)(.*)$")
  dash = dash or ""
  remainder = after or remainder
  local colon = scan(remainder, nil, true)
  if not colon then
    return nil
  end
  local raw = remainder:sub(1, colon - 1):gsub("[ \t]+$", "")
  if raw == "" or raw:sub(1, 1):match(BARE_KEY_REJECT_FIRST) then
    return nil
  end
  local key = scalar(raw)
  if not key then
    return nil
  end
  local rest = remainder:sub(colon + 1):gsub("^[ \t]*", "")
  return { indent = indent, dash = dash, key = key, key_raw = raw, rest = rest, value_col = #line - #rest }
end

local function literal(rest, tagged)
  if tagged then
    rest = rest:match("^!vault[ \t]+(.*)$")
    if not rest then
      return nil
    end
  end
  local style, mods = rest:match("^([|>])([1-9%+%-]*)$")
  if not style or #mods > 2 then
    return nil
  end
  local digit = mods:match("[1-9]")
  local chomp = mods:match("[%+%-]")
  if #mods ~= (digit and 1 or 0) + (chomp and 1 or 0) then
    return nil
  end
  return { style = style, mods = mods, indent = tonumber(digit), chomp = chomp }
end

function M.parse_block_scalar(rest)
  return type(rest) == "string" and literal(rest, true) or nil
end

---How many columns a list dash adds to the scalar that follows it.
---
---A literal block is indented relative to the node that owns it. For `- key: |`
---that node is the mapping past the dash, but for a keyless `- |` it is the
---sequence entry itself, so the dash counts for nothing: `- |2-` holds a body at
---column 2, and one written at column 4 is a value with two extra spaces on
---every line.
local function dash_width(parsed)
  return parsed.key_raw and #(parsed.dash or "") or 0
end

---The column a scalar's own body is indented from.
---@param parsed table
---@return integer
local function scalar_base(parsed)
  return #(parsed.indent or "") + dash_width(parsed)
end

local function shape(line)
  local parsed = M.parse_key_line(line)
  if parsed then
    -- This name also appears in the Edit buffer name, which ends at a NUL.
    parsed.var_name = parsed.key:find("%c") and vim.json.encode(parsed.key) or parsed.key
  else
    local indent, rest = line:match("^([ \t]*)(.*)$")
    local dash, after = rest:match("^(%-[ \t]+)(.*)$")
    parsed = { indent = indent, dash = dash or "", rest = after or rest }
  end
  local text = M.strip_comment(parsed.rest)
  if #text < #parsed.rest then
    parsed.comment = " " .. parsed.rest:sub(#text + 1)
  end
  parsed.rest = text:gsub("[ \t]+$", "")
  return parsed
end

local function skip_properties(line, col)
  local tagged = false
  while line:match("^[!&]", col) do
    tagged = tagged or line:sub(col, col) == "!"
    col = line:match("^%S+%s*()", col)
  end
  return col, tagged
end

---A key or dash with no value leaves the next line free to start one.
---A value on its own line still belongs to the preceding key or dash, so
---its continuation can be indented less than its first line.
local function value_start(line, col, base)
  -- Explicit keys are not selectable, but their values can still open
  -- a quoted scalar or a flow collection that spans the next lines.
  local explicit = false
  while line:match("^[-?:]%f[%s%z]", col) do
    explicit = explicit or line:sub(col, col) ~= "-"
    base, col = col - 1, line:match("^.[ \t]*()", col)
  end

  if line:find(":", col, true) then
    -- Avoid scanning every simple key byte by byte in a large mapping.
    local rest = line:match("^[%w_.-]+:[ \t]+(.*)", col)
    if rest then
      return col - 1, rest
    end
    -- Even a key we cannot encrypt (such as an alias) can introduce a
    -- collection. A colon inside an opening collection belongs to it.
    local key_col = skip_properties(line, col)
    local candidate = line:sub(key_col)
    local colon = not candidate:match("^[%[{]") and scan(candidate, nil, true)
    if colon then
      return col - 1, candidate:match("^[ \t]*(.*)", colon + 1)
    end
  end
  return base, line:sub(col), explicit
end

function M.is_document_marker(line)
  return line:match("^%-%-%-%f[%s%z]") or line:match("^%.%.%.%f[%s%z]")
end

local function scan_line(line, row, base, start, open, tag)
  if open then
    local _, remaining = scan(line, open)
    return base, start, remaining
  end
  local col = line:find("%S")
  if col == 1 and M.is_document_marker(line) then
    base, start, tag = -1, nil, nil
    col = line:find("%S", 4)
  end
  if not col or (start and col - 1 > base) or line:sub(col, col) == "#" then
    return base, start, nil, tag
  end

  local rest, explicit
  base, rest, explicit = value_start(line, col, base)
  local value_col, tagged = skip_properties(rest, 1)
  rest = rest:sub(value_col)
  if rest == "" or rest:sub(1, 1) == "#" then
    -- An anchor on its own line still belongs to the preceding tagged value.
    if tagged or explicit then
      tag = row
    elseif col - 1 <= base then
      tag = nil
    end
    return base, nil, nil, tag
  end
  if rest:match("^[\"'%[{]") then
    local _, remaining = scan(rest, {})
    return base, row, remaining
  end
  return base, row
end

---Read in order: a key, dash or comment inside a block is just text, and
---a quoted scalar can even continue at column zero. Keep only the current
---scalar and read in batches so a long file need not be copied into Lua.
---@return integer|nil first line of a value containing the start of the range
---@return integer|nil indentation of the key or dash above a standalone value
---@return string|nil err
function M.value_above(buf, row, line)
  local base, start, open, tag = -1, nil, nil, nil
  for offset = 0, row - 2, 1024 do
    local lines = vim.api.nvim_buf_get_lines(buf, offset, math.min(offset + 1024, row - 1), false)
    for i, previous in ipairs(lines) do
      base, start, open, tag = scan_line(previous, offset + i, base, start, open, tag)
    end
  end
  if open and open.depth > 0 then
    return start, nil, "convert the flow collection on line " .. start .. " to block style before encrypting a value"
  end
  if start and (open or M.indent_width(line) > base or not line:find("%S")) then
    return start
  end
  -- A standalone scalar would gain a second tag. A child key or list item
  -- has its own value, so the parent's tag does not apply to it.
  if (tag or base >= 0) and M.indent_width(line) > base then
    local parsed = shape(line)
    if not parsed.key_raw and parsed.dash == "" then
      return tag, base
    end
  end
end

function M.is_block_opener(line)
  return type(line) == "string" and M.parse_block_scalar(shape(line).rest) ~= nil
end

---Validate a complete vault envelope, ignoring trailing empty lines.
---
---Used before a child process's output is allowed to replace data on disk or in a
---buffer: `ansible-vault` exiting 0 is not by itself proof that it produced
---ciphertext. A header line alone is not an envelope, and every payload line must
---be an even-length run of hex digits.
---@param content string
---@return string[]|nil
function M.vault_lines(content)
  local lines = vim.split(content, "\n", { plain = true })
  for i, line in ipairs(lines) do
    lines[i] = line:gsub("\r$", "")
  end
  while lines[#lines] == "" do
    table.remove(lines)
  end
  if #lines < 2 or not M.parse_header(lines[1]) then
    return nil
  end
  for i = 2, #lines do
    if not lines[i]:match("^%x+$") or #lines[i] % 2 ~= 0 then
      return nil
    end
  end
  return lines
end

---Parse one `key: !vault |` block, keeping the key exactly as it was written.
---@param content string
---@return table|nil parsed `indent`, `dash`, `key_raw`, `var_name`, `vault_content`, `header`
---@return string|nil err
function M.parse_block(content)
  if type(content) ~= "string" then
    return nil
  end
  local lines = vim.split(content, "\n", { plain = true })
  if lines[#lines] == "" then
    table.remove(lines)
  end
  for i, line in ipairs(lines) do
    lines[i] = line:gsub("\r$", "")
  end
  local parsed = shape(lines[1] or "")
  if not M.parse_block_scalar(parsed.rest) or #lines < 3 then
    return nil
  end
  local base = scalar_base(parsed)
  local width = M.indent_width(lines[2])
  local header, err = M.parse_header(lines[2])
  if width <= base or not header then
    return nil, err
  end
  local cipher = {}
  for i = 2, #lines do
    -- A line of only indentation is a separator, not part of the ciphertext.
    if M.indent_width(lines[i]) ~= width or #lines[i] == width then
      return nil
    end
    cipher[#cipher + 1] = lines[i]:sub(width + 1)
  end
  if not M.vault_lines(table.concat(cipher, "\n")) then
    return nil
  end
  parsed.vault_content = table.concat(cipher, "\n") .. "\n"
  -- Shrinking an existing body on Edit or Rekey can pull a following
  -- comment or spaces on a blank line into the ciphertext.
  parsed.vault_indent = lines[2]:sub(1, width)
  parsed.header = header
  return parsed
end

---Locate the single `!vault` block containing `cursor_row`, if there is one.
---
---Scans upwards for the nearest block opener and then forwards over the evenly
---indented payload. A cursor past the end of that payload is not "in" the block,
---so an unrelated line below one does not resolve to it.
---@param lines string[]
---@param cursor_row integer 1-based
---@return integer|nil start_row, integer|nil end_row both 1-based, inclusive
---@return string|nil err
function M.find_block(lines, cursor_row)
  for start = cursor_row, 1, -1 do
    if M.is_block_opener(lines[start]) then
      local width = M.indent_width(lines[start + 1] or "")
      local last = start + 1
      while
        lines[last + 1]
        and M.indent_width(lines[last + 1]) == width
        and lines[last + 1]:sub(width + 1):match("^%x+$")
      do
        last = last + 1
      end
      if cursor_row > last then
        return nil
      end
      local block = {}
      for i = start, last do
        block[#block + 1] = lines[i]
      end
      local parsed, err = M.parse_block(table.concat(block, "\n"))
      if parsed then
        return start, last
      end
      return nil, nil, err
    end
  end
end

---Recover the exact bytes a selected scalar stands for.
---
---The inverse of `format_plaintext`, and the only place that knows how a literal
---block's indentation indicator and chomping indicator map back onto trailing
---newlines. Anything it cannot read unambiguously is an error rather than a
---guess, so a selection that grabbed a neighbouring line is refused before
---`ansible-vault` ever runs.
---
---`last_eol` says whether a newline follows the final selected line in the
---buffer; without it a value ending in a newline could not be told apart from one
---that does not at the end of a file.
---@param lines string[]
---@param last_eol boolean
---@param parent_indent? integer Indentation of a key or dash on an earlier line
---@return table|nil parsed, string|nil err
function M.parse_plaintext(lines, last_eol, parent_indent)
  if #lines == 0 then
    return nil, "empty selection"
  end
  if M.is_document_marker(lines[1]) then
    return nil, "leave the YAML document marker on its own line and select only the value"
  end
  local parsed = shape(lines[1])
  if parsed.indent:find("\t") or parsed.dash:find("\t") then
    return nil, "tabs in YAML indentation are not supported"
  end
  -- A standalone value follows its parent's indentation. At the document
  -- root even column zero can continue a plain scalar.
  local base = (parsed.key_raw or parsed.dash ~= "") and scalar_base(parsed) or parent_indent or -1
  local block = literal(parsed.rest, false)
  if not block then
    if #lines ~= 1 then
      return nil, "select exactly one scalar, including its literal block body"
    end
    local value, err = scalar(parsed.rest)
    if value == nil then
      return nil, err
    end
    parsed.content = value
    -- Anything below this line indented past the key belongs to this value:
    -- a nested mapping, a list, or a plain scalar continued on the next line.
    -- `vars:` with children under it is *not* an empty value to encrypt.
    parsed.continues_at = base + 1
    return parsed
  end
  if block.style ~= "|" then
    return nil, "folded YAML scalars are ambiguous; use a literal | scalar"
  end
  -- A literal body always needs at least one space, even at the root.
  base = math.max(0, base)
  local width = block.indent and base + block.indent or nil
  if not width then
    -- Leading blank lines also set a lower bound on implicit indentation.
    local widest = 0
    for i = 2, #lines do
      local col = lines[i]:find("[^ ]")
      if col then
        width = math.max(widest, col - 1)
        break
      end
      widest = math.max(widest, #lines[i])
    end
    if not width then
      return nil, "select the complete literal body or use a double-quoted value for blank lines"
    end
  end
  if width <= base then
    return nil, "literal body must be indented under its value"
  end
  local body = {}
  for i = 2, #lines do
    local line = lines[i]
    if line:sub(1, width):find("[^ ]") then
      return nil, "selection includes text outside the literal scalar"
    end
    body[#body + 1] = #line >= width and line:sub(width + 1) or ""
  end
  local value = table.concat(body, "\n") .. (#body > 0 and last_eol and "\n" or "")
  if block.chomp == "-" then
    value = value:gsub("\n+$", "")
  elseif block.chomp ~= "+" then
    local had_eol = value:sub(-1) == "\n"
    value = value:gsub("\n+$", "")
    if value ~= "" and had_eol then
      value = value .. "\n"
    end
  end
  parsed.content = value
  -- A line below the selection indented this far is more of the same literal
  -- block, which means the selection cut the value in half.
  parsed.continues_at = width
  -- Keep includes every blank line. Otherwise only spaces beyond the
  -- indentation are part of the value.
  parsed.blank_continues_at = block.chomp == "+" and 0 or width + 1
  return parsed
end

function M.needs_quoting(value)
  return value == ""
    or value:find("[%c]") ~= nil
    or value:match("^[%s%d%[%{%]%}'\"&*!|>%%@`~%+%-%.]") ~= nil
    or value:match("[#:]%s?") ~= nil
    or value:match("%s$") ~= nil
    or ({
        yes = true,
        no = true,
        ["true"] = true,
        ["false"] = true,
        null = true,
        on = true,
        off = true,
        y = true,
        n = true,
      })[value:lower()]
      == true
end

function M.quote_value(value)
  return M.needs_quoting(value) and vim.json.encode(value) or value
end

local function scalar_line(parsed, value)
  local key = parsed.key_raw and parsed.key_raw .. ": " or ""
  return (parsed.indent or "") .. (parsed.dash or "") .. key .. value .. (parsed.comment or "")
end

---Render arbitrary bytes as the value of `parsed`'s key.
---
---A single line becomes a quoted scalar; multiline values normally use a
---literal block with an explicit `2` indentation indicator, so a value whose
---first line starts with a space is still unambiguous. The chomping indicator
---carries the trailing newline: `+` keeps every one of them, `-` says there was
---none. Bytes that no literal block can hold (carriage returns, control
---characters) fall back to a quoted scalar.
---@param value string
---@param parsed table From `parse_plaintext` or `parse_block`
---@param last_eol boolean Whether a newline will follow the last emitted line
---@param blank_width? integer Widest blank line immediately following the region
---@param next_indent? integer Indentation of the next nonblank line
---@return string[]
function M.format_plaintext(value, parsed, last_eol, blank_width, next_indent)
  if not value:find("\n", 1, true) or value:find("\r", 1, true) or value:find("[%z\1-\8\11\12\14-\31]") then
    return { scalar_line(parsed, M.quote_value(value)) }
  end
  -- A comment outside a deeply indented envelope can become literal text
  -- when its replacement uses a shallower body.
  if next_indent and next_indent >= scalar_base(parsed) + 2 then
    return { scalar_line(parsed, M.quote_value(value)) }
  end
  local trailing = value:sub(-1) == "\n"
  local style = trailing and "|2+" or "|2-"
  if blank_width then
    -- Clip keeps one final newline on a nonempty body. Keep would absorb
    -- separators too, and spaces past the body indentation are always data.
    if blank_width > scalar_base(parsed) + 2 or value == "\n" or value:sub(-2) == "\n\n" then
      return { scalar_line(parsed, M.quote_value(value)) }
    end
    if trailing then
      style = "|2"
    end
  end
  local body = vim.split(value, "\n", { plain = true })
  if trailing then
    table.remove(body)
  end
  local lines = { scalar_line(parsed, style) }
  local indent = (parsed.indent or "") .. string.rep(" ", dash_width(parsed) + 2)
  for _, line in ipairs(body) do
    lines[#lines + 1] = indent .. line
  end
  if trailing and not last_eol then
    lines[#lines + 1] = indent
  end
  return lines
end

---Pull the envelope out of `ansible-vault encrypt_string` output.
---
---Never pass a YAML key as `--stdin-name`. Ansible echoes it verbatim, so
---a key containing newlines could supply a second, earlier vault header.
---@param output string
---@return string[]|nil
function M.extract_envelope(output)
  if type(output) ~= "string" then
    return nil
  end
  local lines = vim.split(output, "\n", { plain = true })
  for i, line in ipairs(lines) do
    lines[i] = line:gsub("\r$", "")
  end

  local first
  for i, line in ipairs(lines) do
    if M.is_vault_header(line) then
      first = i
      break
    end
  end
  if not first then
    return nil
  end

  local width = M.indent_width(lines[first])
  local envelope = {}
  for i = first, #lines do
    if lines[i] == "" then
      break
    end
    if M.indent_width(lines[i]) ~= width then
      return nil
    end
    envelope[#envelope + 1] = lines[i]:sub(width + 1)
  end

  return M.vault_lines(table.concat(envelope, "\n"))
end

---Render an encrypted scalar under `parsed`'s original key, indentation and list
---dash. The prefix comes from the buffer, never from the child's output.
---@param output string
---@param parsed table
---@param min_indent? integer
---@return string[]|nil lines, string|nil err
function M.format_vault(output, parsed, min_indent)
  local envelope = M.extract_envelope(output)
  if not envelope then
    return nil, "ansible-vault returned an invalid encrypted scalar"
  end
  local lines = { scalar_line(parsed, "!vault |") }
  local indent = parsed.vault_indent or (parsed.indent or "") .. string.rep(" ", #(parsed.dash or "") + 2)
  if min_indent and min_indent > #indent then
    indent = string.rep(" ", min_indent)
  end
  for _, line in ipairs(envelope) do
    lines[#lines + 1] = indent .. line
  end
  return lines
end

return M
