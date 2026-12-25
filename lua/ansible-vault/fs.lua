---Filesystem writes that cannot leave a half-written vault behind.
---
---Encrypted output replaces the only copy of a file's ciphertext, so a partial
---write is data loss rather than an inconvenience. Every write goes to a sibling
---temporary file, is `fsync`ed where supported, and only then renamed into place.
---
---Nothing here touches a buffer, so it is safe to call from any code path.
local M = {}

local bit = require("bit")
local uv = vim.uv

local DEFAULT_MODE = 384 -- 0600

---Expand `~` and environment variables in a path, and nothing else.
---
---Not `vim.fn.expand()`: that runs backticks, evaluates `` `=expr` ``, matches
---wildcards, drops what 'wildignore' lists, and starts a shell for a user name it
---does not know. A path here can come from a project's `ansible.cfg`, so it must
---not be able to do any of that. An unset variable and an unknown user are left as
---they are written, which is what Ansible does.
---@param path string
---@return string
function M.expand(path)
  local expanded = path:gsub("%$({?)([%w_]*)(}?)", function(open, name, close)
    local value = name ~= "" and os.getenv(name)
    if not value or (open ~= "" and close == "") then
      return nil
    end
    return open ~= "" and value or value .. close
  end)

  local user = expanded:match("^~([%w._-]*)")
  local rest = user and expanded:sub(#user + 2)
  if not user or not (rest == "" or rest:sub(1, 1) == "/") then
    return expanded
  end
  if user == "" then
    return uv.os_homedir() .. rest
  end
  -- Hands an unknown name back unchanged. Before Neovim 0.12.5 this first asks the
  -- user's shell about it. The pattern above only lets a plain name through.
  local home = vim.fn.fnamemodify("~" .. user, ":p")
  return home:sub(1, 1) == "/" and home:gsub("(.)/$", "%1") .. rest or expanded
end

---Make an expanded path absolute, against Neovim's working directory.
---
---Everything handed to `ansible-vault` goes through here, because the child runs
---somewhere else: in the directory `ansible.cfg` was found in. A relative path
---stays one when Neovim's working directory has been deleted.
---@param path string
---@return string
function M.absolute(path)
  if path:sub(1, 1) ~= "/" then
    local cwd = vim.fn.getcwd()
    if cwd == "" then
      return path
    end
    -- Joined first, so a literal leading `~` is not taken for a home directory.
    path = cwd .. "/" .. path
  end
  return vim.fn.fnamemodify(path, ":p")
end

-- Either operation can be the first to report a delayed write error. Always
-- close the descriptor, even when the sync failed.
local function sync_and_close(fd)
  local synced, sync_err, code = uv.fs_fsync(fd)
  local closed, close_err = uv.fs_close(fd)
  -- Some filesystems cannot sync a file or directory at all. A close
  -- error still matters on those filesystems.
  code = code or sync_err
  if not synced and code ~= "ENOTSUP" and code ~= "EINVAL" then
    return false, sync_err or "failed to sync output"
  end
  if not closed then
    return false, close_err or "failed to close output"
  end
  return true, nil
end

local function set_permissions(fd, mode, original)
  -- We already requested 0600 at open. Some mounts report fixed
  -- permissions and reject any attempt to set them again.
  if not original and mode == DEFAULT_MODE then
    return true
  end

  local temp, err = uv.fs_fstat(fd)
  if not temp then
    return false, err
  end
  if original and uv.getuid then
    -- A user who cannot restore the owner may still belong to the original
    -- group. Never grant that group's access to a different group.
    if temp.gid ~= original.gid and not uv.fs_fchown(fd, -1, original.gid) then
      mode = bit.band(mode, 455) -- 0707
    end
    if temp.uid ~= original.uid then
      uv.fs_fchown(fd, original.uid, -1)
    end
  end
  -- Some mounts deny chmod even when the requested permissions already match.
  if temp.mode % 512 == mode then
    return true
  end
  return uv.fs_fchmod(fd, mode)
end

---Prepare a complete file for publication by rename.
---@param tmp string
---@param data string
---@param mode integer
---@param original? table
---@return boolean ok
---@return string|nil err
function M.write_temp(tmp, data, mode, original)
  -- The temporary file's initial group may have no right to the contents.
  local fd, open_err = uv.fs_open(tmp, "wx", DEFAULT_MODE)
  if not fd then
    return false, open_err or "failed to create temporary output file"
  end

  local written, write_err = uv.fs_write(fd, data)
  if written ~= #data then
    uv.fs_close(fd)
    os.remove(tmp)
    return false, write_err or "incomplete write to temporary file"
  end

  local ok, err = set_permissions(fd, mode, original)
  if ok then
    ok, err = sync_and_close(fd)
  else
    uv.fs_close(fd)
    err = err or "failed to set file permissions"
  end
  if not ok then
    os.remove(tmp)
  end
  return ok, err
end

---Write `data` to `path` atomically, inheriting the existing file's mode.
---
---We request `0600` for new files even on mounts that impose their own permissions.
---@param path string
---@param data string
---@param expected? table|false Target checked by the caller, or false for a new file
---@return boolean ok
---@return string|nil err
function M.atomic_write(path, data, expected)
  local original = path
  local current, target_err = M.signature(path)
  if target_err then
    return false, target_err
  end
  if expected ~= nil and not M.same_signature(expected or nil, current) then
    return false, path .. " changed before the write; check the file and retry"
  end
  -- Rename replaces a directory entry, so stage beside the resolved file
  -- and replace that entry, never the link used to open it.
  path = current and current.path or path
  local dir = vim.fn.fnamemodify(path, ":h")
  local bytes = uv.random(4)
  local nonce = bytes:byte(1) * 16777216 + bytes:byte(2) * 65536 + bytes:byte(3) * 256 + bytes:byte(4)
  -- Without the name of the file, which can be as long as a name may be.
  local tmp = string.format("%s/.ansible-vault.nvim.%d.%d", dir, uv.getpid(), nonce)

  local mode = current and current.mode % 512 or DEFAULT_MODE
  local written, write_err = M.write_temp(tmp, data, mode, current)
  if not written then
    return false, write_err
  end

  local latest, err = M.signature(original)
  if err or not M.same_signature(current, latest) then
    os.remove(tmp)
    return false, err or (original .. " changed during the write; check the file and retry")
  end

  local ok, rename_err = uv.fs_rename(tmp, path)
  if not ok then
    os.remove(tmp)
    return false, rename_err or "failed to replace original file"
  end

  -- The rename already happened. A failed directory sync affects crash
  -- durability, but reporting a failed write would invite a stale retry.
  local dir_fd, dir_err = uv.fs_open(dir, "r", DEFAULT_MODE)
  if dir_fd then
    ok, dir_err = sync_and_close(dir_fd)
  end
  if not dir_fd or not ok then
    vim.notify(
      "Saved " .. path .. " but could not sync its directory (" .. tostring(dir_err) .. "); check the filesystem",
      vim.log.levels.WARN
    )
  end

  return true, nil
end

---Read a whole file as bytes.
---
---Used for the ciphertext staging file `:VaultRekey` runs the native rekey on, so
---nothing here decodes or normalises anything: the bytes are the file.
---@param path string
---@return string|nil data
---@return string|nil err
function M.read_file(path)
  local fd, open_err = uv.fs_open(path, "r", DEFAULT_MODE)
  if not fd then
    return nil, open_err or "failed to open file"
  end

  local chunks = {}
  local offset = 0
  while true do
    local chunk, read_err = uv.fs_read(fd, 65536, offset)
    if chunk == nil then
      uv.fs_close(fd)
      return nil, read_err or "failed to read file"
    end
    if chunk == "" then
      break
    end
    chunks[#chunks + 1] = chunk
    offset = offset + #chunk
  end
  uv.fs_close(fd)

  return table.concat(chunks), nil
end

---Delete a file, ignoring a missing one.
---@param path string
function M.remove(path)
  pcall(uv.fs_unlink, path)
end

---Snapshot what a file looks like on disk, for detecting outside changes.
---
---Size and timestamps only, which also change when nobody touched the content. Use
---`snapshot` and `unchanged` where that must not count.
---@param path string
---@return table|nil
---@return string|nil err
function M.signature(path)
  local resolved, err = uv.fs_realpath(path)
  if not resolved then
    local entry, _, code = uv.fs_lstat(path)
    if code == "ENOENT" then
      return nil
    end
    if entry and entry.type == "link" then
      return nil, "cannot resolve symlink " .. path .. "; fix the link before writing"
    end
    return nil, err
  end

  local stat, stat_err = uv.fs_stat(resolved)
  if not stat then
    return nil, stat_err
  end
  -- Reading a named pipe would block Neovim, and a rename would replace it.
  if stat.type ~= "file" then
    return nil, path .. " is not a regular file"
  end
  -- Even two names for the same inode are different rename destinations.
  stat.path = resolved
  return stat
end

---@param left table|nil
---@param right table|nil
---@return boolean
function M.same_signature(left, right)
  if not left or not right then
    return left == right
  end

  return left.path == right.path
    and left.dev == right.dev
    and left.ino == right.ino
    and left.size == right.size
    and vim.deep_equal(left.mtime, right.mtime)
    and vim.deep_equal(left.ctime, right.ctime)
end

---Like `signature`, but remembers the content as well.
---@param path string
---@return table|nil
---@return string|nil err
---@return string|nil data What the file holds, unless it cannot be read
function M.snapshot(path)
  local signature, err = M.signature(path)
  if not signature then
    return nil, err
  end
  local data, read_err = M.read_file(signature.path)
  signature.digest = data and vim.fn.sha256(data)
  return signature, read_err, data
end

---Whether a file still holds what it did, even if it was touched, got other
---permissions or was replaced by an identical one.
---@param before table|nil From `snapshot`
---@param now table|nil From `signature`
---@return boolean
function M.unchanged(before, now)
  if M.same_signature(before, now) then
    return true
  end
  if not before or not before.digest or not now or before.path ~= now.path then
    return false
  end
  local current = M.snapshot(now.path)
  return current ~= nil and current.digest == before.digest
end

return M
