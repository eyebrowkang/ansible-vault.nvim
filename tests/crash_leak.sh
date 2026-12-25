#!/usr/bin/env bash
#
# Kill Neovim with decrypted content in it, then search every place Neovim or the
# plugin could have left a copy behind.
#
# What counts as a leak here is the point of the script. `:VaultDecrypt` followed
# by `:w` is how you decrypt a file, so plaintext at the target the user asked
# for is the intended result, not a finding. A leak is a copy the user never
# asked for: a swap file, a persistent undo file, a backup, a temporary file, or
# a password left in the runtime directory.
#
# Headless Neovim sets 'updatecount' to 0, which disables swap files entirely, so
# each scenario turns it back on. Without that these checks pass for the wrong
# reason.
#
# Usage: tests/crash_leak.sh [path-to-plugin-root]

set -uo pipefail

ROOT=$(cd "${1:-$(dirname "${BASH_SOURCE[0]}")/..}" && pwd) || exit 1
VAULT_BIN="${ANSIBLE_VAULT_NVIM_REAL_BIN:-$ROOT/.venv/bin/ansible-vault}"
SECRET="CANARY-9f2b41d7-PLAINTEXT"
# What to search for. Freed memory that reaches a swap file is often partly
# overwritten, so any piece of the secret counts, not only a whole one.
SECRET_PIECES="CANARY-\\|9f2b41d7\\|-PLAINTEXT"
PASSWORD="vaultsecret-6a1e"

if [ ! -x "$VAULT_BIN" ]; then
  echo "real ansible-vault binary is not executable: $VAULT_BIN" >&2
  echo "run 'make test-real' once to create it" >&2
  exit 2
fi

source "$(dirname "${BASH_SOURCE[0]}")/test_env.sh" || exit 1
cd "$BASE" || exit 1

status=0

# ---------------------------------------------------------------------------

# Search a directory for a needle, reporting the files that matched.
scan() {
  local label="$1" needle="$2" dir="$3"
  if [ ! -d "$dir" ]; then
    echo "    ok   $label: nothing was created"
    return
  fi
  local hits
  hits="$(grep -rl -- "$needle" "$dir" 2>/dev/null)"
  if [ -n "$hits" ]; then
    echo "    LEAK $label:"
    echo "$hits" | sed 's/^/           /'
    status=1
  else
    echo "    ok   $label: clean ($(find "$dir" -type f 2>/dev/null | wc -l | tr -d ' ') files)"
  fi
}

# Assert a needle IS present, for the copies the user explicitly asked for.
#
# Both of these fail on a missing file rather than treating it as a clean pass:
# a grep against a path that does not exist reports "no match" and would make
# either check succeed for the wrong reason.
expect_present() {
  local label="$1" needle="$2" file="$3"
  if [ ! -f "$file" ]; then
    echo "    FAIL $label: $file does not exist"
    status=1
  elif grep -q -- "$needle" "$file" 2>/dev/null; then
    echo "    ok   $label"
  else
    echo "    FAIL $label: expected content is missing from $file"
    status=1
  fi
}

expect_absent() {
  local label="$1" needle="$2" file="$3"
  if [ ! -f "$file" ]; then
    echo "    FAIL $label: $file does not exist"
    status=1
  elif grep -q -- "$needle" "$file" 2>/dev/null; then
    echo "    FAIL $label: $file holds it"
    status=1
  else
    echo "    ok   $label"
  fi
}

# `fs.atomic_write` stages ciphertext beside its target. A successful rename
# removes that sibling, but inspect any survivor directly rather than relying
# only on Neovim's configured state directories. The generated scenario itself
# intentionally contains the canary, so scanning the entire work tree would
# report the harness rather than a plugin leak.
scan_atomic_siblings() {
  local label="$1" needle="$2" dir="$3"
  local count=0 leaked=0 file
  while IFS= read -r -d '' file; do
    count=$((count + 1))
    if grep -q -- "$needle" "$file" 2>/dev/null; then
      if [ "$leaked" -eq 0 ]; then
        echo "    LEAK $label:"
      fi
      echo "           $file"
      leaked=1
    fi
  done < <(find "$dir" -maxdepth 1 -type f -name '.*.ansible-vault.nvim.*' -print0 2>/dev/null)

  if [ "$leaked" -ne 0 ]; then
    status=1
  elif [ "$count" -eq 0 ]; then
    echo "    ok   $label: no atomic siblings remain"
  else
    echo "    ok   $label: $count ciphertext-only sibling(s)"
  fi
}

# Run one scenario: build a fresh state tree, run the given Lua until it prints
# READY, then SIGKILL it and look for the secret on disk.
#
# $1 scenario name, $2 Lua body
run_scenario() {
  local name="$1" body="$2"
  # WORK stays global on purpose: the caller checks the scenario's own files
  # afterwards, and recomputing the path is how a check ends up grepping
  # something that was never there.
  WORK="$BASE/$(printf '%s' "$name" | tr -c 'a-zA-Z0-9' '_')"
  STATE="$WORK/state"
  mkdir -p "$STATE/swap" "$STATE/undo" "$STATE/backup" "$STATE/run" "$STATE/tmp"

  printf '%s\n' "$PASSWORD" > "$WORK/pass"
  chmod 600 "$WORK/pass"
  printf 'api_key: %s\n' "$SECRET" > "$WORK/vault.yml"
  "$VAULT_BIN" encrypt --vault-password-file "$WORK/pass" "$WORK/vault.yml" >/dev/null 2>&1

  cat > "$WORK/scenario.lua" <<LUA
vim.opt.runtimepath:prepend("$ROOT")
vim.o.updatecount = 200
vim.o.directory = "$STATE/swap//"
vim.o.undodir = "$STATE/undo"
vim.o.backupdir = "$STATE/backup"
vim.o.undofile = true
vim.o.swapfile = true
vim.o.backup = true
vim.o.hidden = true

require("ansible-vault").setup({
  ansible_vault_path = "$VAULT_BIN",
  password_files = "$WORK/pass",
})

local WORK = "$WORK"
local SECRET = "$SECRET"

local function wait_for(predicate)
  return vim.wait(20000, predicate, 20)
end

local function holds_secret(buf)
  local text = table.concat(vim.api.nvim_buf_get_lines(buf, 0, -1, false), "\n")
  return text:find(SECRET, 1, true) ~= nil
end

-- Enough lines to fill several blocks of a swap file, with the secret in all of
-- them: text that was replaced or deleted survives only in some.
local function long_text()
  local lines = {}
  for i = 1, 500 do
    lines[i] = ("key_%03d: %s"):format(i, SECRET)
  end
  return lines
end

$body

-- Give Neovim every reason to flush the buffer to disk before it dies.
vim.cmd("silent! preserve")
io.stdout:write("READY\n")
io.stdout:flush()
vim.wait(60000)
LUA

  echo "  $name:"
  (
    cd "$WORK" || exit 1
    XDG_RUNTIME_DIR="$STATE/run" TMPDIR="$STATE/tmp" \
      nvim --headless -u NONE -l "$WORK/scenario.lua" > "$WORK/out" 2>&1 &
    echo $! > "$WORK/pid"
    wait "$(cat "$WORK/pid")" 2>/dev/null
  ) &
  local runner=$!

  local pid=""
  for _ in $(seq 1 300); do
    [ -f "$WORK/pid" ] && pid="$(cat "$WORK/pid" 2>/dev/null)"
    grep -q READY "$WORK/out" 2>/dev/null && break
    sleep 0.1
  done

  if ! grep -q READY "$WORK/out" 2>/dev/null; then
    echo "    FAIL the scenario never reached READY; output:"
    sed 's/^/           /' "$WORK/out" 2>/dev/null
    status=1
    [ -n "$pid" ] && kill -9 "$pid" 2>/dev/null
    wait "$runner" 2>/dev/null
    return
  fi

  [ -n "$pid" ] && kill -9 "$pid" 2>/dev/null
  wait "$runner" 2>/dev/null

  scan "swap files" "$SECRET_PIECES" "$STATE/swap"
  scan "undo files" "$SECRET_PIECES" "$STATE/undo"
  scan "backup files" "$SECRET_PIECES" "$STATE/backup"
  scan "runtime dir" "$SECRET_PIECES" "$STATE/run"
  scan "temp dir" "$SECRET_PIECES" "$STATE/tmp"
  scan "password in runtime dir" "$PASSWORD" "$STATE/run"
  scan "password in temp dir" "$PASSWORD" "$STATE/tmp"
}

# ---------------------------------------------------------------------------

echo "Plaintext residue after SIGKILL:"

# 1. The plaintext is in the buffer and was never saved. Nothing on disk may
#    hold it, including the vault file itself.
run_scenario "decrypted buffer, never saved" '
vim.cmd("silent edit " .. WORK .. "/vault.yml")
local buf = vim.api.nvim_get_current_buf()
vim.cmd("VaultDecrypt")
assert(wait_for(function() return holds_secret(buf) end), "decrypt never finished")
vim.api.nvim_buf_set_lines(buf, -1, -1, false, { "extra: line" })
'
expect_absent "the vault file on disk is still ciphertext" "$SECRET" "$WORK/vault.yml"

# 2. A read-only View float. Nothing it shows may reach the disk, and it must not
#    stage the plaintext in a temporary file to get it there.
run_scenario "View float open" '
vim.cmd("silent edit " .. WORK .. "/vault.yml")
vim.cmd("VaultView")
assert(wait_for(function()
  return holds_secret(vim.api.nvim_get_current_buf())
end), "view never opened")
'
expect_absent "View left the vault file alone" "$SECRET" "$WORK/vault.yml"

# 3. An Edit scratch with unsaved plaintext in it.
run_scenario "Edit scratch with unsaved changes" '
vim.cmd("silent edit " .. WORK .. "/vault.yml")
local source = vim.api.nvim_get_current_buf()
vim.cmd("VaultEdit")
assert(wait_for(function() return vim.api.nvim_get_current_buf() ~= source end), "edit never opened")
local scratch = vim.api.nvim_get_current_buf()
assert(holds_secret(scratch), "the scratch should hold the decrypted file")
vim.api.nvim_buf_set_lines(scratch, -1, -1, false, { "more: " .. SECRET })
'
expect_absent "Edit left the vault file alone" "$SECRET" "$WORK/vault.yml"

# 4. A Create buffer that was never written.
run_scenario "Create buffer never written" '
vim.cmd("VaultCreate " .. WORK .. "/created.yml")
vim.api.nvim_buf_set_lines(0, 0, -1, false, { "api_key: " .. SECRET })
'

# 5. A successful Create ends its plaintext session before the process dies. The
#    target and any atomic sibling must contain ciphertext only.
run_scenario "Create saved then process killed" '
local target = WORK .. "/created.yml"
vim.cmd("VaultCreate " .. target)
local scratch = vim.api.nvim_get_current_buf()
vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "api_key: " .. SECRET })
vim.cmd("silent write")
assert(wait_for(function() return not vim.api.nvim_buf_is_valid(scratch) end), "Create scratch was not disposed")
assert(not holds_secret(vim.api.nvim_get_current_buf()), "Create returned plaintext instead of ciphertext")
'
expect_absent "Create wrote ciphertext, not the canary" "$SECRET" "$WORK/created.yml"
scan_atomic_siblings "Create atomic siblings" "$SECRET" "$WORK"

# 6. Whole-file Edit must likewise remove its scratch after ciphertext reaches the
#    original target.
run_scenario "whole Edit saved then process killed" '
vim.cmd("silent edit " .. WORK .. "/vault.yml")
local source = vim.api.nvim_get_current_buf()
vim.cmd("VaultEdit")
assert(wait_for(function() return vim.api.nvim_get_current_buf() ~= source end), "Edit scratch never opened")
local scratch = vim.api.nvim_get_current_buf()
assert(holds_secret(scratch), "Edit scratch should hold plaintext")
vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { "api_key: " .. SECRET, "changed: yes" })
vim.cmd("silent write")
assert(wait_for(function() return not vim.api.nvim_buf_is_valid(scratch) end), "Edit scratch was not disposed")
assert(vim.api.nvim_get_current_buf() == source, "Edit did not return to its source")
assert(not holds_secret(source), "Edit returned plaintext instead of ciphertext")
'
expect_absent "whole Edit wrote ciphertext, not the canary" "$SECRET" "$WORK/vault.yml"
scan_atomic_siblings "whole Edit atomic siblings" "$SECRET" "$WORK"

# 7. Inline Edit writes ciphertext into the source buffer only, then disposes its
#    scratch. The source is deliberately not written a second time: that remains
#    the user's ordinary save decision.
run_scenario "inline Edit saved then process killed" '
local target = WORK .. "/vars.yml"
local source = vim.api.nvim_create_buf(true, false)
vim.api.nvim_set_current_buf(source)
vim.api.nvim_buf_set_name(source, target)
vim.api.nvim_buf_set_lines(source, 0, -1, false, { "api_key: " .. SECRET })
vim.cmd("1VaultEncrypt")
assert(wait_for(function()
  return not holds_secret(source)
end), "inline fixture was not encrypted")
vim.cmd("silent write")
vim.api.nvim_win_set_cursor(0, { 1, 0 })
vim.cmd("VaultEdit")
assert(wait_for(function() return vim.api.nvim_get_current_buf() ~= source end), "inline Edit scratch never opened")
local scratch = vim.api.nvim_get_current_buf()
assert(holds_secret(scratch), "inline scratch should hold plaintext")
vim.api.nvim_buf_set_lines(scratch, 0, -1, false, { SECRET .. "-changed" })
vim.cmd("silent write")
assert(wait_for(function() return not vim.api.nvim_buf_is_valid(scratch) end), "inline scratch was not disposed")
assert(vim.api.nvim_get_current_buf() == source, "inline Edit did not return to its source")
assert(not holds_secret(source), "inline Edit left plaintext in the source")
'
expect_absent "inline Edit did not persist its unsaved source plaintext" "$SECRET" "$WORK/vars.yml"
scan_atomic_siblings "inline Edit atomic siblings" "$SECRET" "$WORK"

# 8. The explicit decrypt-and-save path. The target file is SUPPOSED to hold the
#    plaintext afterwards; everything else still must not.
run_scenario "explicit Decrypt then save" '
vim.o.backupskip = ""
vim.fn.writefile({ "before" }, WORK .. "/ordinary.yml")
vim.cmd("silent edit " .. WORK .. "/ordinary.yml")
vim.api.nvim_buf_set_lines(0, 0, -1, false, { "after" })
vim.cmd("silent write")
assert(vim.fn.readfile(vim.o.backupdir .. "/ordinary.yml~")[1] == "before", "ordinary save made no backup")

vim.cmd("silent edit " .. WORK .. "/vault.yml")
local buf = vim.api.nvim_get_current_buf()
vim.cmd("VaultDecrypt")
assert(wait_for(function() return holds_secret(buf) end), "decrypt never finished")
vim.cmd("silent write")
-- Only the second save has plaintext to back up.
assert(vim.fn.readfile(WORK .. "/vault.yml")[1]:find(SECRET, 1, true), "first save did not write plaintext")
vim.api.nvim_buf_set_lines(buf, -1, -1, false, { "saved: twice" })
vim.cmd("silent write")
assert(vim.fn.readfile(WORK .. "/vault.yml")[2] == "saved: twice", "second save did not reach disk")
'
expect_present "the file the user explicitly saved holds the plaintext, as asked" "$SECRET" "$WORK/vault.yml"

# 9. Decrypt, re-encrypt, then save. Only ciphertext was ever asked for, so no
#    copy of the plaintext may be left anywhere.
run_scenario "Decrypt then Encrypt then save" '
vim.cmd("silent edit " .. WORK .. "/vault.yml")
local buf = vim.api.nvim_get_current_buf()
vim.cmd("VaultDecrypt")
assert(wait_for(function() return holds_secret(buf) end), "decrypt never finished")
vim.cmd("VaultEncrypt")
assert(wait_for(function() return not holds_secret(buf) end), "re-encrypt never finished")
vim.cmd("silent write")
'
expect_absent "the re-encrypted file holds no plaintext" "$SECRET" "$WORK/vault.yml"

# 10. Abandoning a decrypt by reloading the file. The only thing ever asked for
#     was ciphertext, so no copy of the plaintext may survive — including in the
#    undo state the reload leaves behind.
run_scenario "Decrypt then reload then save" '
vim.cmd("silent edit " .. WORK .. "/vault.yml")
local buf = vim.api.nvim_get_current_buf()
vim.cmd("VaultDecrypt")
assert(wait_for(function() return holds_secret(buf) end), "decrypt never finished")
vim.cmd("silent! edit!")
assert(not holds_secret(buf), "the reload should have replaced the plaintext")
vim.api.nvim_buf_set_lines(buf, -1, -1, false, { "6161" })
vim.cmd("silent write")
'
expect_absent "the reloaded file holds no plaintext" "$SECRET" "$WORK/vault.yml"

# 11. Encrypting a file that was plaintext, right after editing it. Its swap and
#     undo files were the user's own until then; none of that text may outlive the
#     encryption.
run_scenario "edited plaintext file, Encrypt then save" '
-- A backup of the plaintext is the choice of whoever sets this option.
vim.o.backup = false
vim.fn.writefile(long_text(), WORK .. "/plain.yml")
vim.cmd("silent edit " .. WORK .. "/plain.yml")
local buf = vim.api.nvim_get_current_buf()
vim.cmd("normal! 2GA_edited")
vim.cmd("silent write")
vim.cmd("normal! 3GA_edited")
vim.cmd("VaultEncrypt")
assert(wait_for(function() return not holds_secret(buf) end), "encrypt never finished")
vim.cmd("silent write")
'
expect_absent "the encrypted file holds no plaintext" "$SECRET" "$WORK/plain.yml"

# 12. Most of a decrypted file is deleted before it is encrypted again. The
#     ciphertext then fits in a fraction of the memory the plaintext used.
run_scenario "Decrypt, shorten, Encrypt then save" '
vim.cmd("silent edit " .. WORK .. "/vault.yml")
local buf = vim.api.nvim_get_current_buf()
vim.cmd("VaultDecrypt")
assert(wait_for(function() return holds_secret(buf) end), "decrypt never finished")
vim.api.nvim_buf_set_lines(buf, 0, -1, false, long_text())
vim.api.nvim_buf_set_lines(buf, 0, -1, false, { "short: 1" })
vim.cmd("VaultEncrypt")
assert(wait_for(function()
  return vim.api.nvim_buf_get_lines(buf, 0, 1, false)[1]:find("$ANSIBLE_VAULT", 1, true)
end), "re-encrypt never finished")
vim.cmd("silent write")
'
expect_absent "the shortened file holds no plaintext" "$SECRET" "$WORK/vault.yml"

# 13. Killed while a password script still runs. The plaintext on screen was asked
#     to be encrypted, so nothing may put it on disk any more: not a write, and
#     not the swap file, which Neovim syncs by itself.
for encrypt in VaultEncrypt 1VaultEncrypt; do
  run_scenario "$encrypt, killed while the password script runs" '
local script = WORK .. "/script"
vim.fn.writefile({ "#!/bin/sh", "exec sleep 5" }, script)
vim.fn.setfperm(script, "rwx------")
require("ansible-vault").setup({ ansible_vault_path = "'"$VAULT_BIN"'", password_files = script })
vim.fn.writefile({ "api_key: none" }, WORK .. "/plain.yml")
vim.cmd("silent edit " .. WORK .. "/plain.yml")
vim.api.nvim_buf_set_lines(0, 0, -1, false, { "api_key: " .. SECRET })
vim.cmd("'"$encrypt"'")
for _, write in ipairs({ "write", "noautocmd write", "wall" }) do
  pcall(vim.cmd, "silent " .. write)
end
assert(holds_secret(0), "the encryption must still be waiting")
'
  expect_absent "no write saved the plaintext meanwhile" "$SECRET" "$WORK/plain.yml"
done

# 14. An interactive password must not be written anywhere, and the helper script
#     that carries it must contain no secret of its own.
echo "  interactive password residue:"
IWORK="$BASE/interactive"
mkdir -p "$IWORK/run" "$IWORK/tmp"
printf 'api_key: %s\n' "$SECRET" > "$IWORK/vault.yml"
printf '%s\n' "$PASSWORD" > "$IWORK/pass"
chmod 600 "$IWORK/pass"
"$VAULT_BIN" encrypt --vault-password-file "$IWORK/pass" "$IWORK/vault.yml" >/dev/null 2>&1
cat > "$IWORK/interactive.lua" <<LUA
vim.opt.runtimepath:prepend("$ROOT")
require("ansible-vault").setup({ ansible_vault_path = "$VAULT_BIN" })
local asked = false
vim.fn.inputsecret = function()
  asked = true
  return "$PASSWORD"
end
vim.cmd("silent edit $IWORK/vault.yml")
local buf = vim.api.nvim_get_current_buf()
vim.cmd("VaultDecrypt")
local ok = vim.wait(20000, function()
  return (vim.api.nvim_buf_get_lines(buf, 0, 1, false)[1] or ""):find("$SECRET", 1, true) ~= nil
end, 20)
io.stdout:write(asked and ok and "TYPED_OK\n" or "TYPED_FAILED\n")
io.stdout:flush()
LUA
XDG_RUNTIME_DIR="$IWORK/run" TMPDIR="$IWORK/tmp" \
  nvim --headless -u NONE -l "$IWORK/interactive.lua" > "$IWORK/out" 2>&1
if grep -q TYPED_OK "$IWORK/out"; then
  echo "    ok   a typed password decrypted the file"
else
  echo "    FAIL the typed password never decrypted the file; output:"
  sed 's/^/           /' "$IWORK/out"
  status=1
fi
scan "typed password in runtime dir" "$PASSWORD" "$IWORK/run"
scan "typed password in temp dir" "$PASSWORD" "$IWORK/tmp"
scan "plaintext in runtime dir" "$SECRET" "$IWORK/run"
helper="$IWORK/run/ansible-vault.nvim/askpass.sh"
if [ -f "$helper" ]; then
  perm="$(stat -c '%a' "$helper" 2>/dev/null || stat -f '%Lp' "$helper")"
  if [ "$perm" = "700" ]; then
    echo "    ok   the password helper is owner-only ($perm)"
  else
    echo "    FAIL the password helper is mode $perm"
    status=1
  fi
else
  echo "    ok   no password helper was installed"
fi

if [ "$status" -eq 0 ]; then
  echo "CRASH_LEAK_OK"
else
  echo "CRASH_LEAK_FAILED" >&2
fi
exit "$status"
