# Sourced by all three test suites before Neovim or Ansible starts.
unset "${!ANSIBLE_@}"
# Named explicitly, because mktemp on macOS ignores TMPDIR otherwise.
BASE=$(mktemp -d "${TMPDIR:-/tmp}/avn.XXXXXX") || exit 1
# A lexical path through a symlink could lead config discovery into a different project.
BASE=$(CDPATH= cd -P "$BASE" && pwd -P) || exit 1
trap 'chmod -R u+rwX "$BASE" 2>/dev/null; rm -rf "$BASE"' EXIT
export HOME="$BASE/home" TMPDIR="$BASE/tmp"
export XDG_CONFIG_HOME="$BASE/config" XDG_DATA_HOME="$BASE/data"
export XDG_CONFIG_DIRS="$BASE/config-dirs" XDG_DATA_DIRS="$BASE/data-dirs"
export XDG_CACHE_HOME="$BASE/cache" XDG_STATE_HOME="$BASE/state"
export XDG_RUNTIME_DIR="$BASE/run"
mkdir -m 700 "$HOME" "$TMPDIR" "$XDG_RUNTIME_DIR" || exit 1

# The plugin also walks up from each fixture, then tries the system config.
dir=$BASE
while :; do
  if [[ -f "$dir/ansible.cfg" || -f "$dir/.ansible.cfg" ]]; then
    echo "Ansible config above the test directory. Set TMPDIR outside the project and retry." >&2
    exit 1
  fi
  # The empty prefix above a top-level directory checks /ansible.cfg too.
  [[ -z "$dir" ]] && break
  dir=${dir%/*}
done
if [[ -f /etc/ansible/ansible.cfg ]]; then
  echo "System Ansible config found. Run the tests in an environment without /etc/ansible/ansible.cfg." >&2
  exit 1
fi
