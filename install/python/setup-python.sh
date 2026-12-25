#!/usr/bin/env bash
# hpanel: Python versions for the Python sites, called by install/install.sh
# (root, once per install or update). The distribution's python3 is always
# usable; newer versions are the python-build-standalone builds, installed
# with uv (which checks their SHA-256) and kept up to date on every run.
#
#   PY_ROOT/store/cpython-3.X.Y-…   the interpreters, root, read-only
#   PY_ROOT/3.X -> store/cpython-3.X-…  what the panel offers (internal/pyapp)
#   PY_ROOT/uv                      uv, in its own virtual environment
#
# Old versions are never removed: sites may still use them.
#
# Env: FAMILY PY_ROOT PY_USER  [PY_VERSIONS=3.14,3.13]
#      default: the two newest stable versions (the newest is the default for
#      new sites), plus everything installed before
set -euo pipefail
: "${FAMILY:?}" "${PY_ROOT:?}" "${PY_USER:?}"

if [[ $FAMILY == debian ]]; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q python3 python3-venv
else
  dnf install -y -q python3 python3-pip
fi

NOLOGIN="$(command -v nologin || echo /sbin/nologin)"
getent group "$PY_USER" >/dev/null || groupadd --system "$PY_USER"
id "$PY_USER" >/dev/null 2>&1 || useradd --system --gid "$PY_USER" --home-dir "$PY_ROOT" \
  --no-create-home --shell "$NOLOGIN" "$PY_USER"
install -d -o root -g root -m 0755 "$PY_ROOT"

more() {
  # As an unprivileged user: nothing downloaded runs as root. The two
  # directories go back to root below, whatever happens.
  install -d -m 0755 "$PY_ROOT/uv" "$PY_ROOT/store"
  # The versions too: uv rewrites a few of its files in them on every run.
  chown -hR "$PY_USER:$PY_USER" "$PY_ROOT/uv" "$PY_ROOT/store"
  local work; work="$(mktemp -d)"; chown "$PY_USER:$PY_USER" "$work"
  as_py() { ( cd "$work" && runuser -u "$PY_USER" -- env HOME="$work" UV_PYTHON_INSTALL_DIR="$PY_ROOT/store" UV_NO_CONFIG=1 "$@" ); }
  [[ -x "$PY_ROOT/uv/bin/python3" ]] && "$PY_ROOT/uv/bin/python3" -I -c '' 2>/dev/null || as_py python3 -m venv --clear "$PY_ROOT/uv" || return 1
  as_py "$PY_ROOT/uv/bin/python3" -m pip install -q --no-cache-dir --disable-pip-version-check --upgrade uv || return 1
  local uv="$PY_ROOT/uv/bin/uv" want="${PY_VERSIONS:-}" v
  if [[ -z "$want" ]]; then
    want="$(as_py "$uv" python list --only-downloads --output-format json | python3 -I -c '
import json, re, sys
minors = {int(v["version"].split(".")[1]) for v in json.load(sys.stdin)
          if v["implementation"] == "cpython" and v.get("variant", "default") == "default" and re.fullmatch(r"3\.\d+\.\d+", v["version"])}
print(",".join(f"3.{m}" for m in sorted(minors)[-2:]))')" || return 1
  fi
  for v in "$PY_ROOT"/3.*; do [[ -L "$v" ]] && want+=",$(basename "$v")"; done
  local rc=0 done_=,
  for v in ${want//,/ }; do
    [[ "$done_" == *",$v,"* ]] && continue
    done_+="$v,"
    as_py "$uv" python install --no-bin --quiet "$v" || { echo "Python $v nu a putut fi instalat" >&2; rc=1; continue; }
    # A newer patch release, when there is one.
    as_py "$uv" python upgrade --quiet "$v" || echo "Python $v: rămâne versiunea instalată" >&2
    local dir; dir="$(find "$PY_ROOT/store" -maxdepth 1 -type d -name "cpython-$v.*" -printf '%f\n' | grep -v freethreaded | sort -V | tail -1)"
    [[ -n "$dir" && -x "$PY_ROOT/store/$dir/bin/python3" ]] || { echo "Python $v: lipsește interpretorul" >&2; rc=1; continue; }
    ln -sfn "store/$dir" "$PY_ROOT/$v.new" && mv -Tf "$PY_ROOT/$v.new" "$PY_ROOT/$v"
  done
  rm -rf "$work"
  return $rc
}
RC=0
more || RC=1
[[ -d "$PY_ROOT/store" ]] && chown -hR root:root "$PY_ROOT/store" "$PY_ROOT/uv" && chmod -R go-w "$PY_ROOT/store" "$PY_ROOT/uv"
if command -v getenforce >/dev/null && [[ "$(getenforce)" != Disabled ]]; then
  restorecon -R "$PY_ROOT" 2>/dev/null || true
fi
[[ $RC == 0 ]] || echo "unele versiuni Python lipsesc; site-urile le pot folosi pe celelalte" >&2
for v in "$PY_ROOT"/3.*; do [[ -L "$v" ]] && echo "Python $(basename "$v"): $("$v/bin/python3" -V)"; done
echo "Python al distribuției: $(python3 -V)"
