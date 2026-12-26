#!/usr/bin/env bash
# hpanel: the Rust compiler for the Rust sites, called by install/install.sh
# (root, once per install or update). Always the newest stable toolchain, the
# official build, installed with rustup (which checks every download).
#
#   RUST_ROOT/toolchains/1.X.Y-<target>   the compiler, root, read-only
#   RUST_ROOT/current -> toolchains/…     what the panel uses (internal/pyapp)
#
# The sites' programs are already compiled and do not need it to run. The
# previous toolchain is kept for builds in progress, older ones are removed.
#
# Env: FAMILY RUST_ROOT RUST_USER
set -euo pipefail
: "${FAMILY:?}" "${RUST_ROOT:?}" "${RUST_USER:?}"
SITE=https://static.rust-lang.org

case "$(uname -m)" in
  x86_64 | aarch64) TARGET="$(uname -m)-unknown-linux-gnu" ;;
  *) echo "Rust: procesor nesuportat ($(uname -m))" >&2; exit 1 ;;
esac

have="$(readlink "$RUST_ROOT/current" 2>/dev/null || true)"
if [[ -z "$have" ]]; then
  # The compiler takes about 1 GB, a site's build as much again.
  free_mb="$(df -Pm /opt | awk 'NR == 2 { print $4 }')"
  if ((free_mb < 3072)); then
    echo "Rust: prea puțin spațiu liber în /opt (${free_mb} MB, e nevoie de 3 GB)" >&2; exit 1
  fi
fi

# A linker, and what the usual crates build C code with (OpenSSL).
if [[ $FAMILY == debian ]]; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q gcc g++ libc6-dev make pkg-config libssl-dev
else
  dnf install -y -q gcc gcc-c++ glibc-devel make pkgconf-pkg-config openssl-devel
fi

NOLOGIN="$(command -v nologin || echo /sbin/nologin)"
getent group "$RUST_USER" >/dev/null || groupadd --system "$RUST_USER"
id "$RUST_USER" >/dev/null 2>&1 || useradd --system --gid "$RUST_USER" --home-dir "$RUST_ROOT" \
  --no-create-home --shell "$NOLOGIN" "$RUST_USER"
install -d -o root -g root -m 0755 "$RUST_ROOT" "$RUST_ROOT/toolchains"

newest() {
  local latest work new
  latest="$(curl -fsSL --retry 3 "$SITE/dist/channel-rust-stable.toml" |
    awk '/^\[pkg\.rust\]$/ { p = 1 } p && /^version = / && !v { split($3, a, "\""); v = a[2] } END { print v }')" || return 1
  [[ "$latest" =~ ^1\.[0-9]+\.[0-9]+$ ]] || { echo "Rust: nu am aflat versiunea nouă" >&2; return 1; }
  new="toolchains/$latest-$TARGET"
  [[ "$have" == "$new" && -x "$RUST_ROOT/$new/bin/cargo" ]] && return 0
  # As an unprivileged user, in its own directory: nothing downloaded runs as
  # root. Next to the toolchains, as /tmp may be small.
  rm -rf "$RUST_ROOT"/tmp.*   # an interrupted run
  work="$(mktemp -d "$RUST_ROOT/tmp.XXXXXX")"
  # shellcheck disable=SC2064
  trap "rm -rf '$work'" RETURN
  local init="$SITE/rustup/dist/$TARGET/rustup-init"
  curl -fsSL --retry 3 -o "$work/rustup-init" "$init" || return 1
  echo "$(curl -fsSL --retry 3 "$init.sha256" | cut -d' ' -f1)  $work/rustup-init" | sha256sum -c --quiet - || return 1
  chmod 0755 "$work" "$work/rustup-init"
  install -d -o "$RUST_USER" -g "$RUST_USER" -m 0755 "$work/home"
  ( cd "$work/home" && runuser -u "$RUST_USER" -- env -u RUSTUP_TOOLCHAIN HOME="$work/home" TMPDIR="$work/home" \
    RUSTUP_HOME="$work/home/rustup" CARGO_HOME="$work/home/cargo" RUSTUP_INIT_SKIP_SUDO_CHECK=yes \
    "$work/rustup-init" -y -q --no-modify-path --profile minimal --default-toolchain "$latest" >/dev/null ) || return 1
  local got="$work/home/rustup/toolchains/$latest-$TARGET"
  [[ -x "$got/bin/cargo" && -x "$got/bin/rustc" && ! -L "$got" ]] || { echo "Rust: instalare incompletă" >&2; return 1; }
  chown -hR root:root "$got" && chmod -R go-w "$got" || return 1
  rm -rf "${RUST_ROOT:?}/$new"
  mv "$got" "$RUST_ROOT/$new" || return 1
  ln -sfn "$new" "$RUST_ROOT/current.new" && mv -Tf "$RUST_ROOT/current.new" "$RUST_ROOT/current" || return 1
  local d
  for d in "$RUST_ROOT"/toolchains/*; do
    [[ "toolchains/${d##*/}" == "$new" || "toolchains/${d##*/}" == "$have" ]] || rm -rf "$d"
  done
}
newest || {
  [[ -x "$RUST_ROOT/current/bin/cargo" ]] || exit 1
  echo "Rust: rămâne versiunea instalată" >&2
}
if command -v getenforce >/dev/null && [[ "$(getenforce)" != Disabled ]]; then
  restorecon -R "$RUST_ROOT" 2>/dev/null || true
fi
"$RUST_ROOT/current/bin/rustc" -V
