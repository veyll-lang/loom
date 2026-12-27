#!/usr/bin/env sh
set -eu

REPO="veyll-lang/loom"
LOOM_PREFIX="${LOOM_PREFIX:-$HOME/.loom}"
LOOM_VERSION="${LOOM_VERSION:-latest}"
LOOM_FORCE="${LOOM_FORCE:-0}"
BIN_DIR="$LOOM_PREFIX/bin"

arch="$(uname -m)"
case "$arch" in
  x86_64|amd64) target="x86_64-unknown-linux-gnu" ;;
  aarch64|arm64) target="aarch64-unknown-linux-gnu" ;;
  *)
    echo "✕ Unsupported architecture: $arch" >&2
    exit 1
    ;;
esac

if [ "$LOOM_VERSION" = "latest" ]; then
  tag="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1)"
else
  tag="$LOOM_VERSION"
fi

if [ -z "$tag" ]; then
  echo "✕ Could not resolve Loom release tag" >&2
  exit 1
fi

ver="${tag#v}"
if [ "$LOOM_FORCE" != "1" ] && [ -x "$BIN_DIR/loom" ]; then
  cur="$("$BIN_DIR/loom" --version 2>/dev/null | awk '{print $NF}')"
  if [ "$cur" = "$ver" ]; then
    echo "● loom $ver is already installed in $BIN_DIR"
    exit 0
  fi
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

archive="loom-${tag}-${target}.tar.gz"
base_url="https://github.com/$REPO/releases/download/$tag"
curl -fsSL "$base_url/$archive" -o "$tmp/$archive"
curl -fsSL "$base_url/SHA256SUMS" -o "$tmp/SHA256SUMS"

(cd "$tmp" && grep " $archive\$" SHA256SUMS | sha256sum -c -)

mkdir -p "$BIN_DIR"
tar -xzf "$tmp/$archive" -C "$tmp"
install -m 0755 "$tmp/loom-${tag}-${target}/loom" "$BIN_DIR/loom"
install -m 0755 "$tmp/loom-${tag}-${target}/loom-server" "$BIN_DIR/loom-server"

cat > "$LOOM_PREFIX/toolchain.json" <<EOF
{
  "loom_version": "$ver",
  "target": "$target",
  "prefix": "$LOOM_PREFIX"
}
EOF

cat > "$LOOM_PREFIX/update-check.json" <<EOF
{
  "latest_loom": "$ver"
}
EOF

"$BIN_DIR/loom" --version
echo "● Installed loom $ver and loom-server to $BIN_DIR"
