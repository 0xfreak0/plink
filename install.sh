#!/bin/sh
# Installs the plink binary.
#
#   curl -fsSL https://raw.githubusercontent.com/0xfreak0/plink/main/install.sh | sh
#
# Linux on x86_64 or aarch64 gets a release binary, checked against its
# SHA-256. Any other system builds from source with cargo.
#
# Environment:
#   PLINK_VERSION      a release tag such as v0.1.0 (default: the latest release)
#   PLINK_INSTALL_DIR  where the binary goes (default: ~/.local/bin)
#   PLINK_BASE_URL     download from here in place of the GitHub release

set -eu

repo=0xfreak0/plink
dir=${PLINK_INSTALL_DIR:-$HOME/.local/bin}

say() { printf 'plink install: %s\n' "$*" >&2; }
die() {
    say "$*"
    exit 1
}
have() { command -v "$1" >/dev/null 2>&1; }

from_source() {
    have cargo || die "no release binary for $(uname -s) $(uname -m), and cargo is not installed. Install Rust from https://rustup.rs and run this again."
    say "no release binary for $(uname -s) $(uname -m): building from source with cargo"
    if [ -n "${PLINK_VERSION:-}" ]; then
        cargo install --locked --git "https://github.com/$repo" --tag "$PLINK_VERSION" --root "$tmp/root"
    else
        cargo install --locked --git "https://github.com/$repo" --root "$tmp/root"
    fi
    mv "$tmp/root/bin/plink" "$tmp/plink"
}

from_release() {
    asset=plink-$1.tar.gz
    if [ -n "${PLINK_BASE_URL:-}" ]; then
        base=$PLINK_BASE_URL
    elif [ -n "${PLINK_VERSION:-}" ]; then
        base=https://github.com/$repo/releases/download/$PLINK_VERSION
    else
        base=https://github.com/$repo/releases/latest/download
    fi
    have curl || die "curl is needed to download the release"
    say "downloading $base/$asset"
    curl -fsSL -o "$tmp/$asset" "$base/$asset" || die "the download failed: $base/$asset"
    curl -fsSL -o "$tmp/$asset.sha256" "$base/$asset.sha256" || die "the download failed: $base/$asset.sha256"
    want=$(cut -d ' ' -f 1 "$tmp/$asset.sha256")
    if have sha256sum; then
        got=$(sha256sum "$tmp/$asset" | cut -d ' ' -f 1)
    elif have shasum; then
        got=$(shasum -a 256 "$tmp/$asset" | cut -d ' ' -f 1)
    else
        die "sha256sum or shasum is needed to check the download"
    fi
    [ "$want" = "$got" ] || die "the checksum does not match: expected $want, got $got"
    tar -xzf "$tmp/$asset" -C "$tmp" plink
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

case "$(uname -s) $(uname -m)" in
"Linux x86_64") from_release x86_64-unknown-linux-gnu ;;
"Linux aarch64" | "Linux arm64") from_release aarch64-unknown-linux-gnu ;;
*) from_source ;;
esac

mkdir -p "$dir"
install -m 755 "$tmp/plink" "$dir/plink"
say "installed $("$dir/plink" --version) to $dir/plink"

case ":$PATH:" in
*":$dir:"*) ;;
*) say "$dir is not on your PATH. Add it, for example: export PATH=\"$dir:\$PATH\"" ;;
esac
