#!/bin/sh
# Builds dist/NetLantern-x86_64.AppImage, a single file that runs on most desktop
# Linux distributions. Build it on Ubuntu 22.04: programs do not start on systems
# older than the one they were built on.
#
# Needs Rust, a C compiler, curl and mksquashfs (apt install squashfs-tools).
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

# The small program that starts an AppImage: https://github.com/AppImage/type2-runtime
runtime=20251108
sha256=2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d

# Rust puts source paths into programs, and those can contain a user name.
sysroot=$(rustc --print sysroot)
cargo_home=${CARGO_HOME:-$HOME/.cargo}
separator=$(printf '\037')
CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$HOME=home$separator--remap-path-prefix=$sysroot=rust"
CARGO_ENCODED_RUSTFLAGS="$CARGO_ENCODED_RUSTFLAGS$separator--remap-path-prefix=$cargo_home=cargo"
CARGO_ENCODED_RUSTFLAGS="$CARGO_ENCODED_RUSTFLAGS$separator--remap-path-prefix=$root=netlantern"
export CARGO_ENCODED_RUSTFLAGS
target=${CARGO_TARGET_DIR:-$root/target}
cargo build --release --locked
for folder in "$cargo_home" "$sysroot" "$root" "$HOME/."; do
    if grep -qaF "$folder" "$target/release/netlantern"; then
        echo "The program contains the folder name $folder" >&2
        exit 1
    fi
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
app=$work/app
mkdir -p "$app/usr/bin" "$app/usr/share/licenses" "$root/dist"
cp "$target/release/netlantern" "$app/usr/bin/netlantern"
ln -s usr/bin/netlantern "$app/AppRun"
cp assets/linux/netlantern.desktop "$app"
cp assets/icon.png "$app/netlantern.png"
ln -s netlantern.png "$app/.DirIcon"
cp LICENSE "$app/usr/share/licenses/NetLantern.txt"
cp assets/linux/*-LICENSE.txt assets/fonts/*-LICENSE.txt "$app/usr/share/licenses"

curl -fsSL -o "$work/runtime" \
    "https://github.com/AppImage/type2-runtime/releases/download/$runtime/runtime-x86_64"
echo "$sha256  $work/runtime" | sha256sum -c -
mksquashfs "$app" "$work/files" -quiet -no-progress -all-root -no-xattrs -comp zstd -mkfs-time 0 -all-time 0
out=$root/dist/NetLantern-x86_64.AppImage
cat "$work/runtime" "$work/files" >"$out"
chmod +x "$out"
ls -l "$out"
