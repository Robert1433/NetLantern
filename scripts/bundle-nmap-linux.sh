#!/bin/sh
# Rebuilds third_party/nmap/nmap-linux-slim.zip from the Nmap source in this repository.
#
# Run it as root in Alpine Linux 3.25. Alpine's C library can be linked into the
# program completely, so the result runs on any 64-bit x86 Linux distribution:
#
#   docker run --rm -v "$PWD:/src" alpine:3.25 sh /src/scripts/bundle-nmap-linux.sh
set -eu

version=7.993
sha256=270e55f04915bfcecb5db8feb959d4c5ba86a48c094520a4f1c07571e1c79c59
root=$(cd "$(dirname "$0")/.." && pwd)
source=$root/third_party/nmap/nmap-$version.tar.bz2
out=$root/third_party/nmap/nmap-linux-slim.zip
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

apk add --no-cache build-base linux-headers openssl-dev openssl-libs-static \
    zlib-dev zlib-static zip >/dev/null
echo "$sha256  $source" | sha256sum -c -
# A fixed folder, because the compiler can write its name into the program.
mkdir -p "$work/tree" && ln -sfn "$work/tree" /tmp/nmap-build
tar xjf "$source" -C /tmp/nmap-build
cd "/tmp/nmap-build/nmap-$version"

# Alpine's own libraries are used only for OpenSSL and zlib. Everything else comes from the
# Nmap source, the same way as in the official builds. libssh2 is left out: only
# scripts that log in use it.
LDFLAGS=-static CFLAGS='-O2 -Wno-error' CXXFLAGS='-O2' ./configure \
    --without-zenmap --without-ndiff --without-ncat --without-nping --disable-nls \
    --with-libpcap=included --with-libpcre=included --with-libdnet=included \
    --with-liblua=included --with-liblinear=included --without-libssh2 \
    --with-openssl >"$work/configure.log" 2>&1 || { tail -40 "$work/configure.log"; exit 1; }
make -j"$(nproc)" >"$work/make.log" 2>&1 || { grep -E "error:|undefined|\*\*\*" "$work/make.log" | tail -30; exit 1; }
strip nmap
if ldd nmap 2>/dev/null | grep -q '=>'; then echo 'nmap still needs shared libraries'; exit 1; fi

slim=$work/slim
mkdir -p "$slim/scripts" "$slim/nselib/data"
cp nmap nmap-mac-prefixes nmap-os-db nmap-protocols nmap-rpc nmap-service-probes \
    nmap-services nse_main.lua LICENSE "$slim"
cp docs/3rd-party-licenses.txt "$slim"
cp -r docs/licenses "$slim/licenses"
cp "$root/third_party/nmap/musl-COPYRIGHT.txt" "$slim/licenses/musl-license.txt"

# Word lists and attack data have no place here. Only the table that the URL
# library needs is kept.
(cd nselib && find . -path ./data -prune -o -type f -print | cpio -pdm "$slim/nselib" 2>/dev/null)
cp nselib/data/idnaMappings.lua "$slim/nselib/data"

# The same fixed list as in bundle-nmap.ps1. None of these scripts tries to log in.
# src/nmap.rs has the list too, and a test compares both.
allowed='http-title ssl-cert smb-protocols rdp-ntlm-info vnc-info nbstat ssh-hostkey sshv1
    ssl-date sslv2 tls-alpn http-generator mysql-info rtsp-methods hnap-info afp-serverinfo
    imap-capabilities pop3-capabilities smtp-commands smb2-security-mode smb2-time'
for name in $allowed; do
    cp "scripts/$name.nse" "$slim/scripts"
    grep "filename = \"$name.nse\"" scripts/script.db >>"$slim/scripts/script.db"
done

rm -f "$out"
(cd "$slim" && find . -exec touch -d '2026-01-01 00:00:00' {} + && find . -type f | sort | zip -q -9 -X "$out" -@)
ls -l "$out"
