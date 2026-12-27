<#
.SYNOPSIS
  Builds dist/NetLantern.exe without leaving the builder's folder or user names in it.

.DESCRIPTION
  Rust puts source paths into executables for error messages. On a normal PC those
  paths contain the Windows user name. This script replaces them with neutral names
  and then searches the finished exe to make sure nothing was left.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$target = 'x86_64-pc-windows-msvc'
$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE '.cargo' }
$sysroot = (& rustc --print sysroot).Trim()

# The last matching rule wins, so the most general one comes first.
$flags = @(
    '-Ctarget-feature=+crt-static',
    "--remap-path-prefix=$($env:USERPROFILE)=home",
    "--remap-path-prefix=$sysroot=rust",
    "--remap-path-prefix=$cargoHome=cargo",
    "--remap-path-prefix=$root=netlantern"
)
$previous = $env:CARGO_ENCODED_RUSTFLAGS
$env:CARGO_ENCODED_RUSTFLAGS = $flags -join [char]0x1f
Push-Location $root
try {
    & cargo build --release --locked --target $target
    if ($LASTEXITCODE -ne 0) { throw "cargo failed with exit code $LASTEXITCODE" }
}
finally {
    Pop-Location
    $env:CARGO_ENCODED_RUSTFLAGS = $previous
}

$exe = Join-Path $root "target\$target\release\netlantern.exe"
$bytes = [IO.File]::ReadAllBytes($exe)
foreach ($encoding in [Text.Encoding]::GetEncoding(28591), [Text.Encoding]::Unicode) {
    if ($encoding.GetString($bytes).IndexOf("Users\$($env:USERNAME)", [StringComparison]::OrdinalIgnoreCase) -ge 0) {
        throw 'The exe contains the name of the current Windows user.'
    }
}
$dist = Join-Path $root 'dist'
New-Item -ItemType Directory -Force $dist | Out-Null
Copy-Item $exe (Join-Path $dist 'NetLantern.exe') -Force
'{0:N1} MB, {1}' -f ($bytes.Length / 1MB), (Join-Path $dist 'NetLantern.exe')
