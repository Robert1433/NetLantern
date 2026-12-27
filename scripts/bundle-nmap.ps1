<#
.SYNOPSIS
  Rebuilds third_party/nmap/nmap-win32-slim.zip from the official Nmap installer.

.DESCRIPTION
  Downloads the pinned release from nmap.org, checks its SHA-256, unpacks it with
  7-Zip and keeps only what NetLantern needs. Npcap is never included, because its
  licence does not allow redistribution. NSE scripts that attack, brute-force or
  send data to third parties are left out.

.EXAMPLE
  ./scripts/bundle-nmap.ps1 -SevenZip "C:\Program Files\7-Zip\7z.exe"
#>
param(
    [string]$SevenZip = '7z',
    [string]$Installer = ''
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$version = '7.993'
$sha256 = '22e5928d1738a1b94ffd3643014f52cb87d467dbec4cff9e5f721fe0b3782f1b'
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root 'third_party\nmap\nmap-win32-slim.zip'
$work = Join-Path ([IO.Path]::GetTempPath()) ("netlantern-" + [Guid]::NewGuid().ToString('N'))
$full = Join-Path $work 'full'
$slim = Join-Path $work 'slim'
New-Item -ItemType Directory -Force $full, $slim | Out-Null

try {
    if (-not $Installer) {
        $Installer = Join-Path $work 'nmap-setup.exe'
        Invoke-WebRequest -UseBasicParsing "https://nmap.org/dist/nmap-$version-setup.exe" -OutFile $Installer
    }
    $actual = (Get-FileHash $Installer -Algorithm SHA256).Hash
    if ($actual -ne $sha256) { throw "Checksum mismatch: $actual" }

    & $SevenZip x $Installer "-o$full" -y | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "7-Zip failed with exit code $LASTEXITCODE" }

    $files = 'nmap.exe', 'libcrypto-3.dll', 'libssl-3.dll', 'libssh2.dll', 'zlibwapi.dll',
             'ca-bundle.crt', 'nmap-mac-prefixes', 'nmap-os-db', 'nmap-protocols', 'nmap-rpc',
             'nmap-service-probes', 'nmap-services', 'nse_main.lua', 'LICENSE', '3rd-party-licenses.txt'
    foreach ($f in $files) { Copy-Item (Join-Path $full $f) $slim }
    Copy-Item (Join-Path $full 'licenses') $slim -Recurse
    Copy-Item (Join-Path $full 'nselib') $slim -Recurse

    # Keep only default/safe scripts, and never the categories below.
    $banned = 'brute', 'dos', 'exploit', 'external', 'fuzzer', 'intrusive', 'malware', 'vuln', 'broadcast'
    New-Item -ItemType Directory (Join-Path $slim 'scripts') | Out-Null
    $db = foreach ($line in [IO.File]::ReadAllLines((Join-Path $full 'scripts\script.db'))) {
        if ($line -notmatch 'filename = "([^"]+)", categories = \{(.*?)\}') { continue }
        $name = $Matches[1]
        $cats = [regex]::Matches($Matches[2], '"([^"]+)"') | ForEach-Object { $_.Groups[1].Value }
        if ($cats | Where-Object { $banned -contains $_ }) { continue }
        if (-not ($cats | Where-Object { $_ -in 'default', 'safe' })) { continue }
        Copy-Item (Join-Path $full "scripts\$name") (Join-Path $slim 'scripts')
        $line
    }
    [IO.File]::WriteAllText((Join-Path $slim 'scripts\script.db'), (($db -join "`n") + "`n"))

    New-Item -ItemType Directory -Force (Split-Path $out) | Out-Null
    if (Test-Path $out) { Remove-Item $out }
    Push-Location $slim
    try { & $SevenZip a -tzip -mx=9 $out '*' | Out-Null } finally { Pop-Location }
    if ($LASTEXITCODE -ne 0) { throw "7-Zip failed with exit code $LASTEXITCODE" }
    '{0} scripts kept, {1:N1} MB, {2}' -f @($db).Count, ((Get-Item $out).Length / 1MB), $out
}
finally {
    Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
}
