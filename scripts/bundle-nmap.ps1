<#
.SYNOPSIS
  Rebuilds third_party/nmap/nmap-win32-slim.zip from the official Nmap installer.

.DESCRIPTION
  Downloads the pinned release from nmap.org, checks its SHA-256, unpacks it with
  7-Zip and keeps only what NetLantern needs. Npcap is never included, because its
  licence does not allow redistribution. Only a fixed list of NSE scripts is kept,
  none of which tries to log in.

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

    # Word lists and attack data have no place here. Only the table that the URL
    # library needs is kept.
    Get-ChildItem (Join-Path $slim 'nselib\data') | Where-Object Name -ne 'idnaMappings.lua' |
        Remove-Item -Recurse -Force

    # A fixed list instead of Nmap's categories: even "safe" contains scripts that
    # try anonymous logins or common SNMP passwords. These only read what a service
    # tells every visitor. src/nmap.rs has the same list, and a test compares both.
    $allowed = 'http-title', 'ssl-cert', 'smb-protocols', 'rdp-ntlm-info', 'vnc-info',
             'nbstat', 'ssh-hostkey', 'sshv1', 'ssl-date', 'sslv2',
             'tls-alpn', 'http-generator', 'mysql-info', 'rtsp-methods', 'hnap-info',
             'afp-serverinfo', 'imap-capabilities', 'pop3-capabilities', 'smtp-commands', 'smb2-security-mode',
             'smb2-time'
    New-Item -ItemType Directory (Join-Path $slim 'scripts') | Out-Null
    $db = foreach ($line in [IO.File]::ReadAllLines((Join-Path $full 'scripts\script.db'))) {
        if ($line -notmatch 'filename = "([^"]+)\.nse"' -or $allowed -notcontains $Matches[1]) { continue }
        Copy-Item (Join-Path $full "scripts\$($Matches[1]).nse") (Join-Path $slim 'scripts')
        $line
    }
    if (@($db).Count -ne $allowed.Count) { throw 'Some scripts are missing from this Nmap release.' }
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
