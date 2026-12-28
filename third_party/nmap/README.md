# Bundled Nmap

NetLantern uses the Nmap Security Scanner (https://nmap.org/), version 7.993.

| File | Contents |
| --- | --- |
| `nmap-win32-slim.zip` | The official Windows build, reduced to what NetLantern needs. It is built into the exe. |
| `nmap-linux-slim.zip` | A Linux build made from the source below, reduced in the same way. It is built into the Linux app. |
| `musl-COPYRIGHT.txt` | The licence of the C library inside the Linux build. |
| `nmap-7.993.tar.bz2` | The complete, unmodified source code from nmap.org. |

## What was changed

On Windows, the programs and libraries are the unmodified official files. The Linux program is compiled from the unmodified source, with everything it needs inside it (musl, OpenSSL and zlib from Alpine Linux). It has no SSH library, because only scripts that log in use one.

These parts were left out:

- Npcap, because its licence does not allow redistribution
- Zenmap, Ncat, Nping and Ndiff, because NetLantern does not use them
- the Microsoft Visual C++ runtime installer
- all scripts except the 21 that NetLantern uses to identify devices; none of those tries to log in
- the script data files, such as word lists, except the character table that Nmap's URL library needs

`scripts/script.db` was shortened to match the remaining scripts.

## Rebuild it

`scripts/bundle-nmap.ps1` downloads the official installer, checks its SHA-256 and creates the Windows archive again. It needs 7-Zip.

`scripts/bundle-nmap-linux.sh` checks the source, compiles it in Alpine Linux and creates the Linux archive.

| Download | SHA-256 |
| --- | --- |
| `nmap-7.993-setup.exe` | `22e5928d1738a1b94ffd3643014f52cb87d467dbec4cff9e5f721fe0b3782f1b` |
| `nmap-7.993.tar.bz2` | `270e55f04915bfcecb5db8feb959d4c5ba86a48c094520a4f1c07571e1c79c59` |

## Licences

Nmap is distributed under the Nmap Public Source License. The archive contains its licence text and those of the libraries it uses.
