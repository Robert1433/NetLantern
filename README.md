# NetLantern

NetLantern shows every device on your network and tells you what you can do with it. It is a small app for Windows and Linux, written in Rust, with [Nmap](https://nmap.org/) built in, so there is nothing else to install.

![A printer in NetLantern, with room for notes and a list of actions](docs/printer.png)

*The screenshots show made-up devices.*

## What it tells you

For each device, NetLantern answers "Can I control it remotely?" and lists what is possible, with a button where your system can do it straight away.

| Device | What you see |
| --- | --- |
| Printer | Model, status, ink or toner levels, loaded paper, how to add it to your computer, its web page |
| TV or streaming player | Whether you can control it, which phone app to use, casting, AirPlay, switching it on |
| Computer | Whether Remote Desktop, VNC, SSH or shared folders are available |
| Router, firewall, switch or access point | Its settings page and, over SNMP, which ports are in use |
| UPS | Its settings page and, over SNMP, battery charge, remaining time, load, and whether it needs a new battery |
| IP phone | Its settings page |
| Camera | Its web page and the address of its video stream |
| Server or NAS | Web page, SSH and shared folders |
| Smart home device | Its web page, and whether it supports HomeKit or Matter |

It also points out things worth checking, such as Telnet, VNC without a password, expired or weak certificates, old encryption (SSLv2, SSHv1), old or unsigned file sharing, and databases that are open to the network.

![A TV in NetLantern, in the light theme](docs/tv.png)

## Get started

1. Get the file for your system from [Releases](https://github.com/Robert1433/NetLantern/releases), or build it as described below. On Linux, allow it to run first:

   ```sh
   chmod +x NetLantern-x86_64.AppImage
   ./NetLantern-x86_64.AppImage
   ```

2. Open it and select **Scan network**.
3. Choose a device from the list.

A home network usually takes less than a minute. Phones that are asleep may appear only after another scan. **Scan deeper** checks the 1000 most common ports of one device and takes longer.

### Network score

![A camera with a low score and the problems that lowered it](docs/score.png)

Every device gets a score from 0 to 100 for how safe it looks from the network. It starts at 100 and drops for every problem, and the device's page shows what lowered it.

| Problem | Points | Examples |
| --- | --- | --- |
| Critical | −70 | VNC without a password, Docker open to the network |
| High | −25 | Telnet, SMBv1, SSLv2, an open database, a well-known SNMP code |
| Medium | −10 | FTP, an expired or weak certificate |
| Low | −5 | File sharing without required signing, a certificate that ends soon |

80 or more is good, 50 to 79 needs attention, and less than 50 is at risk. To see the worst devices first, open the list above the devices and tick **Lowest score first**.

- The points are NetLantern's own judgement, not a standard.
- The score covers only what can be seen from the network. It knows nothing about weak passwords or missing updates, and it does not look for known vulnerabilities (CVEs).
- Remote Desktop, SSH and shared folders do not lower it by themselves, because many networks need them.
- A device that shows nothing gets no score, because silence does not mean that it is safe.
- Certificates are judged by today's date, also in older audits.

### More details over SNMP

Many switches, printers and UPSes tell more to those who know their SNMP access code, also called "community". Open **Read more over SNMP** at the bottom of a device's page, type the code and select **Read**. NetLantern never tries codes on its own. The code is saved with your notes, but the next audit does not use it until you select **Read** again. NetLantern reads SNMP versions 1 and 2c, which send the code unencrypted; version 3 is not supported.

### Watch for unknown devices

Select **Watch** at the top to check the chosen networks every 5, 15, 30 or 60 minutes. You get a notification when a device appears that is in no saved audit of that network. If there is no audit yet, the first check only learns which devices are there.

- It works only while NetLantern is open. A minimised window is enough.
- A laptop that moves to another network checks nothing there.
- A phone that changes its private address appears as new. Behind a router, a device appears as new when it gets another IP address.
- On Linux, the notification needs `notify-send` (package `libnotify-bin`). The alert in the window works without it.

### Several networks

Open the list of networks at the top to choose what one scan covers. You can tick more than one connection, and add ranges behind a router, such as another VLAN: type for example `10.0.20.0/24`. A range can have up to 1024 addresses and has to be private. Two networks that use the same addresses need separate audits.

Behind a router, less is visible: MAC addresses and the names that devices announce stay in their own network, and a device whose firewall answers nothing is not found.

## Keep an audit

![Notes and an audit status for a device](docs/notes.png)

- **Your notes.** Give any device your own name, a description and as many logins as you need.
- **Category.** NetLantern shows why it put a device in a category. If it is wrong, pick the right one from the list. The actions change to match.
- **Status.** Mark each device as checked, with a problem, or solved, and show only the ones that are left. A new audit starts from zero, but a problem stays marked until you solve it.
- **Audit name.** Select **Save this audit**, or just write a note, and the scan is saved. Change its name above the device list.
- **Saved audits.** Open, rename or delete earlier audits. Changes are saved as you type.
- **Report.** Select **Report** next to a saved audit to get a PDF or an Excel workbook you can hand over. It lists what needs attention and every device with its details and score. Usernames and passwords are left out unless you ask for them, because the file is not encrypted.
- **Compare.** Select **Compare** next to a saved audit to see what changed since an earlier one: new and missing devices, opened and closed ports, new versions, new security problems and changed scores.

Each scan is a separate audit. When a new scan finds a device that you already have notes for, NetLantern copies the latest notes, category and logins to it and shows which audit they come from. Earlier audits stay as they were. The new audit is saved once you change something or select **Save this audit**.

Devices are recognised by their MAC address, not by their IP address, because many networks use the same IP addresses. Notes are therefore not copied to devices that change their MAC address, such as some phones, or to devices behind another router, whose MAC address is not visible.

A saved audit shows the devices as they were at the time of the scan.

Audits are encrypted. Only your user account on this PC can open them:

| | Folder | Protected by |
| --- | --- | --- |
| Windows | `%LOCALAPPDATA%\NetLantern\audits` | Windows data protection (DPAPI) |
| Linux | `~/.local/share/netlantern/audits` | XChaCha20-Poly1305, with a key in your keyring (GNOME Keyring, KWallet or another Secret Service) |

This also means:

- Copying the files to another PC does not work, and audits are lost if you reinstall the system or delete the keyring. They can also be lost if an administrator resets your Windows password. Make a backup, as described below.
- Any program running under your account could read them, and so can anyone who uses your unlocked PC. Keep important passwords in a password manager as well.

A copied password stays out of the Windows clipboard history and of clipboard sync. On Linux, NetLantern asks clipboard managers not to keep it, but not all of them listen. It remains on the clipboard until you copy something else.

### Backup

Under **Saved audits**, select **Make a backup**. All audits go into one file, with notes and passwords, locked with a password that you choose (Argon2id and XChaCha20-Poly1305). **Restore a backup** opens it on any PC with NetLantern, Windows or Linux. Restoring never overwrites an audit: it skips what is already there and keeps both versions of an audit that has changed. Without its password, nobody can open the backup, so keep the password somewhere safe.

## Permission

Scan only networks that you own or have permission to scan.

## Requirements

**Windows**

- Windows 10 or 11, 64-bit.
- The Microsoft Visual C++ Redistributable (x86), which the bundled Nmap needs. Most PCs already have it. If yours does not, NetLantern tells you.
- [Npcap](https://npcap.com/) is optional. Its licence does not allow it to be included here. With it, a deeper scan can also guess the operating system.

**Linux**

- A 64-bit x86 desktop with X11 or Wayland and glibc 2.35 or newer, such as Ubuntu 22.04, Debian 12 or Fedora 36.
- FUSE, which most desktops have. Without it, start the app with `./NetLantern-x86_64.AppImage --appimage-extract-and-run`.
- The usual graphics libraries of a desktop. Small systems, such as Kali in WSL, may lack some. If nothing opens, start the app from a terminal: it lists the missing libraries and, for Debian, Ubuntu and Kali, the command that installs them.
- To save audits: an unlocked keyring. GNOME and KDE have one.
- Some buttons use programs that you may need to install: Remmina, KRDC or GNOME Connections for Remote Desktop, and a file manager that opens `smb://` addresses for shared folders.

Not available on Linux: showing your screen on a TV, and guessing the operating system, which would need root.

Linux inside Windows (WSL) normally has its own virtual network, so a scan there does not show the devices in your home. Use the Windows version on such a PC.

## Privacy

NetLantern has no telemetry, no account and no server. It talks only to devices in the networks you choose. To learn their names, it asks a name server (DNS) only if that server has a private address, such as the one of a company; that server or your router may pass a question on. Versions up to 0.2.0 asked every name server of the PC, so a public one could see which local addresses were in use. Results disappear when you close the app, unless you save the audit or write a note. The only files it writes on its own are the unpacked copy of Nmap and your encrypted audits, both in the folder shown above. Reports and backups go where you save them; reports are not encrypted, backups are.

## How it works

1. **Finding devices.** Nmap host discovery, ARP, UPnP and mDNS run side by side, because each one finds devices that the others miss.
2. **Identifying them.** Nmap checks a list of telling ports on each device. NetLantern then asks the device to describe itself, for example over the Internet Printing Protocol or a TV's own information page.
3. **Explaining them.** Rules in [`src/classify.rs`](src/classify.rs) turn those findings into a category, a list of actions and a list of warnings. Every clue counts towards a category, and the one with the most points wins. With too few clues, the device stays unknown.

NetLantern only reads what devices tell every visitor. It never tries to log in, not even anonymously, and it changes no settings. Logins that you write down are only stored, never used. The one exception is the SNMP access code, which is sent to that device when you select **Read**. The bundled Nmap contains only the 21 identification scripts that NetLantern uses, and no password lists. A port scan is still visible to security software, and very old or sensitive equipment can react badly to one.

## Build

You need [Rust](https://rustup.rs/).

**Windows:** also install the Visual Studio Build Tools with the Windows SDK.

```powershell
rustup target add x86_64-pc-windows-msvc
./scripts/build-release.ps1
```

The result is `dist/NetLantern.exe`.

**Linux:** use Ubuntu 22.04, because the app does not start on systems older than the one it was built on.

```sh
sudo apt install build-essential curl squashfs-tools
./scripts/build-linux.sh
```

The result is `dist/NetLantern-x86_64.AppImage`.

Both scripts also remove local folder names from the program.

To try the interface without scanning, run:

```powershell
./dist/NetLantern.exe --demo --select 3
```

## Licence

NetLantern is distributed under the [Nmap Public Source License](LICENSE), because it includes and runs Nmap. It also includes the [Inter](https://rsms.me/inter/) font ([licence](assets/fonts/Inter-LICENSE.txt)), and the Linux version has icons from [Phosphor](https://phosphoricons.com/) ([licence](assets/linux/Phosphor-LICENSE.txt)). See [`third_party/nmap`](third_party/nmap/README.md) for what is bundled and where its source code is.

NetLantern is an independent project. It is not affiliated with or endorsed by the Nmap Project.
