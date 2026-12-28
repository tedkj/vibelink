# VibeLink

Plug in and see which switch, port and VLAN you are on, and the first thing on the network that
is broken.

Plug the laptop into a network jack (or join a Wi-Fi network) and VibeLink checks it top to
bottom: the link, the switch and port, the VLAN, the address, the gateway, DNS, the clock and the
internet. Each one gets a row with a plain finding and the details one click away, and one
sentence at the top names the first thing that is broken ("No link: the cable or the port is
dead."). Think of it as a network tester in software. It is written in Rust with a native Slint
interface, with no browser engine inside, in one small exe.

## What it does

- **Link:** connected or not, speed, duplex, and a warning for 100 Mbps on a card that does
  1 Gbps (usually a damaged pair or a two-pair cable) or for half duplex.
- **Switch:** press Listen and VibeLink listens for the switch's own announcements (LLDP and
  CDP) for about a minute: switch name, port, VLAN, voice VLAN, PoE and more. When more than one
  device claims to be the switch, it says so instead of picking one.
- **Wi-Fi:** network name, signal, band, channel and speed, on a Wi-Fi adapter.
- **IP and IPv6:** the address, DHCP or static, the lease, and plain words for the usual trouble
  (no DHCP answer, an address someone else already uses).
- **Gateway, DNS, time and internet:** your router answers or not, each DNS server answers and
  how fast, the clock's offset, and whether you are online or behind a sign-in page (a captive
  portal), with a button to open it.
- It runs again by itself when the network changes, and Copy report / Save report give you the
  whole picture as text.

## What it doesn't do

VibeLink only looks. It never changes a network setting, and the frames it hears while listening
stay on your PC. It doesn't run as admin: Listen is the one exception, below.

## What it touches on your PC

- **Admin rights:** only for Listen. Windows asks once, and a short-lived helper listens for the
  switch for about a minute, then exits. Everything it hears is read by the normal, unelevated
  app. Listen needs Windows 11 24H2 or Windows Server 2025. The helper is this same program,
  VibeLink.exe, started again with administrator rights. The Windows prompt shows its publisher.
  Check it before you agree. It also works when a standard user types an administrator's name and
  password (or PIN) at the Windows prompt.
- **Wi-Fi details** need Windows' location permission on newer Windows; without it VibeLink says
  so and offers the settings page, and the other rows carry on.
- **Keeps:** settings in `%APPDATA%\com.tedkj.vibelink`. Run from a USB stick (or with a file
  named `portable` next to the exe) it keeps them in `VibeLink-data` beside the exe instead, and
  writes nothing to the PC's profile or registry. A copy on the drive that holds Windows or your
  AppData folder is never taken for a stick: only a file named portable makes it portable.
  Windows itself still records that a program ran
  (Prefetch, recent-programs lists), and keeps the location permission you give it under the
  exe's path, so on each PC (and for each drive letter) it may ask again. On a stick that can't be
  written, the saved settings are read and changes last until VibeLink closes.
- Its command line's background watches (`VibeLink-cli.exe start watch`) keep their run files,
  locks and temporary files in `%LOCALAPPDATA%\com.tedkj.vibelink\runs` (run files go after 30
  days; a portable copy's in `VibeLink-data`).
- **Uninstalling** removes the two exes, the licence files, the Start menu shortcut and the
  uninstall entry. The settings folder and `%LOCALAPPDATA%\com.tedkj.vibelink` stay, so a
  reinstall finds them where they were. A `VibeLink-data` folder beside the exe stays too, and the
  uninstaller says where it is. Delete them if you want them gone.

## What it connects to

Your router, your DNS servers, the time server Windows uses (or time.windows.com), and
Microsoft's own online test (`www.msftconnecttest.com`, the one Windows uses, and
`ipv6.msftconnecttest.com` when the adapter has a global IPv6 address), at start and when the network changes.
The DNS question is for `dns.msftncsi.com`, the name Windows' own check uses. Cloudflare's
1.1.1.1 is asked the same question on every check, beside your own DNS servers, so the verdict
can say "yours doesn't answer, 1.1.1.1 does". About's "Check this install" fetches a signed release list from getvibeware.com, only
when you press it. No accounts, no ads, nothing sent about you.

The signature part of "Check this install" stays offline, so it does not ask whether the signing
certificate was revoked. It compares each file with the signed release list instead. An old copy
of that list can hide that a newer version exists. It cannot make a changed file pass.

## From a script or an AI agent

`VibeLink-cli.exe`, installed beside `VibeLink.exe` (by default in
`%LOCALAPPDATA%\Programs\VibeLink`), is VibeLink for scripts and AI agents: a console program that
answers with one JSON document on stdout (exit code 0 done, 1 not done, 2 wrong command line), so
`$x = & VibeLink-cli.exe check` in PowerShell waits for it and captures the answer.
`VibeLink-cli.exe help` describes every command, option, field and error code, so an agent that
has never seen VibeLink can use it from that alone. Every answer says whether the command line ran
`elevated` (it never elevates itself). `--out <file.json>` also writes the document to a file, on
every outcome but a wrong command line; it is refused before any work when its name does not end
in `.json`, when its folder does not exist, when it would land in VibeLink's own data folders (or,
elevated, in Windows, Program Files or a Startup folder), or when a file is already there (unless
`--overwrite`). A refusal carries a word in `error.state`, never advice.

| Command | What it does |
|---|---|
| `help` | Every command, option, default, example and result field |
| `version` | The app, its version, the contract version (2) and `elevated` |
| `adapters [--private]` | The adapters VibeLink can check and which one the default route goes through (nothing is sent) |
| `check [--adapter <name, index or GUID>] [--private] [--report file.txt]` | One check, layer by layer, as the window's Run again: every row with its finding and details, the verdict, and typed facts (link, Wi-Fi, IPv4, IPv6, gateway, DNS, time, internet) |
| `watch [--for 30m] [--every 60s] [--adapter ...] [--private]` | Checks at the start, every `--every` (30 s at least) and after each change of the adapter, with the link's drops timed from Windows' change notices: what broke, when, and for how long |
| `start watch ...`, `status <id>`, `stop <id>`, `runs` | The same watch in the background (one at a time), its answer so far, ending it early, and the list |

Without `--adapter`, `check` and `watch` take the adapter the default route goes through (the one
in use), not the one the window remembers; two adapters with the same name are refused, never
guessed at. `check` contacts what the window contacts, once: your DNS servers and Cloudflare's
1.1.1.1 (both asked for `dns.msftncsi.com`), your gateway, Windows' time server
(time.windows.com unless set otherwise), `www.msftconnecttest.com` and, with a global IPv6 address,
`ipv6.msftconnecttest.com`; a server name of one label (no dot) that Windows Time is set to may go
out by LLMNR or mDNS to every device on the local network, as for any app on this PC. A watch does
that at every check: on its clock (`--every 30s` is 2 880 checks a day) and after changes of its
adapter (30 an hour at most), so at most 3 600 checks a day. `adapters` sends nothing. Listening for the switch (LLDP and CDP) needs administrator rights,
so it stays in the window: there the Switch row is `needs_admin` with `needs: "listen"`, and
there is no `listen` command.

Private values stay private: hardware addresses (your card's, the router's, the Wi-Fi access
point's BSSID, which places you to within metres) are masked to their maker part
(`00:1B:21:xx:xx:xx`, the maker named from those three bytes alone), IPv6 addresses that are
global or built from a hardware address are masked, and adapters' GUIDs are left out unless you add
`--private`, in every field, finding and verdict and in the `--report` file alike. A captive
portal is named by its host only, always: its path can carry a session token. On Windows 11 24H2
and later the command line reads Windows' location setting first (only reads it); when it is off,
the Wi-Fi layer says `needs: "location"` without a single Wi-Fi call and the other layers are
checked as usual.

A background watch (`start watch`) leaves the terminal's job when the job allows it, so it keeps
running after the terminal closes. `stop <id>` ends it. With `--out <file> --overwrite`, the old
file is gone once the watch starts.

A real run (trimmed), on a laptop whose cable is unplugged:

```text
> VibeLink-cli.exe check --adapter ethernet
{
  "app": "vibelink",
  "version": "0.8.0",
  "contract": 2,
  "elevated": false,
  "command": "check",
  "ok": true,
  "result": {
    "summary": "No link: the cable or the port is dead.",
    ...
    "verdict": {
      "state": "fail",
      "text": "No link: the cable or the port is dead.",
      "notes": []
    },
    "layers": [
      ...
      {
        "id": "switch",
        "name": "Switch",
        "state": "needs_admin",
        "line": "Not checked: listening for the switch (LLDP and CDP) needs administrator rights, which this command line never asks for",
        ...
        "needs": "listen",
        ...
```

It only checks: it never changes a network setting, never renews a lease, never connects or
disconnects Wi-Fi, never opens a portal, a browser or Settings, never asks for administrator
rights, never checks for updates and never changes the window's settings. `VibeLink.exe` itself is
unchanged.

## Download

Get the installer from [Releases](https://github.com/tedkj/vibelink/releases) or from
[getvibeware.com](https://getvibeware.com). It installs for your user only, without admin rights.
The installer, VibeLink.exe, VibeLink-cli.exe and the uninstaller are code signed by "Open
Source Developer Ted Kenneth Johansen" (right-click, Properties, Digital Signatures). Compare the installer's
SHA-256 with the one on the release page:

```powershell
Get-FileHash .\VibeLink_0.8.0_x64-setup.exe
```

Builds are not reproducible yet. The hash and the signature show that your download is the
published file. They do not show that it was built from this source.

There is a portable copy too, `VibeLink_<version>_x64-portable.zip`, on the same release page: the
same two signed exes with a file named `portable` beside them, and no installer. Unzip it to a folder of your own
and start `VibeLink.exe`; it keeps what it saves in `VibeLink-data` next to the exe. Its SHA-256 is in
`SHA256SUMS.txt` as well.

## Building from source

You need Rust on Windows (the MSVC target). `rust-toolchain.toml` pins version 1.99.1, and
rustup picks it up by itself.

```sh
cargo build --release --locked
```

The app is then at `target\release\vibelink.exe`, its command line at
`target\release\vibelink-cli.exe`.

`vendor/` holds no crates: Slint 1.19.1 has the repaint fix the app once patched in;
`vendor/README.md` says what it was.

The test suites are kept out of this repository. Comments in the code that name a file under
`tests/` refer to them. Mentions of DECISIONS in comments point to
the author's own notes, which are not published. The command line's shared plumbing
(`cli_guard`, `cli_core` and `cli_runs`) is the [`vibeware-cli`](https://github.com/tedkj/vibeware-cli) library, the same for every
VibeWare app. Not every app uses every part of it. `cargo audit` reports 0 vulnerabilities and a handful of "unmaintained" notices for
crates the UI toolkit (Slint) pulls in.
One advisory is set aside in `.cargo/audit.toml`: RUSTSEC-2026-0724 in `zbus`, a crate for
Linux desktops that is not part of the Windows app.

### Building the installer

`installer\build.ps1` builds the app and its installer,
`target\release\bundle\VibeLink_<version>_x64-setup.exe`, and the portable zip beside it. It needs the official NSIS 3.13:
download `nsis-3.13.zip` from SourceForge (SHA-256
`ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8`) and unpack it to
`_tools\nsis-3.13` in the folder that holds this repository (`..\_tools\nsis-3.13`). The script
checks that whole folder against a pinned hash before it runs anything from it.
`installer\notices.ps1` writes `THIRD-PARTY-NOTICES.txt` for each build (every crate the app
links, with its licence text), and the installer puts it and `LICENSE` next to the app.

## License

[AGPL-3.0](LICENSE) (AGPL-3.0-only). Use it, change it, share it. If you hand out a changed
version, or run one as a service for other people, you share your changes under the same license.
Slint is used under its GPLv3 option.

Made in Norway by Ted K. Johansen.
