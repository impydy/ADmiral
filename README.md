# ADmiral

ADmiral is a little Windows tool for keeping an eye on the computers in an Active Directory domain. It reads your
AD, checks which machines are up, pulls an inventory from each one (hardware, software, services, updates, who logs
on), and lets you push installers out to them. No agent to install on the clients: it uses what Windows already has
(SMB + the Service Control Manager, or WinRM).

If you've used PDQ Inventory / PDQ Deploy, the idea will feel familiar. This is a smaller, free, open-source take
on it for small and mid-sized networks.

The UI speaks Hungarian and English.

## What it can do

- **Computers** - everything in AD, grouped by OU, with online/offline state, last logon, OS, disks, NICs,
  installed software, services, local admins and logon history. Also what starts by itself (autorun entries and
  non-Microsoft scheduled tasks) and the machine certificates, with the ones about to expire flagged.
- **Hardware** - disk health (SMART / wear), battery wear, age (from the purchase date you type in, or a guess from
  the BIOS date), warranty end, and a list of the machines that are due for replacement.
- **Search** - press `Ctrl+K` anywhere to jump to a computer, user, program, printer or page. Device searches you
  use a lot can be saved and reopened from the Devices page.
- **Collections** - static lists or dynamic ones built from rules ("OS contains Windows 10 and OU is Sales").
  Compare a collection with an AD group (read-only, nothing is written to AD). In the AD sync window you can pick a
  few OUs and save them straight as a collection, then point scans, schedules and deployments at it.
- **Software & vulnerabilities** - what's installed where, matched against known CVEs (NVD + CISA KEV).
- **Windows updates** - which machines are behind on Microsoft's monthly security releases.
- **Deployments** - push an `.msi` or `.exe` from your package library to a selection of machines and watch the
  results come in. Failed ones can be retried with one click. Programs can be uninstalled from the Software list too,
  and both can be scheduled into a maintenance window (once, daily, weekly or monthly).
- **Packages** - installation chains (install, copy, restart, wait, message the users, scripts ...) built from the
  package library's files, and Windows updates (`.msu`) per Windows build, checked against the Update Catalog.
  Optionally (off by default, Settings > Package library) the programs can be matched to Chocolatey packages, to see
  when a newer stable version is out (checked on a schedule you set; the Software list shows it too).
- **Printers** - poll network printers over SNMP for toner levels and page counts, with a simple forecast.
- **USB sticks** - lent someone a stick and now nobody remembers? Add it (plug it in and read it, or pick it from the ones
  already seen) and ADmiral shows which inventoried computers it was plugged into, and when. Windows remembers old
  devices, so it doesn't have to be plugged in during the scan. Works for sticks with their own serial number.
- **Users** - AD users and where they've logged on. They can be imported from several OUs, with their own read scope.
- **Offline computers** - machines that can't be reached directly can drop their inventory into a shared folder
  with a small PowerShell script (more in [docs/setup.md](docs/setup.md)).
- **Exports** - any list to XLSX, and collections as TXT, CSV, JSON, an Ansible inventory or a PowerShell list.
- **Reports by e-mail** - computers, hardware, software, vulnerabilities or recent deployments as an XLSX or PDF
  attachment, daily / weekly / monthly, through your own SMTP server (Settings > E-mail).

ADmiral never writes to Active Directory. It only reads.

## Getting it

Grab the installer (`ADmiral-Setup-<version>.exe`) from the [Releases](../../releases) page and run it. It's a
self-contained build, so there's nothing else to install first.

After the first start, open **Settings** and fill in:

1. **Active Directory** - your domain controller and the search base (e.g. `DC=contoso,DC=local`). Kerberos is the
   default and works with the logged-on user. A plain read-only account is enough for reading AD. Only care about
   a few OUs? Pick them under **Read scope** - each one either on its own or with everything below it - and
   ADmiral leaves the rest of the domain alone.
2. **Inventory collection** - to read inventory from the computers you need an account that's a local admin on them
   (usually a dedicated service account). Inventory goes over `ADMIN$` + a short-lived service by default, or WinRM
   if you prefer.

Then hit **AD sync**, then **Scan** - and you should see your machines fill up.

Want to look around first? Put `mode = "demo"` into `admiral.toml` and you get a made-up domain with ~190 computers
to click through.

## Where things live

- Program: wherever you installed it (Program Files by default).
- Data (database, settings, logs): `C:\ProgramData\ADmiral` with the installer (or the folder you picked there);
  `%APPDATA%\ADmiral` if you run it without installing.
- Settings: `admiral.toml` in the data folder. Passwords aren't stored there; they go into `secrets.json`, encrypted
  with Windows DPAPI.
- Logs: `logs\admiral.log` in the data folder (rotates at 10 MB). **Settings -> Diagnostics** shows a grouped error
  report you can copy into an issue; it's anonymized for you.

## Command line

There's also a command-line tool, `admiral`, which is handy for scheduled tasks or running without the window:

```
admiral init              # write an example admiral.toml
admiral test              # check the AD connection
admiral refresh           # AD sync + scan + collect, good for a scheduled task
admiral list --fleet "Sales laptops"
admiral export "Sales laptops" --format csv
admiral --help            # everything else
```

## Building it yourself

You need the [.NET 10 SDK](https://dot.net).

```
dotnet build ADmiral.slnx
dotnet test
dotnet run --project src/ADmiral.Avalonia -- --demo --home ../admiral-demo
```

The last line opens the window with the demo domain (debug builds only); it works on Linux too. So do the tests: the
window is tested without a display, the PowerShell tests need `pwsh`, and tests that need real Windows bits are skipped
elsewhere.

The Windows installer is built on Windows with `packaging\build.ps1` (needs Inno Setup 6). The GitHub workflow in
`.github/workflows/build-exe.yml` does the same thing on every push to `avalonia` (the main branch) and on pull
requests, and publishes a release when you push a `v<version>` tag. The old WebView2 window lives on in the
`legacy-webview` branch.

### How the code is laid out

| Folder | What's in it |
|---|---|
| `src/ADmiral.Core` | the engine: settings, SQLite store, AD reading, scan / collect / deploy, packages, updates, vulnerabilities, printers, rules |
| `src/ADmiral.Cli` | the `admiral` command line |
| `src/ADmiral.Avalonia` | `ADmiral.exe`: the window ([Avalonia](https://avaloniaui.net)) and the background retry service |
| `tests/` | xUnit tests of the engine and the command line, and of the window |
| `packaging/` | build script, Inno Setup installer, license pages, release notes |
| `scripts/` | the offline collector script and the release signing tool |

## Security, in short

ADmiral handles admin credentials and runs things on your machines, so it tries hard not to be the weak spot:

- AD access is read-only, always.
- The window is a native program: no embedded browser and no local web server that other users or web pages could reach.
- Passwords are DPAPI-encrypted, never in the config file, never in logs, and never sent over a clear-text mail
  connection.
- Installers are hash-checked right before they're sent, and remote runs use a private, admin-only folder.
- App updates are signed (Ed25519) and checked before anything runs.

More details, and how to report a problem, are in [SECURITY.md](SECURITY.md).

## Support

Found a bug or have an idea? Open an issue. If ADmiral saves you some time and you feel like it, there's a Ko-fi link
in the app. :)

## License

GPL-3.0, see [LICENSE](LICENSE).
