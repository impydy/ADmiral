# Setting things up

A few parts of ADmiral need a bit more than filling in a form. Here's how to get them going.

## The collection account

To read inventory and to deploy, ADmiral needs an account that's a local admin on the target computers. A
dedicated domain service account added to the computers' local Administrators group (via GPO) works well.

By default ADmiral connects to `\\computer\ADMIN$`, drops a small read-only script into its own private folder
(`C:\Windows\ADmiral\<random>`, admins only), runs it once through a temporary service, reads the result and cleans
up. If you'd rather use WinRM, switch **Settings -> Inventory collection -> Method** to WinRM.

- Kerberos is the default and the recommended choice. Use host names that match the computers' names in AD, or
  Kerberos won't find the right SPN.
- NTLMv2 is only used if you tick the fallback, and only after Kerberos really refused the login (never just
  because a server was unreachable).
- WinRM `basic`/`ssl` sends the password in a readable form, so ADmiral only allows it over HTTPS.

## Computers that can't be reached (offline inbox)

Some machines sit behind a VPN or a firewall that ADmiral can't get through. They can send their inventory as a file
instead:

1. Make a shared folder, e.g. `\\fileserver\admiral-inbox`.
2. Set its **NTFS** permissions like this (this matters, ADmiral checks it and refuses to import otherwise):
   - Domain Computers: *Create files / write data*, **this folder only**
   - CREATOR OWNER: *Modify*, **files only**
   - SYSTEM, Administrators and the account ADmiral runs as: *Full control*
   - nobody else
   Turn on SMB signing (or encryption) for the share too.
3. In ADmiral, **Settings -> File collection**: enter the folder, then save the `ADmiral-Collect.ps1` script.
4. Put the script into a GPO as a **computer Startup script** (Computer Configuration -> Policies -> Windows Settings
   -> Scripts -> Startup -> PowerShell Scripts) with the parameter `-OutputPath \\fileserver\admiral-inbox`. Keep the
   script in the GPO's SYSVOL folder, never in the inbox itself.

Each computer writes `<NAME>.admiral.json`, and ADmiral picks it up on start, on the button, and in every round of
the retry service. A file only counts for the computer whose account wrote it, so one machine can't send in fake data
for another. Files planted under someone else's name, broken files and older-than-current files are deleted.

If you can only run it as a user Logon script, tick *Accept files written by user accounts*. Be aware that then any
domain user could hand in a file for any computer.

## Login tracking

When a computer's event log can't be read remotely, the login tracking script can record logons into a shared folder
instead (**Settings -> Login tracking**). Same folder permissions as above.

The user who's logged on when a computer gets scanned goes into the logon history too (once a day per user and
computer). The history is kept for 60 days by default - change it under **Settings -> Login tracking**.

## The retry service

ADmiral can install a small Windows service ("ADmiral retry") that keeps going while the window is closed: it retries
the computers that were offline or failed, reads the inboxes, and (with sync on) listens for the other instances and
runs the automatic sync. **Settings -> Retry service -> Install**. It runs as the account you give it (by default the
saved AD account), so install ADmiral with the installer first: running a service from a folder every user can change
would be a bad idea, and ADmiral won't do it.

## Sync between ADmiral instances

If more than one admin runs ADmiral (say, one per site), they can share computers, collections, users and printers.

1. **Settings -> Synchronisation**: turn it on, and type the same shared key (at least 16 characters, longer is better) on
   every instance.
2. List the peers (`host` or `host:port`).
3. The allowed network defaults to your own `/24`. Widen it if the peers are elsewhere.
4. If one instance sees the other but not the other way round, the firewall of the one that isn't seen blocks the
   sync port. Hit **Add to the firewall rules** there (desktop app) - it adds the smallest rule that does the job:
   inbound TCP on the sync port only, for ADmiral only, from the sync network only, Domain and Private profiles.
   **Save firewall script...** gives you the same thing as `ADmiral-Firewall.ps1`, to run as admin on another machine.

What to know:

- Everything is encrypted and authenticated with keys derived from the shared key. Wrong key = nothing happens.
- Settings and passwords are never synced.
- A computer that only a peer knows about isn't scanned or deployed to until your own AD sync sees it too. A peer
  can't change what your AD says about a computer (name, host, OU, OS...).
- Collections and tags do sync. If a peer changed a collection, or tagged a computer, and nobody edited it on your
  side since, the deploy confirmation will tell you, so you can double-check before you install something.

## Packages and deployments

Add installers to the package library (**Package library -> Add file...**), with the vendor's SHA-256 if you have it. The
copy shows in the status bar, and you can keep working meanwhile. When you deploy, ADmiral re-checks the file's hash,
copies it to each machine, runs it with the switches you picked (presets for the usual silent switches are there), and
collects the exit codes and logs.

**Newer versions from Chocolatey (optional).** This one is off by default: turn it on under Settings > Package library
(**Chocolatey feature**). Until then there's no Chocolatey button, no Chocolatey column, and nothing goes to
community.chocolatey.org. **Chocolatey check** goes through the programs you added by hand and matches each one
to a package of the Chocolatey community repository by its name (only when the hit is clear, so "7-Zip" becomes `7zip`;
a vague name stays unmatched). Then it reads the newest *stable* version of every matched package (pre-releases never
count) and marks the ones where Chocolatey has something newer than your library. The **Chocolatey...** button on a row
lets you set the match yourself: paste the package's page (e.g. `https://community.chocolatey.org/packages/firefox`) or
pick one from the search, and set the bitness (x64 / x86) and language (e.g. `hu`) you deploy. The dialog then shows the
installer links the package's install script uses for that bitness, with the SHA-256 where the script has one, which
you can use with **Check vendor hash** once you've added the new installer. A match you set by hand is never replaced by
the automatic one. Nothing is downloaded into the library and nothing is installed: Chocolatey is only asked, through
your proxy. Many packages don't put the language in their links. In that case every link for the bitness is shown, and
you'll want to check the language on the vendor's site.

The check also runs by itself, every 24 hours by default: set the interval under Settings > Package library
(**Check Chocolatey versions**, in hours; 0 means only when you click the button). The newer version shows in the
library and in the **Chocolatey** column of the Software list too, with how many machines still run an older version.
Programs that aren't in your library are looked up by their installed name too (only when the hit is clear; a
program without a match is searched again after 30 days).

While a deployment runs, the machines still waiting their turn can be cancelled (one by one, or **Cancel the queued
ones**). This works for installers, chains and Windows updates alike. A machine that has already started (connecting,
copying, installing) always runs to the end; cancelling never interrupts one. Cancelled machines are marked as such in
the deployment and the activity log, together with who cancelled them, and **Repeat** runs them again later along with
the failed ones.

**Windows updates.** Once you've queried the Windows updates (**Windows updates -> Refresh**), the
**Windows build update...** button in the package library lights up. Pick one of the builds your machines run, drop in
the `.msu` / `.cab` from the Microsoft Update Catalog, and it's filed under that build with the KB as its name and the
build version (e.g. `26100.4061`) as its version. Microsoft doesn't publish a plain SHA-256 for these: the catalog
shows SHA-1 and SHA-256 in base64 and puts the SHA-1 into the file name. ADmiral checks the file name's SHA-1 when you
add the file, and **Catalog check** looks the file up in the catalog (through your proxy) to confirm it's the real thing.

Updates are installed the way they have to be on a remote machine (wusa won't run remotely): copied over, then
`DISM /Online /Add-Package /NoRestart` as SYSTEM. Machines on another build are skipped before anything is copied, and an
update that's already there is reported as "already up to date". DISM's progress goes into the deployment log while it
runs, and an update install runs in its own job, so it doesn't hold up other deployments. The restart is up to you -
add a restart step to a package for that.

**Packages** (under Actions) are installation chains: steps run in order on each machine - install, copy, delete, scan,
restart, shut down, wake on LAN, wait, send a message to the logged-on users, PowerShell or CMD. The files come from the
package library. Click a package to see its steps.

**Config and key files.** A copy step drops any library file (`.ini`, `.cfg`, a licence, a key ...) into a folder on
the machine. The folder can start with `{ProgramFiles}`, `{ProgramFilesX86}` or `{ProgramData}`, and the machine fills
in its own path. A few things it does to keep this safe, since it runs as SYSTEM:

- It checks every folder from the drive root down. If one is a junction or symbolic link, isn't owned by an admin,
  or can be deleted or re-permissioned by non-admins, the step stops before writing anything. (Plenty of vendor
  folders let Users edit them; that's exactly what an attacker would use, so fix the folder rather than the step.)
- The file goes in under a random temp name first, gets its hash checked, then is renamed into place. An existing file
  is never written through, so a planted hard link can't redirect it.
- **Access: administrators only** gives the file SYSTEM + Administrators, and optionally one more account or group
  (e.g. the app's service account) with read access. Broad groups like Users or Domain Users aren't accepted there.
- **Replace an existing one** / **backup (.admiral-bak)** decide what happens to a file that's already there. If you
  keep an existing file in a folder where regular users can create files (most `ProgramData` subfolders), it's only
  kept when an admin owns it and it isn't a hard link; otherwise the step stops, since a user may have put it there
  first. The backup skips (and stops on) a file that has a second name (a hard link).
- The Windows folder and user profiles are off-limits unless you tick **system folders too** for that step.

Tick **Secret file** when you add a key or password file to the library. It's held in memory while it uploads, then
stored encrypted with DPAPI for your Windows user (1 MB max). It's only decrypted for the moment it's sent, and it can
only be copied with *administrators only* access. Another Windows user (or another PC) can't decrypt it; just add it
again there.

Two more things about secret files:

- They're only sent over an **encrypted SMB connection**. If the machine doesn't encrypt SMB, the step fails and
  nothing is sent. Turn it on on the targets, e.g. `Set-SmbServerConfiguration -EncryptData $true -Force` (in a
  startup script or a one-off PowerShell step).
- The library doesn't keep a hash of the clear text (a short password could be guessed back from it). The SHA-256
  you see is the encrypted file's.

Before anything starts, the confirmation lists every target computer by name. Read it. :)

## App updates

ADmiral checks for new versions on its own and shows them in Settings. The update manifest is signed, the installer's
hash has to match, and old manifests can't be replayed to push you back to an older version. Installing an update
asks for admin rights (UAC).
