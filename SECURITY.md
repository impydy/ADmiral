# Security

ADmiral works with admin credentials and runs things on your computers, so security bugs are taken seriously.

## Found something?

Please don't post the details in a public issue. Use GitHub's **Report a vulnerability** button on the Security tab
of this repository instead (private advisory). If that's not available, open an issue that just says you've found
something and how to reach you, and we'll take it from there.

Handy to include: the ADmiral version (see the About box), what you did, what happened, and what you expected.

## What ADmiral does to keep you safe

**Active Directory**
- Only reads. There's no code path that writes to AD.
- LDAPS certificates are checked by default; simple binds are only allowed over LDAPS.
- Kerberos first. NTLMv2 only if you allow it, and only after Kerberos really refused the login, so an attacker
  can't force a downgrade by blocking the KDC.
- Windows' own SMB client falls back to NTLM on its own when a computer's name has no Kerberos entry. So with the
  fallback off, ADmiral first asks the domain controller for a Kerberos ticket for that computer and doesn't connect
  without one.

**The app itself**
- The window is native and calls the engine directly: there is no local web server or API port, so other users and web
  pages have nothing to connect to, and no embedded browser that could run injected script.
- Only links on a short built-in list are ever opened in your browser.
- Passwords live in `secrets.json`, encrypted with DPAPI. They're never in `admiral.toml` and they're scrubbed from
  logs and diagnostic reports.
- The data folder gets a locked-down ACL, and ADmiral refuses a data or program folder that ordinary users could
  change.

**Remote computers**
- Remote runs happen in a fresh, randomly named folder that only admins can touch, through a short-lived service.
- Installers are hashed while they're copied, so what runs is exactly what you approved.
- Copy steps check the destination folder chain first (no junctions, admin-owned, nobody else can delete or
  re-permission it), write under a random name and rename into place, so SYSTEM can't be tricked into writing
  somewhere else. Delete steps check the folders the same way.
- Secret files (keys, passwords) are stored DPAPI-encrypted in the library, decrypted only to be sent, and land on
  the machine readable by administrators (plus one named reader) only. They're only sent over an encrypted SMB
  connection, and the library keeps no hash of their clear text.
- Installer arguments can't break out into extra commands.
- Uninstalling a program sends its exact names as a data file, never as part of a command; the target computer finds
  the uninstaller in its own registry. A program with no silent uninstaller (and no silent switches given) fails
  instead of opening a window nobody can answer. The switches are checked like installer arguments.
- WinRM Basic auth is only allowed over HTTPS.

**Scheduled deployments and reports**
- A scheduled run is claimed in the database first, so the window and the background service never start the same
  one twice. A window that closes before the run can start is skipped, never started late.

**E-mail**
- With a mail account the connection must use STARTTLS (with the normal certificate check); ADmiral refuses to send
  the account's password in clear text. "None" is only for a relay that takes mail without signing in.
- The mail password is stored like the others (DPAPI, never in `admiral.toml`), and it's dropped when the server or
  account changes, so a changed address never receives the old password.
- Recipient addresses are checked one by one and report names can't hold line breaks, so nothing can slip extra
  mail headers in.

**Offline inbox and login tracking**
- A file only counts for the computer account that wrote it (checked by SID), so machines can't report for each
  other.
- ADmiral won't import from a folder whose permissions let computers change or delete each other's files.
- Inventory files planted under another computer's name are removed at once, so nobody can block its delivery. All other
  files (login tracking too) stay in the folder for 15 days, then they're deleted.

**Updates**
- Update manifests are signed with Ed25519 and expire; installers must match the signed SHA-256 and are re-checked
  right before they start.
- Older manifests can't be replayed to roll you back to an old version.

## Things to keep in mind

- Turning on *Accept files written by user accounts* lets any domain user send in a file for any computer.
- E-mail reports carry inventory data (computer and user names, serial numbers, software, open vulnerabilities).
  Send them only to people who may see that, and keep in mind that mail usually isn't encrypted end to end.
- That ticket check can't stop a hostile computer that has a valid Kerberos entry and then offers only NTLM. To close that
  too, block outgoing NTLM on the machine ADmiral runs on: `Set-SmbClientConfiguration -BlockNTLM $true` (Windows 11
  24H2 / Server 2025 and later) or the "Restrict NTLM: Outgoing NTLM traffic" policy. Try it on a test machine first.
- Some parts (the native Windows SMB/service code, real Kerberos/LDAPS) can only really be tested on Windows in a
  domain. If you see something odd there, please tell us.
